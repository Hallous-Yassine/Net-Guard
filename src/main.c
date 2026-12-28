/*
 * main.c
 * Point d'entree du programme et gestion des menus.
 *
 *   Menu principal               Menu d'analyse (apres chargement)
 *   1. Ajouter des logs   --->   1. Afficher les logs
 *   2. Rapports recents          2. Statistiques reseau
 *   3. Reprendre l'analyse       3. Rechercher / filtrer
 *   0. Quitter                   4. Alertes de securite
 *                                5. Generer un rapport
 *                                6. Ajouter un autre fichier (fusion)
 *                                7. Remplacer par un autre fichier
 *                                0. Retour
 */
#include <stdio.h>
#include <string.h>
#include "log_entry.h"
#include "log_list.h"
#include "log_parser.h"
#include "analyzer.h"
#include "security.h"
#include "report.h"
#include "history.h"
#include "ui.h"

#define LATEST_REPORT_PATH "reports/analysis_report.txt"
#define SAMPLE_FILE        "data/sample_firewall_logs.csv"

/* Etat de l'application : regroupe toutes les donnees en memoire.
 * Il est declare dans main() et transmis par pointeur (pas de globale). */
typedef struct {
    LogList logs;                 /* liste chainee des journaux */
    AnalysisResult stats;         /* statistiques calculees */
    SecurityReport security;      /* alertes de securite */
    int analysis_ready;           /* 1 si stats et security sont valides */
    char first_file[UI_INPUT_LENGTH];
    int file_count;               /* nombre de fichiers fusionnes */
} AppState;

/* ======================= Gestion de l'etat ======================= */

static void app_init(AppState *app)
{
    memset(app, 0, sizeof(*app));
    log_list_init(&app->logs);
}

/* Libere les resultats d'analyse (pas les journaux) */
static void app_free_analysis(AppState *app)
{
    if (app->analysis_ready) {
        analyzer_free(&app->stats);
        security_free(&app->security);
        app->analysis_ready = 0;
    }
}

/* Libere toute la memoire de l'application */
static void app_free(AppState *app)
{
    app_free_analysis(app);
    log_list_clear(&app->logs);
    app->file_count = 0;
}

/* Recalcule statistiques et alertes apres chaque chargement */
static int app_refresh_analysis(AppState *app)
{
    app_free_analysis(app);
    if (!analyzer_calculate(&app->logs, &app->stats)) {
        return 0;
    }
    if (!security_analyze(&app->logs, &app->stats, &app->security)) {
        analyzer_free(&app->stats);
        return 0;
    }
    app->analysis_ready = 1;
    return 1;
}

/* Texte decrivant le ou les fichiers charges.
 * "%.200s" limite le chemin a 200 caracteres pour que le texte tienne
 * toujours dans le tampon (pas de troncature). */
static void describe_source(const AppState *app, char *buffer, size_t size)
{
    if (app->file_count > 1) {
        snprintf(buffer, size, "%.200s (+%d autre(s) fichier(s))",
                 app->first_file, app->file_count - 1);
    } else {
        snprintf(buffer, size, "%s", app->first_file);
    }
}

/* ========================= Chargement ========================= */

/* Charge un fichier CSV. append = 1 pour l'ajouter aux journaux actuels.
 * Retourne 1 si des journaux sont disponibles apres le chargement. */
static int load_file(AppState *app, int append)
{
    char path[UI_INPUT_LENGTH];
    size_t loaded_count;
    size_t invalid_count;
    int status;

    ui_print_title(stdout, append ? "AJOUTER UN FICHIER (FUSION)"
                                  : "AJOUTER DES LOGS");
    printf("  Fichier d'exemple : %s\n\n", SAMPLE_FILE);
    if (ui_read_line("  Chemin du fichier CSV : ", path, UI_INPUT_LENGTH)
            != UI_INPUT_OK || path[0] == '\0') {
        printf("  Erreur : chemin de fichier invalide.\n");
        return 0;
    }

    status = log_parser_load(path, &app->logs, append,
                             &loaded_count, &invalid_count);
    if (status == PARSER_FILE_ERROR) {
        printf("  Erreur : impossible d'ouvrir le fichier \"%s\".\n", path);
        if (log_list_count(&app->logs) > 0) {
            printf("  Les journaux deja charges sont conserves.\n");
        }
        return 0;
    }
    if (status == PARSER_MEMORY_ERROR) {
        printf("  Erreur : memoire insuffisante, chargement annule.\n");
        app_free(app);
        return 0;
    }

    /* Memorise le nom du fichier pour l'affichage et le rapport */
    if (!append || app->file_count == 0) {
        snprintf(app->first_file, sizeof(app->first_file), "%s", path);
        app->file_count = 1;
    } else {
        app->file_count++;
    }

    printf("\n  [OK] Chargement termine\n");
    printf("       Lignes importees           : %zu\n", loaded_count);
    printf("       Lignes invalides ignorees  : %zu\n", invalid_count);
    printf("       Total des journaux en memoire : %zu\n",
           log_list_count(&app->logs));

    if (log_list_count(&app->logs) == 0) {
        printf("  Aucune entree valide : rien a analyser.\n");
        app_free(app);
        return 0;
    }
    if (!app_refresh_analysis(app)) {
        printf("  Erreur : memoire insuffisante pour l'analyse.\n");
        return 0;
    }

    printf("       Alertes de securite        : %zu\n",
           app->security.alert_count);
    return 1;
}

/* ===================== Recherche et filtrage ===================== */

/* Lit une IP pour le filtre. Retourne 1 si valide. */
static int read_ip(const char *prompt, char *destination)
{
    char input[UI_INPUT_LENGTH];

    if (ui_read_line(prompt, input, UI_INPUT_LENGTH) != UI_INPUT_OK ||
        !log_parser_is_valid_ipv4(input)) {
        printf("  Adresse IPv4 invalide (exemple : 192.168.1.10).\n");
        return 0;
    }
    /* La validation garantit au plus 15 caracteres */
    strcpy(destination, input);
    return 1;
}

/* Lit les criteres choisis par l'utilisateur. Retourne 1 si valide. */
static int read_filter(LogFilter *filter)
{
    char text[UI_INPUT_LENGTH];
    int choice;

    printf("  1. Adresse IP source\n");
    printf("  2. Adresse IP destination\n");
    printf("  3. Protocole (TCP / UDP / ICMP)\n");
    printf("  4. Action (ALLOW / DENY)\n");
    printf("  5. Port de destination (ex : 22 pour SSH)\n");
    choice = ui_read_number("\n  Filtrer par : ", 1, 5);

    switch (choice) {
        case 1:
            return read_ip("  Adresse IP source : ", filter->source_ip);
        case 2:
            return read_ip("  Adresse IP destination : ",
                           filter->destination_ip);
        case 3:
            ui_read_line("  Protocole : ", text, UI_INPUT_LENGTH);
            ui_to_uppercase(text);
            filter->protocol = log_parser_protocol_from_text(text);
            if (filter->protocol == PROTOCOL_UNKNOWN) {
                printf("  Protocole invalide.\n");
                return 0;
            }
            return 1;
        case 4:
            ui_read_line("  Action : ", text, UI_INPUT_LENGTH);
            ui_to_uppercase(text);
            filter->action = log_parser_action_from_text(text);
            if (filter->action == ACTION_UNKNOWN) {
                printf("  Action invalide.\n");
                return 0;
            }
            return 1;
        case 5:
            filter->destination_port =
                ui_read_number("  Port (0 a 65535) : ", 0, 65535);
            if (filter->destination_port < 0) {
                printf("  Port invalide.\n");
                return 0;
            }
            return 1;
        default:
            printf("  Choix de filtre invalide.\n");
            return 0;
    }
}

static void search_logs(const AppState *app)
{
    LogFilter filter;

    /* Au depart, aucun critere n'est actif */
    filter.source_ip[0] = '\0';
    filter.destination_ip[0] = '\0';
    filter.protocol = PROTOCOL_UNKNOWN;
    filter.action = ACTION_UNKNOWN;
    filter.destination_port = -1;

    ui_print_title(stdout, "RECHERCHER / FILTRER LES LOGS");
    if (read_filter(&filter)) {
        report_display_filtered(&app->logs, &filter);
    }
}

/* ========================== Rapports ========================== */

static void generate_report(const AppState *app)
{
    HistoryEntry entry;
    char source[HISTORY_TEXT_LENGTH];

    ui_print_title(stdout, "GENERER UN RAPPORT");
    describe_source(app, source, sizeof(source));

    /* 1) Rapport date, conserve dans l'historique */
    report_build_file_name(entry.report_path, sizeof(entry.report_path));
    if (!report_write_file(entry.report_path, source, &app->stats,
                           &app->security)) {
        printf("  Erreur : impossible d'ecrire %s\n", entry.report_path);
        printf("  Verifiez que le dossier \"reports\" existe et que le\n");
        printf("  programme est lance depuis la racine du projet.\n");
        return;
    }
    printf("  [OK] Rapport genere : %s\n", entry.report_path);

    /* 2) Copie sous un nom fixe : toujours le dernier rapport */
    if (report_write_file(LATEST_REPORT_PATH, source, &app->stats,
                          &app->security)) {
        printf("  [OK] Copie du dernier rapport : %s\n", LATEST_REPORT_PATH);
    }

    /* 3) Ajout dans l'historique des rapports recents */
    report_current_date(entry.date, sizeof(entry.date));
    snprintf(entry.source, sizeof(entry.source), "%s", source);
    entry.entry_count = app->stats.total_entries;
    entry.alert_count = app->security.alert_count;
    if (!history_add(&entry)) {
        printf("  Attention : l'historique n'a pas pu etre mis a jour.\n");
    }
}

/* Liste des rapports recents ; l'utilisateur peut en ouvrir un */
static void show_recent_reports(void)
{
    HistoryEntry recent[MAX_RECENT_REPORTS];
    int count;
    int choice;
    int i;

    while (1) {
        count = history_load_recent(recent, MAX_RECENT_REPORTS);
        ui_print_title(stdout, "RAPPORTS RECENTS");
        if (count == 0) {
            printf("  Aucun rapport pour le moment.\n");
            printf("  Chargez des logs (option 1) puis generez un rapport.\n");
            ui_wait_for_enter();
            return;
        }

        printf("  N.   Date                 Entrees  Alertes  Fichier analyse\n");
        printf("  ----------------------------------------------------------------\n");
        /* Le plus recent (dernier du tableau) est affiche en premier */
        for (i = 0; i < count; i++) {
            const HistoryEntry *entry = &recent[count - 1 - i];
            printf("  %2d.  %-19s  %7zu  %7zu  %s\n", i + 1, entry->date,
                   entry->entry_count, entry->alert_count, entry->source);
        }

        choice = ui_read_number("\n  Numero du rapport a ouvrir (0 = retour) : ",
                                0, count);
        if (choice == 0 || choice == UI_END) {
            return;
        }
        if (choice == UI_INVALID) {
            printf("  Choix invalide.\n");
            continue;
        }

        if (!history_print_file(recent[count - choice].report_path)) {
            printf("  Fichier introuvable : %s (supprime ?)\n",
                   recent[count - choice].report_path);
        }
        ui_wait_for_enter();
    }
}

/* =========================== Menus =========================== */

static void display_analysis_menu(const AppState *app)
{
    char source[HISTORY_TEXT_LENGTH];
    const SecurityReport *security = &app->security;

    describe_source(app, source, sizeof(source));
    ui_print_title(stdout, "MENU D'ANALYSE");
    printf("  Source  : %s\n", source);
    printf("  Entrees : %zu   |   Alertes : %zu", app->stats.total_entries,
           security->alert_count);
    if (security->alert_count > 0) {
        printf("  (%zu critique(s), %zu elevee(s))",
               security->severity_counts[SEVERITY_CRITICAL],
               security->severity_counts[SEVERITY_HIGH]);
    }
    printf("\n\n");
    printf("  1. Afficher les logs\n");
    printf("  2. Statistiques reseau\n");
    printf("  3. Rechercher / filtrer les logs\n");
    printf("  4. Alertes de securite\n");
    printf("  5. Generer un rapport\n");
    printf("  6. Ajouter un autre fichier (fusion)\n");
    printf("  7. Remplacer par un autre fichier\n");
    printf("  0. Retour au menu principal\n");
}

static void analysis_menu(AppState *app)
{
    int choice;

    while (log_list_count(&app->logs) > 0 && app->analysis_ready) {
        display_analysis_menu(app);
        choice = ui_read_number("\n  Votre choix : ", 0, 7);

        switch (choice) {
            case 1:
                report_display_logs(&app->logs);
                break;
            case 2:
                report_print_statistics(stdout, &app->stats);
                break;
            case 3:
                search_logs(app);
                break;
            case 4:
                report_print_alerts(stdout, &app->security);
                break;
            case 5:
                generate_report(app);
                break;
            case 6:
                load_file(app, 1);
                break;
            case 7:
                load_file(app, 0);
                break;
            case 0:
            case UI_END:
                return;
            default:
                printf("  Choix invalide. Entrez un nombre entre 0 et 7.\n");
                continue;     /* pas de pause apres une erreur de saisie */
        }
        ui_wait_for_enter();
    }
}

static void display_main_menu(const AppState *app)
{
    char source[HISTORY_TEXT_LENGTH];

    ui_print_title(stdout, "NETLOG ANALYZER - Analyse de journaux de pare-feu");
    if (log_list_count(&app->logs) > 0) {
        describe_source(app, source, sizeof(source));
        printf("  Logs en memoire : %s (%zu entrees)\n\n", source,
               log_list_count(&app->logs));
    } else {
        printf("  Aucun log charge pour le moment.\n\n");
    }
    printf("  1. Ajouter des logs (charger un fichier CSV)\n");
    printf("  2. Consulter les rapports recents\n");
    if (log_list_count(&app->logs) > 0) {
        printf("  3. Reprendre l'analyse en cours\n");
    }
    printf("  0. Quitter\n");
}

int main(void)
{
    AppState app;
    int running = 1;
    int choice;

    app_init(&app);

    while (running) {
        display_main_menu(&app);
        choice = ui_read_number("\n  Votre choix : ", 0, 3);

        if (choice == 1) {
            int loaded = load_file(&app, 0);
            ui_wait_for_enter();
            if (loaded) {
                analysis_menu(&app);
            }
        } else if (choice == 2) {
            show_recent_reports();
        } else if (choice == 3 && log_list_count(&app.logs) > 0) {
            analysis_menu(&app);
        } else if (choice == 0 || choice == UI_END) {
            running = 0;
        } else {
            printf("  Choix invalide.\n");
        }
    }

    /* Liberation de toute la memoire avant de quitter */
    app_free(&app);
    printf("\n  Memoire liberee. Au revoir !\n");
    return 0;
}
