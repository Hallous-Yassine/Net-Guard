/*
 * report.c
 * Affiche les journaux, les statistiques et les alertes de securite.
 * Les memes fonctions ecrivent a l'ecran (stdout) ou dans le fichier du
 * rapport : il suffit de leur passer le bon FILE *.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "report.h"
#include "ui.h"

#define BAR_WIDTH 20   /* longueur maximale des barres de graphique */

/* ===================== Affichage des journaux ===================== */

static const char *protocol_name(ProtocolType protocol)
{
    switch (protocol) {
        case PROTOCOL_TCP:  return "TCP";
        case PROTOCOL_UDP:  return "UDP";
        case PROTOCOL_ICMP: return "ICMP";
        default:            return "?";
    }
}

static const char *action_name(ActionType action)
{
    switch (action) {
        case ACTION_ALLOW: return "ALLOW";
        case ACTION_DENY:  return "DENY";
        default:           return "?";
    }
}

static void display_table_header(void)
{
    printf("  %4s  %-19s  %-15s  %-15s  %5s  %5s  %-5s %-5s\n",
           "N.", "Horodatage", "IP source", "IP destination",
           "PortS", "PortD", "Proto", "Action");
    printf("  ---------------------------------------------------------"
           "-------------------------------\n");
}

static void display_entry(size_t number, const LogEntry *entry)
{
    printf("  %4zu  %-19s  %-15s  %-15s  %5u  %5u  %-5s %-5s\n",
           number, entry->timestamp, entry->source_ip,
           entry->destination_ip, entry->source_port,
           entry->destination_port, protocol_name(entry->protocol),
           action_name(entry->action));
}

/* Affiche toutes les entrees, page par page */
void report_display_logs(const LogList *list)
{
    const LogNode *node;
    size_t number = 0;
    size_t total = log_list_count(list);
    char answer[UI_INPUT_LENGTH];

    ui_print_title(stdout, "JOURNAUX CHARGES");
    if (total == 0) {
        printf("  Aucun journal charge.\n");
        return;
    }

    display_table_header();
    for (node = log_list_head(list); node != NULL; node = node->next) {
        number++;
        display_entry(number, &node->data);

        /* Pause toutes les LOGS_PER_PAGE lignes, s'il en reste */
        if (number % LOGS_PER_PAGE == 0 && number < total) {
            if (ui_read_line("  -- Entree : page suivante | q : arreter -- ",
                             answer, UI_INPUT_LENGTH) == UI_INPUT_END ||
                answer[0] == 'q' || answer[0] == 'Q') {
                break;
            }
            display_table_header();
        }
    }
    printf("\n  %zu entree(s) affichee(s) sur %zu.\n", number, total);
}

/* Retourne 1 si l'entree respecte tous les criteres du filtre */
static int entry_matches(const LogEntry *entry, const LogFilter *filter)
{
    if (filter->source_ip[0] != '\0' &&
        strcmp(entry->source_ip, filter->source_ip) != 0) {
        return 0;
    }
    if (filter->destination_ip[0] != '\0' &&
        strcmp(entry->destination_ip, filter->destination_ip) != 0) {
        return 0;
    }
    if (filter->protocol != PROTOCOL_UNKNOWN &&
        entry->protocol != filter->protocol) {
        return 0;
    }
    if (filter->action != ACTION_UNKNOWN && entry->action != filter->action) {
        return 0;
    }
    if (filter->destination_port >= 0 &&
        entry->destination_port != (unsigned int)filter->destination_port) {
        return 0;
    }
    return 1;
}

/* Affiche uniquement les entrees qui correspondent au filtre */
void report_display_filtered(const LogList *list, const LogFilter *filter)
{
    const LogNode *node;
    size_t number = 0;
    size_t match_count = 0;
    size_t deny_count = 0;

    ui_print_title(stdout, "RESULTATS DE LA RECHERCHE");
    for (node = log_list_head(list); node != NULL; node = node->next) {
        number++;
        if (entry_matches(&node->data, filter)) {
            if (match_count == 0) {
                display_table_header();
            }
            display_entry(number, &node->data);
            match_count++;
            if (node->data.action == ACTION_DENY) {
                deny_count++;
            }
        }
    }

    if (match_count == 0) {
        printf("  Aucune entree ne correspond aux criteres de recherche.\n");
    } else {
        printf("\n  %zu entree(s) trouvee(s) sur %zu  (dont %zu DENY, %.1f %%)\n",
               match_count, log_list_count(list), deny_count,
               analyzer_percentage(deny_count, match_count));
    }
}

/* ======================== Statistiques ======================== */

static void print_overview(FILE *out, const AnalysisResult *stats)
{
    size_t total = stats->total_entries;

    ui_print_section(out, "VUE D'ENSEMBLE");
    fprintf(out, "  Periode analysee        : %s  ->  %s\n",
            stats->first_timestamp, stats->last_timestamp);
    fprintf(out, "  Total d'evenements      : %zu\n", total);
    fprintf(out, "  Autorises (ALLOW)       : %-5zu (%5.1f %%)\n",
            stats->action_counts[ACTION_ALLOW],
            analyzer_percentage(stats->action_counts[ACTION_ALLOW], total));
    fprintf(out, "  Refuses (DENY)          : %-5zu (%5.1f %%)\n",
            stats->action_counts[ACTION_DENY],
            analyzer_percentage(stats->action_counts[ACTION_DENY], total));
    fprintf(out, "  IP sources uniques      : %zu\n", stats->source_count);
    fprintf(out, "  IP destinations uniques : %zu\n", stats->destination_count);
    fprintf(out, "  Services (ports) vises  : %zu\n", stats->port_count);
    fprintf(out, "  Trafic d'origine interne: %-5zu (%5.1f %%)  reseau prive\n",
            stats->internal_source_events,
            analyzer_percentage(stats->internal_source_events, total));
    fprintf(out, "  Trafic d'origine externe: %-5zu (%5.1f %%)  Internet\n",
            stats->external_source_events,
            analyzer_percentage(stats->external_source_events, total));
}

/* Tableau a 2 dimensions protocole x action */
static void print_protocol_table(FILE *out, const AnalysisResult *stats)
{
    int protocol;
    size_t total;
    size_t denied;

    ui_print_section(out, "REPARTITION PAR PROTOCOLE");
    fprintf(out, "  Proto   Total  ALLOW   DENY  %% refus  Part du trafic\n");
    for (protocol = 0; protocol < PROTOCOL_COUNT; protocol++) {
        total = stats->protocol_counts[protocol];
        denied = stats->protocol_action_counts[protocol][ACTION_DENY];
        fprintf(out, "  %-5s  %6zu %6zu %6zu  %6.1f %%  ",
                protocol_name((ProtocolType)protocol), total,
                stats->protocol_action_counts[protocol][ACTION_ALLOW],
                denied, analyzer_percentage(denied, total));
        ui_print_bar(out, total, stats->total_entries, BAR_WIDTH);
        fprintf(out, " %.0f %%\n",
                analyzer_percentage(total, stats->total_entries));
    }
}

/* Classement des IP (sources ou destinations) */
static void print_top_ips(FILE *out, const char *title,
                          const IpStatistic *ips, size_t count)
{
    size_t i;
    size_t limit = count < TOP_COUNT ? count : TOP_COUNT;

    ui_print_section(out, title);
    fprintf(out, "  Rang  Adresse IP       Zone     Evts  DENY  Activite\n");
    for (i = 0; i < limit; i++) {
        fprintf(out, "   %zu.   %-15s  %-7s %5zu %5zu  ",
                i + 1, ips[i].ip,
                analyzer_is_private_ip(ips[i].ip) ? "interne" : "externe",
                ips[i].total_events, ips[i].deny_events);
        ui_print_bar(out, ips[i].total_events, ips[0].total_events,
                     BAR_WIDTH);
        fprintf(out, "\n");
    }
}

/* Classement des services les plus vises */
static void print_top_ports(FILE *out, const AnalysisResult *stats)
{
    size_t i;
    size_t limit = stats->port_count < TOP_COUNT ? stats->port_count : TOP_COUNT;
    const PortStatistic *ports = stats->port_stats;

    ui_print_section(out, "TOP 5 DES SERVICES VISES (PORT DE DESTINATION)");
    fprintf(out, "  Rang   Port  Service    Evts  DENY  Activite\n");
    for (i = 0; i < limit; i++) {
        fprintf(out, "   %zu.  %5u  %-8s  %5zu %5zu  ",
                i + 1, ports[i].port, analyzer_service_name(ports[i].port),
                ports[i].total_events, ports[i].deny_events);
        ui_print_bar(out, ports[i].total_events, ports[0].total_events,
                     BAR_WIDTH);
        fprintf(out, "%s\n",
                security_is_sensitive_port(ports[i].port) ? "  (sensible)" : "");
    }
}

/* Histogramme de l'activite par heure (heures sans trafic masquees) */
static void print_hourly_activity(FILE *out, const AnalysisResult *stats)
{
    int hour;
    size_t max_value = 0;

    for (hour = 0; hour < HOURS_PER_DAY; hour++) {
        if (stats->hourly_counts[hour] > max_value) {
            max_value = stats->hourly_counts[hour];
        }
    }

    ui_print_section(out, "ACTIVITE PAR HEURE");
    for (hour = 0; hour < HOURS_PER_DAY; hour++) {
        if (stats->hourly_counts[hour] == 0) {
            continue;
        }
        fprintf(out, "  %02dh | ", hour);
        ui_print_bar(out, stats->hourly_counts[hour], max_value, 30);
        fprintf(out, " %zu%s\n", stats->hourly_counts[hour],
                hour < 6 ? "  (nuit)" : "");
    }
}

void report_print_statistics(FILE *out, const AnalysisResult *stats)
{
    ui_print_title(out, "STATISTIQUES RESEAU");
    if (stats->total_entries == 0) {
        fprintf(out, "  Aucune donnee a analyser.\n");
        return;
    }
    print_overview(out, stats);
    print_protocol_table(out, stats);
    print_top_ips(out, "TOP 5 DES IP SOURCES", stats->source_stats,
                  stats->source_count);
    print_top_ips(out, "TOP 5 DES IP DESTINATIONS", stats->destination_stats,
                  stats->destination_count);
    print_top_ports(out, stats);
    print_hourly_activity(out, stats);
}

/* ===================== Alertes de securite ===================== */

static void print_alert_summary(FILE *out, const SecurityReport *security)
{
    ui_print_section(out, "RESUME");
    fprintf(out, "  Alertes : %zu   |   IP concernees : %zu\n",
            security->alert_count, security->profile_count);
    fprintf(out, "  CRITIQUE : %zu   ELEVE : %zu   MOYEN : %zu   FAIBLE : %zu\n",
            security->severity_counts[SEVERITY_CRITICAL],
            security->severity_counts[SEVERITY_HIGH],
            security->severity_counts[SEVERITY_MEDIUM],
            security->severity_counts[SEVERITY_LOW]);
}

static void print_alert_list(FILE *out, const SecurityReport *security)
{
    size_t i;
    const SecurityAlert *alert;

    ui_print_section(out, "DETAIL DES ALERTES (de la plus grave a la moins grave)");
    for (i = 0; i < security->alert_count; i++) {
        alert = &security->alerts[i];
        fprintf(out, "  [%-8s] Alerte %zu : %s\n",
                security_severity_name(alert->severity), i + 1, alert->title);
        fprintf(out, "             Source  : %s\n", alert->source_ip);
        fprintf(out, "             Detail  : %s\n", alert->details);
        fprintf(out, "             Conseil : %s\n\n", alert->advice);
    }
}

static void print_risk_ranking(FILE *out, const SecurityReport *security)
{
    size_t i;
    const ThreatProfile *profile;

    ui_print_section(out, "CLASSEMENT DES IP A RISQUE");
    fprintf(out, "  Rang  IP source        Niveau    Score  Alertes  "
                 "Evts  DENY  Ports  Hotes\n");
    for (i = 0; i < security->profile_count; i++) {
        profile = &security->profiles[i];
        fprintf(out, "   %zu.   %-15s  %-8s  %5d  %7zu  %4zu  %4zu  %5zu  %5zu\n",
                i + 1, profile->ip, security_severity_name(profile->level),
                profile->risk_score, profile->alert_count,
                profile->total_events, profile->deny_events,
                profile->distinct_ports, profile->distinct_destinations);
    }
    fprintf(out, "  Score = somme des points des alertes "
                 "(FAIBLE 1, MOYEN 2, ELEVE 3, CRITIQUE 4).\n");
}

static void print_rules(FILE *out)
{
    ui_print_section(out, "REGLES DE DETECTION APPLIQUEES");
    fprintf(out, "  R1 Force brute        : >= %d tentatives sur un meme service "
                 "sensible\n", BRUTE_FORCE_THRESHOLD);
    fprintf(out, "                          (CRITIQUE si une tentative est "
                 "autorisee)\n");
    fprintf(out, "  R2 Balayage de ports  : >= %d ports de destination "
                 "differents\n", PORT_SCAN_THRESHOLD);
    fprintf(out, "  R3 Balayage d'hotes   : >= %d machines de destination "
                 "differentes\n", HOST_SCAN_THRESHOLD);
    fprintf(out, "  R4 Refus repetes      : >= %d evenements DENY "
                 "(ELEVE a partir de %d)\n", DENY_THRESHOLD, 2 * DENY_THRESHOLD);
    fprintf(out, "  R5 Services sensibles : >= %d refus sur FTP, SSH, Telnet, "
                 "SMB, MySQL, RDP\n", SENSITIVE_DENY_THRESHOLD);
    fprintf(out, "  R6 Activite ICMP      : >= %d paquets ICMP (ping)\n",
            ICMP_THRESHOLD);
}

void report_print_alerts(FILE *out, const SecurityReport *security)
{
    ui_print_title(out, "ALERTES DE SECURITE");

    if (security->alert_count == 0) {
        fprintf(out, "\n  Aucune alerte : aucune regle de detection n'est "
                     "declenchee.\n");
    } else {
        print_alert_summary(out, security);
        print_alert_list(out, security);
        print_risk_ranking(out, security);
    }
    print_rules(out);

    fprintf(out, "\n  IMPORTANT : ces alertes signalent des activites "
                 "POTENTIELLEMENT suspectes,\n");
    fprintf(out, "  a verifier par un analyste. Un evenement DENY seul ne "
                 "prouve pas une attaque.\n");
}

/* ======================= Fichier du rapport ======================= */

/* Date et heure actuelles au format AAAA-MM-JJ HH:MM:SS */
void report_current_date(char *buffer, size_t size)
{
    time_t now = time(NULL);
    struct tm *local = localtime(&now);

    if (local == NULL ||
        strftime(buffer, size, "%Y-%m-%d %H:%M:%S", local) == 0) {
        snprintf(buffer, size, "date inconnue");
    }
}

/* Nom de fichier unique base sur la date : reports/rapport_AAAAMMJJ_HHMMSS.txt */
void report_build_file_name(char *buffer, size_t size)
{
    time_t now = time(NULL);
    struct tm *local = localtime(&now);

    if (local == NULL ||
        strftime(buffer, size, "reports/rapport_%Y%m%d_%H%M%S.txt", local) == 0) {
        snprintf(buffer, size, "reports/rapport.txt");
    }
}

/* Ecrit le rapport complet dans un fichier.
 * Retourne 1 en cas de succes, 0 si le fichier ne peut pas etre ecrit. */
int report_write_file(const char *path, const char *source_label,
                      const AnalysisResult *stats,
                      const SecurityReport *security)
{
    FILE *file = fopen(path, "w");
    char date[32];

    if (file == NULL) {
        return 0;
    }

    report_current_date(date, sizeof(date));
    ui_print_title(file, "NETLOG ANALYZER - RAPPORT D'ANALYSE");
    fprintf(file, "  Date de generation : %s\n", date);
    fprintf(file, "  Fichier(s) analyse(s) : %s\n", source_label);
    fprintf(file, "  Entrees analysees : %zu   |   Alertes : %zu\n",
            stats->total_entries, security->alert_count);

    report_print_statistics(file, stats);
    report_print_alerts(file, security);

    fprintf(file, "\n  --- Fin du rapport ---\n");
    return fclose(file) != EOF;
}
