/*
 * history.c
 * Ecriture et lecture de l'historique des rapports (fichier texte).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "history.h"

#define HISTORY_LINE_LENGTH 1024
#define HISTORY_FIELD_COUNT 5

/* Ajoute une ligne a la fin de l'historique (mode "a" = append).
 * Retourne 1 en cas de succes. */
int history_add(const HistoryEntry *entry)
{
    FILE *file = fopen(HISTORY_FILE, "a");

    if (file == NULL) {
        return 0;
    }
    fprintf(file, "%s|%s|%s|%zu|%zu\n", entry->date, entry->report_path,
            entry->source, entry->entry_count, entry->alert_count);
    return fclose(file) != EOF;
}

/* Decoupe une ligne aux caracteres '|'. Retourne 1 si 5 champs exactement. */
static int split_history_line(char *line, char *fields[])
{
    int count = 1;
    char *cursor = line;

    fields[0] = line;
    cursor = strchr(cursor, '|');
    while (cursor != NULL) {
        if (count == HISTORY_FIELD_COUNT) {
            return 0;
        }
        *cursor = '\0';
        cursor++;
        fields[count] = cursor;
        count++;
        cursor = strchr(cursor, '|');
    }
    return count == HISTORY_FIELD_COUNT;
}

/* Transforme une ligne de l'historique en structure. Retourne 1 si valide. */
static int parse_history_line(char *line, HistoryEntry *entry)
{
    char *fields[HISTORY_FIELD_COUNT];

    line[strcspn(line, "\r\n")] = '\0';
    if (!split_history_line(line, fields)) {
        return 0;
    }
    /* Verification des longueurs avant toute copie */
    if (strlen(fields[0]) >= sizeof(entry->date) ||
        strlen(fields[1]) >= sizeof(entry->report_path) ||
        strlen(fields[2]) >= sizeof(entry->source) ||
        fields[1][0] == '\0') {
        return 0;
    }
    strcpy(entry->date, fields[0]);
    strcpy(entry->report_path, fields[1]);
    strcpy(entry->source, fields[2]);
    entry->entry_count = (size_t)strtoul(fields[3], NULL, 10);
    entry->alert_count = (size_t)strtoul(fields[4], NULL, 10);
    return 1;
}

/* Charge les max_count derniers rapports dans le tableau recent[]
 * (du plus ancien au plus recent). Retourne le nombre de rapports lus. */
int history_load_recent(HistoryEntry recent[], int max_count)
{
    FILE *file = fopen(HISTORY_FILE, "r");
    char line[HISTORY_LINE_LENGTH];
    HistoryEntry entry;
    int count = 0;

    if (file == NULL) {
        return 0;      /* pas encore d'historique */
    }

    while (fgets(line, sizeof(line), file) != NULL) {
        if (!parse_history_line(line, &entry)) {
            continue;
        }
        if (count == max_count) {
            /* Tableau plein : on decale tout d'une case pour oublier le
             * plus ancien et garder seulement les plus recents. */
            memmove(&recent[0], &recent[1],
                    (size_t)(max_count - 1) * sizeof(HistoryEntry));
            count--;
        }
        recent[count] = entry;
        count++;
    }

    fclose(file);
    return count;
}

/* Affiche le contenu d'un fichier texte. Retourne 0 s'il est introuvable. */
int history_print_file(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[HISTORY_LINE_LENGTH];

    if (file == NULL) {
        return 0;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        fputs(line, stdout);
    }
    fclose(file);
    return 1;
}
