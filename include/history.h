/*
 * history.h
 * Historique des rapports generes, pour pouvoir consulter les plus recents.
 *
 * Chaque rapport genere ajoute une ligne au fichier HISTORY_FILE :
 *   date|chemin_du_rapport|fichier_analyse|nombre_entrees|nombre_alertes
 * (le C standard ne permet pas de lister un dossier : on tient donc un index)
 */
#ifndef HISTORY_H
#define HISTORY_H

#include <stddef.h>
#include "log_entry.h"

#define HISTORY_FILE        "reports/history.txt"
#define MAX_RECENT_REPORTS  10
#define HISTORY_TEXT_LENGTH 256

typedef struct {
    char date[TIMESTAMP_LENGTH];
    char report_path[HISTORY_TEXT_LENGTH];
    char source[HISTORY_TEXT_LENGTH];
    size_t entry_count;
    size_t alert_count;
} HistoryEntry;

int history_add(const HistoryEntry *entry);
int history_load_recent(HistoryEntry recent[], int max_count);
int history_print_file(const char *path);

#endif
