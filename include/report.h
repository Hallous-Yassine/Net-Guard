/*
 * report.h
 * Affichage des journaux, des statistiques et des alertes, et generation
 * du rapport texte.
 */
#ifndef REPORT_H
#define REPORT_H

#include <stdio.h>
#include "log_entry.h"
#include "log_list.h"
#include "analyzer.h"
#include "security.h"

#define LOGS_PER_PAGE 20   /* lignes affichees avant une pause */

/* Criteres de recherche. Un champ vide / UNKNOWN / -1 = pas de filtre. */
typedef struct {
    char source_ip[IPV4_LENGTH];
    char destination_ip[IPV4_LENGTH];
    ProtocolType protocol;
    ActionType action;
    int destination_port;
} LogFilter;

void report_display_logs(const LogList *list);
void report_display_filtered(const LogList *list, const LogFilter *filter);

/* out = stdout pour l'ecran, ou un fichier ouvert pour le rapport */
void report_print_statistics(FILE *out, const AnalysisResult *stats);
void report_print_alerts(FILE *out, const SecurityReport *security);

int report_write_file(const char *path, const char *source_label,
                      const AnalysisResult *stats,
                      const SecurityReport *security);
void report_build_file_name(char *buffer, size_t size);
void report_current_date(char *buffer, size_t size);

#endif
