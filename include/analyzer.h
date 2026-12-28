/*
 * analyzer.h
 * Calcul des statistiques reseau a partir de la liste des journaux.
 */
#ifndef ANALYZER_H
#define ANALYZER_H

#include <stddef.h>
#include "log_entry.h"
#include "log_list.h"

#define TOP_COUNT      5    /* taille des classements "Top 5" */
#define HOURS_PER_DAY 24

/* Statistiques d'une adresse IP (source ou destination) */
typedef struct {
    char ip[IPV4_LENGTH];
    size_t total_events;
    size_t deny_events;
} IpStatistic;

/* Statistiques d'un port de destination (un service) */
typedef struct {
    unsigned int port;
    size_t total_events;
    size_t deny_events;
} PortStatistic;

/* Resultat complet d'une analyse */
typedef struct {
    size_t total_entries;
    size_t action_counts[ACTION_COUNT];        /* indice = ActionType */
    size_t protocol_counts[PROTOCOL_COUNT];    /* indice = ProtocolType */

    /* Tableau a 2 dimensions : [protocole][action] */
    size_t protocol_action_counts[PROTOCOL_COUNT][ACTION_COUNT];

    size_t hourly_counts[HOURS_PER_DAY];       /* evenements par heure */
    size_t internal_source_events;             /* source = reseau prive */
    size_t external_source_events;             /* source = Internet */

    char first_timestamp[TIMESTAMP_LENGTH];    /* debut de la periode */
    char last_timestamp[TIMESTAMP_LENGTH];     /* fin de la periode */

    /* Tableaux dynamiques, tries du plus actif au moins actif */
    IpStatistic *source_stats;
    size_t source_count;
    IpStatistic *destination_stats;
    size_t destination_count;
    PortStatistic *port_stats;                 /* hors ICMP (sans port) */
    size_t port_count;
} AnalysisResult;

int analyzer_calculate(const LogList *list, AnalysisResult *result);
void analyzer_free(AnalysisResult *result);
double analyzer_percentage(size_t part, size_t total);
int analyzer_is_private_ip(const char *ip);
const char *analyzer_service_name(unsigned int port);

#endif
