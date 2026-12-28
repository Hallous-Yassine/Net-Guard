/*
 * analyzer.c
 * Parcourt la liste chainee pour calculer les statistiques reseau :
 * compteurs, repartition par protocole et par heure, classements.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "analyzer.h"

/* Cherche une IP dans le tableau ; si elle est absente, elle est ajoutee
 * dans la prochaine case libre (deja remplie de zeros par calloc). */
static IpStatistic *find_or_add_ip(IpStatistic *stats, size_t *count,
                                   const char *ip)
{
    size_t i;

    for (i = 0; i < *count; i++) {
        if (strcmp(stats[i].ip, ip) == 0) {
            return &stats[i];
        }
    }
    strcpy(stats[*count].ip, ip);
    (*count)++;
    return &stats[*count - 1];
}

/* Meme principe pour un port de destination */
static PortStatistic *find_or_add_port(PortStatistic *stats, size_t *count,
                                       unsigned int port)
{
    size_t i;

    for (i = 0; i < *count; i++) {
        if (stats[i].port == port) {
            return &stats[i];
        }
    }
    stats[*count].port = port;
    (*count)++;
    return &stats[*count - 1];
}

/* Tri par selection : les IP les plus actives en premier */
static void sort_ip_stats(IpStatistic *stats, size_t count)
{
    size_t i, j, best;
    IpStatistic temporary;

    for (i = 0; i + 1 < count; i++) {
        best = i;
        for (j = i + 1; j < count; j++) {
            if (stats[j].total_events > stats[best].total_events) {
                best = j;
            }
        }
        temporary = stats[i];
        stats[i] = stats[best];
        stats[best] = temporary;
    }
}

/* Tri par selection : les ports les plus utilises en premier */
static void sort_port_stats(PortStatistic *stats, size_t count)
{
    size_t i, j, best;
    PortStatistic temporary;

    for (i = 0; i + 1 < count; i++) {
        best = i;
        for (j = i + 1; j < count; j++) {
            if (stats[j].total_events > stats[best].total_events) {
                best = j;
            }
        }
        temporary = stats[i];
        stats[i] = stats[best];
        stats[best] = temporary;
    }
}

/* Extrait l'heure (0 a 23) d'un horodatage "AAAA-MM-JJ HH:MM:SS" */
static int hour_of(const char *timestamp)
{
    return (timestamp[11] - '0') * 10 + (timestamp[12] - '0');
}

/* Retourne 1 si l'IP appartient a un reseau prive (RFC 1918) :
 * 10.x.x.x, 172.16.x.x a 172.31.x.x, 192.168.x.x */
int analyzer_is_private_ip(const char *ip)
{
    int first = 0;
    int second = 0;

    if (sscanf(ip, "%d.%d", &first, &second) != 2) {
        return 0;
    }
    return first == 10 ||
           (first == 172 && second >= 16 && second <= 31) ||
           (first == 192 && second == 168);
}

/* Nom du service habituellement associe a un port */
const char *analyzer_service_name(unsigned int port)
{
    switch (port) {
        case 20:
        case 21:   return "FTP";
        case 22:   return "SSH";
        case 23:   return "Telnet";
        case 25:   return "SMTP";
        case 53:   return "DNS";
        case 80:   return "HTTP";
        case 110:  return "POP3";
        case 123:  return "NTP";
        case 143:  return "IMAP";
        case 443:  return "HTTPS";
        case 445:  return "SMB";
        case 3306: return "MySQL";
        case 3389: return "RDP";
        case 8080: return "HTTP-alt";
        default:   return "autre";
    }
}

/* Pourcentage protege contre la division par zero */
double analyzer_percentage(size_t part, size_t total)
{
    if (total == 0) {
        return 0.0;
    }
    return 100.0 * (double)part / (double)total;
}

/* Met a jour les compteurs globaux pour une entree */
static void count_entry(const LogEntry *entry, AnalysisResult *result)
{
    int hour = hour_of(entry->timestamp);

    /* Securite : les indices des tableaux doivent etre valides */
    if (entry->protocol < 0 || entry->protocol >= PROTOCOL_COUNT ||
        entry->action < 0 || entry->action >= ACTION_COUNT) {
        return;
    }

    result->protocol_counts[entry->protocol]++;
    result->action_counts[entry->action]++;
    result->protocol_action_counts[entry->protocol][entry->action]++;

    if (hour >= 0 && hour < HOURS_PER_DAY) {
        result->hourly_counts[hour]++;
    }

    if (analyzer_is_private_ip(entry->source_ip)) {
        result->internal_source_events++;
    } else {
        result->external_source_events++;
    }

    /* Le format AAAA-MM-JJ HH:MM:SS se compare directement comme du texte */
    if (result->first_timestamp[0] == '\0' ||
        strcmp(entry->timestamp, result->first_timestamp) < 0) {
        strcpy(result->first_timestamp, entry->timestamp);
    }
    if (strcmp(entry->timestamp, result->last_timestamp) > 0) {
        strcpy(result->last_timestamp, entry->timestamp);
    }
}

/* Met a jour les tableaux de statistiques (IP et ports) pour une entree */
static void count_addresses(const LogEntry *entry, AnalysisResult *result)
{
    int denied = (entry->action == ACTION_DENY);
    IpStatistic *source;
    IpStatistic *destination;
    PortStatistic *port;

    source = find_or_add_ip(result->source_stats, &result->source_count,
                            entry->source_ip);
    source->total_events++;
    source->deny_events += (size_t)denied;

    destination = find_or_add_ip(result->destination_stats,
                                 &result->destination_count,
                                 entry->destination_ip);
    destination->total_events++;
    destination->deny_events += (size_t)denied;

    /* ICMP n'a pas de port : il n'entre pas dans les statistiques de ports */
    if (entry->protocol != PROTOCOL_ICMP) {
        port = find_or_add_port(result->port_stats, &result->port_count,
                                entry->destination_port);
        port->total_events++;
        port->deny_events += (size_t)denied;
    }
}

/* Calcule toutes les statistiques de la liste.
 * Retourne 1 en cas de succes, 0 en cas d'erreur memoire.
 * Apres un succes, il faut appeler analyzer_free(result). */
int analyzer_calculate(const LogList *list, AnalysisResult *result)
{
    const LogNode *node;
    size_t capacity;

    if (list == NULL || result == NULL) {
        return 0;
    }

    /* Tous les compteurs a 0 et tous les pointeurs a NULL */
    memset(result, 0, sizeof(*result));
    result->total_entries = log_list_count(list);
    if (result->total_entries == 0) {
        return 1;
    }

    /* Au pire, chaque entree a une IP (ou un port) differente */
    capacity = result->total_entries;
    result->source_stats = calloc(capacity, sizeof(IpStatistic));
    result->destination_stats = calloc(capacity, sizeof(IpStatistic));
    result->port_stats = calloc(capacity, sizeof(PortStatistic));
    if (result->source_stats == NULL || result->destination_stats == NULL ||
        result->port_stats == NULL) {
        analyzer_free(result);
        return 0;
    }

    /* Un seul parcours de la liste chainee suffit pour tout compter */
    for (node = log_list_head(list); node != NULL; node = node->next) {
        count_entry(&node->data, result);
        count_addresses(&node->data, result);
    }

    sort_ip_stats(result->source_stats, result->source_count);
    sort_ip_stats(result->destination_stats, result->destination_count);
    sort_port_stats(result->port_stats, result->port_count);
    return 1;
}

/* Libere les tableaux dynamiques (free(NULL) ne fait rien) */
void analyzer_free(AnalysisResult *result)
{
    if (result == NULL) {
        return;
    }
    free(result->source_stats);
    free(result->destination_stats);
    free(result->port_stats);
    result->source_stats = NULL;
    result->destination_stats = NULL;
    result->port_stats = NULL;
    result->source_count = 0;
    result->destination_count = 0;
    result->port_count = 0;
}
