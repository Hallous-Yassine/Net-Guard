/*
 * security.c
 * Construit un profil de comportement pour chaque IP source, puis applique
 * les regles de detection et genere les alertes de securite.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "security.h"

/* Ports d'administration souvent vises par les attaquants */
#define SENSITIVE_PORT_COUNT 6
static const unsigned int SENSITIVE_PORTS[SENSITIVE_PORT_COUNT] = {
    21,    /* FTP */
    22,    /* SSH */
    23,    /* Telnet */
    445,   /* SMB */
    3306,  /* MySQL */
    3389   /* RDP (bureau a distance) */
};

/* Points de risque ajoutes par une alerte, selon sa gravite */
static const int SEVERITY_POINTS[SEVERITY_COUNT] = { 1, 2, 3, 4 };

/* Petite structure pour memoriser une adresse IP deja rencontree */
typedef struct {
    char ip[IPV4_LENGTH];
} IpAddress;

const char *security_severity_name(SeverityLevel severity)
{
    switch (severity) {
        case SEVERITY_LOW:      return "FAIBLE";
        case SEVERITY_MEDIUM:   return "MOYEN";
        case SEVERITY_HIGH:     return "ELEVE";
        case SEVERITY_CRITICAL: return "CRITIQUE";
        default:                return "?";
    }
}

/* Retourne la position du port dans SENSITIVE_PORTS, ou -1 */
static int sensitive_port_index(unsigned int port)
{
    int i;

    for (i = 0; i < SENSITIVE_PORT_COUNT; i++) {
        if (SENSITIVE_PORTS[i] == port) {
            return i;
        }
    }
    return -1;
}

int security_is_sensitive_port(unsigned int port)
{
    return sensitive_port_index(port) >= 0;
}

/* Ajoute le port au tableau s'il n'y est pas encore.
 * Retourne le nouveau nombre d'elements. */
static size_t add_unique_port(unsigned int *ports, size_t count,
                              unsigned int port)
{
    size_t i;

    for (i = 0; i < count; i++) {
        if (ports[i] == port) {
            return count;      /* deja present */
        }
    }
    ports[count] = port;
    return count + 1;
}

/* Meme principe pour une adresse IP */
static size_t add_unique_ip(IpAddress *addresses, size_t count,
                            const char *ip)
{
    size_t i;

    for (i = 0; i < count; i++) {
        if (strcmp(addresses[i].ip, ip) == 0) {
            return count;
        }
    }
    strcpy(addresses[count].ip, ip);
    return count + 1;
}

/* Parcourt la liste et rassemble le comportement d'une IP source.
 * ports et destinations sont des tableaux de travail deja alloues. */
static void build_profile(const LogList *list, const IpStatistic *source,
                          ThreatProfile *profile, unsigned int *ports,
                          IpAddress *destinations)
{
    size_t attempts[SENSITIVE_PORT_COUNT] = { 0 };  /* par service sensible */
    size_t allows[SENSITIVE_PORT_COUNT] = { 0 };
    size_t port_count = 0;
    size_t destination_count = 0;
    const LogNode *node;
    int index;
    int i;

    memset(profile, 0, sizeof(*profile));
    strcpy(profile->ip, source->ip);
    profile->total_events = source->total_events;
    profile->deny_events = source->deny_events;

    for (node = log_list_head(list); node != NULL; node = node->next) {
        const LogEntry *entry = &node->data;

        if (strcmp(entry->source_ip, profile->ip) != 0) {
            continue;          /* evenement d'une autre IP */
        }

        destination_count = add_unique_ip(destinations, destination_count,
                                          entry->destination_ip);
        if (entry->protocol == PROTOCOL_ICMP) {
            profile->icmp_events++;
            continue;          /* pas de port pour ICMP */
        }

        port_count = add_unique_port(ports, port_count,
                                     entry->destination_port);
        index = sensitive_port_index(entry->destination_port);
        if (index >= 0) {
            attempts[index]++;
            if (entry->action == ACTION_ALLOW) {
                allows[index]++;
            } else {
                profile->sensitive_denies++;
            }
        }
    }

    profile->distinct_ports = port_count;
    profile->distinct_destinations = destination_count;

    /* On retient le service sensible le plus vise */
    for (i = 0; i < SENSITIVE_PORT_COUNT; i++) {
        if (attempts[i] > profile->target_attempts) {
            profile->target_attempts = attempts[i];
            profile->target_allows = allows[i];
            profile->target_port = SENSITIVE_PORTS[i];
        }
    }
}

/* Enregistre une nouvelle alerte et met a jour le profil de l'IP */
static void add_alert(SecurityReport *report, ThreatProfile *profile,
                      SeverityLevel severity, const char *title,
                      const char *details, const char *advice)
{
    SecurityAlert *alert = &report->alerts[report->alert_count];

    alert->severity = severity;
    strcpy(alert->source_ip, profile->ip);
    alert->title = title;
    snprintf(alert->details, DETAILS_LENGTH, "%s", details);
    alert->advice = advice;

    report->alert_count++;
    report->severity_counts[severity]++;

    profile->alert_count++;
    profile->risk_score += SEVERITY_POINTS[severity];
    if (profile->alert_count == 1 || severity > profile->level) {
        profile->level = severity;
    }
}

/* Applique les 6 regles de detection a une IP */
static void apply_rules(SecurityReport *report, ThreatProfile *profile)
{
    char details[DETAILS_LENGTH];
    int brute_force_detected = 0;

    /* R1 : force brute = beaucoup de tentatives sur UN service sensible.
     * Si une tentative a ete autorisee, l'attaque a peut-etre reussi. */
    if (profile->target_attempts >= BRUTE_FORCE_THRESHOLD) {
        brute_force_detected = 1;
        snprintf(details, DETAILS_LENGTH,
                 "%zu tentatives vers %s (port %u), dont %zu autorisee(s)",
                 profile->target_attempts,
                 analyzer_service_name(profile->target_port),
                 profile->target_port, profile->target_allows);
        if (profile->target_allows > 0) {
            add_alert(report, profile, SEVERITY_CRITICAL,
                      "Force brute potentielle AVEC acces autorise", details,
                      "Verifier la connexion acceptee, changer les mots de passe.");
        } else {
            add_alert(report, profile, SEVERITY_HIGH,
                      "Force brute potentielle", details,
                      "Bloquer l'IP et limiter les tentatives de connexion.");
        }
    }

    /* R2 : balayage de ports = recherche des services ouverts */
    if (profile->distinct_ports >= PORT_SCAN_THRESHOLD) {
        snprintf(details, DETAILS_LENGTH,
                 "%zu ports de destination differents contactes (seuil : %d)",
                 profile->distinct_ports, PORT_SCAN_THRESHOLD);
        add_alert(report, profile, SEVERITY_HIGH,
                  "Balayage de ports potentiel", details,
                  "Verifier l'origine de l'IP, fermer les ports inutiles.");
    }

    /* R3 : balayage d'hotes = recherche des machines actives du reseau */
    if (profile->distinct_destinations >= HOST_SCAN_THRESHOLD) {
        snprintf(details, DETAILS_LENGTH,
                 "%zu machines differentes contactees (seuil : %d)",
                 profile->distinct_destinations, HOST_SCAN_THRESHOLD);
        add_alert(report, profile, SEVERITY_HIGH,
                  "Balayage d'hotes potentiel", details,
                  "Surveiller cette IP : possible cartographie du reseau.");
    }

    /* R4 : refus repetes (gravite plus forte au-dela du double du seuil) */
    if (profile->deny_events >= DENY_THRESHOLD) {
        snprintf(details, DETAILS_LENGTH,
                 "%zu connexions refusees sur %zu evenements (seuil : %d)",
                 profile->deny_events, profile->total_events, DENY_THRESHOLD);
        add_alert(report, profile,
                  profile->deny_events >= 2 * DENY_THRESHOLD ?
                      SEVERITY_HIGH : SEVERITY_MEDIUM,
                  "Refus repetes", details,
                  "Analyser les connexions refusees de cette IP.");
    }

    /* R5 : refus sur des services sensibles (sauf si deja signale en R1) */
    if (!brute_force_detected &&
        profile->sensitive_denies >= SENSITIVE_DENY_THRESHOLD) {
        snprintf(details, DETAILS_LENGTH,
                 "%zu refus sur des ports d'administration (SSH, RDP, SMB...)",
                 profile->sensitive_denies);
        add_alert(report, profile, SEVERITY_MEDIUM,
                  "Acces refuses a des services sensibles", details,
                  "Verifier que ces services ne sont pas exposes.");
    }

    /* R6 : nombreux paquets ICMP (ping) = reconnaissance possible */
    if (profile->icmp_events >= ICMP_THRESHOLD) {
        snprintf(details, DETAILS_LENGTH,
                 "%zu paquets ICMP (ping) envoyes (seuil : %d)",
                 profile->icmp_events, ICMP_THRESHOLD);
        add_alert(report, profile, SEVERITY_LOW,
                  "Activite ICMP elevee", details,
                  "Souvent sans danger seul ; a croiser avec les autres alertes.");
    }
}

/* Tri par insertion des alertes : les plus graves en premier.
 * Le tri par insertion garde l'ordre d'origine des alertes de meme gravite. */
static void sort_alerts(SecurityAlert *alerts, size_t count)
{
    size_t i, j;
    SecurityAlert current;

    for (i = 1; i < count; i++) {
        current = alerts[i];
        j = i;
        while (j > 0 && alerts[j - 1].severity < current.severity) {
            alerts[j] = alerts[j - 1];
            j--;
        }
        alerts[j] = current;
    }
}

/* Retourne 1 si le profil a doit etre classe avant le profil b */
static int is_more_dangerous(const ThreatProfile *a, const ThreatProfile *b)
{
    if (a->level != b->level) {
        return a->level > b->level;
    }
    return a->risk_score > b->risk_score;
}

/* Tri par insertion des IP : niveau de risque puis score */
static void sort_profiles(ThreatProfile *profiles, size_t count)
{
    size_t i, j;
    ThreatProfile current;

    for (i = 1; i < count; i++) {
        current = profiles[i];
        j = i;
        while (j > 0 && is_more_dangerous(&current, &profiles[j - 1])) {
            profiles[j] = profiles[j - 1];
            j--;
        }
        profiles[j] = current;
    }
}

/* Analyse toutes les IP sources et genere les alertes.
 * Retourne 1 en cas de succes, 0 en cas d'erreur memoire.
 * Apres un succes, il faut appeler security_free(report). */
int security_analyze(const LogList *list, const AnalysisResult *stats,
                     SecurityReport *report)
{
    unsigned int *ports;
    IpAddress *destinations;
    ThreatProfile profile;
    size_t i;

    memset(report, 0, sizeof(*report));
    if (stats->source_count == 0) {
        return 1;
    }

    /* Au pire : chaque IP declenche toutes les regles */
    report->alerts = calloc(stats->source_count * RULE_COUNT,
                            sizeof(SecurityAlert));
    report->profiles = calloc(stats->source_count, sizeof(ThreatProfile));

    /* Tableaux de travail reutilises pour chaque IP */
    ports = malloc(stats->total_entries * sizeof(unsigned int));
    destinations = malloc(stats->total_entries * sizeof(IpAddress));

    if (report->alerts == NULL || report->profiles == NULL ||
        ports == NULL || destinations == NULL) {
        free(ports);
        free(destinations);
        security_free(report);
        return 0;
    }

    for (i = 0; i < stats->source_count; i++) {
        build_profile(list, &stats->source_stats[i], &profile,
                      ports, destinations);
        apply_rules(report, &profile);
        if (profile.alert_count > 0) {
            report->profiles[report->profile_count] = profile;
            report->profile_count++;
        }
    }

    free(ports);
    free(destinations);

    sort_alerts(report->alerts, report->alert_count);
    sort_profiles(report->profiles, report->profile_count);
    return 1;
}

/* Libere les tableaux dynamiques de la detection */
void security_free(SecurityReport *report)
{
    if (report == NULL) {
        return;
    }
    free(report->alerts);
    free(report->profiles);
    memset(report, 0, sizeof(*report));
}
