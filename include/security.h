/*
 * security.h
 * Detection des activites potentiellement suspectes et alertes de securite.
 *
 * Chaque IP source est examinee avec 6 regles simples. Chaque regle
 * declenchee produit une alerte avec un niveau de gravite.
 * Ces alertes signalent des comportements A VERIFIER, pas des attaques
 * confirmees : un DENY seul ne prouve pas une attaque.
 */
#ifndef SECURITY_H
#define SECURITY_H

#include <stddef.h>
#include "log_entry.h"
#include "log_list.h"
#include "analyzer.h"

/* ---- Seuils des regles (modifiables facilement) ---- */
#define BRUTE_FORCE_THRESHOLD     5  /* R1 : tentatives sur un meme service sensible */
#define PORT_SCAN_THRESHOLD       5  /* R2 : ports de destination differents */
#define HOST_SCAN_THRESHOLD       5  /* R3 : machines de destination differentes */
#define DENY_THRESHOLD            5  /* R4 : evenements DENY */
#define SENSITIVE_DENY_THRESHOLD  3  /* R5 : refus sur des ports sensibles */
#define ICMP_THRESHOLD            5  /* R6 : paquets ICMP (ping) */

#define RULE_COUNT     6
#define DETAILS_LENGTH 128

/* Niveaux de gravite, du moins grave au plus grave */
typedef enum {
    SEVERITY_LOW = 0,
    SEVERITY_MEDIUM = 1,
    SEVERITY_HIGH = 2,
    SEVERITY_CRITICAL = 3,
    SEVERITY_COUNT = 4
} SeverityLevel;

/* Une alerte de securite */
typedef struct {
    SeverityLevel severity;
    char source_ip[IPV4_LENGTH];
    const char *title;              /* nom de la regle declenchee */
    char details[DETAILS_LENGTH];   /* explication avec les chiffres */
    const char *advice;             /* action recommandee */
} SecurityAlert;

/* Profil de comportement d'une IP source */
typedef struct {
    char ip[IPV4_LENGTH];
    size_t total_events;
    size_t deny_events;
    size_t icmp_events;
    size_t distinct_ports;          /* ports de destination differents */
    size_t distinct_destinations;   /* machines de destination differentes */
    size_t sensitive_denies;        /* refus sur des ports sensibles */
    unsigned int target_port;       /* service sensible le plus vise */
    size_t target_attempts;         /* tentatives sur ce service */
    size_t target_allows;           /* dont autorisees */
    size_t alert_count;
    int risk_score;                 /* somme des points des alertes */
    SeverityLevel level;            /* gravite de la pire alerte */
} ThreatProfile;

/* Resultat de la detection */
typedef struct {
    SecurityAlert *alerts;          /* tableau dynamique, du plus grave au moins grave */
    size_t alert_count;
    ThreatProfile *profiles;        /* IP ayant au moins une alerte, classees */
    size_t profile_count;
    size_t severity_counts[SEVERITY_COUNT];
} SecurityReport;

int security_analyze(const LogList *list, const AnalysisResult *stats,
                     SecurityReport *report);
void security_free(SecurityReport *report);
const char *security_severity_name(SeverityLevel severity);
int security_is_sensitive_port(unsigned int port);

#endif
