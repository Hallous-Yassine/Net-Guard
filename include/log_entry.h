/*
 * log_entry.h
 * Definition d'une entree de journal de pare-feu (une ligne du fichier CSV).
 */
#ifndef LOG_ENTRY_H
#define LOG_ENTRY_H

/* Taille des chaines (le +1 sert au caractere de fin '\0') */
#define TIMESTAMP_LENGTH 20   /* "AAAA-MM-JJ HH:MM:SS" = 19 caracteres */
#define IPV4_LENGTH      16   /* "255.255.255.255"     = 15 caracteres */

/* Protocoles reseau reconnus.
 * Les valeurs 0, 1, 2 servent aussi d'indices dans le tableau de compteurs. */
typedef enum {
    PROTOCOL_UNKNOWN = -1,    /* utilise aussi pour "pas de filtre" */
    PROTOCOL_TCP = 0,
    PROTOCOL_UDP = 1,
    PROTOCOL_ICMP = 2,
    PROTOCOL_COUNT = 3        /* nombre de protocoles (taille du tableau) */
} ProtocolType;

/* Decision prise par le pare-feu */
typedef enum {
    ACTION_UNKNOWN = -1,      /* utilise aussi pour "pas de filtre" */
    ACTION_ALLOW = 0,
    ACTION_DENY = 1,
    ACTION_COUNT = 2          /* nombre d'actions (taille du tableau) */
} ActionType;

/* Une entree de journal = un evenement reseau */
typedef struct {
    char timestamp[TIMESTAMP_LENGTH];
    char source_ip[IPV4_LENGTH];
    char destination_ip[IPV4_LENGTH];
    unsigned int source_port;       /* 0 a 65535 (0 pour ICMP) */
    unsigned int destination_port;  /* 0 a 65535 (0 pour ICMP) */
    ProtocolType protocol;
    ActionType action;
} LogEntry;

#endif
