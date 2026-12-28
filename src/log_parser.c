/*
 * log_parser.c
 * Lecture du fichier CSV ligne par ligne, decoupage des champs,
 * validation des donnees et insertion des lignes valides dans la liste.
 */
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include "log_parser.h"

#define LINE_LENGTH 256   /* longueur maximale d'une ligne du fichier */
#define FIELD_COUNT 7     /* nombre de colonnes attendues dans le CSV */
#define MAX_PORT    65535

/* Supprime les espaces au debut et a la fin d'une chaine (modifiee sur place) */
static void trim(char *text)
{
    char *start = text;
    size_t length;

    while (isspace((unsigned char)*start)) {
        start++;
    }
    if (start != text) {
        memmove(text, start, strlen(start) + 1);
    }

    length = strlen(text);
    while (length > 0 && isspace((unsigned char)text[length - 1])) {
        text[length - 1] = '\0';
        length--;
    }
}

/* Decoupe la ligne aux virgules. fields[i] pointe vers le debut de chaque champ.
 * Retourne 1 si la ligne contient exactement FIELD_COUNT champs. */
static int split_csv_line(char *line, char *fields[])
{
    int count = 0;
    char *cursor = line;

    fields[count] = cursor;
    count++;

    cursor = strchr(cursor, ',');
    while (cursor != NULL) {
        if (count == FIELD_COUNT) {
            return 0;               /* trop de champs */
        }
        *cursor = '\0';             /* on coupe la chaine a la virgule */
        cursor++;
        fields[count] = cursor;
        count++;
        cursor = strchr(cursor, ',');
    }

    return count == FIELD_COUNT;
}

/* Verifie que la chaine ne contient que des chiffres (et n'est pas vide) */
static int is_digits_only(const char *text)
{
    if (*text == '\0') {
        return 0;
    }
    while (*text != '\0') {
        if (!isdigit((unsigned char)*text)) {
            return 0;
        }
        text++;
    }
    return 1;
}

/* Convertit un numero de port (0 a 65535). Retourne 1 si valide. */
static int parse_port(const char *text, unsigned int *port)
{
    unsigned long value = 0;

    /* Au plus 5 chiffres : evite tout debordement pendant le calcul */
    if (!is_digits_only(text) || strlen(text) > 5) {
        return 0;
    }
    while (*text != '\0') {
        value = value * 10 + (unsigned long)(*text - '0');
        text++;
    }
    if (value > MAX_PORT) {
        return 0;
    }
    *port = (unsigned int)value;
    return 1;
}

/* Verifie le format "AAAA-MM-JJ HH:MM:SS" et les plages de valeurs */
static int is_valid_timestamp(const char *timestamp)
{
    int year, month, day, hour, minute, second;
    int i;

    if (strlen(timestamp) != TIMESTAMP_LENGTH - 1) {
        return 0;
    }

    /* Chaque position doit contenir soit un separateur, soit un chiffre */
    for (i = 0; i < TIMESTAMP_LENGTH - 1; i++) {
        char c = timestamp[i];
        if (i == 4 || i == 7) {
            if (c != '-') return 0;
        } else if (i == 10) {
            if (c != ' ') return 0;
        } else if (i == 13 || i == 16) {
            if (c != ':') return 0;
        } else if (!isdigit((unsigned char)c)) {
            return 0;
        }
    }

    sscanf(timestamp, "%d-%d-%d %d:%d:%d",
           &year, &month, &day, &hour, &minute, &second);

    return month >= 1 && month <= 12 && day >= 1 && day <= 31 &&
           hour <= 23 && minute <= 59 && second <= 59;
}

/* Verifie qu'une chaine est une adresse IPv4 : 4 nombres de 0 a 255
 * separes par des points, chaque nombre ayant 1 a 3 chiffres. */
int log_parser_is_valid_ipv4(const char *ip)
{
    int part_count = 0;    /* nombre de parties deja lues */
    int digit_count = 0;   /* chiffres dans la partie en cours */
    int value = 0;         /* valeur de la partie en cours */

    if (ip == NULL) {
        return 0;
    }

    while (1) {
        if (isdigit((unsigned char)*ip)) {
            value = value * 10 + (*ip - '0');
            digit_count++;
            if (digit_count > 3 || value > 255) {
                return 0;
            }
        } else if (*ip == '.' || *ip == '\0') {
            if (digit_count == 0) {
                return 0;          /* partie vide, ex : "1..2.3" */
            }
            part_count++;
            if (*ip == '\0') {
                break;             /* fin de la chaine */
            }
            digit_count = 0;
            value = 0;
        } else {
            return 0;              /* caractere interdit */
        }
        ip++;
    }

    return part_count == 4;
}

/* Convertit "TCP" / "UDP" / "ICMP" en valeur de l'enumeration */
ProtocolType log_parser_protocol_from_text(const char *text)
{
    if (strcmp(text, "TCP") == 0) {
        return PROTOCOL_TCP;
    }
    if (strcmp(text, "UDP") == 0) {
        return PROTOCOL_UDP;
    }
    if (strcmp(text, "ICMP") == 0) {
        return PROTOCOL_ICMP;
    }
    return PROTOCOL_UNKNOWN;
}

/* Convertit "ALLOW" / "DENY" en valeur de l'enumeration */
ActionType log_parser_action_from_text(const char *text)
{
    if (strcmp(text, "ALLOW") == 0) {
        return ACTION_ALLOW;
    }
    if (strcmp(text, "DENY") == 0) {
        return ACTION_DENY;
    }
    return ACTION_UNKNOWN;
}

/* Analyse une ligne CSV et remplit la structure "entry".
 * Retourne 1 si la ligne est valide, 0 sinon (entry n'est alors pas fiable). */
int log_parser_parse_line(const char *line, LogEntry *entry)
{
    char buffer[LINE_LENGTH];
    char *fields[FIELD_COUNT];
    int i;

    if (line == NULL || entry == NULL || strlen(line) >= sizeof(buffer)) {
        return 0;
    }

    /* On travaille sur une copie car le decoupage modifie la chaine */
    strcpy(buffer, line);
    if (!split_csv_line(buffer, fields)) {
        return 0;
    }
    for (i = 0; i < FIELD_COUNT; i++) {
        trim(fields[i]);
    }

    /* Validation de chaque champ AVANT de le copier :
     * les longueurs sont donc garanties et strcpy ne peut pas deborder. */
    if (!is_valid_timestamp(fields[0]) ||
        !log_parser_is_valid_ipv4(fields[1]) ||
        !log_parser_is_valid_ipv4(fields[2]) ||
        !parse_port(fields[3], &entry->source_port) ||
        !parse_port(fields[4], &entry->destination_port)) {
        return 0;
    }

    entry->protocol = log_parser_protocol_from_text(fields[5]);
    entry->action = log_parser_action_from_text(fields[6]);
    if (entry->protocol == PROTOCOL_UNKNOWN ||
        entry->action == ACTION_UNKNOWN) {
        return 0;
    }

    /* ICMP n'utilise pas de ports : ils doivent valoir 0 */
    if (entry->protocol == PROTOCOL_ICMP &&
        (entry->source_port != 0 || entry->destination_port != 0)) {
        return 0;
    }

    strcpy(entry->timestamp, fields[0]);
    strcpy(entry->source_ip, fields[1]);
    strcpy(entry->destination_ip, fields[2]);
    return 1;
}

/* Lit et ignore la fin d'une ligne trop longue pour le tampon */
static void skip_rest_of_line(FILE *file)
{
    int c = fgetc(file);
    while (c != '\n' && c != EOF) {
        c = fgetc(file);
    }
}

/* Charge un fichier CSV dans la liste.
 * Si append vaut 0, l'ancien contenu est supprime avant le chargement.
 * Retourne PARSER_SUCCESS, PARSER_FILE_ERROR ou PARSER_MEMORY_ERROR. */
int log_parser_load(const char *file_path, LogList *list, int append,
                    size_t *loaded_count, size_t *invalid_count)
{
    FILE *file;
    char line[LINE_LENGTH];
    LogEntry entry;
    int is_first_line = 1;

    *loaded_count = 0;
    *invalid_count = 0;

    file = fopen(file_path, "r");
    if (file == NULL) {
        return PARSER_FILE_ERROR;
    }

    /* On vide la liste seulement si le fichier a pu etre ouvert */
    if (!append) {
        log_list_clear(list);
    }

    while (fgets(line, sizeof(line), file) != NULL) {
        /* Ligne trop longue : fgets n'a pas lu le '\n' */
        if (strchr(line, '\n') == NULL && !feof(file)) {
            skip_rest_of_line(file);
            (*invalid_count)++;
            is_first_line = 0;
            continue;
        }

        line[strcspn(line, "\r\n")] = '\0';   /* retire le saut de ligne */
        trim(line);

        /* On saute l'en-tete (premiere ligne commencant par "timestamp") */
        if (is_first_line) {
            is_first_line = 0;
            if (strncmp(line, "timestamp", 9) == 0) {
                continue;
            }
        }

        /* Les lignes vides sont simplement ignorees */
        if (line[0] == '\0') {
            continue;
        }

        if (!log_parser_parse_line(line, &entry)) {
            (*invalid_count)++;
            continue;
        }

        if (!log_list_insert(list, &entry)) {
            fclose(file);
            return PARSER_MEMORY_ERROR;
        }
        (*loaded_count)++;
    }

    fclose(file);
    return PARSER_SUCCESS;
}
