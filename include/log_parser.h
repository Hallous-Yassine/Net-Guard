/*
 * log_parser.h
 * Lecture et validation d'un fichier CSV de journaux de pare-feu.
 */
#ifndef LOG_PARSER_H
#define LOG_PARSER_H

#include <stddef.h>
#include "log_entry.h"
#include "log_list.h"

/* Codes de retour de log_parser_load() */
#define PARSER_SUCCESS       0
#define PARSER_FILE_ERROR    1   /* fichier introuvable ou illisible */
#define PARSER_MEMORY_ERROR  2   /* malloc a echoue pendant le chargement */

/* append = 0 : remplace les journaux existants
 * append = 1 : ajoute les nouvelles lignes a la suite (fusion de fichiers) */
int log_parser_load(const char *file_path, LogList *list, int append,
                    size_t *loaded_count, size_t *invalid_count);
int log_parser_parse_line(const char *line, LogEntry *entry);
int log_parser_is_valid_ipv4(const char *ip);
ProtocolType log_parser_protocol_from_text(const char *text);
ActionType log_parser_action_from_text(const char *text);

#endif
