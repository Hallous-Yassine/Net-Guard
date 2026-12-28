/*
 * log_list.h
 * Liste chainee simple qui stocke les entrees de journal chargees.
 */
#ifndef LOG_LIST_H
#define LOG_LIST_H

#include <stddef.h>
#include "log_entry.h"

/* Un noeud contient une entree et un pointeur vers le noeud suivant */
typedef struct LogNode {
    LogEntry data;
    struct LogNode *next;
} LogNode;

/* La liste garde un pointeur vers le premier et le dernier noeud.
 * Le pointeur "tail" permet d'inserer en fin de liste sans tout parcourir. */
typedef struct {
    LogNode *head;
    LogNode *tail;
    size_t count;
} LogList;

void log_list_init(LogList *list);
int log_list_insert(LogList *list, const LogEntry *entry);
size_t log_list_count(const LogList *list);
const LogNode *log_list_head(const LogList *list);
void log_list_clear(LogList *list);

#endif
