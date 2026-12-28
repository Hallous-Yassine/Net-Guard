/*
 * log_list.c
 * Operations sur la liste chainee : initialisation, insertion,
 * comptage, parcours et liberation de la memoire.
 */
#include <stdlib.h>
#include "log_list.h"

/* Met la liste dans l'etat "vide" */
void log_list_init(LogList *list)
{
    if (list == NULL) {
        return;
    }
    list->head = NULL;
    list->tail = NULL;
    list->count = 0;
}

/* Ajoute une copie de l'entree a la fin de la liste.
 * Retourne 1 en cas de succes, 0 si l'allocation memoire echoue. */
int log_list_insert(LogList *list, const LogEntry *entry)
{
    LogNode *node;

    if (list == NULL || entry == NULL) {
        return 0;
    }

    /* Allocation dynamique d'un nouveau noeud */
    node = malloc(sizeof(LogNode));
    if (node == NULL) {
        return 0;
    }

    node->data = *entry;   /* copie de la structure */
    node->next = NULL;

    if (list->head == NULL) {
        /* Liste vide : le noeud devient le premier element */
        list->head = node;
    } else {
        /* Sinon on l'accroche apres le dernier element */
        list->tail->next = node;
    }
    list->tail = node;
    list->count++;
    return 1;
}

/* Retourne le nombre d'entrees stockees */
size_t log_list_count(const LogList *list)
{
    if (list == NULL) {
        return 0;
    }
    return list->count;
}

/* Retourne le premier noeud (point de depart d'un parcours) */
const LogNode *log_list_head(const LogList *list)
{
    if (list == NULL) {
        return NULL;
    }
    return list->head;
}

/* Supprime tous les noeuds et libere la memoire */
void log_list_clear(LogList *list)
{
    LogNode *current;
    LogNode *next;

    if (list == NULL) {
        return;
    }

    current = list->head;
    while (current != NULL) {
        next = current->next;   /* on memorise le suivant AVANT de liberer */
        free(current);
        current = next;
    }

    /* La liste redevient vide : plus aucun pointeur vers la memoire liberee */
    log_list_init(list);
}
