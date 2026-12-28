/*
 * ui.h
 * Outils d'interface : lecture securisee du clavier et dessin en ASCII
 * (titres encadres, sections, barres de graphique).
 */
#ifndef UI_H
#define UI_H

#include <stdio.h>
#include <stddef.h>

#define UI_WIDTH        66    /* largeur des cadres a l'ecran */
#define UI_INPUT_LENGTH 256   /* taille des tampons de saisie */

/* Resultats de ui_read_line() */
#define UI_INPUT_OK        1
#define UI_INPUT_TOO_LONG  0
#define UI_INPUT_END      -1   /* fin de l'entree standard (Ctrl+Z / Ctrl+D) */

/* Valeurs speciales retournees par ui_read_number() */
#define UI_INVALID -1
#define UI_END     -2

int ui_read_line(const char *prompt, char *buffer, int buffer_size);
int ui_read_number(const char *prompt, int min, int max);
void ui_wait_for_enter(void);
void ui_to_uppercase(char *text);

/* Les fonctions de dessin recoivent un FILE * : elles ecrivent soit a
 * l'ecran (stdout), soit dans le fichier du rapport. */
void ui_print_title(FILE *out, const char *title);
void ui_print_section(FILE *out, const char *title);
void ui_print_bar(FILE *out, size_t value, size_t max_value, int width);

#endif
