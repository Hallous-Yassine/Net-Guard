/*
 * ui.c
 * Lecture du clavier avec fgets (jamais gets) et affichage en ASCII.
 */
#include <string.h>
#include <ctype.h>
#include "ui.h"

/* Supprime les espaces au debut et a la fin d'une saisie */
static void trim_input(char *text)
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

/* Lit une ligne au clavier et retire le '\n'.
 * Si la saisie est trop longue, le reste est vide pour ne pas
 * perturber la lecture suivante. */
int ui_read_line(const char *prompt, char *buffer, int buffer_size)
{
    int c;

    printf("%s", prompt);
    fflush(stdout);

    if (fgets(buffer, buffer_size, stdin) == NULL) {
        buffer[0] = '\0';
        printf("\n");
        return UI_INPUT_END;
    }

    if (strchr(buffer, '\n') == NULL && !feof(stdin)) {
        c = getchar();
        while (c != '\n' && c != EOF) {
            c = getchar();
        }
        buffer[0] = '\0';
        return UI_INPUT_TOO_LONG;
    }

    buffer[strcspn(buffer, "\r\n")] = '\0';
    trim_input(buffer);
    return UI_INPUT_OK;
}

/* Lit un nombre entier compris entre min et max (min >= 0).
 * Retourne le nombre, UI_INVALID si la saisie est incorrecte,
 * ou UI_END a la fin de l'entree standard. */
int ui_read_number(const char *prompt, int min, int max)
{
    char input[UI_INPUT_LENGTH];
    int status = ui_read_line(prompt, input, UI_INPUT_LENGTH);
    long value = 0;
    size_t i;

    if (status == UI_INPUT_END) {
        return UI_END;
    }
    /* Uniquement des chiffres, et au plus 6 pour eviter tout debordement */
    if (status != UI_INPUT_OK || input[0] == '\0' || strlen(input) > 6) {
        return UI_INVALID;
    }
    for (i = 0; input[i] != '\0'; i++) {
        if (!isdigit((unsigned char)input[i])) {
            return UI_INVALID;
        }
        value = value * 10 + (input[i] - '0');
    }

    if (value < min || value > max) {
        return UI_INVALID;
    }
    return (int)value;
}

/* Pause : laisse a l'utilisateur le temps de lire le resultat */
void ui_wait_for_enter(void)
{
    char buffer[UI_INPUT_LENGTH];
    ui_read_line("\n  Appuyez sur Entree pour continuer...", buffer,
                 UI_INPUT_LENGTH);
}

/* Convertit une chaine en majuscules (pour accepter "tcp" comme "TCP") */
void ui_to_uppercase(char *text)
{
    while (*text != '\0') {
        *text = (char)toupper((unsigned char)*text);
        text++;
    }
}

/* Ligne horizontale du cadre : +==========+ */
static void print_border(FILE *out)
{
    int i;

    fputc('+', out);
    for (i = 0; i < UI_WIDTH - 2; i++) {
        fputc('=', out);
    }
    fputs("+\n", out);
}

/* Titre centre dans un cadre */
void ui_print_title(FILE *out, const char *title)
{
    int inner_width = UI_WIDTH - 2;
    int length = (int)strlen(title);
    int left = 0;
    int right = 0;

    if (length < inner_width) {
        left = (inner_width - length) / 2;
        right = inner_width - length - left;
    }

    fprintf(out, "\n");
    print_border(out);
    fprintf(out, "|%*s%s%*s|\n", left, "", title, right, "");
    print_border(out);
}

/* Titre de section a l'interieur d'un ecran */
void ui_print_section(FILE *out, const char *title)
{
    size_t i;

    fprintf(out, "\n  >> %s\n  ", title);
    for (i = 0; i < strlen(title) + 3; i++) {
        fputc('-', out);
    }
    fprintf(out, "\n");
}

/* Barre de graphique proportionnelle : value / max_value * width caracteres */
void ui_print_bar(FILE *out, size_t value, size_t max_value, int width)
{
    size_t length = 0;
    size_t i;

    if (max_value > 0) {
        length = value * (size_t)width / max_value;
    }
    if (length == 0 && value > 0) {
        length = 1;   /* une valeur non nulle reste toujours visible */
    }
    for (i = 0; i < length; i++) {
        fputc('#', out);
    }
}
