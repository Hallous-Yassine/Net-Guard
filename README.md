# NetLog Analyzer – Analyseur de journaux de pare-feu en C

## 1. Introduction

**NetLog Analyzer** est un mini-projet académique écrit en **langage C natif (norme C11)**.
Le programme lit des fichiers de journaux (logs) de pare-feu au format CSV, calcule des
statistiques réseau détaillées, génère des **alertes de sécurité** à l'aide de six règles
de détection, et produit des rapports texte conservés dans un historique.

Le programme analyse uniquement des journaux **déjà enregistrés** : il ne capture pas le
trafic réseau en temps réel et n'utilise aucune bibliothèque externe.

## 2. Objectifs du projet

- Mettre en pratique la **programmation modulaire** en C (8 modules `.c` / `.h`).
- Utiliser des **structures**, des **énumérations**, des **tableaux** (1 et 2 dimensions)
  et des **pointeurs**.
- Gérer la **mémoire dynamique** (`malloc`, `calloc`, `free`) sans fuite.
- Implémenter une **liste chaînée simple** (insertion, parcours, suppression).
- Manipuler des **fichiers** (`fopen`, `fgets`, `fprintf`, `fclose`) en lecture, en
  écriture et en ajout.
- **Valider les entrées** (fichiers CSV et saisies clavier) pour éviter les plantages
  et les débordements de tampon.

## 3. Fonctionnalités

L'interface comporte deux niveaux de menus.

```text
MENU PRINCIPAL                          MENU D'ANALYSE (après chargement)
1. Ajouter des logs          ------->   1. Afficher les logs (page par page)
2. Consulter les rapports récents       2. Statistiques réseau
3. Reprendre l'analyse en cours         3. Rechercher / filtrer les logs
0. Quitter                              4. Alertes de sécurité
                                        5. Générer un rapport
                                        6. Ajouter un autre fichier (fusion)
                                        7. Remplacer par un autre fichier
                                        0. Retour au menu principal
```

L'option 3 du menu principal n'apparaît que si des logs sont chargés. L'en-tête du menu
d'analyse rappelle le fichier analysé, le nombre d'entrées et le nombre d'alertes.

| Fonction | Description |
|----------|-------------|
| Ajouter des logs | Charge un CSV, valide chaque ligne, affiche les lignes importées / invalides et le nombre d'alertes, puis ouvre le menu d'analyse. |
| Fusion | Ajoute un second fichier à la suite des logs déjà chargés (plusieurs journaux analysés ensemble). |
| Afficher les logs | Tableau numéroté, 20 lignes par page (`Entrée` = page suivante, `q` = arrêter). |
| Statistiques | Période analysée ; ALLOW / DENY en % ; trafic interne / externe ; tableau protocole × action ; top 5 des IP sources, des IP destinations et des services (ports) ; histogramme de l'activité par heure. |
| Recherche | Par IP source, IP destination, protocole, action ou port de destination. Affiche le nombre de résultats et le taux de refus. |
| Alertes de sécurité | Résumé par gravité, détail de chaque alerte (source, explication chiffrée, conseil), classement des IP à risque et rappel des règles. |
| Rapport | Écrit `reports/rapport_AAAAMMJJ_HHMMSS.txt` (conservé) et une copie `reports/analysis_report.txt` (toujours le dernier). |
| Rapports récents | Liste les 10 derniers rapports (du plus récent au plus ancien) et permet d'en ouvrir un. |

## 4. Structure du projet

```text
Net-Guard/
├── include/
│   ├── log_entry.h     Structure LogEntry, énumérations ProtocolType et ActionType
│   ├── log_list.h      Structures de la liste chaînée (LogNode, LogList)
│   ├── log_parser.h    Lecture/validation du CSV, codes d'erreur
│   ├── analyzer.h      Structures des statistiques (IpStatistic, PortStatistic...)
│   ├── security.h      Seuils des règles, alertes, niveaux de gravité
│   ├── history.h       Historique des rapports
│   ├── report.h        Affichage et écriture du rapport, structure LogFilter
│   └── ui.h            Lecture du clavier et dessin ASCII
├── src/
│   ├── main.c          État de l'application et menus
│   ├── log_list.c      Opérations sur la liste chaînée
│   ├── log_parser.c    Lecture du fichier, découpage et validation des lignes
│   ├── analyzer.c      Calcul des statistiques
│   ├── security.c      Profils des IP, règles de détection, alertes
│   ├── history.c       Écriture / lecture de reports/history.txt
│   ├── report.c        Affichage terminal et écriture du rapport
│   └── ui.c            Saisies sécurisées (fgets), cadres, barres de graphique
├── data/
│   └── sample_firewall_logs.csv   50 lignes valides + 9 lignes invalides
├── reports/            Rapports générés et historique (.gitkeep garde le dossier)
├── Makefile
├── README.md
└── .gitignore
```

Chaque module a une seule responsabilité :

| Module | Rôle |
|--------|------|
| `log_entry` | décrit *ce qu'est* une entrée de journal |
| `log_list` | *stocke* les entrées en mémoire |
| `log_parser` | *transforme* le texte du fichier en structures valides |
| `analyzer` | *compte* (statistiques) |
| `security` | *détecte* (règles et alertes) |
| `report` | *présente* les résultats (écran ou fichier) |
| `history` | *se souvient* des rapports générés |
| `ui` | *dialogue* avec l'utilisateur |
| `main` | *coordonne* le tout via les menus |

Astuce de conception : les fonctions d'affichage de `report.c` reçoivent un `FILE *`.
Avec `stdout` elles écrivent à l'écran, avec un fichier ouvert par `fopen` elles écrivent
le rapport : **le même code sert aux deux**.

## 5. Technologies et concepts C utilisés

Langage **C11**, compilateur **GCC**, outil **make**. Aucune bibliothèque externe.

| Concept | Utilisation dans le projet |
|---------|----------------------------|
| Fonctions / modularité | 8 modules, fonctions courtes, fonctions internes `static` |
| Structures | `LogEntry`, `LogNode`, `LogList`, `IpStatistic`, `PortStatistic`, `AnalysisResult`, `SecurityAlert`, `ThreatProfile`, `SecurityReport`, `HistoryEntry`, `LogFilter`, `AppState` |
| Énumérations | `ProtocolType`, `ActionType`, `SeverityLevel` (les valeurs servent d'indices de tableaux) |
| Tableaux | `protocol_counts[3]`, `hourly_counts[24]`, **tableau 2D** `protocol_action_counts[3][2]`, tableau constant des ports sensibles, tableau des rapports récents |
| Pointeurs | chaînage `next`, parcours de liste, paramètres de sortie, `FILE *`, pointeurs `const` en lecture seule, fonctions qui retournent un pointeur vers une case de tableau |
| Mémoire dynamique | `malloc` pour chaque nœud ; `calloc` pour les tableaux de statistiques et d'alertes ; `free` systématique |
| Liste chaînée | stockage des entrées importées (nombre inconnu à l'avance), fusion de fichiers |
| Fichiers | lecture du CSV (`"r"`), écriture du rapport (`"w"`), ajout à l'historique (`"a"`) |
| Tris | tri par sélection (classements), tri par insertion (alertes par gravité) |

## 6. Implémentation de la liste chaînée

```c
typedef struct LogNode {
    LogEntry data;            /* l'entrée de journal */
    struct LogNode *next;     /* pointeur vers le nœud suivant (NULL = fin) */
} LogNode;

typedef struct {
    LogNode *head;            /* premier nœud */
    LogNode *tail;            /* dernier nœud */
    size_t count;             /* nombre de nœuds */
} LogList;
```

- **Pourquoi une liste chaînée ?** Le nombre de lignes n'est pas connu à l'avance ; la
  liste grandit d'un nœud à chaque ligne valide, et la fusion ajoute simplement des
  nœuds à la fin.
- **Insertion** (`log_list_insert`) : un nœud est alloué avec `malloc` (résultat vérifié),
  l'entrée y est copiée, puis le nœud est accroché après `tail`, sans parcourir la liste.
- **Parcours** : `for (node = head; node != NULL; node = node->next)` — affichage,
  recherche, statistiques et détection.
- **Suppression** (`log_list_clear`) : chaque nœud est libéré après avoir mémorisé son
  successeur ; la liste est remise à vide pour ne garder aucun pointeur vers de la
  mémoire libérée.

## 7. Format du fichier CSV

```text
timestamp,source_ip,destination_ip,source_port,destination_port,protocol,action
2026-12-01 10:15:30,192.168.1.10,192.168.1.1,51520,80,TCP,ALLOW
2026-12-01 10:31:48,192.168.1.100,192.168.1.1,0,0,ICMP,DENY
```

| Colonne | Règle de validation |
|---------|---------------------|
| `timestamp` | format exact `AAAA-MM-JJ HH:MM:SS` |
| `source_ip`, `destination_ip` | IPv4 : 4 nombres de 0 à 255 séparés par des points |
| `source_port`, `destination_port` | entier de 0 à 65535 (chiffres uniquement) |
| `protocol` | `TCP`, `UDP` ou `ICMP` (ports à 0 pour ICMP) |
| `action` | `ALLOW` ou `DENY` |

Une ligne invalide (colonnes manquantes, IP ou port incorrect, ligne trop longue...) est
**comptée et ignorée** : le programme ne s'arrête pas. L'en-tête est facultatif, les
lignes vides sont ignorées et les fins de ligne Windows sont acceptées.

## 8. Compilation

Prérequis : GCC (sous Windows : MSYS2 / MinGW-w64).

```sh
make              # Linux / macOS
mingw32-make      # Windows
```

Autres cibles : `make run` (compile puis lance) et `make clean`.

Compilation manuelle :

```sh
gcc -std=c11 -Wall -Wextra -Wpedantic -Iinclude src/*.c -o netlog_analyzer
```

Le projet compile **sans aucun avertissement**.

## 9. Exécution

À lancer **depuis la racine du projet** (pour trouver `data/` et `reports/`) :

```sh
./netlog_analyzer          # Linux / macOS / Git Bash
.\netlog_analyzer.exe      # Windows (PowerShell)
```

## 10. Tester avec le fichier d'exemple

1. Menu principal → **1**, puis `data/sample_firewall_logs.csv`.
   Attendu : **50 entrées importées, 9 lignes invalides, 7 alertes**.
2. **2 – Statistiques** : valeurs attendues

   | Statistique | Valeur |
   |-------------|--------|
   | Période | 2026-12-01 10:15:30 → 2026-12-02 18:47:09 |
   | ALLOW / DENY | 24 (48 %) / 26 (52 %) |
   | TCP / UDP / ICMP | 31 / 10 / 9 |
   | IP sources / destinations / ports | 10 / 13 / 11 |
   | Trafic interne / externe | 23 / 27 |
   | IP source la plus active | 203.0.113.50 (7 événements) |
   | Service le plus visé | SSH, port 22 (11 événements, 10 refus) |

3. **4 – Alertes** : 7 alertes (1 CRITIQUE, 2 ÉLEVÉ, 3 MOYEN, 1 FAIBLE) sur 3 IP

   | IP | Scénario du fichier d'exemple | Alertes |
   |----|-------------------------------|---------|
   | 203.0.113.50 | 6 échecs SSH la nuit puis 1 connexion acceptée | Force brute AVEC accès autorisé (CRITIQUE), refus répétés |
   | 198.51.100.23 | 6 ports différents testés, tous refusés | Balayage de ports (ÉLEVÉ), refus répétés, services sensibles |
   | 198.51.100.200 | ping vers 6 machines du réseau | Balayage d'hôtes (ÉLEVÉ), activité ICMP (FAIBLE) |

4. **3 – Recherche** : port `22` → 11 entrées ; IP source `203.0.113.50` → 7 entrées ;
   action `allow` → 24 entrées ; IP `300.1.1.1` → « Adresse IPv4 invalide ».
5. **6 – Fusion** : ajouter un second fichier ; le total augmente et l'en-tête indique
   « (+1 autre(s) fichier(s)) ».
6. **5 – Rapport**, puis **0** (retour) et **2 – Rapports récents** : le rapport apparaît
   en tête de liste ; taper son numéro pour l'afficher.
7. **0** pour quitter : toute la mémoire est libérée.

Les 9 lignes invalides testent la validation : IP hors limites, IP trop longue, port
`70000`, port négatif, protocole `SCTP`, action `BLOCK`, date mal formée, colonne
manquante, ICMP avec un port non nul.

## 11. Détection des activités suspectes

Pour chaque IP source, le module `security` construit un **profil** (événements, refus,
ports différents, machines différentes, tentatives sur les services sensibles, paquets
ICMP), puis applique six règles :

| Règle | Condition | Gravité | Ce que cela peut indiquer |
|-------|-----------|---------|---------------------------|
| R1 Force brute | ≥ 5 tentatives sur un même service sensible | ÉLEVÉ, **CRITIQUE** si une tentative est autorisée | tentative de deviner un mot de passe |
| R2 Balayage de ports | ≥ 5 ports de destination différents | ÉLEVÉ | recherche des services ouverts |
| R3 Balayage d'hôtes | ≥ 5 machines de destination différentes | ÉLEVÉ | cartographie du réseau |
| R4 Refus répétés | ≥ 5 DENY (ÉLEVÉ à partir de 10) | MOYEN | comportement anormal ou mauvaise configuration |
| R5 Services sensibles | ≥ 3 refus sur FTP, SSH, Telnet, SMB, MySQL, RDP (si R1 non déclenchée) | MOYEN | ciblage des services d'administration |
| R6 Activité ICMP | ≥ 5 paquets ICMP | FAIBLE | reconnaissance par ping |

- Tous les seuils sont des constantes nommées dans `include/security.h` : il suffit de
  modifier une valeur et de recompiler.
- **Niveau de risque d'une IP** = gravité de sa pire alerte. **Score** = somme des points
  des alertes (FAIBLE 1, MOYEN 2, ÉLEVÉ 3, CRITIQUE 4). Les IP sont classées par niveau
  puis par score.
- **Limite importante** : ce sont des règles pédagogiques simples. Un refus du pare-feu
  ne prouve pas une attaque (erreur de configuration, application mal paramétrée...).
  Les résultats sont des **activités potentiellement suspectes à vérifier**, et non des
  cyberattaques confirmées.

## Limites connues

- La validation de la date ne vérifie pas le nombre exact de jours de chaque mois.
- Le CSV est simple : pas de virgule ni de guillemets dans les champs. IPv4 uniquement.
- Les règles ne tiennent pas compte de la durée (5 tentatives en 1 minute ou en 1 mois
  sont traitées de la même façon).
- Deux rapports générés dans la même seconde portent le même nom (le second remplace le
  premier).
- Les recherches dans les tableaux sont linéaires, ce qui suffit pour des fichiers de
  taille académique.
