<div align="center">

# 🛡️ NetLog Analyzer

**Analyseur de journaux de pare-feu écrit en C natif**

Lit des logs CSV · calcule des statistiques réseau · détecte les activités suspectes · génère des rapports

![C11](https://img.shields.io/badge/C-C11-00599C?logo=c&logoColor=white)
![GCC](https://img.shields.io/badge/compilateur-GCC-A42E2B)
![Plateforme](https://img.shields.io/badge/plateforme-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

</div>

---

## ✨ Aperçu

**NetLog Analyzer** est un mini-projet académique en **C11** sans bibliothèque externe.
Il charge des journaux de pare-feu **déjà enregistrés** (format CSV), les stocke dans une
**liste chaînée**, puis :

- 📊 calcule des **statistiques** (ALLOW / DENY, protocoles, top IP, top services, activité par heure) ;
- 🚨 applique **6 règles de détection** (force brute, balayage de ports, balayage d'hôtes…) ;
- 🔎 permet de **rechercher / filtrer** les logs ;
- 📝 génère des **rapports texte** horodatés, avec un historique consultable.

```text
  [CRITIQUE] Alerte 1 : Force brute potentielle AVEC acces autorise
             Source  : 203.0.113.50
             Detail  : 7 tentatives vers SSH (port 22), dont 1 autorisee(s)
             Conseil : Verifier la connexion acceptee, changer les mots de passe.
```

## 🚀 Démarrage rapide

**Prérequis :** GCC et make (sous Windows : [MSYS2](https://www.msys2.org/) / MinGW-w64).

```sh
git clone https://github.com/Hallous-Yassine/Net-Guard
cd Net-Guard

make            # Linux / macOS   (Windows : mingw32-make)
make run        # compile puis lance
```

Sans `make` :

```sh
gcc -std=c11 -Wall -Wextra -Wpedantic -Iinclude src/*.c -o netlog_analyzer
./netlog_analyzer
```

> ⚠️ Lancez le programme **depuis la racine du projet** pour qu'il trouve `data/` et `reports/`.

Ensuite : menu **1** → tapez `data/sample_firewall_logs.csv` → menu d'analyse.

## 🧭 Menus

```text
MENU PRINCIPAL                       MENU D'ANALYSE
1. Ajouter des logs        ───────►  1. Afficher les logs (20 par page)
2. Rapports récents                  2. Statistiques réseau
3. Reprendre l'analyse               3. Rechercher / filtrer
0. Quitter                           4. Alertes de sécurité
                                     5. Générer un rapport
                                     6. Ajouter un fichier (fusion)
                                     7. Remplacer le fichier
                                     0. Retour
```

## 📄 Format du fichier CSV

```text
timestamp,source_ip,destination_ip,source_port,destination_port,protocol,action
2026-12-01 10:15:30,192.168.1.10,192.168.1.1,51520,80,TCP,ALLOW
2026-12-01 10:31:48,192.168.1.100,192.168.1.1,0,0,ICMP,DENY
```

| Champ | Règle |
|-------|-------|
| `timestamp` | `AAAA-MM-JJ HH:MM:SS` |
| `source_ip`, `destination_ip` | IPv4 valide (0–255 × 4) |
| `source_port`, `destination_port` | 0 à 65535 (0 pour ICMP) |
| `protocol` | `TCP`, `UDP` ou `ICMP` |
| `action` | `ALLOW` ou `DENY` |

Les lignes invalides sont **comptées puis ignorées** : le programme ne plante jamais.

## 🚨 Règles de détection

| # | Règle | Condition | Gravité |
|---|-------|-----------|---------|
| R1 | Force brute | ≥ 5 tentatives sur un même service sensible | ÉLEVÉ · **CRITIQUE** si une est autorisée |
| R2 | Balayage de ports | ≥ 5 ports de destination différents | ÉLEVÉ |
| R3 | Balayage d'hôtes | ≥ 5 machines de destination différentes | ÉLEVÉ |
| R4 | Refus répétés | ≥ 5 DENY (ÉLEVÉ à partir de 10) | MOYEN |
| R5 | Services sensibles | ≥ 3 refus sur FTP, SSH, Telnet, SMB, MySQL, RDP | MOYEN |
| R6 | Activité ICMP | ≥ 5 paquets ICMP | FAIBLE |

Les seuils sont des constantes dans [`include/security.h`](include/security.h).

> ℹ️ Ce sont des règles **pédagogiques** : elles signalent des activités *potentiellement*
> suspectes, à vérifier. Un DENY seul ne prouve pas une attaque.

## 🗂️ Structure du projet

```text
Net-Guard/
├── include/            En-têtes (.h) : structures, constantes, prototypes
├── src/
│   ├── main.c          Menus et état de l'application
│   ├── log_list.c      Liste chaînée (insertion, parcours, libération)
│   ├── log_parser.c    Lecture et validation du CSV
│   ├── analyzer.c      Statistiques réseau
│   ├── security.c      Règles de détection et alertes
│   ├── report.c        Affichage écran et rapport fichier
│   ├── history.c       Historique des rapports
│   └── ui.c            Saisies sécurisées et dessin ASCII
├── data/               Fichier d'exemple (50 lignes valides + 9 invalides)
├── reports/            Rapports générés
└── Makefile
```

## 🧠 Concepts C mis en œuvre

| Concept | Dans le projet |
|---------|----------------|
| **Modularité** | 8 modules `.c` / `.h`, fonctions internes `static` |
| **Structures & énumérations** | `LogEntry`, `LogList`, `AnalysisResult`, `SecurityAlert`… ; les enums servent d'indices de tableaux |
| **Tableaux** | 1D, **2D** (`protocole × action`), tableaux de structures, tableaux dynamiques |
| **Pointeurs** | chaînage `next`, paramètres de sortie, pointeurs `const`, `FILE *` |
| **Mémoire dynamique** | `malloc` / `calloc` vérifiés, `free` systématique, zéro fuite |
| **Liste chaînée** | stockage des logs, insertion en fin en O(1) grâce à `tail` |
| **Fichiers** | lecture `"r"` (CSV), écriture `"w"` (rapport), ajout `"a"` (historique) |
| **Tris** | tri par sélection (classements), tri par insertion (alertes) |

## 🧪 Résultats attendus avec le fichier d'exemple

| Mesure | Valeur |
|--------|--------|
| Entrées importées / invalides | 50 / 9 |
| ALLOW / DENY | 24 (48 %) / 26 (52 %) |
| TCP / UDP / ICMP | 31 / 10 / 9 |
| Alertes | 7 (1 critique, 2 élevées, 3 moyennes, 1 faible) sur 3 IP |
| Service le plus visé | SSH, port 22 (11 événements) |

## ⚠️ Limites

- Les jours du mois ne sont pas vérifiés exactement (ex. 31 février accepté).
- CSV simple (pas de guillemets), IPv4 uniquement.
- Les règles ne tiennent pas compte de la durée entre les événements.
- Deux rapports générés dans la même seconde portent le même nom.

---

<div align="center">

Projet académique — Programmation en langage C

</div>
