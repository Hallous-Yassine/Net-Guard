# NetLog Analyzer — Defense Guide (for the professor's questions)

This file explains **how the project works** and **where each C concept from the course
is used**, with the exact file and line. Links are clickable (`file:line`).

Course topics covered:

1. [Native C programming](#3-native-c-programming)
2. [Functions, structures and arrays](#4-functions-structures-and-arrays)
3. [Pointers](#5-pointers)
4. [Linked lists](#6-linked-list)
5. [File handling](#7-file-handling)

Then: [Likely questions with answers](#8-likely-questions-and-answers).

---

## 1. The project in 30 seconds

> NetLog Analyzer is a C11 program with no external library. It reads a firewall log file
> in CSV format, checks every line, and stores the valid lines in a **singly linked list**.
> Then it computes network statistics, applies **6 detection rules** to find suspicious IP
> addresses (brute force, port scan, host scan…), and writes a **text report** to a file.
> The code is split into **8 modules**. Every allocated block of memory is freed before the
> program exits.

**Input:** `data/sample_firewall_logs.csv` (50 valid lines + 9 invalid lines on purpose).
**Output:** screen display + `reports/rapport_YYYYMMDD_HHMMSS.txt` + `reports/history.txt`.

---

## 2. How the program runs (execution flow)

```text
main()                                          src/main.c:414
 ├─ app_init(&app)         everything set to 0, empty list
 ├─ Main menu → option 1   load_file()                       src/main.c:98
 │    ├─ log_parser_load()     fopen(path, "r")              src/log_parser.c:253
 │    │    ├─ fgets()          read one line at a time       src/log_parser.c:274
 │    │    ├─ log_parser_parse_line()  split + validate      src/log_parser.c:193
 │    │    └─ log_list_insert()        malloc one node       src/log_list.c:22
 │    └─ app_refresh_analysis()                               src/main.c:67
 │         ├─ analyzer_calculate()     statistics (calloc)   src/analyzer.c:201
 │         └─ security_analyze()       6 rules → alerts      src/security.c:299
 ├─ Analysis menu          show / search / alerts / report ("w") / history ("a")
 └─ Option 0 = quit        app_free(&app) frees all memory  src/main.c:444
```

### What each module does

| Module | Role | Key functions |
|--------|------|---------------|
| [log_entry.h](include/log_entry.h) | Defines one log line (`LogEntry`) and the enums `ProtocolType`, `ActionType` | — |
| [log_list.c](src/log_list.c) | **Stores** the entries in a linked list | `log_list_init`, `log_list_insert`, `log_list_clear` |
| [log_parser.c](src/log_parser.c) | **Reads** the CSV file and **validates** each field | `log_parser_load`, `log_parser_parse_line`, `log_parser_is_valid_ipv4` |
| [analyzer.c](src/analyzer.c) | **Counts**: totals, per protocol, per hour, top IPs and ports | `analyzer_calculate`, `analyzer_free` |
| [security.c](src/security.c) | **Detects**: builds a profile per source IP, applies the 6 rules | `security_analyze`, `apply_rules`, `security_free` |
| [report.c](src/report.c) | **Displays** results on screen or writes them to a file | `report_print_statistics`, `report_write_file` |
| [history.c](src/history.c) | **Remembers** the generated reports | `history_add`, `history_load_recent` |
| [ui.c](src/ui.c) | Safe keyboard input (`fgets`) and ASCII drawing | `ui_read_line`, `ui_read_number`, `ui_print_bar` |
| [main.c](src/main.c) | **Coordinates** everything through the menus | `main`, `load_file`, `analysis_menu` |

**Design trick:** the display functions in `report.c` take a `FILE *out` parameter.
With `stdout` they print to the screen, with a file opened by `fopen` they write the
report. **The same code does both.**

---

## 3. Native C programming

| Concept | Where | Explanation |
|---------|-------|-------------|
| Entry point | [src/main.c:414](src/main.c#L414) | `int main(void)`: menu loop, then frees memory and returns 0. |
| Separate compilation | `include/` + `src/` | `.h` files hold **prototypes, types and constants**; `.c` files hold the **code**. Each `.c` is compiled, then everything is linked into one executable. |
| Include guards | [include/log_entry.h:5](include/log_entry.h#L5) (all headers) | `#ifndef LOG_ENTRY_H / #define / #endif` prevents including a header twice (would redefine types). |
| `#define` constants | [include/log_entry.h:9-10](include/log_entry.h#L9), [include/security.h:19](include/security.h#L19) | String sizes and rule thresholds are changed in one place only. |
| Return codes | [include/log_parser.h:13-15](include/log_parser.h#L13) | `PARSER_SUCCESS`, `PARSER_FILE_ERROR`, `PARSER_MEMORY_ERROR`: the function reports the error, `main.c` decides what to print. |
| `static` functions | [src/log_parser.c:16](src/log_parser.c#L16), [src/analyzer.c:13](src/analyzer.c#L13) | A `static` function is **private** to its `.c` file. |
| No global variables | [src/main.c:31](src/main.c#L31), [src/main.c:420](src/main.c#L420) | All the state lives in `AppState app`, declared in `main` and passed by pointer (`&app`). |
| Standard library only | top of each `.c` | `stdio.h` (I/O, files), `stdlib.h` (malloc/free), `string.h` (strings), `ctype.h` (isdigit), `time.h` (report date). |
| Manual char → int conversion | [src/log_parser.c:76](src/log_parser.c#L76) | `value = value * 10 + (*text - '0')`: `'7' - '0'` gives `7` (digits have consecutive ASCII codes). |
| `switch` | [src/analyzer.c:106](src/analyzer.c#L106) | Port number → service name (22 → SSH). |
| Compiler flags | [Makefile:8](Makefile#L8) | `-std=c11 -Wall -Wextra -Wpedantic`: all warnings on. The project compiles with **0 warnings**. |

---

## 4. Functions, structures and arrays

### 4.1 Functions

| Kind | Example | Where |
|------|---------|-------|
| Pass **by value** (works on a copy) | `analyzer_percentage(size_t part, size_t total)` | [src/analyzer.c:127](src/analyzer.c#L127) |
| Pass **by address** (modifies the caller's variable) | `parse_port(const char *text, unsigned int *port)` | [src/log_parser.c:76](src/log_parser.c#L76) |
| Several results through pointers | `log_parser_load(..., size_t *loaded_count, size_t *invalid_count)` | [src/log_parser.c:253](src/log_parser.c#L253) |
| Function **returning a pointer** | `find_or_add_ip(...)` returns `&stats[i]` | [src/analyzer.c:13](src/analyzer.c#L13) |
| Function returning a string | `const char *analyzer_service_name(unsigned int port)` | [src/analyzer.c:104](src/analyzer.c#L104) |
| Function taking an array | `history_load_recent(HistoryEntry recent[], int max_count)` | [src/history.c:74](src/history.c#L74) |
| Boolean function (1 / 0) | `log_parser_is_valid_ipv4(const char *ip)` | [src/log_parser.c:128](src/log_parser.c#L128) |

### 4.2 Structures (`typedef struct`)

| Structure | Where | Role |
|-----------|-------|------|
| `LogEntry` | [include/log_entry.h:31](include/log_entry.h#L31) | One CSV line: date, 2 IPs, 2 ports, protocol, action. |
| `LogNode` | [include/log_list.h:12](include/log_list.h#L12) | List node: one `LogEntry` + pointer `next`. |
| `LogList` | [include/log_list.h:19](include/log_list.h#L19) | The list: `head`, `tail`, `count`. |
| `IpStatistic`, `PortStatistic` | [include/analyzer.h:16](include/analyzer.h#L16), [:23](include/analyzer.h#L23) | Counters per IP / per port. |
| `AnalysisResult` | [include/analyzer.h:30](include/analyzer.h#L30) | All statistics (1D arrays, a 2D array and pointers). |
| `SecurityAlert`, `ThreatProfile`, `SecurityReport` | [include/security.h:39](include/security.h#L39), [:48](include/security.h#L48), [:65](include/security.h#L65) | One alert, one IP's profile, the detection result. |
| `LogFilter` | [include/report.h:18](include/report.h#L18) | Search criteria. |
| `HistoryEntry` | [include/history.h:19](include/history.h#L19) | One line of the history file. |
| `IpAddress` | [src/security.c:26](src/security.c#L26) | Private structure, used only inside `security.c`. |
| `AppState` | [src/main.c:31](src/main.c#L31) | The whole application state. |

Things to be able to explain:

- **Nested structures:** `LogNode` contains a `LogEntry`; `AppState` contains a `LogList`,
  an `AnalysisResult` and a `SecurityReport`.
- **Copying a whole structure with `=`:** `node->data = *entry;`
  ([src/log_list.c:36](src/log_list.c#L36)), `recent[count] = entry;`
  ([src/history.c:96](src/history.c#L96)), swap in the sorts
  ([src/analyzer.c:57](src/analyzer.c#L57)).
- **`.` vs `->`:** `.` on a structure variable, `->` on a **pointer** to a structure.
  `list->head` is the same as `(*list).head`.
- **Enums as array indices:** `ProtocolType`, `ActionType`, `SeverityLevel`
  ([include/log_entry.h:14](include/log_entry.h#L14), [:23](include/log_entry.h#L23),
  [include/security.h:30](include/security.h#L30)) have values 0, 1, 2… so we can write
  `protocol_counts[entry->protocol]++`.

### 4.3 Arrays

| Kind | Example | Where |
|------|---------|-------|
| 1D counter arrays | `hourly_counts[24]`, `action_counts[2]`, `protocol_counts[3]` | [include/analyzer.h:32-38](include/analyzer.h#L32) |
| **2D array** | `protocol_action_counts[3][2]` (protocol × action) | declared [include/analyzer.h:36](include/analyzer.h#L36), filled [src/analyzer.c:148](src/analyzer.c#L148), printed [src/report.c:181](src/report.c#L181) |
| Strings = `char` arrays | `char ip[16]` (15 chars + `'\0'`) | [include/log_entry.h:10](include/log_entry.h#L10) |
| Constant initialized array | `SENSITIVE_PORTS[6] = {21, 22, 23, 445, 3306, 3389}` | [src/security.c:13](src/security.c#L13) |
| Local array set to 0 | `size_t attempts[6] = { 0 };` | [src/security.c:96](src/security.c#L96) |
| Array of structures | `HistoryEntry recent[10]` | [src/main.c:283](src/main.c#L283) |
| **Array of pointers** | `char *fields[7]`: each cell points to one CSV field | [src/log_parser.c:196](src/log_parser.c#L196) |
| **Dynamic array** (size known at run time) | `calloc(capacity, sizeof(IpStatistic))` | [src/analyzer.c:219-221](src/analyzer.c#L219) |

Algorithms on arrays:

- **Linear search:** `find_or_add_ip` ([src/analyzer.c:13](src/analyzer.c#L13)),
  `sensitive_port_index` ([src/security.c:42](src/security.c#L42)).
- **Selection sort** (top 5 rankings): `sort_ip_stats` ([src/analyzer.c:45](src/analyzer.c#L45)), O(n²).
- **Insertion sort** (alerts by severity): `sort_alerts` ([src/security.c:254](src/security.c#L254)),
  O(n²), **stable** (alerts of equal severity keep their order).
- **Shifting** elements with `memmove` to keep only the last 10 reports
  ([src/history.c:92](src/history.c#L92)).

---

## 5. Pointers

### 5.1 Where pointers are used

| # | Use | Where | Code / explanation |
|---|-----|-------|--------------------|
| 1 | **Output parameter** (pass by address) | [src/log_parser.c:91](src/log_parser.c#L91), call at [:217](src/log_parser.c#L217) | `*port = value;`: we pass `&entry->source_port`, so the function writes straight into the caller's structure. |
| 2 | Increment through a pointer | [src/log_parser.c:278](src/log_parser.c#L278) | `(*invalid_count)++;` **Parentheses are required**: `*invalid_count++` would move the pointer, not the value. |
| 3 | Pointer to structure + `->` | [src/log_list.c:15-17](src/log_list.c#L15) | `list->head = NULL;` |
| 4 | **`const` pointer** (read only) | [src/report.c:55](src/report.c#L55) | `const LogList *list`: the function cannot change the list, and the structure is not copied. |
| 5 | **Walking a string** (pointer arithmetic) | [src/log_parser.c:128-158](src/log_parser.c#L128), [src/ui.c:97](src/ui.c#L97) | `ip++` moves to the next character until `'\0'`. |
| 6 | Pointer that cuts a string | [src/log_parser.c:50](src/log_parser.c#L50) | `*cursor = '\0';` replaces the comma with an end of string; `fields[i]` points to each piece **without copying**. |
| 7 | Function returning the address of a cell | [src/analyzer.c:20](src/analyzer.c#L20) | `return &stats[i];` then `source->total_events++` updates the array directly. |
| 8 | Address of an array cell | [src/security.c:154](src/security.c#L154), [src/main.c:302](src/main.c#L302) | `SecurityAlert *alert = &report->alerts[report->alert_count];` |
| 9 | **Self-referencing pointer** (linked list) | [include/log_list.h:14](include/log_list.h#L14) | `struct LogNode *next;`: a node points to the next node. |
| 10 | Pointers to string literals | [include/security.h:42-44](include/security.h#L42) | `const char *title;` points to constant text, so there is no copy and no `free`. |
| 11 | **`FILE *`** | [src/report.c:256](src/report.c#L256) | `report_print_statistics(FILE *out, ...)` gets `stdout` ([src/main.c:366](src/main.c#L366)) or a file ([src/report.c:408](src/report.c#L408)). |
| 12 | `&` on a local variable | [src/main.c:420](src/main.c#L420) | `app_init(&app);` gives the address of `app` so the function can fill it. |
| 13 | Array ↔ pointer | [src/analyzer.c:45](src/analyzer.c#L45) | `IpStatistic *stats` receives an array; `stats[i]` is the same as `*(stats + i)`. |
| 14 | Pointer to pointer (implicit) | [src/log_parser.c:37](src/log_parser.c#L37) | The parameter `char *fields[]` is really a `char **`. |
| 15 | `sizeof(*ptr)` | [src/analyzer.c:211](src/analyzer.c#L211) | `memset(result, 0, sizeof(*result))` uses the size of the **structure**. `sizeof(result)` is only the size of a pointer (8 bytes). |

### 5.2 Dynamic memory: every allocation and its `free`

| Allocation | Where | Freed by |
|------------|-------|----------|
| `malloc(sizeof(LogNode))`: one node per valid line | [src/log_list.c:31](src/log_list.c#L31) | `log_list_clear` [src/log_list.c:82](src/log_list.c#L82) |
| `calloc` × 3: statistics arrays | [src/analyzer.c:219-221](src/analyzer.c#L219) | `analyzer_free` [src/analyzer.c:246-248](src/analyzer.c#L246) |
| `calloc` × 2: alerts and profiles | [src/security.c:313-315](src/security.c#L313) | `security_free` [src/security.c:353-354](src/security.c#L353) |
| `malloc` × 2: temporary work arrays | [src/security.c:318-319](src/security.c#L318) | end of the same function [src/security.c:339-340](src/security.c#L339) |

Good practices in the code:

- The result of `malloc` / `calloc` is **always checked** (`if (node == NULL)`).
- After `free`, pointers are **set back to `NULL`** ([src/analyzer.c:249-251](src/analyzer.c#L249)).
  There is no dangling pointer, and a second `free(NULL)` does nothing.
- Before quitting, `app_free(&app)` ([src/main.c:444](src/main.c#L444)) frees everything,
  so there are **no memory leaks**.
- The statistics use `calloc` instead of `malloc` because the memory is **zeroed**,
  so the counters start at 0 (`find_or_add_ip` relies on that).

---

## 6. Linked list

Definition: [include/log_list.h:12-23](include/log_list.h#L12). Code: [src/log_list.c](src/log_list.c)

```c
typedef struct LogNode {
    LogEntry data;            /* the log entry                      */
    struct LogNode *next;     /* next node (NULL = end of the list) */
} LogNode;

typedef struct {
    LogNode *head;            /* first node */
    LogNode *tail;            /* last node  */
    size_t count;             /* number of nodes */
} LogList;
```

```text
 head ──► [LogEntry | next] ──► [LogEntry | next] ──► [LogEntry | next] ──► NULL
                                                          ▲
 tail ────────────────────────────────────────────────────┘      count = 3
```

| Operation | Function | Where | Complexity |
|-----------|----------|-------|------------|
| Initialize (empty list) | `log_list_init` | [src/log_list.c:10](src/log_list.c#L10) | O(1) |
| **Insert at the end** | `log_list_insert` | [src/log_list.c:22](src/log_list.c#L22) | **O(1)** thanks to `tail` |
| Count | `log_list_count` | [src/log_list.c:52](src/log_list.c#L52) | O(1) thanks to `count` |
| Get first node | `log_list_head` | [src/log_list.c:61](src/log_list.c#L61) | O(1) |
| **Delete everything** | `log_list_clear` | [src/log_list.c:70](src/log_list.c#L70) | O(n) |
| Traverse | `for` loop | see below | O(n) |

**Insertion, step by step** ([src/log_list.c:31-47](src/log_list.c#L31)):

1. `malloc` a new node and check for `NULL`;
2. copy the entry (`node->data = *entry`) and set `node->next = NULL` (it becomes the last node);
3. if the list is empty → `head = node`; otherwise → `tail->next = node`;
4. `tail = node` and `count++`.

**Freeing the list** ([src/log_list.c:79-87](src/log_list.c#L79)):

```c
current = list->head;
while (current != NULL) {
    next = current->next;   /* 1. save the next node BEFORE free */
    free(current);          /* 2. free the current node           */
    current = next;         /* 3. move forward                    */
}
log_list_init(list);        /* head = tail = NULL, count = 0      */
```

**The 4 places where the list is traversed** (`for (node = head; node != NULL; node = node->next)`):

| Purpose | Where |
|---------|-------|
| Compute statistics | [src/analyzer.c:229](src/analyzer.c#L229) |
| Display, page by page | [src/report.c:69](src/report.c#L69) |
| Search / filter | [src/report.c:120](src/report.c#L120) |
| Build each IP's profile (security) | [src/security.c:109](src/security.c#L109) |

**Who fills it:** `log_parser_load` inserts each valid line
([src/log_parser.c:304](src/log_parser.c#L304)). **Merging** files (`append = 1`) just adds
more nodes at the end without clearing the list.

---

## 7. File handling

| `fopen` mode | File | Where | Why this mode |
|--------------|------|-------|---------------|
| `"r"` read | the CSV log file | [src/log_parser.c:264](src/log_parser.c#L264) | Read only. |
| `"w"` write | `reports/rapport_....txt` | [src/report.c:394](src/report.c#L394) | Creates the file (or **overwrites** it). |
| `"a"` append | `reports/history.txt` | [src/history.c:17](src/history.c#L17) | Adds at the **end** without erasing the history. |
| `"r"` read | history / an old report | [src/history.c:76](src/history.c#L76), [:107](src/history.c#L107) | Re-read recent reports. |

| Function | Role | Where |
|----------|------|-------|
| `fopen` + `== NULL` test | Open the file and handle the error (file not found) | [src/log_parser.c:264-267](src/log_parser.c#L264) |
| `fgets` | Read **one line** with a size limit (no overflow) | [src/log_parser.c:274](src/log_parser.c#L274) |
| `fgetc` | Read one character (skip the rest of a too-long line) | [src/log_parser.c:242](src/log_parser.c#L242) |
| `feof` | Check for end of file | [src/log_parser.c:276](src/log_parser.c#L276) |
| `sscanf` | Extract numbers from a string (the date) | [src/log_parser.c:119](src/log_parser.c#L119) |
| `fprintf` | Write formatted text | [src/history.c:22](src/history.c#L22) |
| `fputs` / `fputc` | Write a string / a character | [src/history.c:114](src/history.c#L114), [src/ui.c:110](src/ui.c#L110) |
| `fclose` (result checked) | Flush the buffer to disk and close | [src/report.c:412](src/report.c#L412) |
| `strftime` | File name with the date: `rapport_YYYYMMDD_HHMMSS.txt` | [src/report.c:383](src/report.c#L383) |

Key points:

- **Line too long:** if `fgets` finds no `'\n'`, the rest of the line is skipped with
  `fgetc` and the line counts as invalid ([src/log_parser.c:276-281](src/log_parser.c#L276)).
- **Windows line endings:** `line[strcspn(line, "\r\n")] = '\0';` removes `\r\n`.
- **Same code for screen and file:** `stdout` is also a `FILE *`.
- **Keyboard input:** `fgets(buffer, size, stdin)` ([src/ui.c:38](src/ui.c#L38)). The code
  never uses `gets` (removed from C11 because it is unsafe) or `scanf("%s")` (no size limit).
- **History format:** one line per report, fields separated by `|`
  (`date|path|file|entries|alerts`), read back with `fgets` and split like the CSV.

---

## 8. Likely questions and answers

### Pointers and memory

1. **Where do you use pointers?** Everywhere: the list links (`next`), output parameters
   (`*port = value`), structures passed by address (`const LogList *`), walking strings
   (`ip++`), `FILE *`, and dynamic arrays (`malloc` / `calloc`). See section 5.
2. **Pass by value or by address?** By value, the function works on a **copy**. By
   address, it gets the address and can **modify** the original:
   `parse_port(fields[3], &entry->source_port)` fills the structure directly.
3. **`malloc` vs `calloc`?** `malloc(size)` only allocates (content is garbage).
   `calloc(n, size)` allocates `n` elements **and sets them to zero**. We use `calloc` for
   counters that must start at 0.
4. **Why test `== NULL` after `malloc`?** If memory runs out, `malloc` returns `NULL`, and
   writing to it would crash the program. We return `PARSER_MEMORY_ERROR` instead.
5. **How do you avoid memory leaks?** Every `malloc` / `calloc` has its `free` (table 5.2).
   Before each reload, the list is cleared (`log_list_clear`) and the old results are freed
   (`app_free_analysis`). Before quitting, `app_free` frees everything.
6. **Why set pointers to `NULL` after `free`?** So that no pointer is left on freed memory
   (a *dangling pointer*). Also, `free(NULL)` does nothing.
7. **`(*count)++` or `*count++`?** `(*count)++` increments the **value pointed to**.
   `*count++` increments the **pointer** (`++` binds tighter than `*`).
8. **What is `sizeof(*result)`?** The size of the `AnalysisResult` structure.
   `sizeof(result)` is just the size of a pointer (8 bytes on 64-bit).
9. **Why `const` in `const LogList *list`?** The function promises not to change the list,
   and the compiler enforces it. It also avoids copying the structure.

### Linked list

10. **Why a linked list instead of an array?** We don't know the number of lines in advance.
    The list grows one node at a time, with no `realloc` and no maximum size. Merging a
    second file just adds nodes at the end.
11. **What is `tail` for?** Inserting at the end in **O(1)**. Without `tail`, each insert
    would walk the whole list (O(n), so O(n²) for the whole file).
12. **What happens if you do `free(current)` then `current = current->next`?** It's a bug:
    you read a node that was already freed (undefined behavior). That's why `next` is saved
    **before** `free`.
13. **How would you insert at the head?** (not used in the project)
    ```c
    node->next = list->head;
    list->head = node;
    if (list->tail == NULL) list->tail = node;   /* list was empty */
    list->count++;
    ```
14. **How would you delete a single node?** (not used in the project; example: delete all
    entries of one IP)
    ```c
    LogNode *previous = NULL, *current = list->head, *next;
    while (current != NULL) {
        next = current->next;
        if (strcmp(current->data.source_ip, ip) == 0) {
            if (previous == NULL) list->head = next;      /* it was the first node */
            else previous->next = next;                   /* skip the node         */
            if (current == list->tail) list->tail = previous;
            free(current);
            list->count--;
        } else {
            previous = current;
        }
        current = next;
    }
    ```
15. **Singly or doubly linked?** Singly: only one pointer `next`. A doubly linked list adds
    `prev` to walk both ways, which we don't need here.

### Structures, arrays, functions

16. **Where is the 2D array?** `protocol_action_counts[PROTOCOL_COUNT][ACTION_COUNT]`
    ([include/analyzer.h:36](include/analyzer.h#L36)): row = protocol, column = action.
    In memory it is stored row by row (6 contiguous cells).
17. **Why `char ip[16]` and not `[15]`?** `"255.255.255.255"` has 15 characters, plus 1
    for the terminating `'\0'`.
18. **Why use enums?** The code is easier to read (`ACTION_DENY` instead of `1`), and the
    values work as indices: `action_counts[entry->action]++`.
19. **Which sorts did you use?** Selection sort for the rankings, insertion sort for the
    alerts (stable). Both are O(n²), which is enough for these sizes.
20. **What does `static` mean before a function?** It is only visible inside its own `.c`
    file: an internal function of the module.
21. **What is `#ifndef` for in the headers?** It prevents including the same header twice.

### Files and input

22. **`"w"` vs `"a"`?** `"w"` creates or **erases** the file; `"a"` writes **at the end**
    without erasing. Report → `"w"`, history → `"a"`.
23. **What if the file doesn't exist?** `fopen` returns `NULL`, the function returns
    `PARSER_FILE_ERROR` and the menu prints a message without crashing. Logs already loaded
    are kept, because the list is cleared **only after** a successful `fopen`.
24. **Why `fgets` and not `scanf` or `gets`?** `fgets` limits how many characters are read
    (no buffer overflow) and keeps spaces. `gets` was removed from C11.
25. **Why call `fclose`?** It writes the data still in the buffer and frees the resource.
    Its return value is checked (`!= EOF`).
26. **What happens with an invalid line?** It is counted and skipped, and loading goes on.
    The sample file has 9 invalid lines to show this.
27. **Why copy the line into `buffer` before splitting it?**
    ([src/log_parser.c:204](src/log_parser.c#L204)) `split_csv_line` changes the string
    (replaces `,` with `'\0'`). The original line is `const`, so we work on a copy.
28. **Why `(unsigned char)` in `isdigit((unsigned char)c)`?** `isdigit` expects a value from
    0 to 255 (or `EOF`). A negative signed `char` (an accented letter) would be undefined
    behavior.

---

## 9. Quick demo for the professor

1. Build: `mingw32-make` (Windows) or `make`.
2. Run `.\netlog_analyzer.exe` → **1** → `data/sample_firewall_logs.csv`.
   Expected: **50 imported, 9 invalid, 7 alerts**.
3. **2** Statistics → show the protocol × action table (the 2D array).
4. **4** Alerts → `203.0.113.50` is **CRITICAL** (7 SSH attempts, 1 allowed = possible
   successful brute force).
5. **3** Search → port `22` gives 11 entries.
6. **5** Report → open the file created in `reports/` (written with `fopen "w"`).
7. **0**, **0** → "Memoire liberee" (all memory freed).
