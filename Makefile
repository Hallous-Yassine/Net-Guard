# Makefile - NetLog Analyzer
# Utilisation :
#   make        (ou mingw32-make sous Windows)  -> compile le programme
#   make run                                    -> compile puis lance
#   make clean                                  -> supprime l'executable

CC      = gcc
CFLAGS  = -std=c11 -Wall -Wextra -Wpedantic -Iinclude
SOURCES = src/main.c src/log_list.c src/log_parser.c src/analyzer.c \
          src/security.c src/history.c src/report.c src/ui.c
HEADERS = include/log_entry.h include/log_list.h include/log_parser.h \
          include/analyzer.h include/security.h include/history.h \
          include/report.h include/ui.h

# Sous Windows, l'executable porte l'extension .exe.
# La commande de suppression depend du terminal utilise :
#   - Git Bash / MSYS2 (variable MSYSTEM definie) : rm
#   - PowerShell / invite de commandes             : del
ifeq ($(OS),Windows_NT)
    TARGET = netlog_analyzer.exe
    ifdef MSYSTEM
        DELETE = rm -f $(TARGET)
    else
        DELETE = if exist $(TARGET) del /Q $(TARGET)
    endif
else
    TARGET = netlog_analyzer
    DELETE = rm -f $(TARGET)
endif

.PHONY: all run clean

all: $(TARGET)

# L'executable est recompile si un fichier source ou un en-tete change
$(TARGET): $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) $(SOURCES) -o $(TARGET)

run: $(TARGET)
	./$(TARGET)

clean:
	$(DELETE)
