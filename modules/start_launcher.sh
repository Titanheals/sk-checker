#!/usr/bin/env sh
# ==============================================================================
# Sk-Checker - Linux Çapraz Platform Başlatıcı Yardımcısı (modules/start_launcher.sh)
# ==============================================================================

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd)"

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_GREEN=$(printf '\033[0;32m')
    C_CYAN=$(printf '\033[0;36m')
    C_YELLOW=$(printf '\033[1;33m')
    C_WHITE=$(printf '\033[1;37m')
    C_RED=$(printf '\033[0;31m')
    C_DARKGRAY=$(printf '\033[0;90m')
    C_RESET=$(printf '\033[0m')
else
    C_GREEN=""; C_CYAN=""; C_YELLOW=""; C_WHITE=""; C_RED=""; C_DARKGRAY=""; C_RESET=""
fi

LINE="========================================================================"
printf '\n'
printf '%s%s%s\n' "$C_GREEN" "$LINE" "$C_RESET"
printf '%s%s%s\n' "$C_GREEN" '   ____  _  __           ____ _   _ _____ ____ _  _______ ____  ' "$C_RESET"
printf '%s%s%s\n' "$C_GREEN" '  / ___|| |/ /          / ___| | | | ____/ ___| |/ / ____|  _ \ ' "$C_RESET"
printf '%s%s%s\n' "$C_GREEN" '  \___ \| '\'' /   _____  | |   | |_| |  _|| |   | '\'' /|  _| | |_) |' "$C_RESET"
printf '%s%s%s\n' "$C_GREEN" '   ___) | . \  |_____| | |___|  _  | |__| |___| . \| |___|  _ < ' "$C_RESET"
printf '%s%s%s\n' "$C_GREEN" '  |____/|_|\_\          \____|_| |_|_____\____|_|\_\_____|_| \_\' "$C_RESET"
printf '%s  Çapraz Platform Başlatıcı (Linux & Windows)  |  start.cmd%s\n' "$C_WHITE" "$C_RESET"
printf '%s%s%s\n\n' "$C_GREEN" "$LINE" "$C_RESET"

printf '  %sHEDEF PLATFORM SEÇİN:%s\n' "$C_YELLOW" "$C_RESET"
printf '  %s[1] Linux   (sk-checker.sh)%s\n' "$C_CYAN" "$C_RESET"
printf '  %s[2] Windows (sk-checker.ps1)%s\n' "$C_GREEN" "$C_RESET"
printf '  %s[0] Çıkış%s\n\n' "$C_DARKGRAY" "$C_RESET"

while true; do
    printf '  %sSeçiminiz (0-2): %s' "$C_YELLOW" "$C_RESET"
    if ! IFS= read -r CHOICE; then
        exit 0
    fi
    CHOICE="$(printf '%s' "$CHOICE" | tr -d '[:space:]')"
    case "$CHOICE" in
        1)
            printf '\n'
            if command -v bash >/dev/null 2>&1; then
                exec bash "${ROOT_DIR}/sk-checker.sh" "$@"
            else
                printf '  %s[HATA] sk-checker.sh için Bash 4+ gereklidir.%s\n\n' "$C_RED" "$C_RESET" >&2
                exit 1
            fi
            ;;
        2)
            printf '\n'
            if command -v pwsh >/dev/null 2>&1; then
                exec pwsh -NoProfile -File "${ROOT_DIR}/sk-checker.ps1" "$@"
            else
                printf '  %s[UYARI] Windows sürümü (sk-checker.ps1) Windows PowerShell 5.1+ veya pwsh gerektirir.%s\n' "$C_YELLOW" "$C_RESET"
                printf '  %s        Windows makinede doğrudan ".\\start.cmd" ile çalıştırabilirsiniz.%s\n\n' "$C_DARKGRAY" "$C_RESET"
                exit 1
            fi
            ;;
        0)
            printf '\n  %s[BİLGİ] İşlem kullanıcı tarafından iptal edildi.%s\n\n' "$C_YELLOW" "$C_RESET"
            exit 0
            ;;
        *)
            printf '  %sLütfen 0, 1 veya 2 girin.%s\n' "$C_RED" "$C_RESET"
            ;;
    esac
done
