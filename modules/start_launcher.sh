#!/usr/bin/env sh
# ==============================================================================
# Sk-Checker - Otomatik İşletim Sistemi Tespiti Başlatıcı (modules/start_launcher.sh)
# ==============================================================================

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd)"
OS_NAME="$(uname -s 2>/dev/null || printf 'Linux')"

case "$OS_NAME" in
    MINGW*|MSYS*|CYGWIN*)
        WIN_ROOT="$ROOT_DIR"
        if command -v cygpath >/dev/null 2>&1; then
            WIN_ROOT="$(cygpath -w "$ROOT_DIR")"
        fi
        if command -v powershell.exe >/dev/null 2>&1; then
            exec powershell.exe -NoProfile -ExecutionPolicy Bypass -File "${WIN_ROOT}\\modules\\sk-checker.ps1" "$@"
        elif command -v pwsh >/dev/null 2>&1; then
            exec pwsh -NoProfile -File "${WIN_ROOT}/modules/sk-checker.ps1" "$@"
        else
            printf '[HATA / ERROR] Windows sürümü (modules/sk-checker.ps1) için PowerShell bulunamadı / PowerShell not found.\n' >&2
            exit 1
        fi
        ;;
    *)
        if command -v bash >/dev/null 2>&1; then
            exec bash "${ROOT_DIR}/modules/sk-checker.sh" "$@"
        else
            printf '[HATA / ERROR] modules/sk-checker.sh için Bash 4+ gereklidir / Bash 4+ is required.\n' >&2
            exit 1
        fi
        ;;
esac
