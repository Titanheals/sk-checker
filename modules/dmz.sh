#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - DMZ / İntranet İstemci ve Merkezi CVE Sunucu Modülü
# ==============================================================================

SK_DMZ_CLIENT_CONF_FILE="${SK_ROOT_DIR}/config/dmz.conf"
SK_DMZ_SERVER_CONF_FILE="${SK_ROOT_DIR}/config/dmz_server.conf"
SK_DMZ_DATA_DIR="${SK_ROOT_DIR}/dmz-data"
SK_DMZ_PID_FILE="${SK_ROOT_DIR}/config/dmz_server.pid"
SK_DMZ_LOG_FILE="${SK_ROOT_DIR}/logs/dmz-server.log"
SK_DMZ_SYNC_CRON_MARKER="# SK-CHECKER-DMZ-SYNC"

# Client runtime globals
SK_NET_MODE="${SK_NET_MODE:-direct}"
SK_DMZ_URL="${SK_DMZ_URL:-}"
SK_DMZ_TOKEN="${SK_DMZ_TOKEN:-}"

# Server config defaults
DMZ_SRV_HOST="0.0.0.0"
DMZ_SRV_PORT="8787"
DMZ_SRV_TOKEN=""
DMZ_SRV_MSRC_MONTHS="12"
DMZ_SRV_OSV_ECOSYSTEMS="Ubuntu,Debian,Alpine,AlmaLinux,Rocky Linux,Red Hat,SUSE,openSUSE"
DMZ_SRV_SYNC_NVD="1"
DMZ_SRV_NVD_API_KEY=""

# Health check result globals
DMZ_HEALTH_OK=0
DMZ_HEALTH_AUTH_REQ=0
DMZ_HEALTH_AUTH_VALID=1
DMZ_HEALTH_PLATFORM=""
DMZ_HEALTH_HOSTNAME=""
DMZ_HEALTH_LAST_SYNC=""
DMZ_HEALTH_MSRC=0
DMZ_HEALTH_OSV=0
DMZ_HEALTH_NVD=0
DMZ_HEALTH_CAT=0
DMZ_HEALTH_ECOS=""
DMZ_HEALTH_ERR=""

# ==============================================================================
# Yardımcılar
# ==============================================================================
if ! declare -F is_en >/dev/null 2>&1; then
    is_en() { [[ "${SK_LANG:-tr}" == "en" ]]; }
fi

normalize_dmz_url() {
    local raw
    raw="$(trim_str "${1:-}")"
    [[ -z "$raw" ]] && return 0

    # Protokol yoksa http:// ekle
    if [[ "$raw" != http://* && "$raw" != https://* ]]; then
        raw="http://${raw}"
    fi
    # Sonda / varsa kaldır
    raw="${raw%/}"

    # Host kısmında port belirtilmemişse varsayılan 8787 ekle
    local proto="${raw%%://*}"
    local rest="${raw#*://}"
    local hostport="${rest%%/*}"
    local path_part=""
    if [[ "$rest" == */* ]]; then
        path_part="/${rest#*/}"
    fi

    # IPv6 ([::1]:8787) veya IPv4/hostname:port kontrolü
    if [[ "$hostport" == \[*\] ]]; then
        hostport="${hostport}:8787"
    elif [[ "$hostport" != *:* ]]; then
        hostport="${hostport}:8787"
    fi

    printf '%s://%s%s' "$proto" "$hostport" "$path_part"
}

is_dmz_client_active() {
    [[ "${SK_NET_MODE:-direct}" == "dmz" && -n "${SK_DMZ_URL:-}" ]]
}

# ==============================================================================
# İstemci Yapılandırma Yükle / Kaydet (config/dmz.conf)
# ==============================================================================
load_dmz_client_config() {
    local conf_file="$SK_DMZ_CLIENT_CONF_FILE"
    [[ ! -f "$conf_file" ]] && return 1

    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        key="${line%%=*}"
        val="${line#*=}"
        val="${val%$'\r'}"
        case "$key" in
            SK_NET_MODE)  SK_NET_MODE="$val" ;;
            SK_DMZ_URL)   SK_DMZ_URL="$(normalize_dmz_url "$val")" ;;
            SK_DMZ_TOKEN) SK_DMZ_TOKEN="$val" ;;
        esac
    done < "$conf_file"
    return 0
}

save_dmz_client_config() {
    local conf_dir="${SK_ROOT_DIR}/config"
    mkdir -p "$conf_dir" 2>/dev/null || return 1
    chmod 700 "$conf_dir" 2>/dev/null || true

    local norm_url=""
    [[ -n "${SK_DMZ_URL:-}" ]] && norm_url="$(normalize_dmz_url "$SK_DMZ_URL")"
    SK_DMZ_URL="$norm_url"

    {
        printf '# Sk-Checker Linux DMZ / Intranet Client Configuration\n'
        printf 'SK_NET_MODE=%s\n' "${SK_NET_MODE:-direct}"
        printf 'SK_DMZ_URL=%s\n' "${SK_DMZ_URL:-}"
        printf 'SK_DMZ_TOKEN=%s\n' "${SK_DMZ_TOKEN:-}"
    } > "$SK_DMZ_CLIENT_CONF_FILE"
    chmod 600 "$SK_DMZ_CLIENT_CONF_FILE" 2>/dev/null || true
    return 0
}

# ==============================================================================
# Sunucu Yapılandırma Yükle / Kaydet (config/dmz_server.conf)
# ==============================================================================
load_dmz_server_config() {
    local conf_file="$SK_DMZ_SERVER_CONF_FILE"
    [[ ! -f "$conf_file" ]] && return 1

    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        key="${line%%=*}"
        val="${line#*=}"
        val="${val%$'\r'}"
        case "$key" in
            DMZ_SRV_HOST)           DMZ_SRV_HOST="$val" ;;
            DMZ_SRV_PORT)           DMZ_SRV_PORT="$val" ;;
            DMZ_SRV_TOKEN)          DMZ_SRV_TOKEN="$val" ;;
            DMZ_SRV_MSRC_MONTHS)    DMZ_SRV_MSRC_MONTHS="$val" ;;
            DMZ_SRV_OSV_ECOSYSTEMS) DMZ_SRV_OSV_ECOSYSTEMS="$val" ;;
            DMZ_SRV_SYNC_NVD)       DMZ_SRV_SYNC_NVD="$val" ;;
            DMZ_SRV_NVD_API_KEY)    DMZ_SRV_NVD_API_KEY="$val" ;;
        esac
    done < "$conf_file"
    return 0
}

save_dmz_server_config() {
    local conf_dir="${SK_ROOT_DIR}/config"
    mkdir -p "$conf_dir" 2>/dev/null || return 1
    chmod 700 "$conf_dir" 2>/dev/null || true

    {
        printf '# Sk-Checker Linux DMZ Mirror Server Configuration\n'
        printf 'DMZ_SRV_HOST=%s\n' "${DMZ_SRV_HOST:-0.0.0.0}"
        printf 'DMZ_SRV_PORT=%s\n' "${DMZ_SRV_PORT:-8787}"
        printf 'DMZ_SRV_TOKEN=%s\n' "${DMZ_SRV_TOKEN:-}"
        printf 'DMZ_SRV_MSRC_MONTHS=%s\n' "${DMZ_SRV_MSRC_MONTHS:-12}"
        printf 'DMZ_SRV_OSV_ECOSYSTEMS=%s\n' "${DMZ_SRV_OSV_ECOSYSTEMS:-Ubuntu,Debian,Alpine,AlmaLinux,Rocky Linux,Red Hat,SUSE,openSUSE}"
        printf 'DMZ_SRV_SYNC_NVD=%s\n' "${DMZ_SRV_SYNC_NVD:-1}"
        printf 'DMZ_SRV_NVD_API_KEY=%s\n' "${DMZ_SRV_NVD_API_KEY:-}"
    } > "$SK_DMZ_SERVER_CONF_FILE"
    chmod 600 "$SK_DMZ_SERVER_CONF_FILE" 2>/dev/null || true
    return 0
}

# ==============================================================================
# DMZ Sunucusu Sağlık / Bağlantı Kontrolü (/api/v1/health)
# ==============================================================================
test_dmz_server_health() {
    local url
    url="$(normalize_dmz_url "${1:-}")"
    local token="${2:-}"

    DMZ_HEALTH_OK=0
    DMZ_HEALTH_AUTH_REQ=0
    DMZ_HEALTH_AUTH_VALID=1
    DMZ_HEALTH_PLATFORM=""
    DMZ_HEALTH_HOSTNAME=""
    DMZ_HEALTH_LAST_SYNC=""
    DMZ_HEALTH_MSRC=0
    DMZ_HEALTH_OSV=0
    DMZ_HEALTH_NVD=0
    DMZ_HEALTH_CAT=0
    DMZ_HEALTH_ECOS=""
    DMZ_HEALTH_ERR=""

    if [[ -z "$url" ]]; then
        DMZ_HEALTH_ERR="DMZ URL boş"
        return 1
    fi

    local out_file="${SK_WORKDIR:-/tmp}/dmz_health_$$.json"
    local health_url="${url}/api/v1/health"
    local extra_hdr=""
    [[ -n "$token" ]] && extra_hdr="X-Sk-Token: ${token}"

    local rc=0
    if has_cmd curl; then
        local cargs=( -fsSL --connect-timeout 6 --max-time 12 -A "SkChecker/3.0" -H "Accept: application/json" )
        [[ -n "$extra_hdr" ]] && cargs+=( -H "$extra_hdr" )
        curl "${cargs[@]}" -o "$out_file" "$health_url" 2>/dev/null || rc=$?
    elif has_cmd wget; then
        local wargs=( -q -T 10 --user-agent="SkChecker/3.0" --header="Accept: application/json" )
        [[ -n "$extra_hdr" ]] && wargs+=( --header="$extra_hdr" )
        wget "${wargs[@]}" -O "$out_file" "$health_url" 2>/dev/null || rc=$?
    else
        DMZ_HEALTH_ERR="curl/wget bulunamadı"
        return 1
    fi

    if [[ "$rc" -ne 0 || ! -s "$out_file" ]]; then
        rm -f "$out_file" 2>/dev/null || true
        if is_en; then
            DMZ_HEALTH_ERR="Could not reach DMZ server (${health_url})"
        else
            DMZ_HEALTH_ERR="DMZ sunucusuna erişilemedi (${health_url})"
        fi
        return 1
    fi

    local parsed=""
    if has_cmd jq; then
        parsed="$(jq -r '[
            (.status // ""),
            (.service // ""),
            (.platform // ""),
            (.hostname // ""),
            (.lastSyncUtc // ""),
            (if .authRequired then "1" else "0" end),
            (if .authValid == false then "0" else "1" end),
            ((.stats.msrcReleases // 0) | tostring),
            ((.stats.osvVulns // 0) | tostring),
            ((.stats.nvdProducts // 0) | tostring),
            ((.stats.catalogFiles // 0) | tostring),
            ((.stats.osvEcosystems // []) | join(", "))
        ] | join("\t")' "$out_file" 2>/dev/null || true)"
    elif has_cmd python3; then
        parsed="$(python3 - "$out_file" <<'PYEOF' 2>/dev/null || true
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    d = json.load(fh)
st = d.get("stats") or {}
vals = [
    str(d.get("status") or ""),
    str(d.get("service") or ""),
    str(d.get("platform") or ""),
    str(d.get("hostname") or ""),
    str(d.get("lastSyncUtc") or ""),
    "1" if d.get("authRequired") else "0",
    "0" if d.get("authValid") is False else "1",
    str(st.get("msrcReleases") or 0),
    str(st.get("osvVulns") or 0),
    str(st.get("nvdProducts") or 0),
    str(st.get("catalogFiles") or 0),
    ", ".join(st.get("osvEcosystems") or []),
]
print("\t".join(vals))
PYEOF
)"
    else
        # Saf awk/grep yedek çözümleyici
        local raw
        raw="$(tr -d '\r\n' < "$out_file")"
        if [[ "$raw" == *'"status"'*'"ok"'* && "$raw" == *'sk-checker-dmz'* ]]; then
            local a_req="0" a_val="1"
            [[ "$raw" == *'"authRequired": true'* || "$raw" == *'"authRequired":true'* ]] && a_req="1"
            [[ "$raw" == *'"authValid": false'* || "$raw" == *'"authValid":false'* ]] && a_val="0"
            parsed="$(printf 'ok\tsk-checker-dmz\t-\t-\t-\t%s\t%s\t0\t0\t0\t0\t-' "$a_req" "$a_val")"
        fi
    fi

    rm -f "$out_file" 2>/dev/null || true

    if [[ -z "$parsed" ]]; then
        if is_en; then
            DMZ_HEALTH_ERR="Invalid response from DMZ endpoint (not a Sk-Checker DMZ server)"
        else
            DMZ_HEALTH_ERR="DMZ uç noktasından geçersiz yanıt alındı (Sk-Checker DMZ sunucusu değil)"
        fi
        return 1
    fi

    local h_status h_service
    IFS=$'\t' read -r h_status h_service DMZ_HEALTH_PLATFORM DMZ_HEALTH_HOSTNAME DMZ_HEALTH_LAST_SYNC \
        DMZ_HEALTH_AUTH_REQ DMZ_HEALTH_AUTH_VALID DMZ_HEALTH_MSRC DMZ_HEALTH_OSV DMZ_HEALTH_NVD \
        DMZ_HEALTH_CAT DMZ_HEALTH_ECOS <<< "$parsed"

    if [[ "$h_status" != "ok" || "$h_service" != "sk-checker-dmz" ]]; then
        if is_en; then
            DMZ_HEALTH_ERR="Target server is not a valid Sk-Checker DMZ server"
        else
            DMZ_HEALTH_ERR="Hedef sunucu geçerli bir Sk-Checker DMZ sunucusu değil"
        fi
        return 1
    fi

    DMZ_HEALTH_OK=1
    return 0
}

# ==============================================================================
# İntranet / İnternet Erişim Modu Seçimi (Tek Seferlik + Zamanlanmış Görev)
# ==============================================================================
prompt_linux_network_mode() {
    local context="${1:-once}" # once | schedule
    load_dmz_client_config || true

    local line="========================================================================"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if is_en; then
        printf '%b            NETWORK ACCESS / CVE SOURCE SELECTION                       %b\n' "$C_WHITE" "$C_RESET"
    else
        printf '%b              AĞ ERİŞİMİ / CVE KAYNAĞI SEÇİMİ                           %b\n' "$C_WHITE" "$C_RESET"
    fi
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"

    if is_en; then
        printf '  %bDoes this machine have direct Internet access?%b\n\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Yes — Direct Internet Access (Fetch CVEs from OSV.dev / NVD)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] No  — Intranet / DMZ Mode    (Fetch CVEs from Internal DMZ Server)%b\n' "$C_CYAN" "$C_RESET"
        if [[ -n "${SK_DMZ_URL:-}" ]]; then
            printf '      %bSaved DMZ Server : %s%b\n' "$C_DARKGRAY" "$SK_DMZ_URL" "$C_RESET"
        fi
        printf '  %b[0] Cancel / Back%b\n\n' "$C_DARKGRAY" "$C_RESET"
    else
        printf '  %bBu sunucunun doğrudan internet erişimi var mı?%b\n\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Evet  — Doğrudan İnternet Erişimi (CVE'\''leri OSV.dev / NVD'\''den Çek)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Hayır — İntranet / DMZ Modu       (CVE'\''leri DMZ Sunucusundan Çek)%b\n' "$C_CYAN" "$C_RESET"
        if [[ -n "${SK_DMZ_URL:-}" ]]; then
            printf '      %bKayıtlı DMZ Sunucusu : %s%b\n' "$C_DARKGRAY" "$SK_DMZ_URL" "$C_RESET"
        fi
        printf '  %b[0] İptal / Geri%b\n\n' "$C_DARKGRAY" "$C_RESET"
    fi

    local ch=""
    while true; do
        if is_en; then
            printf '  %bYour choice (0-2) [Default: %s]: %b' "$C_YELLOW" "$( [[ "${SK_NET_MODE:-direct}" == "dmz" ]] && echo '2' || echo '1' )" "$C_RESET"
        else
            printf '  %bSeçiminiz (0-2) [Varsayılan: %s]: %b' "$C_YELLOW" "$( [[ "${SK_NET_MODE:-direct}" == "dmz" ]] && echo '2' || echo '1' )" "$C_RESET"
        fi
        if ! IFS= read -r ch; then
            return 1
        fi
        ch="$(trim_str "$ch")"
        if [[ -z "$ch" ]]; then
            ch="$( [[ "${SK_NET_MODE:-direct}" == "dmz" ]] && echo '2' || echo '1' )"
        fi
        case "$ch" in
            1)
                SK_NET_MODE="direct"
                save_dmz_client_config || true
                if is_en; then
                    printf '\n  %b[OK] Network Mode: Direct Internet Access.%b\n\n' "$C_GREEN" "$C_RESET"
                else
                    printf '\n  %b[OK] Ağ Modu: Doğrudan İnternet Erişimi seçildi.%b\n\n' "$C_GREEN" "$C_RESET"
                fi
                return 0
                ;;
            2)
                break
                ;;
            0)
                printf '\n'
                return 1
                ;;
            *)
                if is_en; then
                    printf '  %bPlease enter 0, 1, or 2.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0, 1 veya 2 girin.%b\n' "$C_RED" "$C_RESET"
                fi
                ;;
        esac
    done

    # DMZ sunucu IP / URL ve isteğe bağlı token girişi + doğrulama
    while true; do
        local def_url="${SK_DMZ_URL:-}"
        printf '\n'
        if is_en; then
            printf '  %bEnter DMZ Server IP or URL (default port 8787, e.g. 10.10.20.5 or http://10.10.20.5:8787)%b\n' "$C_GRAY" "$C_RESET"
            if [[ -n "$def_url" ]]; then
                printf '  %bDMZ Server IP / URL [%s] (0 to cancel): %b' "$C_YELLOW" "$def_url" "$C_RESET"
            else
                printf '  %bDMZ Server IP / URL (0 to cancel): %b' "$C_YELLOW" "$C_RESET"
            fi
        else
            printf '  %bDMZ Sunucu IP veya URL girin (varsayılan port 8787, örn: 10.10.20.5 veya http://10.10.20.5:8787)%b\n' "$C_GRAY" "$C_RESET"
            if [[ -n "$def_url" ]]; then
                printf '  %bDMZ Sunucu IP / URL [%s] (iptal için 0): %b' "$C_YELLOW" "$def_url" "$C_RESET"
            else
                printf '  %bDMZ Sunucu IP / URL (iptal için 0): %b' "$C_YELLOW" "$C_RESET"
            fi
        fi

        local inp_url=""
        IFS= read -r inp_url || return 1
        inp_url="$(trim_str "$inp_url")"
        if [[ "$inp_url" == "0" ]]; then
            printf '\n'
            return 1
        fi
        if [[ -z "$inp_url" ]]; then
            inp_url="$def_url"
        fi
        if [[ -z "$inp_url" ]]; then
            if is_en; then
                printf '  %b[WARN] DMZ server IP/URL cannot be empty.%b\n' "$C_YELLOW" "$C_RESET"
            else
                printf '  %b[UYARI] DMZ sunucu IP/URL boş bırakılamaz.%b\n' "$C_YELLOW" "$C_RESET"
            fi
            continue
        fi

        local norm_url
        norm_url="$(normalize_dmz_url "$inp_url")"

        local inp_tok=""
        if is_en; then
            if [[ -n "${SK_DMZ_TOKEN:-}" ]]; then
                printf '  %bAPI Token (press Enter to keep saved token, or type "-" to clear): %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bAPI Token (optional — press Enter if DMZ server has no token): %b' "$C_YELLOW" "$C_RESET"
            fi
        else
            if [[ -n "${SK_DMZ_TOKEN:-}" ]]; then
                printf '  %bAPI Token (kayıtlı tokenı korumak için Enter, kaldırmak için "-"): %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bAPI Token (isteğe bağlı — DMZ sunucuda token yoksa Enter): %b' "$C_YELLOW" "$C_RESET"
            fi
        fi
        IFS= read -r -s inp_tok || return 1
        printf '\n'
        inp_tok="$(trim_str "$inp_tok")"
        local cand_tok=""
        if [[ "$inp_tok" == "-" ]]; then
            cand_tok=""
        elif [[ -z "$inp_tok" ]]; then
            cand_tok="${SK_DMZ_TOKEN:-}"
        else
            cand_tok="$inp_tok"
        fi

        if is_en; then
            printf '  %b[*] Testing DMZ server connection: %s/api/v1/health ...%b\n' "$C_CYAN" "$norm_url" "$C_RESET"
        else
            printf '  %b[*] DMZ sunucu bağlantısı test ediliyor: %s/api/v1/health ...%b\n' "$C_CYAN" "$norm_url" "$C_RESET"
        fi

        if test_dmz_server_health "$norm_url" "$cand_tok"; then
            if [[ "$DMZ_HEALTH_AUTH_REQ" -eq 1 && "$DMZ_HEALTH_AUTH_VALID" -eq 0 ]]; then
                if is_en; then
                    printf '  %b[ERROR] DMZ server requires a valid API Token (authentication failed). Please re-enter.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %b[HATA] DMZ sunucusu geçerli bir API Token gerektiriyor (kimlik doğrulama başarısız). Tekrar deneyin.%b\n' "$C_RED" "$C_RESET"
                fi
                continue
            fi

            SK_NET_MODE="dmz"
            SK_DMZ_URL="$norm_url"
            SK_DMZ_TOKEN="$cand_tok"
            save_dmz_client_config || true

            if is_en; then
                printf '  %b[OK] Connected to Sk-Checker DMZ Server!%b\n' "$C_GREEN" "$C_RESET"
                printf '       Host: %s (%s) | Last Sync: %s\n' "${DMZ_HEALTH_HOSTNAME:--}" "${DMZ_HEALTH_PLATFORM:--}" "${DMZ_HEALTH_LAST_SYNC:--}"
                printf '       Catalog: OSV=%s CVE (%s) | MSRC=%s | NVD=%s | KBs=%s\n\n' \
                    "$DMZ_HEALTH_OSV" "${DMZ_HEALTH_ECOS:--}" "$DMZ_HEALTH_MSRC" "$DMZ_HEALTH_NVD" "$DMZ_HEALTH_CAT"
            else
                printf '  %b[OK] Sk-Checker DMZ Sunucusuna başarıyla bağlanıldı!%b\n' "$C_GREEN" "$C_RESET"
                printf '       Sunucu : %s (%s) | Son Senkronizasyon: %s\n' "${DMZ_HEALTH_HOSTNAME:--}" "${DMZ_HEALTH_PLATFORM:--}" "${DMZ_HEALTH_LAST_SYNC:--}"
                printf '       Katalog: OSV=%s CVE (%s) | MSRC=%s | NVD=%s | KB=%s\n\n' \
                    "$DMZ_HEALTH_OSV" "${DMZ_HEALTH_ECOS:--}" "$DMZ_HEALTH_MSRC" "$DMZ_HEALTH_NVD" "$DMZ_HEALTH_CAT"
            fi
            return 0
        else
            if is_en; then
                printf '  %b[ERROR] %s%b\n' "$C_RED" "$DMZ_HEALTH_ERR" "$C_RESET"
                if confirm_yes_no "Retry entering DMZ server details?" "Proceeding without verification cancelled."; then
                    continue
                fi
                if [[ "$context" == "schedule" ]]; then
                    if confirm_yes_no "Save this DMZ address anyway for the scheduled task?" "DMZ setup cancelled."; then
                        SK_NET_MODE="dmz"
                        SK_DMZ_URL="$norm_url"
                        SK_DMZ_TOKEN="$cand_tok"
                        save_dmz_client_config || true
                        return 0
                    fi
                fi
            else
                printf '  %b[HATA] %s%b\n' "$C_RED" "$DMZ_HEALTH_ERR" "$C_RESET"
                if confirm_yes_no "DMZ sunucu bilgilerini tekrar girmek ister misiniz?" "İşlem iptal edildi."; then
                    continue
                fi
                if [[ "$context" == "schedule" ]]; then
                    if confirm_yes_no "Doğrulama olmadan bu DMZ adresini zamanlanmış görev için kaydetmek ister misiniz?" "DMZ kurulumu iptal edildi."; then
                        SK_NET_MODE="dmz"
                        SK_DMZ_URL="$norm_url"
                        SK_DMZ_TOKEN="$cand_tok"
                        save_dmz_client_config || true
                        return 0
                    fi
                fi
            fi
            return 1
        fi
    done
}

# ==============================================================================
# DMZ Sunucu Kontrol Fonksiyonları (PID / systemd / Sync / Crontab)
# ==============================================================================
get_dmz_server_pid() {
    if [[ -f "$SK_DMZ_PID_FILE" ]]; then
        local pid
        pid="$(tr -d '[:space:]' < "$SK_DMZ_PID_FILE" 2>/dev/null || true)"
        if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
            printf '%s' "$pid"
            return 0
        fi
    fi
    return 1
}

is_dmz_systemd_active() {
    has_cmd systemctl && systemctl is-active --quiet sk-checker-dmz.service 2>/dev/null
}

start_linux_dmz_daemon() {
    load_dmz_server_config || true
    if ! has_cmd python3; then
        if is_en; then
            printf '  %b[ERROR] python3 is required to run the Linux DMZ Mirror Server.%b\n\n' "$C_RED" "$C_RESET"
        else
            printf '  %b[HATA] Linux DMZ Sunucusunu çalıştırmak için python3 gereklidir.%b\n\n' "$C_RED" "$C_RESET"
        fi
        return 1
    fi

    local existing_pid=""
    if existing_pid="$(get_dmz_server_pid)"; then
        if is_en; then
            printf '  %b[INFO] DMZ HTTP Server is already running (PID: %s, Port: %s).%b\n\n' "$C_YELLOW" "$existing_pid" "$DMZ_SRV_PORT" "$C_RESET"
        else
            printf '  %b[BİLGİ] DMZ HTTP Sunucusu zaten çalışıyor (PID: %s, Port: %s).%b\n\n' "$C_YELLOW" "$existing_pid" "$DMZ_SRV_PORT" "$C_RESET"
        fi
        return 0
    fi

    mkdir -p "${SK_ROOT_DIR}/logs" "${SK_ROOT_DIR}/config" "$SK_DMZ_DATA_DIR" 2>/dev/null || true

    local cmd=( python3 "${SK_ROOT_DIR}/modules/dmz_server.py" serve
        --data-dir "$SK_DMZ_DATA_DIR"
        --host "${DMZ_SRV_HOST:-0.0.0.0}"
        --port "${DMZ_SRV_PORT:-8787}"
        --pid-file "$SK_DMZ_PID_FILE"
        --log-file "$SK_DMZ_LOG_FILE"
    )
    [[ -n "${DMZ_SRV_TOKEN:-}" ]] && cmd+=( --token "$DMZ_SRV_TOKEN" )
    [[ -n "${DMZ_SRV_NVD_API_KEY:-}" ]] && cmd+=( --nvd-api-key "$DMZ_SRV_NVD_API_KEY" )

    nohup "${cmd[@]}" </dev/null >>"$SK_DMZ_LOG_FILE" 2>&1 &
    local bg_pid=$!
    sleep 1

    if kill -0 "$bg_pid" 2>/dev/null; then
        local ip_hint
        ip_hint="$(get_linux_host_ip 2>/dev/null || echo '127.0.0.1')"
        if is_en; then
            printf '  %b[OK] DMZ HTTP Server started in background (PID: %s).%b\n' "$C_GREEN" "$bg_pid" "$C_RESET"
            printf '       Client URL : http://%s:%s\n' "$ip_hint" "${DMZ_SRV_PORT:-8787}"
            printf '       Log File   : %s\n\n' "$SK_DMZ_LOG_FILE"
        else
            printf '  %b[OK] DMZ HTTP Sunucusu arka planda başlatıldı (PID: %s).%b\n' "$C_GREEN" "$bg_pid" "$C_RESET"
            printf '       İstemci URL : http://%s:%s\n' "$ip_hint" "${DMZ_SRV_PORT:-8787}"
            printf '       Log Dosyası : %s\n\n' "$SK_DMZ_LOG_FILE"
        fi
        return 0
    else
        if is_en; then
            printf '  %b[ERROR] DMZ HTTP Server failed to start. Check log: %s%b\n\n' "$C_RED" "$SK_DMZ_LOG_FILE" "$C_RESET"
        else
            printf '  %b[HATA] DMZ HTTP Sunucusu başlatılamadı. Logu kontrol edin: %s%b\n\n' "$C_RED" "$SK_DMZ_LOG_FILE" "$C_RESET"
        fi
        return 1
    fi
}

stop_linux_dmz_daemon() {
    local stopped=0
    if is_dmz_systemd_active; then
        run_privileged systemctl stop sk-checker-dmz.service 2>/dev/null && stopped=1
    fi
    local pid=""
    if pid="$(get_dmz_server_pid)"; then
        kill "$pid" 2>/dev/null || true
        sleep 1
        kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
        rm -f "$SK_DMZ_PID_FILE" 2>/dev/null || true
        stopped=1
    fi
    if [[ "$stopped" -eq 1 ]]; then
        if is_en; then
            printf '  %b[OK] DMZ HTTP Server stopped.%b\n\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %b[OK] DMZ HTTP Sunucusu durduruldu.%b\n\n' "$C_GREEN" "$C_RESET"
        fi
    else
        if is_en; then
            printf '  %b[INFO] DMZ HTTP Server is not currently running.%b\n\n' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[BİLGİ] DMZ HTTP Sunucusu şu anda çalışmıyor.%b\n\n' "$C_YELLOW" "$C_RESET"
        fi
    fi
}

install_linux_dmz_systemd_service() {
    load_dmz_server_config || true
    if ! has_cmd systemctl; then
        if is_en; then
            printf '  %b[WARN] systemd is not available on this host.%b\n\n' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[UYARI] Bu sistemde systemd bulunmuyor.%b\n\n' "$C_YELLOW" "$C_RESET"
        fi
        return 1
    fi
    local bash_bin
    bash_bin="$(command -v bash 2>/dev/null || echo '/bin/bash')"
    local unit_tmp="${SK_WORKDIR:-/tmp}/sk-checker-dmz.service"
    cat > "$unit_tmp" <<EOF
[Unit]
Description=Sk-Checker v3.0 DMZ CVE Mirror Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${SK_ROOT_DIR}
ExecStart=${bash_bin} "${SK_ROOT_DIR}/modules/sk-checker.sh" --dmz-serve
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    if run_privileged cp "$unit_tmp" /etc/systemd/system/sk-checker-dmz.service \
        && run_privileged systemctl daemon-reload \
        && run_privileged systemctl enable --now sk-checker-dmz.service; then
        rm -f "$unit_tmp" 2>/dev/null || true
        if is_en; then
            printf '  %b[OK] systemd service installed and started: sk-checker-dmz.service%b\n\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %b[OK] systemd servisi kuruldu ve başlatıldı: sk-checker-dmz.service%b\n\n' "$C_GREEN" "$C_RESET"
        fi
        return 0
    fi
    rm -f "$unit_tmp" 2>/dev/null || true
    if is_en; then
        printf '  %b[ERROR] Failed to install systemd service (root/sudo required).%b\n\n' "$C_RED" "$C_RESET"
    else
        printf '  %b[HATA] systemd servisi kurulamadı (root/sudo yetkisi gerekli).%b\n\n' "$C_RED" "$C_RESET"
    fi
    return 1
}

run_linux_dmz_sync_cli() {
    load_dmz_server_config || true
    if ! has_cmd python3; then
        if is_en; then
            printf '  %b[ERROR] python3 is required for DMZ CVE synchronization.%b\n' "$C_RED" "$C_RESET" >&2
        else
            printf '  %b[HATA] DMZ CVE senkronizasyonu için python3 gereklidir.%b\n' "$C_RED" "$C_RESET" >&2
        fi
        return 1
    fi

    mkdir -p "$SK_DMZ_DATA_DIR" 2>/dev/null || true
    local cmd=( python3 "${SK_ROOT_DIR}/modules/dmz_server.py" sync
        --data-dir "$SK_DMZ_DATA_DIR"
        --msrc-months "${DMZ_SRV_MSRC_MONTHS:-12}"
        --osv-ecosystems "${DMZ_SRV_OSV_ECOSYSTEMS:-Ubuntu,Debian,Alpine,AlmaLinux,Rocky Linux,Red Hat,SUSE,openSUSE}"
        --lang "${SK_LANG:-tr}"
    )
    [[ "${DMZ_SRV_SYNC_NVD:-1}" == "0" ]] && cmd+=( --skip-nvd )
    [[ -n "${DMZ_SRV_NVD_API_KEY:-}" ]] && cmd+=( --nvd-api-key "$DMZ_SRV_NVD_API_KEY" )

    "${cmd[@]}"
}

run_linux_dmz_serve_cli() {
    load_dmz_server_config || true
    if ! has_cmd python3; then
        printf '[ERROR] python3 is required to run DMZ HTTP server.\n' >&2
        return 1
    fi
    mkdir -p "${SK_ROOT_DIR}/logs" "${SK_ROOT_DIR}/config" "$SK_DMZ_DATA_DIR" 2>/dev/null || true
    local cmd=( python3 "${SK_ROOT_DIR}/modules/dmz_server.py" serve
        --data-dir "$SK_DMZ_DATA_DIR"
        --host "${DMZ_SRV_HOST:-0.0.0.0}"
        --port "${DMZ_SRV_PORT:-8787}"
        --pid-file "$SK_DMZ_PID_FILE"
    )
    [[ -n "${DMZ_SRV_TOKEN:-}" ]] && cmd+=( --token "$DMZ_SRV_TOKEN" )
    [[ -n "${DMZ_SRV_NVD_API_KEY:-}" ]] && cmd+=( --nvd-api-key "$DMZ_SRV_NVD_API_KEY" )
    exec "${cmd[@]}"
}

configure_linux_dmz_server_wizard() {
    load_dmz_server_config || true
    local line="========================================================================"
    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if is_en; then
        printf '%b               DMZ SERVER CONFIGURATION WIZARD                          %b\n' "$C_WHITE" "$C_RESET"
    else
        printf '%b                DMZ SUNUCU YAPILANDIRMA SİHİRBAZI                       %b\n' "$C_WHITE" "$C_RESET"
    fi
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"

    local v=""
    if is_en; then
        printf '  %bHTTP Listen Port [%s]: %b' "$C_YELLOW" "$DMZ_SRV_PORT" "$C_RESET"
    else
        printf '  %bHTTP Dinleme Portu [%s]: %b' "$C_YELLOW" "$DMZ_SRV_PORT" "$C_RESET"
    fi
    IFS= read -r v || return 1
    v="$(trim_str "$v")"
    if [[ -n "$v" && "$v" =~ ^[0-9]+$ ]] && (( v >= 1 && v <= 65535 )); then
        DMZ_SRV_PORT="$v"
    fi

    if is_en; then
        printf '  %bAPI Token (leave blank to disable auth, "-" to clear) [%s]: %b' "$C_YELLOW" "$( [[ -n "$DMZ_SRV_TOKEN" ]] && echo '***set***' || echo 'none' )" "$C_RESET"
    else
        printf '  %bAPI Token (şifresiz için boş bırakın, silmek için "-") [%s]: %b' "$C_YELLOW" "$( [[ -n "$DMZ_SRV_TOKEN" ]] && echo '***ayarlı***' || echo 'yok' )" "$C_RESET"
    fi
    IFS= read -r v || return 1
    v="$(trim_str "$v")"
    if [[ "$v" == "-" ]]; then
        DMZ_SRV_TOKEN=""
    elif [[ -n "$v" ]]; then
        DMZ_SRV_TOKEN="$v"
    fi

    if is_en; then
        printf '  %bWindows MSRC CVRF Months to Sync [%s]: %b' "$C_YELLOW" "$DMZ_SRV_MSRC_MONTHS" "$C_RESET"
    else
        printf '  %bWindows MSRC CVRF İndirilecek Ay Sayısı [%s]: %b' "$C_YELLOW" "$DMZ_SRV_MSRC_MONTHS" "$C_RESET"
    fi
    IFS= read -r v || return 1
    v="$(trim_str "$v")"
    if [[ -n "$v" && "$v" =~ ^[0-9]+$ ]] && (( v >= 1 && v <= 60 )); then
        DMZ_SRV_MSRC_MONTHS="$v"
    fi

    if is_en; then
        printf '  %bOSV Ecosystems (comma-separated) [%s]: %b' "$C_YELLOW" "$DMZ_SRV_OSV_ECOSYSTEMS" "$C_RESET"
    else
        printf '  %bOSV Ekosistemleri (virgülle) [%s]: %b' "$C_YELLOW" "$DMZ_SRV_OSV_ECOSYSTEMS" "$C_RESET"
    fi
    IFS= read -r v || return 1
    v="$(trim_str "$v")"
    [[ -n "$v" ]] && DMZ_SRV_OSV_ECOSYSTEMS="$v"

    if is_en; then
        if confirm_yes_no "Pre-download 3rd-party NVD CVE catalog during sync?" "NVD pre-sync disabled (on-demand cache still active)."; then
            DMZ_SRV_SYNC_NVD="1"
        else
            DMZ_SRV_SYNC_NVD="0"
        fi
        printf '  %bOptional NVD API Key (faster NVD sync, Enter to skip) [%s]: %b' "$C_YELLOW" "$( [[ -n "$DMZ_SRV_NVD_API_KEY" ]] && echo '***set***' || echo 'none' )" "$C_RESET"
    else
        if confirm_yes_no "Senkronizasyonda 3. parti NVD CVE kataloğu da indirilsin mi?" "NVD ön-indirme kapatıldı (istek anında önbellekleme yine çalışır)."; then
            DMZ_SRV_SYNC_NVD="1"
        else
            DMZ_SRV_SYNC_NVD="0"
        fi
        printf '  %bİsteğe Bağlı NVD API Key (hızlı NVD indirme için, boş geçilebilir) [%s]: %b' "$C_YELLOW" "$( [[ -n "$DMZ_SRV_NVD_API_KEY" ]] && echo '***ayarlı***' || echo 'yok' )" "$C_RESET"
    fi
    IFS= read -r v || return 1
    v="$(trim_str "$v")"
    if [[ "$v" == "-" ]]; then
        DMZ_SRV_NVD_API_KEY=""
    elif [[ -n "$v" ]]; then
        DMZ_SRV_NVD_API_KEY="$v"
    fi

    save_dmz_server_config
    if is_en; then
        printf '\n  %b[OK] DMZ server configuration saved (%s).%b\n\n' "$C_GREEN" "$SK_DMZ_SERVER_CONF_FILE" "$C_RESET"
    else
        printf '\n  %b[OK] DMZ sunucu ayarları kaydedildi (%s).%b\n\n' "$C_GREEN" "$SK_DMZ_SERVER_CONF_FILE" "$C_RESET"
    fi
}

manage_linux_dmz_sync_cron() {
    if ! has_cmd crontab; then
        if is_en; then
            printf '  %b[WARN] crontab command not found on this host.%b\n\n' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[UYARI] Sistemde crontab komutu bulunamadı.%b\n\n' "$C_YELLOW" "$C_RESET"
        fi
        return 1
    fi

    local cur_job=""
    cur_job="$(crontab -l 2>/dev/null | grep -F "$SK_DMZ_SYNC_CRON_MARKER" | head -n 1 || true)"

    printf '\n'
    if is_en; then
        printf '  %bDMZ AUTO-SYNC SCHEDULE (CRONTAB):%b\n' "$C_YELLOW" "$C_RESET"
        if [[ -n "$cur_job" ]]; then
            printf '  %bCurrent Job : %b%s%b\n\n' "$C_GRAY" "$C_GREEN" "$cur_job" "$C_RESET"
        else
            printf '  %bCurrent Job : %bNot configured%b\n\n' "$C_GRAY" "$C_DARKGRAY" "$C_RESET"
        fi
        printf '  %b[1] Daily at 02:00 (Recommended)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Every 6 Hours%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[3] Weekly (Sunday 02:00)%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[4] Remove Auto-Sync Cron Job%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[0] Back%b\n\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %bYour choice (0-4): %b' "$C_YELLOW" "$C_RESET"
    else
        printf '  %bDMZ OTOMATİK CVE İNDİRME GÖREVİ (CRONTAB):%b\n' "$C_YELLOW" "$C_RESET"
        if [[ -n "$cur_job" ]]; then
            printf '  %bMevcut Görev : %b%s%b\n\n' "$C_GRAY" "$C_GREEN" "$cur_job" "$C_RESET"
        else
            printf '  %bMevcut Görev : %bKurulu değil%b\n\n' "$C_GRAY" "$C_DARKGRAY" "$C_RESET"
        fi
        printf '  %b[1] Her Gün Saat 02:00 (Önerilen)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Her 6 Saatte Bir%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[3] Haftalık (Pazar 02:00)%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[4] Otomatik CVE İndirme Görevini Kaldır%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[0] Geri%b\n\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %bSeçiminiz (0-4): %b' "$C_YELLOW" "$C_RESET"
    fi

    local ch=""
    IFS= read -r ch || return 0
    ch="$(trim_str "$ch")"
    local expr=""
    case "$ch" in
        1) expr="0 2 * * *" ;;
        2) expr="0 */6 * * *" ;;
        3) expr="0 2 * * 0" ;;
        4)
            local tmp1="${SK_WORKDIR:-/tmp}/dmz_cron_cur.txt"
            local tmp2="${SK_WORKDIR:-/tmp}/dmz_cron_new.txt"
            crontab -l 2>/dev/null > "$tmp1" || : > "$tmp1"
            grep -Fv "$SK_DMZ_SYNC_CRON_MARKER" "$tmp1" > "$tmp2" 2>/dev/null || : > "$tmp2"
            crontab "$tmp2" 2>/dev/null || true
            rm -f "$tmp1" "$tmp2" 2>/dev/null || true
            if is_en; then
                printf '\n  %b[OK] DMZ auto-sync cron job removed.%b\n\n' "$C_GREEN" "$C_RESET"
            else
                printf '\n  %b[OK] DMZ otomatik CVE indirme görevi kaldırıldı.%b\n\n' "$C_GREEN" "$C_RESET"
            fi
            return 0
            ;;
        0|*) printf '\n'; return 0 ;;
    esac

    local bash_bin
    bash_bin="$(command -v bash 2>/dev/null || echo '/usr/bin/env bash')"
    local cron_line="${expr} ${bash_bin} \"${SK_ROOT_DIR}/modules/sk-checker.sh\" --dmz-sync >>\"${SK_ROOT_DIR}/logs/dmz-sync.log\" 2>&1 ${SK_DMZ_SYNC_CRON_MARKER}"
    local tmp1="${SK_WORKDIR:-/tmp}/dmz_cron_cur.txt"
    local tmp2="${SK_WORKDIR:-/tmp}/dmz_cron_new.txt"
    crontab -l 2>/dev/null > "$tmp1" || : > "$tmp1"
    grep -Fv "$SK_DMZ_SYNC_CRON_MARKER" "$tmp1" > "$tmp2" 2>/dev/null || : > "$tmp2"
    printf '%s\n' "$cron_line" >> "$tmp2"
    if crontab "$tmp2" 2>/dev/null; then
        if is_en; then
            printf '\n  %b[OK] DMZ auto-sync cron job installed (%s).%b\n\n' "$C_GREEN" "$expr" "$C_RESET"
        else
            printf '\n  %b[OK] DMZ otomatik CVE indirme görevi kuruldu (%s).%b\n\n' "$C_GREEN" "$expr" "$C_RESET"
        fi
    else
        if is_en; then
            printf '\n  %b[ERROR] Failed to write crontab.%b\n\n' "$C_RED" "$C_RESET"
        else
            printf '\n  %b[HATA] Crontab güncellenemedi.%b\n\n' "$C_RED" "$C_RESET"
        fi
    fi
    rm -f "$tmp1" "$tmp2" 2>/dev/null || true
}

run_linux_dmz_server_menu() {
    local line="========================================================================"
    while true; do
        load_dmz_server_config || true
        local ip_hint
        ip_hint="$(get_linux_host_ip 2>/dev/null || echo '127.0.0.1')"
        local srv_status=""
        local pid=""
        if is_dmz_systemd_active; then
            if is_en; then srv_status="${C_GREEN}Running (systemd: sk-checker-dmz.service)${C_RESET}"; else srv_status="${C_GREEN}Çalışıyor (systemd: sk-checker-dmz.service)${C_RESET}"; fi
        elif pid="$(get_dmz_server_pid)"; then
            if is_en; then srv_status="${C_GREEN}Running (PID: ${pid})${C_RESET}"; else srv_status="${C_GREEN}Çalışıyor (PID: ${pid})${C_RESET}"; fi
        else
            if is_en; then srv_status="${C_YELLOW}Stopped${C_RESET}"; else srv_status="${C_YELLOW}Durduruldu${C_RESET}"; fi
        fi

        local sync_cron=""
        if has_cmd crontab; then
            sync_cron="$(crontab -l 2>/dev/null | grep -F "$SK_DMZ_SYNC_CRON_MARKER" | awk '{print $1,$2,$3,$4,$5}' | head -n 1 || true)"
        fi

        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if is_en; then
            printf '%b          SK-CHECKER DMZ MIRROR SERVER MODE (LINUX)                     %b\n' "$C_WHITE" "$C_RESET"
        else
            printf '%b          SK-CHECKER DMZ MERKEZİ CVE SUNUCU MODU (LINUX)                %b\n' "$C_WHITE" "$C_RESET"
        fi
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if is_en; then
            printf '  %bHTTP Server : %b%b\n' "$C_GRAY" "$srv_status" "$C_RESET"
            printf '  %bClient URL  : %bhttp://%s:%s%b\n' "$C_GRAY" "$C_WHITE" "$ip_hint" "${DMZ_SRV_PORT:-8787}" "$C_RESET"
            printf '  %bAPI Token   : %b%s%b\n' "$C_GRAY" "$C_WHITE" "$( [[ -n "$DMZ_SRV_TOKEN" ]] && echo 'Enabled (X-Sk-Token)' || echo 'Disabled (Open Intranet)' )" "$C_RESET"
            printf '  %bAuto-Sync   : %b%s%b\n' "$C_GRAY" "$C_WHITE" "${sync_cron:-Not scheduled}" "$C_RESET"
            printf '  %bData Dir    : %b%s%b\n' "$C_GRAY" "$C_DARKGRAY" "$SK_DMZ_DATA_DIR" "$C_RESET"
        else
            printf '  %bHTTP Sunucu : %b%b\n' "$C_GRAY" "$srv_status" "$C_RESET"
            printf '  %bİstemci URL : %bhttp://%s:%s%b\n' "$C_GRAY" "$C_WHITE" "$ip_hint" "${DMZ_SRV_PORT:-8787}" "$C_RESET"
            printf '  %bAPI Token   : %b%s%b\n' "$C_GRAY" "$C_WHITE" "$( [[ -n "$DMZ_SRV_TOKEN" ]] && echo 'Aktif (X-Sk-Token)' || echo 'Kapalı (Açık İntranet)' )" "$C_RESET"
            printf '  %bOto-İndirme : %b%s%b\n' "$C_GRAY" "$C_WHITE" "${sync_cron:-Kurulu değil}" "$C_RESET"
            printf '  %bVeri Klasörü: %b%s%b\n' "$C_GRAY" "$C_DARKGRAY" "$SK_DMZ_DATA_DIR" "$C_RESET"
        fi
        printf '%b  --------------------------------------------------------------------%b\n' "$C_DARKGRAY" "$C_RESET"

        if is_en; then
            printf '  %b[1] Configure DMZ Server Settings (Port, Token, MSRC/OSV/NVD)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[2] Download / Sync All CVE Databases Now (Windows + Linux + NVD)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[3] Start DMZ HTTP Server (Background Daemon)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[4] Stop DMZ HTTP Server%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[5] Install / Enable as systemd Service (Auto-Start on Boot)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[6] Setup Periodic Auto-Sync Cron Job%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[7] Show Synced CVE Catalog Status%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[0] Back / Exit%b\n\n' "$C_DARKGRAY" "$C_RESET"
            printf '  %bYour choice (0-7): %b' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[1] DMZ Sunucu Ayarlarını Yapılandır (Port, Token, MSRC/OSV/NVD)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[2] Tüm CVE Veritabanlarını Şimdi İndir / Güncelle (Win + Linux + NVD)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[3] DMZ HTTP Sunucusunu Başlat (Arka Plan Servisi)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[4] DMZ HTTP Sunucusunu Durdur%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[5] systemd Servisi Olarak Kur (Açılışta Otomatik Başlasın)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[6] Periyodik Otomatik CVE İndirme Görevi Kur (Crontab)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[7] İndirilen CVE Katalog Durumunu Göster%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[0] Geri / Çıkış%b\n\n' "$C_DARKGRAY" "$C_RESET"
            printf '  %bSeçiminiz (0-7): %b' "$C_YELLOW" "$C_RESET"
        fi

        local ch=""
        IFS= read -r ch || return 0
        ch="$(trim_str "$ch")"
        case "$ch" in
            1) configure_linux_dmz_server_wizard ;;
            2)
                printf '\n'
                run_linux_dmz_sync_cli || true
                printf '\n'
                ;;
            3)
                printf '\n'
                start_linux_dmz_daemon || true
                ;;
            4)
                printf '\n'
                stop_linux_dmz_daemon
                ;;
            5)
                printf '\n'
                install_linux_dmz_systemd_service || true
                ;;
            6) manage_linux_dmz_sync_cron ;;
            7)
                printf '\n'
                if has_cmd python3; then
                    python3 "${SK_ROOT_DIR}/modules/dmz_server.py" status --data-dir "$SK_DMZ_DATA_DIR" || true
                else
                    printf '  python3 not found.\n'
                fi
                printf '\n'
                ;;
            0)
                printf '\n'
                return 0
                ;;
            *)
                if is_en; then
                    printf '  %bPlease enter a value between 0 and 7.%b\n\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0 ile 7 arasında bir değer girin.%b\n\n' "$C_RED" "$C_RESET"
                fi
                ;;
        esac
    done
}
