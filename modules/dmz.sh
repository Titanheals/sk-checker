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
SK_LOCAL_OFFLINE_DMZ_PID=""
SK_LOCAL_OFFLINE_PORT_FILE=""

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
    [[ ( "${SK_NET_MODE:-direct}" == "dmz" || "${SK_NET_MODE:-direct}" == "local_manual" ) && -n "${SK_DMZ_URL:-}" ]]
}

start_linux_local_offline_dmz() {
    if ! has_cmd python3; then
        if is_en; then
            printf '  %b[ERROR] python3 is required to serve the local offline CVE catalog (dmz-data/).%b\n' "$C_RED" "$C_RESET" >&2
        else
            printf '  %b[HATA] Yerel çevrimdışı CVE deposunu (dmz-data/) sunmak için python3 gereklidir.%b\n' "$C_RED" "$C_RESET" >&2
        fi
        return 1
    fi
    mkdir -p "$SK_DMZ_DATA_DIR" "${SK_WORKDIR:-/tmp}" 2>/dev/null || true
    local pfile="${SK_WORKDIR:-/tmp}/local_dmz_port_$$.txt"
    local lfile="${SK_WORKDIR:-/tmp}/local_dmz_srv_$$.log"
    rm -f "$pfile" 2>/dev/null || true

    local rand_tok="skloc_${RANDOM}_${RANDOM}_$$"
    python3 "${SK_ROOT_DIR}/modules/dmz_server.py" serve \
        --data-dir "$SK_DMZ_DATA_DIR" \
        --host 127.0.0.1 \
        --port 0 \
        --token "$rand_tok" \
        --offline \
        --port-file "$pfile" \
        --log-file "$lfile" </dev/null >/dev/null 2>&1 &
    SK_LOCAL_OFFLINE_DMZ_PID=$!
    SK_LOCAL_OFFLINE_PORT_FILE="$pfile"

    local bound_port=""
    local _i
    for _i in $(seq 1 30); do
        if [[ -s "$pfile" ]]; then
            bound_port="$(tr -d '[:space:]' < "$pfile" 2>/dev/null || true)"
            [[ "$bound_port" =~ ^[0-9]+$ ]] && break
        fi
        if ! kill -0 "$SK_LOCAL_OFFLINE_DMZ_PID" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done

    if [[ -n "$bound_port" ]] && kill -0 "$SK_LOCAL_OFFLINE_DMZ_PID" 2>/dev/null; then
        SK_NET_MODE="local_manual"
        SK_DMZ_URL="http://127.0.0.1:${bound_port}"
        SK_DMZ_TOKEN="$rand_tok"
        return 0
    fi

    stop_linux_local_offline_dmz
    if is_en; then
        printf '  %b[ERROR] Failed to start local offline CVE engine.%b\n' "$C_RED" "$C_RESET" >&2
    else
        printf '  %b[HATA] Yerel çevrimdışı CVE motoru başlatılamadı.%b\n' "$C_RED" "$C_RESET" >&2
    fi
    return 1
}

stop_linux_local_offline_dmz() {
    if [[ -n "${SK_LOCAL_OFFLINE_DMZ_PID:-}" ]]; then
        kill "$SK_LOCAL_OFFLINE_DMZ_PID" 2>/dev/null || true
        wait "$SK_LOCAL_OFFLINE_DMZ_PID" 2>/dev/null || true
        SK_LOCAL_OFFLINE_DMZ_PID=""
    fi
    if [[ -n "${SK_LOCAL_OFFLINE_PORT_FILE:-}" ]]; then
        rm -f "$SK_LOCAL_OFFLINE_PORT_FILE" 2>/dev/null || true
        SK_LOCAL_OFFLINE_PORT_FILE=""
    fi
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
        printf '  %b[1] Yes — Direct Internet Access  (Fetch CVEs from OSV.dev / NVD)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] No  — Intranet / DMZ Server   (Fetch CVEs from Internal DMZ IP)%b\n' "$C_CYAN" "$C_RESET"
        if [[ -n "${SK_DMZ_URL:-}" && "${SK_NET_MODE:-direct}" != "local_manual" ]]; then
            printf '      %bSaved DMZ Server : %s%b\n' "$C_DARKGRAY" "$SK_DMZ_URL" "$C_RESET"
        fi
        printf '  %b[3] No  — Local Manual CVE Repo   (Offline dmz-data/ without DMZ server)%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[0] Cancel / Back%b\n\n' "$C_DARKGRAY" "$C_RESET"
    else
        printf '  %bBu sunucunun doğrudan internet erişimi var mı?%b\n\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Evet  — Doğrudan İnternet Erişimi (CVE'\''leri OSV.dev / NVD'\''den Çek)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Hayır — İntranet / DMZ Sunucusu   (CVE'\''leri Uzak DMZ IP'\''den Çek)%b\n' "$C_CYAN" "$C_RESET"
        if [[ -n "${SK_DMZ_URL:-}" && "${SK_NET_MODE:-direct}" != "local_manual" ]]; then
            printf '      %bKayıtlı DMZ Sunucusu : %s%b\n' "$C_DARKGRAY" "$SK_DMZ_URL" "$C_RESET"
        fi
        printf '  %b[3] Hayır — Yerel / Manuel CVE Deposu (Çevrimdışı dmz-data/ ile Tara)%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[0] İptal / Geri%b\n\n' "$C_DARKGRAY" "$C_RESET"
    fi

    local def_net="1"
    [[ "${SK_NET_MODE:-direct}" == "dmz" ]] && def_net="2"
    [[ "${SK_NET_MODE:-direct}" == "local_manual" ]] && def_net="3"

    local ch=""
    while true; do
        if is_en; then
            printf '  %bYour choice (0-3) [Default: %s]: %b' "$C_YELLOW" "$def_net" "$C_RESET"
        else
            printf '  %bSeçiminiz (0-3) [Varsayılan: %s]: %b' "$C_YELLOW" "$def_net" "$C_RESET"
        fi
        if ! IFS= read -r ch; then
            return 1
        fi
        ch="$(trim_str "$ch")"
        if [[ -z "$ch" ]]; then
            ch="$def_net"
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
            3)
                if [[ ! -d "$SK_DMZ_DATA_DIR" ]] || [[ -z "$(ls -A "$SK_DMZ_DATA_DIR" 2>/dev/null || true)" ]]; then
                    if is_en; then
                        printf '\n  %b[WARN] Local CVE repository (%s) is currently empty!%b\n' "$C_YELLOW" "$SK_DMZ_DATA_DIR" "$C_RESET"
                        if confirm_yes_no "Would you like to open the Manual CVE Import & Download Guide now?" "Proceeding with empty local catalog."; then
                            run_linux_manual_cve_menu
                        fi
                    else
                        printf '\n  %b[UYARI] Yerel CVE deposu (%s) şu anda boş!%b\n' "$C_YELLOW" "$SK_DMZ_DATA_DIR" "$C_RESET"
                        if confirm_yes_no "Manuel CVE Ekleme & İndirme Rehberini şimdi açmak ister misiniz?" "Boş yerel katalog ile devam ediliyor."; then
                            run_linux_manual_cve_menu
                        fi
                    fi
                fi
                SK_NET_MODE="local_manual"
                SK_DMZ_URL=""
                SK_DMZ_TOKEN=""
                save_dmz_client_config || true
                if is_en; then
                    printf '\n  %b[OK] Network Mode: Local / Manual Offline CVE Repository (%s).%b\n\n' "$C_GREEN" "$SK_DMZ_DATA_DIR" "$C_RESET"
                else
                    printf '\n  %b[OK] Ağ Modu: Yerel / Manuel Çevrimdışı CVE Deposu seçildi (%s).%b\n\n' "$C_GREEN" "$SK_DMZ_DATA_DIR" "$C_RESET"
                fi
                return 0
                ;;
            0)
                printf '\n'
                return 1
                ;;
            *)
                if is_en; then
                    printf '  %bPlease enter 0, 1, 2, or 3.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0, 1, 2 veya 3 girin.%b\n' "$C_RED" "$C_RESET"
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

    local skip_msrc=0
    local skip_osv=0
    local skip_nvd=0
    [[ "${DMZ_SRV_SYNC_NVD:-1}" == "0" ]] && skip_nvd=1
    local msrc_months="${DMZ_SRV_MSRC_MONTHS:-12}"
    local osv_ecos="${DMZ_SRV_OSV_ECOSYSTEMS:-Ubuntu,Debian,Alpine,AlmaLinux,Rocky Linux,Red Hat,SUSE,openSUSE}"
    local nvd_scope="all"

    local prof
    prof="$(printf '%s' "${OPT_DMZ_PROFILE:-}" | tr '[:upper:]' '[:lower:]')"
    case "$prof" in
        windows-fast|windowsfast)
            skip_msrc=0; skip_osv=1; skip_nvd=1; msrc_months=3 ;;
        windows)
            skip_msrc=0; skip_osv=1; skip_nvd=0; msrc_months=12; nvd_scope="windows" ;;
        linux-fast|linuxfast)
            skip_msrc=1; skip_osv=0; skip_nvd=1 ;;
        linux)
            skip_msrc=1; skip_osv=0; skip_nvd=0; nvd_scope="linux" ;;
        nvd-core|nvdcore)
            skip_msrc=1; skip_osv=1; skip_nvd=0; nvd_scope="core" ;;
        all)
            skip_msrc=0; skip_osv=0; skip_nvd=0; nvd_scope="all" ;;
    esac

    [[ "${OPT_SKIP_MSRC:-0}" -eq 1 ]] && skip_msrc=1
    [[ "${OPT_SKIP_OSV:-0}" -eq 1 ]] && skip_osv=1
    [[ "${OPT_SKIP_NVD:-0}" -eq 1 ]] && skip_nvd=1
    [[ -n "${OPT_MSRC_MONTHS:-}" ]] && msrc_months="$OPT_MSRC_MONTHS"
    [[ -n "${OPT_OSV_ECOSYSTEMS:-}" ]] && osv_ecos="$OPT_OSV_ECOSYSTEMS"
    [[ -n "${OPT_NVD_SCOPE:-}" ]] && nvd_scope="$OPT_NVD_SCOPE"

    # İnteraktif seçmeli sihirbaz tarafından geçirilen açık geçersiz kılmalar
    [[ -n "${DMZ_OVR_SKIP_MSRC:-}" ]] && skip_msrc="$DMZ_OVR_SKIP_MSRC"
    [[ -n "${DMZ_OVR_SKIP_OSV:-}" ]] && skip_osv="$DMZ_OVR_SKIP_OSV"
    [[ -n "${DMZ_OVR_SKIP_NVD:-}" ]] && skip_nvd="$DMZ_OVR_SKIP_NVD"
    [[ -n "${DMZ_OVR_MSRC_MONTHS:-}" ]] && msrc_months="$DMZ_OVR_MSRC_MONTHS"
    [[ -n "${DMZ_OVR_OSV_ECOS:-}" ]] && osv_ecos="$DMZ_OVR_OSV_ECOS"
    [[ -n "${DMZ_OVR_NVD_SCOPE:-}" ]] && nvd_scope="$DMZ_OVR_NVD_SCOPE"

    mkdir -p "$SK_DMZ_DATA_DIR" 2>/dev/null || true
    local cmd=( python3 "${SK_ROOT_DIR}/modules/dmz_server.py" sync
        --data-dir "$SK_DMZ_DATA_DIR"
        --msrc-months "$msrc_months"
        --osv-ecosystems "$osv_ecos"
        --nvd-scope "$nvd_scope"
        --lang "${SK_LANG:-tr}"
    )
    [[ "$skip_msrc" -eq 1 ]] && cmd+=( --skip-msrc )
    [[ "$skip_osv" -eq 1 ]] && cmd+=( --skip-osv )
    [[ "$skip_nvd" -eq 1 ]] && cmd+=( --skip-nvd )
    [[ -n "${DMZ_SRV_NVD_API_KEY:-}" ]] && cmd+=( --nvd-api-key "$DMZ_SRV_NVD_API_KEY" )

    "${cmd[@]}"
}

prompt_linux_select_osv_ecosystems() {
    DMZ_SELECTED_OSV_ECOS=""
    local all_ecos=( "Ubuntu" "Debian" "Alpine" "AlmaLinux" "Rocky Linux" "Red Hat" "SUSE" "openSUSE" )
    if is_en; then
        printf '  %bSELECT LINUX / CONTAINER DISTROS (OSV.dev):%b\n' "$C_YELLOW" "$C_RESET"
        printf '    [1] Ubuntu      [2] Debian      [3] Alpine      [4] AlmaLinux\n'
        printf '    [5] Rocky Linux [6] Red Hat     [7] SUSE        [8] openSUSE\n'
        printf '    [A] All 8 distros  |  [0] Cancel\n'
        printf '  %bEnter numbers separated by comma (e.g. 1,3) or A [1,2,3]: %b' "$C_YELLOW" "$C_RESET"
    else
        printf '  %bLİNUX / KONTEYNER DAĞITIMLARINI SEÇİN (OSV.dev):%b\n' "$C_YELLOW" "$C_RESET"
        printf '    [1] Ubuntu      [2] Debian      [3] Alpine      [4] AlmaLinux\n'
        printf '    [5] Rocky Linux [6] Red Hat     [7] SUSE        [8] openSUSE\n'
        printf '    [A] Tümü (8 dağıtım)  |  [0] İptal\n'
        printf '  %bVirgülle numara girin (ör. 1,3) veya A [1,2,3]: %b' "$C_YELLOW" "$C_RESET"
    fi
    local raw=""
    IFS= read -r raw || return 1
    raw="$(trim_str "$raw")"
    [[ -z "$raw" ]] && raw="1,2,3"
    local up
    up="$(printf '%s' "$raw" | tr '[:lower:]' '[:upper:]')"
    [[ "$up" == "0" ]] && return 1
    if [[ "$up" == "A" || "$up" == "ALL" || "$up" == "T" || "$up" == "TUMU" || "$up" == "TÜMÜ" || "$raw" == "tümü" || "$up" == "TüMü" ]]; then
        DMZ_SELECTED_OSV_ECOS="Ubuntu,Debian,Alpine,AlmaLinux,Rocky Linux,Red Hat,SUSE,openSUSE"
        return 0
    fi

    local picked=""
    local tok=""
    local IFS_OLD="$IFS"
    IFS=','
    for tok in $raw; do
        tok="$(printf '%s' "$tok" | tr -d '[:space:]')"
        if [[ "$tok" =~ ^[1-8]$ ]]; then
            local name="${all_ecos[$((tok-1))]}"
            case ",${picked}," in
                *",${name},"*) ;;
                *) picked="${picked:+${picked},}${name}" ;;
            esac
        fi
    done
    IFS="$IFS_OLD"

    if [[ -z "$picked" ]]; then
        if is_en; then printf '  %b[WARN] No valid distro selected.%b\n' "$C_RED" "$C_RESET"
        else printf '  %b[UYARI] Geçerli bir dağıtım seçilmedi.%b\n' "$C_RED" "$C_RESET"; fi
        return 1
    fi
    DMZ_SELECTED_OSV_ECOS="$picked"
    return 0
}

prompt_linux_select_nvd_scope() {
    DMZ_SELECTED_NVD_SCOPE=""
    if is_en; then
        printf '  %bSELECT 3RD-PARTY NVD CATALOG SCOPE:%b\n' "$C_YELLOW" "$C_RESET"
        printf '    [1] Core Server Services  (10 products, ~1 min without API key)\n'
        printf '    [2] Linux & Containers    (33 products, ~3.5 min without API key)\n'
        printf '    [3] Windows 3rd-Party     (26 products, ~2.5 min without API key)\n'
        printf '    [4] All Products          (52 products, ~5.5 min without API key)\n'
        printf '    [0] Cancel\n'
        printf '  %bYour choice (0-4) [1]: %b' "$C_YELLOW" "$C_RESET"
    else
        printf '  %b3. PARTİ NVD KATALOG KAPSAMINI SEÇİN:%b\n' "$C_YELLOW" "$C_RESET"
        printf '    [1] Temel Sunucu Servisleri (10 ürün, API key olmadan ~1 dk)\n'
        printf '    [2] Linux & Konteyner       (33 ürün, API key olmadan ~3.5 dk)\n'
        printf '    [3] Windows 3. Parti        (26 ürün, API key olmadan ~2.5 dk)\n'
        printf '    [4] Tümü                    (52 ürün, API key olmadan ~5.5 dk)\n'
        printf '    [0] İptal\n'
        printf '  %bSeçiminiz (0-4) [1]: %b' "$C_YELLOW" "$C_RESET"
    fi
    local sc=""
    IFS= read -r sc || return 1
    sc="$(trim_str "$sc")"
    [[ -z "$sc" ]] && sc="1"
    case "$sc" in
        1) DMZ_SELECTED_NVD_SCOPE="core" ;;
        2) DMZ_SELECTED_NVD_SCOPE="linux" ;;
        3) DMZ_SELECTED_NVD_SCOPE="windows" ;;
        4) DMZ_SELECTED_NVD_SCOPE="all" ;;
        0) return 1 ;;
        *) return 1 ;;
    esac
    return 0
}

run_linux_selective_cve_download() {
    local line="========================================================================"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if is_en; then
        printf '%b         OFFLINE CVE DOWNLOAD OPTIONS (FAST / SELECTIVE)                %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %b[1] Windows OS Only - Fast    (MSRC last 3 months, no NVD)  [~5-15s]%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Windows OS Only - Full    (MSRC 12 months + Win NVD)    [~2-3m]%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[3] Linux / Containers Only   (Pick distros, no NVD)        [~15-90s]%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b[4] Windows + Selected Linux  (Fast: 3m MSRC + picked OSV)  [~30-120s]%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b[5] 3rd-Party Services Only   (NVD API v2.0 - pick scope)   [~1-5m]%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[6] Custom Selection          (Choose MSRC / OSV / NVD each)%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[7] Download All              (Saved DMZ config: full sync) [~5-10m]%b\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %b[0] Back / Cancel%b\n\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %bYour choice (0-7): %b' "$C_YELLOW" "$C_RESET"
    else
        printf '%b         ÇEVRİMDIŞI CVE İNDİRME SEÇENEKLERİ (HIZLI / SEÇMELİ)           %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %b[1] Sadece Windows OS - Hızlı (MSRC son 3 ay, NVD yok)      [~5-15 sn]%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Sadece Windows OS - Tam   (MSRC 12 ay + Win NVD)        [~2-3 dk]%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[3] Sadece Linux / Konteyner  (Dağıtım seçimi, NVD yok)     [~15-90 sn]%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b[4] Windows + Seçili Linux    (Hızlı: 3 ay MSRC + OSV)      [~30-120 sn]%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b[5] Sadece 3. Parti Servisler (NVD API v2.0 - kapsam seç)   [~1-5 dk]%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[6] Özel Seçim                (MSRC / OSV / NVD tek tek seç)%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[7] Tümünü İndir              (Kayıtlı DMZ ayarları: tam)   [~5-10 dk]%b\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %b[0] Geri / İptal%b\n\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %bSeçiminiz (0-7): %b' "$C_YELLOW" "$C_RESET"
    fi

    local sel=""
    IFS= read -r sel || return 0
    sel="$(trim_str "$sel")"
    printf '\n'

    local o_msrc="" o_osv="" o_nvd="" o_months="" o_ecos="" o_scope=""
    case "$sel" in
        1)
            o_msrc=0; o_osv=1; o_nvd=1; o_months=3 ;;
        2)
            o_msrc=0; o_osv=1; o_nvd=0; o_months=12; o_scope="windows" ;;
        3)
            prompt_linux_select_osv_ecosystems || { printf '\n'; return 0; }
            o_msrc=1; o_osv=0; o_nvd=1; o_ecos="$DMZ_SELECTED_OSV_ECOS" ;;
        4)
            prompt_linux_select_osv_ecosystems || { printf '\n'; return 0; }
            o_msrc=0; o_osv=0; o_nvd=1; o_months=3; o_ecos="$DMZ_SELECTED_OSV_ECOS" ;;
        5)
            prompt_linux_select_nvd_scope || { printf '\n'; return 0; }
            o_msrc=1; o_osv=1; o_nvd=0; o_scope="$DMZ_SELECTED_NVD_SCOPE" ;;
        6)
            o_msrc=1; o_osv=1; o_nvd=1
            local ans=""
            if is_en; then printf '  %bDownload Windows MSRC CVRF? (Y/N) [N]: %b' "$C_YELLOW" "$C_RESET"
            else printf '  %bWindows MSRC CVRF indirilsin mi? (E/H) [H]: %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r ans || return 0
            if [[ "$(printf '%s' "$ans" | tr '[:lower:]' '[:upper:]')" =~ ^(E|EVET|Y|YES)$ ]]; then
                o_msrc=0
                if is_en; then printf '  %bHow many recent MSRC months? (1/3/6/12/24) [3]: %b' "$C_YELLOW" "$C_RESET"
                else printf '  %bSon kaç aylık MSRC bülteni indirilsin? (1/3/6/12/24) [3]: %b' "$C_YELLOW" "$C_RESET"; fi
                local mn=""
                IFS= read -r mn || return 0
                mn="$(trim_str "$mn")"
                [[ "$mn" =~ ^[0-9]+$ && "$mn" -ge 1 && "$mn" -le 60 ]] && o_months="$mn" || o_months=3
            fi

            if is_en; then printf '  %bDownload Linux / Container OSV.dev? (Y/N) [Y]: %b' "$C_YELLOW" "$C_RESET"
            else printf '  %bLinux / Konteyner OSV.dev indirilsin mi? (E/H) [E]: %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r ans || return 0
            ans="$(trim_str "$ans")"
            [[ -z "$ans" ]] && ans="E"
            if [[ "$(printf '%s' "$ans" | tr '[:lower:]' '[:upper:]')" =~ ^(E|EVET|Y|YES)$ ]]; then
                if prompt_linux_select_osv_ecosystems; then
                    o_osv=0; o_ecos="$DMZ_SELECTED_OSV_ECOS"
                fi
            fi

            if is_en; then printf '  %bDownload 3rd-Party NVD API v2.0? (Y/N) [N]: %b' "$C_YELLOW" "$C_RESET"
            else printf '  %b3. Parti NVD API v2.0 indirilsin mi? (E/H) [H]: %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r ans || return 0
            if [[ "$(printf '%s' "$ans" | tr '[:lower:]' '[:upper:]')" =~ ^(E|EVET|Y|YES)$ ]]; then
                if prompt_linux_select_nvd_scope; then
                    o_nvd=0; o_scope="$DMZ_SELECTED_NVD_SCOPE"
                fi
            fi

            if [[ "$o_msrc" -eq 1 && "$o_osv" -eq 1 && "$o_nvd" -eq 1 ]]; then
                if is_en; then printf '  %b[INFO] No source selected; cancelled.%b\n\n' "$C_YELLOW" "$C_RESET"
                else printf '  %b[BİLGİ] Hiçbir kaynak seçilmedi; işlem iptal edildi.%b\n\n' "$C_YELLOW" "$C_RESET"; fi
                return 0
            fi
            ;;
        7) ;;
        0|"") return 0 ;;
        *)
            if is_en; then printf '  %bPlease enter a value between 0 and 7.%b\n\n' "$C_RED" "$C_RESET"
            else printf '  %bLütfen 0 ile 7 arasında bir değer girin.%b\n\n' "$C_RED" "$C_RESET"; fi
            return 0
            ;;
    esac

    printf '\n'
    DMZ_OVR_SKIP_MSRC="$o_msrc" \
    DMZ_OVR_SKIP_OSV="$o_osv" \
    DMZ_OVR_SKIP_NVD="$o_nvd" \
    DMZ_OVR_MSRC_MONTHS="$o_months" \
    DMZ_OVR_OSV_ECOS="$o_ecos" \
    DMZ_OVR_NVD_SCOPE="$o_scope" \
        run_linux_dmz_sync_cli || true

    printf '\n'
    if is_en; then printf '  %bExport downloaded CVEs as a portable offline bundle (.tar.gz/.zip) now? (Y/N) [N]: %b' "$C_YELLOW" "$C_RESET"
    else printf '  %bİndirilen veriler şimdi taşınabilir çevrimdışı paket (.tar.gz/.zip) olarak dışa aktarılsın mı? (E/H) [H]: %b' "$C_YELLOW" "$C_RESET"; fi
    local exp_ans=""
    IFS= read -r exp_ans || return 0
    if [[ "$(printf '%s' "$exp_ans" | tr '[:lower:]' '[:upper:]')" =~ ^(E|EVET|Y|YES)$ ]]; then
        printf '\n'
        prompt_linux_export_offline_bundle
    fi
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
            printf '  %b[2] Download / Sync CVE Databases Now (Fast / Selective)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[3] Start DMZ HTTP Server (Background Daemon)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[4] Stop DMZ HTTP Server%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[5] Install / Enable as systemd Service (Auto-Start on Boot)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[6] Setup Periodic Auto-Sync Cron Job%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[7] Show Synced CVE Catalog Status%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[8] Manual CVE Import / Custom Entry & Download Guide%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[0] Back / Exit%b\n\n' "$C_DARKGRAY" "$C_RESET"
            printf '  %bYour choice (0-8): %b' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[1] DMZ Sunucu Ayarlarını Yapılandır (Port, Token, MSRC/OSV/NVD)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[2] CVE Veritabanlarını Şimdi İndir / Güncelle (Hızlı / Seçenekli)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[3] DMZ HTTP Sunucusunu Başlat (Arka Plan Servisi)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[4] DMZ HTTP Sunucusunu Durdur%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[5] systemd Servisi Olarak Kur (Açılışta Otomatik Başlasın)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[6] Periyodik Otomatik CVE İndirme Görevi Kur (Crontab)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[7] İndirilen CVE Katalog Durumunu Göster%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[8] Manuel CVE Ekle / Dosyadan İçe Aktar & İndirme Rehberi%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[0] Geri / Çıkış%b\n\n' "$C_DARKGRAY" "$C_RESET"
            printf '  %bSeçiminiz (0-8): %b' "$C_YELLOW" "$C_RESET"
        fi

        local ch=""
        IFS= read -r ch || return 0
        ch="$(trim_str "$ch")"
        case "$ch" in
            1) configure_linux_dmz_server_wizard ;;
            2)
                printf '\n'
                run_linux_selective_cve_download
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
            8)
                printf '\n'
                run_linux_manual_cve_menu
                ;;
            0)
                printf '\n'
                return 0
                ;;
            *)
                if is_en; then
                    printf '  %bPlease enter a value between 0 and 8.%b\n\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0 ile 8 arasında bir değer girin.%b\n\n' "$C_RED" "$C_RESET"
                fi
                ;;
        esac
    done
}

# ==============================================================================
# Manuel CVE Ekleme, İçe Aktarma & Resmi İndirme Rehberi (Çevrimdışı / Özel CVE)
# ==============================================================================
show_linux_cve_download_guide() {
    local line="========================================================================"
    local dash="  --------------------------------------------------------------------"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if is_en; then
        printf '%b         HOW TO DOWNLOAD CVE DATABASES MANUALLY (OFFLINE GUIDE)         %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"

        printf '  %bMETHOD A — EASIEST (One-Command Offline Bundle on Any Online PC):%b\n' "$C_GREEN" "$C_RESET"
        printf '%b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
        printf '  1) On any Internet-connected Linux or Windows machine, use menu option %b[6]%b\n' "$C_YELLOW" "$C_RESET"
        printf '     (Selective Offline Download) to pick only what you need, OR run:\n'
        printf '     %bFast (Win) :%b ./start.cmd --dmz-sync --dmz-profile windows-fast\n' "$C_CYAN" "$C_RESET"
        printf '     %bFast (Lin) :%b ./start.cmd --dmz-sync --skip-msrc --skip-nvd --osv-ecosystems "Ubuntu,Alpine"\n' "$C_CYAN" "$C_RESET"
        printf '     %bFull Sync  :%b ./start.cmd --dmz-sync   (Windows: .\\start.cmd -DmzSync -DmzProfile WindowsFast)\n' "$C_CYAN" "$C_RESET"
        printf '     %bExport     :%b ./start.cmd --export-cve-bundle sk-offline-cve.tar.gz\n' "$C_CYAN" "$C_RESET"
        printf '  2) Copy that single archive to this offline/DMZ server via USB/SFTP.\n'
        printf '  3) Select %b[2] Import Downloaded CVE File / Folder / Archive%b below.\n\n' "$C_YELLOW" "$C_RESET"

        printf '  %bMETHOD B — MANUAL DIRECT DOWNLOADS FROM OFFICIAL SOURCES:%b\n' "$C_GREEN" "$C_RESET"
        printf '%b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

        printf '  %b1) Linux & Container OS CVEs (OSV.dev Bulk Archives - all.zip):%b\n' "$C_YELLOW" "$C_RESET"
        printf '     Download the archive(s) for your distros and rename as <Distro>.zip:\n'
        printf '     %bUbuntu     :%b curl -L -o Ubuntu.zip https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bDebian     :%b curl -L -o Debian.zip https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bAlpine     :%b curl -L -o Alpine.zip https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bAlmaLinux  :%b curl -L -o AlmaLinux.zip https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bRocky Linux:%b curl -L -o Rocky_Linux.zip https://osv-vulnerabilities.storage.googleapis.com/Rocky%%20Linux/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bRed Hat    :%b curl -L -o Red_Hat.zip https://osv-vulnerabilities.storage.googleapis.com/Red%%20Hat/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bSUSE       :%b curl -L -o SUSE.zip https://osv-vulnerabilities.storage.googleapis.com/SUSE/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bopenSUSE   :%b curl -L -o openSUSE.zip https://osv-vulnerabilities.storage.googleapis.com/openSUSE/all.zip\n\n' "$C_CYAN" "$C_RESET"

        printf '  %b2) Windows OS CVEs & KBs (Microsoft MSRC CVRF v3.0 JSON):%b\n' "$C_YELLOW" "$C_RESET"
        printf '     %bCatalog List:%b curl -L -H "Accept: application/json" -o updates.json \\\n' "$C_CYAN" "$C_RESET"
        printf '                    https://api.msrc.microsoft.com/cvrf/v3.0/updates\n'
        printf '     %bMonthly CVRF:%b curl -L -H "Accept: application/json" -o 2026-Dec.json \\\n' "$C_CYAN" "$C_RESET"
        printf '                    https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec\n'
        printf '     (Replace 2026-Dec with any YYYY-Mon release ID from updates.json)\n\n'

        printf '  %b3) 3rd-Party Services (NIST NVD API v2.0 JSON):%b\n' "$C_YELLOW" "$C_RESET"
        printf '     %bExample (NGINX)  :%b curl -L -o cpe_f5_nginx.json \\\n' "$C_CYAN" "$C_RESET"
        printf '       "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:f5:nginx&resultsPerPage=40"\n'
        printf '     %bExample (OpenSSH):%b curl -L -o cpe_openbsd_openssh.json \\\n' "$C_CYAN" "$C_RESET"
        printf '       "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:openbsd:openssh&resultsPerPage=40"\n\n'

        printf '  %b4) Windows Update KB Packages (.msu / .cab):%b\n' "$C_YELLOW" "$C_RESET"
        printf '     Open https://www.catalog.update.microsoft.com/Search.aspx?q=KBxxxxxxx\n'
        printf '     Download the matching .msu/.cab file and import it via [2].\n\n'

        printf '  %bHOW TO IMPORT:%b Put all downloaded files into one folder (e.g. /tmp/cves)\n' "$C_GREEN" "$C_RESET"
        printf '  and pass that folder path to option %b[2]%b — Sk-Checker auto-detects every type!\n' "$C_YELLOW" "$C_RESET"
        printf '  Then choose %b[3] Local Manual CVE Repo%b when scanning (or serve via DMZ).\n\n' "$C_CYAN" "$C_RESET"
    else
        printf '%b       CVE VERİTABANLARI MANUEL NASIL İNDİRİLİR? (ÇEVRİMDIŞI REHBER)    %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"

        printf '  %bYÖNTEM A — EN KOLAY YOL (İnternetli Bir PC'\''de Tek Komutla Paket Oluşturma):%b\n' "$C_GREEN" "$C_RESET"
        printf '%b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
        printf '  1) İnterneti olan herhangi bir Linux veya Windows makinede %b[6]%b seçeneğiyle\n' "$C_YELLOW" "$C_RESET"
        printf '     (Seçerek Çevrimdışı İndir) yalnızca ihtiyacınız olanları indirin veya:\n'
        printf '     %bHızlı (Win):%b ./start.cmd --dmz-sync --dmz-profile windows-fast\n' "$C_CYAN" "$C_RESET"
        printf '     %bHızlı (Lin):%b ./start.cmd --dmz-sync --skip-msrc --skip-nvd --osv-ecosystems "Ubuntu,Alpine"\n' "$C_CYAN" "$C_RESET"
        printf '     %bTam İndirme:%b ./start.cmd --dmz-sync   (Windows: .\\start.cmd -DmzSync -DmzProfile WindowsFast)\n' "$C_CYAN" "$C_RESET"
        printf '     %bPaketle    :%b ./start.cmd --export-cve-bundle sk-offline-cve.tar.gz\n' "$C_CYAN" "$C_RESET"
        printf '  2) Oluşan tek arşiv dosyasını USB/SFTP ile bu internetsiz/DMZ sunucuya taşıyın.\n'
        printf '  3) Aşağıdan %b[2] İndirilen CVE Dosyasını / Klasörünü / Paketini İçe Aktar%b seçin.\n\n' "$C_YELLOW" "$C_RESET"

        printf '  %bYÖNTEM B — RESMİ KAYNAKLARDAN TEK TEK MANUEL İNDİRME:%b\n' "$C_GREEN" "$C_RESET"
        printf '%b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

        printf '  %b1) Linux & Konteyner OS CVE'\''leri (OSV.dev Toplu Arşivleri - all.zip):%b\n' "$C_YELLOW" "$C_RESET"
        printf '     Kullandığınız dağıtımın arşivini indirip <Dağıtım>.zip olarak kaydedin:\n'
        printf '     %bUbuntu     :%b curl -L -o Ubuntu.zip https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bDebian     :%b curl -L -o Debian.zip https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bAlpine     :%b curl -L -o Alpine.zip https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bAlmaLinux  :%b curl -L -o AlmaLinux.zip https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bRocky Linux:%b curl -L -o Rocky_Linux.zip https://osv-vulnerabilities.storage.googleapis.com/Rocky%%20Linux/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bRed Hat    :%b curl -L -o Red_Hat.zip https://osv-vulnerabilities.storage.googleapis.com/Red%%20Hat/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bSUSE       :%b curl -L -o SUSE.zip https://osv-vulnerabilities.storage.googleapis.com/SUSE/all.zip\n' "$C_CYAN" "$C_RESET"
        printf '     %bopenSUSE   :%b curl -L -o openSUSE.zip https://osv-vulnerabilities.storage.googleapis.com/openSUSE/all.zip\n\n' "$C_CYAN" "$C_RESET"

        printf '  %b2) Windows OS CVE & KB Bültenleri (Microsoft MSRC CVRF v3.0 JSON):%b\n' "$C_YELLOW" "$C_RESET"
        printf '     %bBülten Listesi:%b curl -L -H "Accept: application/json" -o updates.json \\\n' "$C_CYAN" "$C_RESET"
        printf '                      https://api.msrc.microsoft.com/cvrf/v3.0/updates\n'
        printf '     %bAylık Bülten  :%b curl -L -H "Accept: application/json" -o 2026-Dec.json \\\n' "$C_CYAN" "$C_RESET"
        printf '                      https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec\n'
        printf '     (2026-Dec yerine updates.json içindeki istediğiniz YYYY-Ay kodunu yazabilirsiniz)\n\n'

        printf '  %b3) 3. Parti Servisler (NIST NVD API v2.0 JSON):%b\n' "$C_YELLOW" "$C_RESET"
        printf '     %bÖrnek (NGINX)  :%b curl -L -o cpe_f5_nginx.json \\\n' "$C_CYAN" "$C_RESET"
        printf '       "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:f5:nginx&resultsPerPage=40"\n'
        printf '     %bÖrnek (OpenSSH):%b curl -L -o cpe_openbsd_openssh.json \\\n' "$C_CYAN" "$C_RESET"
        printf '       "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:openbsd:openssh&resultsPerPage=40"\n\n'

        printf '  %b4) Windows Güncelleme KB Paketleri (.msu / .cab):%b\n' "$C_YELLOW" "$C_RESET"
        printf '     Tarayıcıda https://www.catalog.update.microsoft.com/Search.aspx?q=KBxxxxxxx açın,\n'
        printf '     sisteminize uygun .msu/.cab paketini indirip [2] ile içe aktarın.\n\n'

        printf '  %bNASIL İÇE AKTARILIR?%b İndirdiğiniz tüm dosyaları tek bir klasöre (ör. /tmp/cveler)\n' "$C_GREEN" "$C_RESET"
        printf '  koyup %b[2]%b seçeneğine verin — Sk-Checker dosya türünü otomatik tanıyıp indeksler!\n' "$C_YELLOW" "$C_RESET"
        printf '  Sonra tararken %b[3] Yerel / Manuel CVE Deposu%b seçin (veya DMZ sunucusuyla dağıtın).\n\n' "$C_CYAN" "$C_RESET"
    fi
    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}

prompt_linux_manual_cve_import() {
    if ! has_cmd python3; then
        if is_en; then
            printf '  %b[ERROR] python3 is required to import and index CVE files.%b\n\n' "$C_RED" "$C_RESET"
        else
            printf '  %b[HATA] CVE dosyalarını içe aktarmak ve indekslemek için python3 gereklidir.%b\n\n' "$C_RED" "$C_RESET"
        fi
        return 1
    fi

    if is_en; then
        printf '  %bEnter path to CVE file, folder, or offline bundle (.json / .zip / .tar.gz / .msu / folder)%b\n' "$C_GRAY" "$C_RESET"
        printf '  %bPath (0 to cancel): %b' "$C_YELLOW" "$C_RESET"
    else
        printf '  %bCVE dosyası, klasörü veya paket yolunu girin (.json / .zip / .tar.gz / .msu / klasör)%b\n' "$C_GRAY" "$C_RESET"
        printf '  %bYol (iptal için 0): %b' "$C_YELLOW" "$C_RESET"
    fi
    local raw_p=""
    IFS= read -r raw_p || return 1
    raw_p="$(trim_str "$raw_p")"
    # Sürükle-bırak tırnaklarını temizle
    raw_p="${raw_p#\"}"; raw_p="${raw_p%\"}"
    raw_p="${raw_p#\'}"; raw_p="${raw_p%\'}"
    if [[ -z "$raw_p" || "$raw_p" == "0" ]]; then
        printf '\n'
        return 0
    fi

    printf '\n'
    python3 "${SK_ROOT_DIR}/modules/dmz_server.py" import \
        --data-dir "$SK_DMZ_DATA_DIR" \
        --source "$raw_p" \
        --lang "${SK_LANG:-tr}" || true
    printf '\n'
}

prompt_linux_add_custom_cve() {
    if ! has_cmd python3; then
        if is_en; then printf '  %b[ERROR] python3 is required.%b\n\n' "$C_RED" "$C_RESET"; else printf '  %b[HATA] python3 gereklidir.%b\n\n' "$C_RED" "$C_RESET"; fi
        return 1
    fi

    if is_en; then
        printf '  %bSELECT CUSTOM CVE TARGET TYPE:%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Linux / Container Package CVE (OSV)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Windows OS CVE + KB Advisory  (MSRC)%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b[3] 3rd-Party Service CVE         (NVD CPE)%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[0] Cancel%b\n\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %bYour choice (0-3): %b' "$C_YELLOW" "$C_RESET"
    else
        printf '  %bÖZEL CVE HEDEF TÜRÜNÜ SEÇİN:%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Linux / Konteyner Paket CVE'\''si (OSV)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Windows OS CVE + KB Kaydı       (MSRC)%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b[3] 3. Parti Servis CVE'\''si          (NVD CPE)%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[0] İptal%b\n\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %bSeçiminiz (0-3): %b' "$C_YELLOW" "$C_RESET"
    fi
    local t_ch=""
    IFS= read -r t_ch || return 0
    t_ch="$(trim_str "$t_ch")"
    [[ "$t_ch" == "0" || -z "$t_ch" ]] && { printf '\n'; return 0; }

    local cve_id="" sev="Critical" summary=""
    if is_en; then
        printf '  %bCVE ID (e.g. CVE-2026-55555): %b' "$C_YELLOW" "$C_RESET"
    else
        printf '  %bCVE Kodu (örn. CVE-2026-55555): %b' "$C_YELLOW" "$C_RESET"
    fi
    IFS= read -r cve_id || return 0
    cve_id="$(trim_str "$cve_id")"
    [[ -z "$cve_id" ]] && { printf '\n'; return 0; }

    if is_en; then
        printf '  %bSeverity (Critical/Important/Moderate/Low) [Critical]: %b' "$C_YELLOW" "$C_RESET"
    else
        printf '  %bÖnem Derecesi (Critical/Important/Moderate/Low) [Critical]: %b' "$C_YELLOW" "$C_RESET"
    fi
    local in_sev=""
    IFS= read -r in_sev || return 0
    in_sev="$(trim_str "$in_sev")"
    [[ -n "$in_sev" ]] && sev="$in_sev"

    if is_en; then
        printf '  %bShort Description / Summary: %b' "$C_YELLOW" "$C_RESET"
    else
        printf '  %bKısa Açıklama / Özet: %b' "$C_YELLOW" "$C_RESET"
    fi
    IFS= read -r summary || return 0
    summary="$(trim_str "$summary")"

    case "$t_ch" in
        1)
            local eco="" pkg="" fixed=""
            if is_en; then
                printf '  %bEcosystem (e.g. Ubuntu:22.04, Debian:12, Alpine:v3.20, Rocky Linux:9): %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bEkosistem (örn. Ubuntu:22.04, Debian:12, Alpine:v3.20, Rocky Linux:9): %b' "$C_YELLOW" "$C_RESET"
            fi
            IFS= read -r eco || return 0; eco="$(trim_str "$eco")"
            if is_en; then printf '  %bPackage Name (e.g. openssl, nginx): %b' "$C_YELLOW" "$C_RESET"; else printf '  %bPaket Adı (örn. openssl, nginx): %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r pkg || return 0; pkg="$(trim_str "$pkg")"
            if is_en; then printf '  %bFixed Version (versions below this are vulnerable, e.g. 3.0.2-0ubuntu1.19): %b' "$C_YELLOW" "$C_RESET"; else printf '  %bDüzeltilmiş Sürüm (bu sürümün altı savunmasız sayılır, örn. 3.0.2-0ubuntu1.19): %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r fixed || return 0; fixed="$(trim_str "$fixed")"
            printf '\n'
            python3 "${SK_ROOT_DIR}/modules/dmz_server.py" add-custom \
                --data-dir "$SK_DMZ_DATA_DIR" --kind osv \
                --cve "$cve_id" --ecosystem "$eco" --package "$pkg" --fixed "$fixed" \
                --severity "$sev" --summary "$summary" --lang "${SK_LANG:-tr}" || true
            ;;
        2)
            local kb="" fbuild="" pname="" cvss="8.8"
            if is_en; then printf '  %bRemediation KB Number (e.g. KB5048667): %b' "$C_YELLOW" "$C_RESET"; else printf '  %bÇözüm KB Numarası (örn. KB5048667): %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r kb || return 0; kb="$(trim_str "$kb")"
            if is_en; then printf '  %bFixed Build (e.g. 10.0.26100.34034, optional): %b' "$C_YELLOW" "$C_RESET"; else printf '  %bHedef Fixed Build (örn. 10.0.26100.34034, isteğe bağlı): %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r fbuild || return 0; fbuild="$(trim_str "$fbuild")"
            if is_en; then printf '  %bWindows Product Name (e.g. Windows Server 2025, Windows 11 Version 24H2 for x64-based Systems): %b' "$C_YELLOW" "$C_RESET"; else printf '  %bWindows Ürün Adı (örn. Windows Server 2025, Windows 11 Version 24H2 for x64-based Systems): %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r pname || return 0; pname="$(trim_str "$pname")"
            if is_en; then printf '  %bCVSS Score [8.8]: %b' "$C_YELLOW" "$C_RESET"; else printf '  %bCVSS Skoru [8.8]: %b' "$C_YELLOW" "$C_RESET"; fi
            local in_cvss=""
            IFS= read -r in_cvss || return 0; in_cvss="$(trim_str "$in_cvss")"
            [[ -n "$in_cvss" ]] && cvss="$in_cvss"
            printf '\n'
            python3 "${SK_ROOT_DIR}/modules/dmz_server.py" add-custom \
                --data-dir "$SK_DMZ_DATA_DIR" --kind msrc \
                --cve "$cve_id" --kb "$kb" --fixed-build "$fbuild" --product-name "$pname" \
                --severity "$sev" --cvss "$cvss" --summary "$summary" --lang "${SK_LANG:-tr}" || true
            ;;
        3)
            local vend="" prod="" fixed="" cvss="8.0"
            if is_en; then printf '  %bCPE Vendor (e.g. f5, apache, openbsd, postgresql): %b' "$C_YELLOW" "$C_RESET"; else printf '  %bCPE Üretici / Vendor (örn. f5, apache, openbsd, postgresql): %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r vend || return 0; vend="$(trim_str "$vend")"
            if is_en; then printf '  %bCPE Product (e.g. nginx, http_server, openssh, postgresql): %b' "$C_YELLOW" "$C_RESET"; else printf '  %bCPE Ürün / Product (örn. nginx, http_server, openssh, postgresql): %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r prod || return 0; prod="$(trim_str "$prod")"
            if is_en; then printf '  %bFixed Version (versionEndExcluding, e.g. 1.27.4): %b' "$C_YELLOW" "$C_RESET"; else printf '  %bDüzeltilmiş Sürüm (bu sürümün altı savunmasız, örn. 1.27.4): %b' "$C_YELLOW" "$C_RESET"; fi
            IFS= read -r fixed || return 0; fixed="$(trim_str "$fixed")"
            if is_en; then printf '  %bCVSS Score [8.0]: %b' "$C_YELLOW" "$C_RESET"; else printf '  %bCVSS Skoru [8.0]: %b' "$C_YELLOW" "$C_RESET"; fi
            local in_cvss=""
            IFS= read -r in_cvss || return 0; in_cvss="$(trim_str "$in_cvss")"
            [[ -n "$in_cvss" ]] && cvss="$in_cvss"
            printf '\n'
            python3 "${SK_ROOT_DIR}/modules/dmz_server.py" add-custom \
                --data-dir "$SK_DMZ_DATA_DIR" --kind nvd \
                --cve "$cve_id" --vendor "$vend" --product "$prod" --fixed "$fixed" \
                --severity "$sev" --cvss "$cvss" --summary "$summary" --lang "${SK_LANG:-tr}" || true
            ;;
    esac
    printf '\n'
}

prompt_linux_export_offline_bundle() {
    if ! has_cmd python3; then
        if is_en; then printf '  %b[ERROR] python3 is required.%b\n\n' "$C_RED" "$C_RESET"; else printf '  %b[HATA] python3 gereklidir.%b\n\n' "$C_RED" "$C_RESET"; fi
        return 1
    fi
    local def_out="${SK_ROOT_DIR}/downloads/sk-checker-offline-cve-$(date +%Y%m%d).tar.gz"
    if is_en; then
        printf '  %bOutput archive path (.tar.gz or .zip) [%s]: %b' "$C_YELLOW" "$def_out" "$C_RESET"
    else
        printf '  %bÇıktı arşiv yolu (.tar.gz veya .zip) [%s]: %b' "$C_YELLOW" "$def_out" "$C_RESET"
    fi
    local out_p=""
    IFS= read -r out_p || return 0
    out_p="$(trim_str "$out_p")"
    [[ -z "$out_p" ]] && out_p="$def_out"
    printf '\n'
    python3 "${SK_ROOT_DIR}/modules/dmz_server.py" export \
        --data-dir "$SK_DMZ_DATA_DIR" \
        --output "$out_p" \
        --lang "${SK_LANG:-tr}" || true
    printf '\n'
}

run_linux_manual_cve_menu() {
    local line="========================================================================"
    while true; do
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if is_en; then
            printf '%b       MANUAL CVE IMPORT, CUSTOM CVE & OFFLINE DOWNLOAD GUIDE           %b\n' "$C_WHITE" "$C_RESET"
        else
            printf '%b       MANUEL CVE EKLEME, İÇE AKTARMA VE ÇEVRİMDIŞI İNDİRME REHBERİ     %b\n' "$C_WHITE" "$C_RESET"
        fi
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if has_cmd python3 && [[ -d "$SK_DMZ_DATA_DIR" ]]; then
            python3 "${SK_ROOT_DIR}/modules/dmz_server.py" status --data-dir "$SK_DMZ_DATA_DIR" 2>/dev/null | sed 's/^/  /' || true
        else
            if is_en; then
                printf '  %bLocal Repository : Empty (%s)%b\n' "$C_DARKGRAY" "$SK_DMZ_DATA_DIR" "$C_RESET"
            else
                printf '  %bYerel CVE Deposu : Boş (%s)%b\n' "$C_DARKGRAY" "$SK_DMZ_DATA_DIR" "$C_RESET"
            fi
        fi
        printf '%b  --------------------------------------------------------------------%b\n' "$C_DARKGRAY" "$C_RESET"
        if is_en; then
            printf '  %b[1] How to Download CVE Databases Manually? (Step-by-Step Guide & URLs)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[2] Import Downloaded CVE File / Folder / Bundle (Auto-Detect)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[3] Add Single Custom CVE Manually (Linux/OSV, Windows/MSRC, 3rd-Party/NVD)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[4] Show Detailed Local CVE Repository Status%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[5] Export Portable Offline CVE Bundle (.tar.gz / .zip)%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[6] Download CVE Databases for Offline Use (Fast / Selective)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[0] Back%b\n\n' "$C_DARKGRAY" "$C_RESET"
            printf '  %bYour choice (0-6): %b' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[1] CVE Dosyaları Nasıl İndirilir? (Adım Adım Rehber & Resmi Linkler)%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[2] İndirilen CVE Dosyasını / Klasörünü / Paketini İçe Aktar (Otomatik Tanıma)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[3] Tekil Özel CVE Kaydını Elle Ekle (Linux/OSV, Windows/MSRC, 3. Parti/NVD)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[4] Yerel CVE Deposu Katalog Durumunu Göster%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[5] Çevrimdışı Taşınabilir CVE Paketi Dışa Aktar (.tar.gz / .zip)%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[6] Çevrimdışı CVE Veritabanlarını Seçerek İndir (Hızlı / Özel)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[0] Geri%b\n\n' "$C_DARKGRAY" "$C_RESET"
            printf '  %bSeçiminiz (0-6): %b' "$C_YELLOW" "$C_RESET"
        fi

        local mc=""
        IFS= read -r mc || return 0
        mc="$(trim_str "$mc")"
        printf '\n'
        case "$mc" in
            1) show_linux_cve_download_guide ;;
            2) prompt_linux_manual_cve_import ;;
            3) prompt_linux_add_custom_cve ;;
            4)
                if has_cmd python3; then
                    python3 "${SK_ROOT_DIR}/modules/dmz_server.py" status --data-dir "$SK_DMZ_DATA_DIR" | sed 's/^/  /' || true
                else
                    printf '  python3 not found.\n'
                fi
                printf '\n'
                ;;
            5) prompt_linux_export_offline_bundle ;;
            6) run_linux_selective_cve_download ;;
            0) return 0 ;;
            *)
                if is_en; then
                    printf '  %bPlease enter a value between 0 and 6.%b\n\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0 ile 6 arasında bir değer girin.%b\n\n' "$C_RED" "$C_RESET"
                fi
                ;;
        esac
    done
}
