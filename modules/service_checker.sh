#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Servis Envanteri, Maruziyet ve NVD v2.0 CVE Analizi
# (modules/service_checker.sh)
# ==============================================================================

declare -A SK_PKG_OWNER_CACHE=()

# ExecStart metninden çalıştırılabilir dosya yolunu çıkarır
extract_exec_path() {
    local raw="${1:-}"
    local path=""

    # systemd formatı: { path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g ... }
    if [[ "$raw" =~ path=([^[:space:]\;\}]+) ]]; then
        path="${BASH_REMATCH[1]}"
    else
        # Düz format: -/usr/sbin/sshd -D
        path="${raw%% *}"
    fi

    # systemd öneklerini (-, @, +, !, :) temizle
    while [[ "$path" == [-@+!:]* ]]; do
        path="${path:1}"
    done
    path="${path//\"/}"
    printf '%s' "$path"
}

# Pure parser: 'systemctl show --property=Id,Description,ActiveState,SubState,UnitFileState,ExecStart,FragmentPath'
# Çıktı formatı: unit  display  state  substate  start_type  is_active  exec_path
parse_systemctl_show_output() {
    local show_file="$1"
    local only_active="${2:-0}"
    local out_raw_svcs="$3"

    awk -v only_act="$only_active" -v out_f="$out_raw_svcs" '
    function clean_exec(raw,    p) {
        p = ""
        if (match(raw, /path=[^[:space:];}]+/)) {
            p = substr(raw, RSTART + 5, RLENGTH - 5)
        } else {
            split(raw, parts, /[[:space:]]+/)
            p = parts[1]
        }
        gsub(/^[-@+!:"]+/, "", p)
        gsub(/"$/, "", p)
        return p
    }
    function flush_unit(    is_act, ep, dn, st_type) {
        if (u_id == "") return
        is_act = (u_active == "active" || u_sub == "running") ? 1 : 0
        if (only_act == 1 && is_act == 0) return
        ep = clean_exec(u_exec)
        dn = (u_desc != "") ? u_desc : u_id
        st_type = (u_ufs != "") ? u_ufs : "unknown"
        gsub(/\t/, " ", dn)
        printf "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", u_id, dn, u_active, u_sub, st_type, is_act, (ep != "" ? ep : "-"), (u_frag != "" ? u_frag : "-") >> out_f
    }
    BEGIN { u_id=""; u_desc=""; u_active=""; u_sub=""; u_ufs=""; u_exec=""; u_frag="" }
    /^[[:space:]]*$/ {
        flush_unit()
        u_id=""; u_desc=""; u_active=""; u_sub=""; u_ufs=""; u_exec=""; u_frag=""
        next
    }
    /^Id=/            { u_id     = substr($0, 4); next }
    /^Description=/   { u_desc   = substr($0, 13); next }
    /^ActiveState=/   { u_active = substr($0, 13); next }
    /^SubState=/      { u_sub    = substr($0, 10); next }
    /^UnitFileState=/ { u_ufs    = substr($0, 15); next }
    /^ExecStart=/     { if (u_exec == "") u_exec = substr($0, 11); next }
    /^FragmentPath=/  { u_frag   = substr($0, 14); next }
    END { flush_unit() }' "$show_file"
}

# Çalıştırılabilir dosyanın (veya unit dosyasının) hangi distro paketine ait olduğunu bulur: "pkg|version" veya "|"
# Modern dağıtımlardaki usr-merge (/usr/bin <-> /bin, /usr/sbin <-> /sbin, /usr/lib <-> /lib) yollarını birlikte dener
resolve_binary_package_owner() {
    local bin_path="${1:-}"
    if [[ -z "$bin_path" ]]; then
        printf '|'
        return 0
    fi

    if [[ -n "${SK_PKG_OWNER_CACHE[$bin_path]+x}" ]]; then
        printf '%s' "${SK_PKG_OWNER_CACHE[$bin_path]}"
        return 0
    fi

    local resolved="$bin_path"
    if [[ -e "$bin_path" ]] && has_cmd readlink; then
        resolved="$(readlink -f "$bin_path" 2>/dev/null || echo "$bin_path")"
    fi

    # Aday yol listesi (orijinal, çözümlenmiş ve usr-merge eşdeğerleri)
    local cand_paths=()
    local p
    for p in "$bin_path" "$resolved"; do
        [[ -z "$p" ]] && continue
        cand_paths+=( "$p" )
        case "$p" in
            /usr/sbin/*)  cand_paths+=( "/sbin/${p#/usr/sbin/}" ) ;;
            /sbin/*)      cand_paths+=( "/usr/sbin/${p#/sbin/}" ) ;;
            /usr/bin/*)   cand_paths+=( "/bin/${p#/usr/bin/}" ) ;;
            /bin/*)       cand_paths+=( "/usr/bin/${p#/bin/}" ) ;;
            /usr/lib/*)   cand_paths+=( "/lib/${p#/usr/lib/}" ) ;;
            /lib/*)       cand_paths+=( "/usr/lib/${p#/lib/}" ) ;;
            /usr/lib64/*) cand_paths+=( "/lib64/${p#/usr/lib64/}" ) ;;
            /lib64/*)     cand_paths+=( "/usr/lib64/${p#/lib64/}" ) ;;
        esac
    done

    local pkg="" ver=""
    case "$SYS_PKG_MANAGER" in
        apt)
            if has_cmd dpkg-query; then
                local out=""
                for p in "${cand_paths[@]}"; do
                    out="$(LC_ALL=C dpkg-query -S "$p" 2>/dev/null || true)"
                    [[ -n "$out" ]] && break
                done
                if [[ -n "$out" ]]; then
                    pkg="$(printf '%s\n' "$out" | head -n1 | awk -F':' '{print $1}' | awk -F',' '{print $1}' | tr -d '[:space:]')"
                    if [[ -n "$pkg" ]]; then
                        ver="$(LC_ALL=C dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null || true)"
                    fi
                fi
            fi
            ;;
        dnf|yum|zypper|rpm-ostree)
            if has_cmd rpm; then
                local out=""
                for p in "${cand_paths[@]}"; do
                    out="$(LC_ALL=C rpm -qf --qf '%{NAME}|%{EVR}' "$p" 2>/dev/null || true)"
                    if [[ "$out" == *"|"* && "$out" != *"not owned"* ]]; then
                        pkg="${out%%|*}"
                        ver="${out#*|}"
                        break
                    fi
                done
            fi
            ;;
        pacman)
            if has_cmd pacman; then
                local out=""
                for p in "${cand_paths[@]}"; do
                    out="$(LC_ALL=C pacman -Qo "$p" 2>/dev/null || true)"
                    if [[ "$out" =~ is\ owned\ by\ ([^[:space:]]+)\ ([^[:space:]]+) ]]; then
                        pkg="${BASH_REMATCH[1]}"
                        ver="${BASH_REMATCH[2]}"
                        break
                    fi
                done
            fi
            ;;
        apk)
            if has_cmd apk; then
                local out=""
                for p in "${cand_paths[@]}"; do
                    out="$(LC_ALL=C apk info --who-owns "$p" 2>/dev/null || true)"
                    if [[ "$out" =~ is\ owned\ by\ (.+)$ ]]; then
                        local full="${BASH_REMATCH[1]}"
                        if [[ "$full" =~ ^(.+)-([0-9][^-]*(-r[0-9]+)?)$ ]]; then
                            pkg="${BASH_REMATCH[1]}"
                            ver="${BASH_REMATCH[2]}"
                        else
                            pkg="$full"
                        fi
                        break
                    fi
                done
            fi
            ;;
        xbps)
            if has_cmd xbps-query; then
                local out=""
                for p in "${cand_paths[@]}"; do
                    out="$(LC_ALL=C xbps-query -o "$p" 2>/dev/null || true)"
                    if [[ -n "$out" ]]; then
                        local full
                        full="$(printf '%s\n' "$out" | head -n1 | awk -F':' '{print $1}' | tr -d '[:space:]')"
                        if [[ "$full" =~ ^(.+)-([0-9][^-]*)$ ]]; then
                            pkg="${BASH_REMATCH[1]}"
                            ver="${BASH_REMATCH[2]}"
                        else
                            pkg="$full"
                        fi
                        break
                    fi
                done
            fi
            ;;
        portage)
            if has_cmd equery; then
                local out=""
                for p in "${cand_paths[@]}"; do
                    out="$(LC_ALL=C equery -q b "$p" 2>/dev/null || true)"
                    if [[ -n "$out" ]]; then
                        local full
                        full="$(printf '%s\n' "$out" | head -n1 | tr -d '[:space:]')"
                        if [[ "$full" =~ ^(.+)-([0-9][^-]*)$ ]]; then
                            pkg="${BASH_REMATCH[1]}"
                            ver="${BASH_REMATCH[2]}"
                        else
                            pkg="$full"
                        fi
                        break
                    fi
                done
            fi
            ;;
    esac

    local res="${pkg}|${ver}"
    SK_PKG_OWNER_CACHE["$bin_path"]="$res"
    printf '%s' "$res"
}

# Bilinen Linux servis/daemon'larını NVD CPE 2.3 (vendor|product|label|keyword|restart|is_known) olarak eşler
resolve_service_cpe_hint() {
    local blob_lower
    blob_lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"

    case "$blob_lower" in
        *sshd*|*openssh*)              printf 'openbsd|openssh|OpenSSH Server|OpenSSH|Muhtemel|1' ;;
        *nginx*)                       printf 'f5|nginx|NGINX|nginx|Hayır|1' ;;
        *apache2*|*httpd*)             printf 'apache|http_server|Apache HTTP Server|Apache HTTP Server|Hayır|1' ;;
        *postgres*)                    printf 'postgresql|postgresql|PostgreSQL|PostgreSQL|Hayır|1' ;;
        *mariadb*|*mariadbd*)          printf 'mariadb|mariadb|MariaDB|MariaDB|Hayır|1' ;;
        *mysqld*|*mysql*)              printf 'oracle|mysql|MySQL Server|MySQL|Hayır|1' ;;
        *mongod*|*mongodb*)            printf 'mongodb|mongodb|MongoDB|MongoDB|Hayır|1' ;;
        *redis-server*|*redis*)        printf 'redis|redis|Redis|Redis|Hayır|1' ;;
        *dockerd*|*docker.service*)    printf 'docker|docker|Docker Engine|Docker Engine|Muhtemel|1' ;;
        *containerd*)                  printf 'linuxfoundation|containerd|containerd|containerd|Muhtemel|1' ;;
        *haproxy*)                     printf 'haproxy|haproxy|HAProxy|HAProxy|Hayır|1' ;;
        *caddy*)                       printf 'caddyserver|caddy|Caddy Server|Caddy|Hayır|1' ;;
        *grafana*)                     printf 'grafana|grafana|Grafana|Grafana|Hayır|1' ;;
        *prometheus*)                  printf 'prometheus|prometheus|Prometheus|Prometheus|Hayır|1' ;;
        *jenkins*)                     printf 'jenkins|jenkins|Jenkins|Jenkins|Hayır|1' ;;
        *tomcat*)                      printf 'apache|tomcat|Apache Tomcat|Apache Tomcat|Hayır|1' ;;
        *zabbix*)                      printf 'zabbix|zabbix|Zabbix|Zabbix|Hayır|1' ;;
        *named*|*bind9*)               printf 'isc|bind|ISC BIND DNS|ISC BIND|Hayır|1' ;;
        *postfix*)                     printf 'postfix|postfix|Postfix|Postfix|Hayır|1' ;;
        *dovecot*)                     printf 'dovecot|dovecot|Dovecot|Dovecot|Hayır|1' ;;
        *smbd*|*samba*)                printf 'samba|samba|Samba|Samba|Hayır|1' ;;
        *squid*)                       printf 'squid-cache|squid|Squid Proxy|Squid|Hayır|1' ;;
        *fail2ban*)                    printf 'fail2ban|fail2ban|Fail2ban|Fail2ban|Hayır|1' ;;
        *openvpn*)                     printf 'openvpn|openvpn|OpenVPN|OpenVPN|Muhtemel|1' ;;
        *wireguard*|*wg-quick*)        printf 'wireguard|wireguard|WireGuard|WireGuard|Muhtemel|1' ;;
        *tailscaled*|*tailscale*)      printf 'tailscale|tailscale|Tailscale|Tailscale|Hayır|1' ;;
        *warp-svc*|*cloudflare*warp*)  printf 'cloudflare|warp|Cloudflare WARP|Cloudflare WARP|Muhtemel|1' ;;
        *ollama*)                      printf 'ollama|ollama|Ollama|Ollama|Hayır|1' ;;
        *elasticsearch*)               printf 'elastic|elasticsearch|Elasticsearch|Elasticsearch|Hayır|1' ;;
        *rabbitmq*)                    printf 'vmware|rabbitmq|RabbitMQ|RabbitMQ|Hayır|1' ;;
        *vault*)                       printf 'hashicorp|vault|HashiCorp Vault|HashiCorp Vault|Hayır|1' ;;
        *traefik*)                     printf 'traefik|traefik|Traefik|Traefik|Hayır|1' ;;
        *zerotier*)                    printf 'zerotier|zerotier|ZeroTier|ZeroTier|Muhtemel|1' ;;
        *)                             printf '||||Bilinmiyor|0' ;;
    esac
}

# Repo dışı bilinen binary'ler için güvenli sürüm okuma (yalnızca --version / -v destekleyen güvenli ikililer)
probe_nonrepo_binary_version() {
    local bin_path="$1"
    local base_name
    base_name="$(basename "$bin_path" 2>/dev/null | tr '[:upper:]' '[:lower:]')"

    [[ ! -x "$bin_path" ]] && return 0

    local out=""
    case "$base_name" in
        nginx|caddy|haproxy|dockerd|containerd|traefik|prometheus|grafana-server|ollama|tailscaled|warp-svc|redis-server|mongod|postgres|mysqld|mariadbd|vault|envoy|node_exporter)
            if has_cmd timeout; then
                out="$(timeout 2 "$bin_path" --version 2>&1 || timeout 2 "$bin_path" -v 2>&1 || true)"
            fi
            ;;
    esac

    if [[ -n "$out" ]]; then
        normalize_upstream_version "$(printf '%s\n' "$out" | head -n1)"
    fi
}

# Makinedeki servisleri keşfeder -> services.tsv
discover_linux_services() {
    local only_active="${1:-0}"
    local out_svcs="${SK_WORKDIR}/services.tsv"
    local raw_svcs="${SK_WORKDIR}/services_raw.tsv"
    : > "$out_svcs"
    : > "$raw_svcs"

    SVC_DISCOVERY_SOURCE="Bilinmiyor"

    if [[ "$SYS_INIT_SYSTEM" == "systemd" ]] && has_cmd systemctl; then
        SVC_DISCOVERY_SOURCE="systemd (${SYS_PKG_MANAGER})"
        local units_tmp="${SK_WORKDIR}/systemd_units.txt"
        LC_ALL=C systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null \
            | awk '{ u=$1; sub(/^[^a-zA-Z0-9@_.-]+/, "", u); if (u ~ /\.service$/) print u }' \
            | sort -u > "$units_tmp" || true

        if [[ -s "$units_tmp" ]]; then
            local show_tmp="${SK_WORKDIR}/systemd_show.txt"
            : > "$show_tmp"
            # 100'er birimlik gruplarla hızlı systemctl show
            xargs -n 100 systemctl show --property=Id,Description,ActiveState,SubState,UnitFileState,ExecStart,FragmentPath -- < "$units_tmp" 2>/dev/null > "$show_tmp" || true
            parse_systemctl_show_output "$show_tmp" "$only_active" "$raw_svcs"
        fi
    elif [[ "$SYS_INIT_SYSTEM" == "openrc" ]] && has_cmd rc-status; then
        SVC_DISCOVERY_SOURCE="OpenRC (${SYS_PKG_MANAGER})"
        LC_ALL=C rc-status -a 2>/dev/null | awk -v only_act="$only_active" '
        /\[.*\]/ {
            name = $1
            act = ($0 ~ /started/) ? 1 : 0
            st = (act == 1) ? "active" : "inactive"
            if (only_act == 1 && act == 0) next
            printf "%s\t%s\t%s\t%s\tenabled\t%d\t/etc/init.d/%s\n", name, name, st, st, act, name
        }' > "$raw_svcs" || true
    elif [[ "$SYS_INIT_SYSTEM" == "runit" ]] && [[ -d /var/service ]]; then
        SVC_DISCOVERY_SOURCE="runit (${SYS_PKG_MANAGER})"
        local svc_dir
        for svc_dir in /var/service/*; do
            [[ ! -d "$svc_dir" ]] && continue
            local sname st="inactive" act=0 run_file="${svc_dir}/run"
            sname="$(basename "$svc_dir")"
            if has_cmd sv && sv status "$svc_dir" 2>/dev/null | grep -q '^run:'; then
                st="active"; act=1
            fi
            if [[ "$only_active" -eq 1 && "$act" -eq 0 ]]; then continue; fi
            printf '%s\t%s\t%s\t%s\tenabled\t%d\t%s\t%s\n' "$sname" "$sname" "$st" "$st" "$act" "$run_file" "$run_file" >> "$raw_svcs"
        done
    elif [[ -d /etc/init.d ]]; then
        SVC_DISCOVERY_SOURCE="SysVinit (${SYS_PKG_MANAGER})"
        local script
        for script in /etc/init.d/*; do
            [[ ! -f "$script" || ! -x "$script" ]] && continue
            local sname
            sname="$(basename "$script")"
            [[ "$sname" == "README" || "$sname" == "rc" || "$sname" == "rcS" || "$sname" == "functions" ]] && continue
            printf '%s\t%s\tunknown\tunknown\tsysv\t0\t%s\n' "$sname" "$sname" "$script" >> "$raw_svcs"
        done
    fi

    # Yerel / repo dışı paket setini yükle (non_repo.tsv'den)
    local local_pkg_list="${SK_WORKDIR}/local_pkgs.txt"
    awk -F'\t' '$3 ~ /Repo Dışı|AUR|Alternatif/ { print $1 }' "${SK_WORKDIR}/non_repo.tsv" 2>/dev/null | sort -u > "$local_pkg_list"

    # Her servis için paket sahipliğini ve repo yönetim durumunu çözümle
    local unit desc state sub start_t is_act exec_p frag_p
    while IFS=$'\t' read -r unit desc state sub start_t is_act exec_p frag_p; do
        [[ "$exec_p" == "-" ]] && exec_p=""
        [[ "${frag_p:-}" == "-" ]] && frag_p=""
        local owner_info own_pkg own_ver is_repo_mgr=0 is_tp=0

        if [[ -n "$exec_p" ]]; then
            owner_info="$(resolve_binary_package_owner "$exec_p")"
            own_pkg="${owner_info%%|*}"
            own_ver="${owner_info#*|}"
        else
            own_pkg=""
            own_ver=""
        fi

        # ExecStart paketle eşleşmediyse systemd unit dosyasının (FragmentPath) paket sahipliğini kontrol et
        if [[ -z "$own_pkg" && -n "${frag_p:-}" ]]; then
            owner_info="$(resolve_binary_package_owner "$frag_p")"
            own_pkg="${owner_info%%|*}"
            own_ver="${owner_info#*|}"
        fi

        if [[ -n "$own_pkg" ]]; then
            # Eğer paket non_repo (yerel .deb / AUR / extra) listesindeyse repo dışı say!
            if grep -Fxq "$own_pkg" "$local_pkg_list" 2>/dev/null; then
                is_repo_mgr=0
                is_tp=1
            else
                is_repo_mgr=1
            fi
        elif [[ -n "$exec_p" ]]; then
            # Hiçbir distro paketine ait değil (/opt, /usr/local/bin, /snap, manuel binary)
            is_repo_mgr=0
            is_tp=1
            own_ver="$(probe_nonrepo_binary_version "$exec_p")"
        fi

        # Bilinen uygulama daemon'ları (nginx, postgres, docker vb.) repo yönetiminde olsa bile envantere dahil edilebilir
        local cpe_hint is_known_app
        cpe_hint="$(resolve_service_cpe_hint "${unit} ${desc} ${exec_p} ${own_pkg}")"
        is_known_app="${cpe_hint##*|}"
        if [[ "$is_known_app" == "1" ]]; then
            is_tp=1
        fi

        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n' \
            "$(sanitize_tsv_field "$unit")" \
            "$(sanitize_tsv_field "$desc")" \
            "$state" "$sub" "$start_t" "$is_act" \
            "$(sanitize_tsv_field "${exec_p:--}")" \
            "$(sanitize_tsv_field "${own_pkg:--}")" \
            "$(sanitize_tsv_field "${own_ver:--}")" \
            "$is_repo_mgr" "$is_tp" >> "$out_svcs"

        # Repo dışı çalışan/kurulu servisleri doğrudan non_repo.tsv'ye ekle!
        if [[ "$is_repo_mgr" -eq 0 && -n "$exec_p" ]]; then
            # Yalnızca standart /usr/bin/env, /bin/sh, /bin/true gibi yardımcı sarmalayıcıları filtrele
            if [[ "$exec_p" != "/bin/true" && "$exec_p" != "/usr/bin/true" && "$exec_p" != "/bin/false" ]]; then
                local nr_reason nr_action nr_cat nr_ver
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    nr_cat="Non-Repo Service"
                    nr_ver="${own_ver:-Unknown}"
                    if [[ "$exec_p" == /snap/* ]]; then
                        nr_reason="Snap service ($exec_p) - outside distro (${SYS_PKG_MANAGER}) repo"
                        nr_action="Update with: sudo snap refresh"
                    elif [[ -n "$own_pkg" ]]; then
                        nr_reason="Local/non-repo package service (package: ${own_pkg}, path: ${exec_p})"
                        nr_action="Update vendor package manually or add official repository"
                    else
                        nr_reason="Not owned by any distro (${SYS_PKG_MANAGER}) package (path: ${exec_p})"
                        nr_action="Update manually or via vendor update mechanism"
                    fi
                else
                    nr_cat="Repo Dışı Servis"
                    nr_ver="${own_ver:-Bilinmiyor}"
                    if [[ "$exec_p" == /snap/* ]]; then
                        nr_reason="Snap servisi ($exec_p) - distro (${SYS_PKG_MANAGER}) reposu dışında"
                        nr_action="sudo snap refresh ile güncelleyin"
                    elif [[ -n "$own_pkg" ]]; then
                        nr_reason="Yerel/repo dışı paket servisi (paket: ${own_pkg}, yol: ${exec_p})"
                        nr_action="Üretici paketini manuel güncelleyin veya resmi depoyu ekleyin"
                    else
                        nr_reason="Hiçbir distro (${SYS_PKG_MANAGER}) paketine ait değil (yol: ${exec_p})"
                        nr_action="Manuel veya üretici güncelleme mekanizması ile güncelleyin"
                    fi
                fi
                printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
                    "$unit" "$nr_ver" "$nr_cat" "$SVC_DISCOVERY_SOURCE" "$nr_reason" "$nr_action" >> "${SK_WORKDIR}/non_repo.tsv"
            fi
        fi
    done < "$raw_svcs"
}

# NVD API v2.0 yanıtından CPE sürüm aralığına göre etkilenen CVE'leri çıkarır (jq öncelikli, python3 yedekli)
evaluate_nvd_json_for_product() {
    local nvd_json="$1"
    local vendor="$2"
    local product="$3"
    local installed_ver="$4"
    local out_matches="$5"

    if [[ ! -s "$nvd_json" ]]; then
        return 0
    fi
    if ! has_cmd jq && ! has_cmd python3; then
        return 0
    fi

    # NVD JSON'dan ilgili vendor:product CPE eşleşmelerini çıkar:
    # cve_id \t severity \t cvss \t cpe_ver \t vStartInc \t vStartExc \t vEndInc \t vEndExc \t desc
    local candidates="${SK_WORKDIR}/nvd_candidates.tsv"
    : > "$candidates"

    if has_cmd jq; then
        jq -r --arg v "$vendor" --arg p "$product" '
            (.vulnerabilities // [])[] | .cve as $c |
            ($c.id // "") as $id |
            (
                ($c.metrics.cvssMetricV31[0] // $c.metrics.cvssMetricV30[0] // $c.metrics.cvssMetricV2[0] // null)
            ) as $m |
            (($m.cvssData.baseScore // "-") | tostring) as $score |
            (
                (($m.cvssData.baseSeverity // $m.baseSeverity // "Bilinmiyor") | ascii_upcase)
                | if . == "CRITICAL" then "Critical"
                  elif . == "HIGH" then "Important"
                  elif . == "MEDIUM" then "Moderate"
                  elif . == "LOW" then "Low"
                  else "Bilinmiyor" end
            ) as $sev |
            (([($c.descriptions // [])[] | select(.lang == "en") | .value][0] // "Açıklama yok") | gsub("[\r\n\t]+"; " ")) as $desc |
            ($c.configurations // [])[] | (.nodes // [])[] | (.cpeMatch // [])[] |
            select(.vulnerable == true) |
            (.criteria // "") as $crit |
            ($crit | split(":")) as $parts |
            select(($parts | length) >= 6) |
            select(($v == "" or $parts[3] == $v) and ($p == "" or $parts[4] == $p or ($parts[4] | contains($p)))) |
            [
                $id, $sev, $score, ($parts[5] // "*"),
                (.versionStartIncluding // "-"),
                (.versionStartExcluding // "-"),
                (.versionEndIncluding // "-"),
                (.versionEndExcluding // "-"),
                ($desc[0:180])
            ] | @tsv
        ' "$nvd_json" 2>/dev/null > "$candidates" || true
    elif has_cmd python3; then
        python3 - "$nvd_json" "$vendor" "$product" <<'PYEOF' 2>/dev/null > "$candidates" || true
import json, sys, re
path, v, p = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8", errors="ignore") as f:
    data = json.load(f)
sev_map = {"CRITICAL": "Critical", "HIGH": "Important", "MEDIUM": "Moderate", "LOW": "Low"}
for wrap in data.get("vulnerabilities") or []:
    c = wrap.get("cve") or {}
    cid = c.get("id") or ""
    metrics = c.get("metrics") or {}
    m = None
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(k)
        if arr:
            m = arr[0]; break
    cvss = (m.get("cvssData") or {}) if m else {}
    score = str(cvss.get("baseScore")) if cvss.get("baseScore") is not None else "-"
    raw_sev = str(cvss.get("baseSeverity") or (m.get("baseSeverity") if m else "") or "Bilinmiyor").upper()
    sev = sev_map.get(raw_sev, "Bilinmiyor")
    desc = "Açıklama yok"
    for d in c.get("descriptions") or []:
        if d.get("lang") == "en" and d.get("value"):
            desc = re.sub(r"[\r\n\t]+", " ", d["value"])[:180]; break
    for cfg in c.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for cm in node.get("cpeMatch") or []:
                if not cm.get("vulnerable"): continue
                parts = (cm.get("criteria") or "").split(":")
                if len(parts) < 6: continue
                if v and parts[3] != v: continue
                if p and parts[4] != p and p not in parts[4]: continue
                row = [
                    cid, sev, score, parts[5] or "*",
                    cm.get("versionStartIncluding") or "-",
                    cm.get("versionStartExcluding") or "-",
                    cm.get("versionEndIncluding") or "-",
                    cm.get("versionEndExcluding") or "-",
                    desc
                ]
                print("\t".join(row))
PYEOF
    fi

    [[ ! -s "$candidates" ]] && return 0

    local norm_inst=""
    if [[ -n "$installed_ver" && "$installed_ver" != "Bilinmiyor" ]]; then
        norm_inst="$(normalize_upstream_version "$installed_ver")"
    fi

    local cve sev score cpe_v vsi vse vei vee desc
    while IFS=$'\t' read -r cve sev score cpe_v vsi vse vei vee desc; do
        [[ "$vsi" == "-" ]] && vsi=""
        [[ "$vse" == "-" ]] && vse=""
        [[ "$vei" == "-" ]] && vei=""
        [[ "$vee" == "-" ]] && vee=""
        local matched=0 verified=0 fix_hint="Üretici güncellemesi" reason=""

        if [[ -z "$norm_inst" ]]; then
            matched=1; verified=0
            [[ -n "$vee" ]] && fix_hint=">= ${vee}" || fix_hint="Güncel sürüm"
            reason="Ürün eşleşti (${vendor}:${product}), yerel sürüm doğrulanamadı"
        elif [[ "$cpe_v" != "*" && "$cpe_v" != "-" ]]; then
            local cmp_eq
            cmp_eq="$(compare_versions "$norm_inst" "$cpe_v")"
            if [[ "$cmp_eq" -eq 0 ]]; then
                matched=1; verified=1
                fix_hint="> ${cpe_v}"
                reason="Kurulu sürüm (${norm_inst}) savunmasız sürümle (${cpe_v}) eşleşiyor"
            fi
        elif [[ -n "$vsi" || -n "$vse" || -n "$vei" || -n "$vee" ]]; then
            local in_range=1 c
            if [[ -n "$vsi" ]]; then
                c="$(compare_versions "$norm_inst" "$vsi")"
                (( c < 0 )) && in_range=0
            fi
            if (( in_range == 1 )) && [[ -n "$vse" ]]; then
                c="$(compare_versions "$norm_inst" "$vse")"
                (( c <= 0 )) && in_range=0
            fi
            if (( in_range == 1 )) && [[ -n "$vei" ]]; then
                c="$(compare_versions "$norm_inst" "$vei")"
                (( c > 0 )) && in_range=0
            fi
            if (( in_range == 1 )) && [[ -n "$vee" ]]; then
                c="$(compare_versions "$norm_inst" "$vee")"
                (( c >= 0 )) && in_range=0
            fi

            if (( in_range == 1 )); then
                matched=1; verified=1
                if [[ -n "$vee" ]]; then
                    fix_hint=">= ${vee}"
                    reason="Kurulu sürüm (${norm_inst}) savunmasız aralıkta (< ${vee})"
                elif [[ -n "$vei" ]]; then
                    fix_hint="> ${vei}"
                    reason="Kurulu sürüm (${norm_inst}) savunmasız aralıkta (<= ${vei})"
                else
                    reason="Kurulu sürüm (${norm_inst}) etkilenen aralıkta"
                fi
            fi
        fi

        if (( matched == 1 )); then
            local st_val="Kontrol Et"
            (( verified == 1 )) && st_val="Eksik"
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$cve" "$sev" "$score" "$st_val" "$fix_hint" "$reason" "$desc" >> "$out_matches"
        fi
    done < "$candidates"
}

# Ana Servis Envanteri + Maruziyet + NVD CVE Taraması
run_service_cve_scan() {
    SVC_SCAN_ERROR=""
    SVC_TOTAL_COUNT=0
    SVC_ACTIVE_COUNT=0
    SVC_REPO_MANAGED_COUNT=0
    SVC_NON_REPO_COUNT=0
    SVC_TP_PRODUCT_COUNT=0
    SVC_MISSING_FINDINGS=0
    SVC_EXPOSURE_COUNT=0

    discover_linux_services "${OPT_ONLY_ACTIVE_SERVICES:-0}"

    local svcs_file="${SK_WORKDIR}/services.tsv"
    local exp_file="${SK_WORKDIR}/svc_exposure.tsv"
    local tp_prods="${SK_WORKDIR}/tp_products.tsv"
    local tp_finds="${SK_WORKDIR}/tp_findings.tsv"
    : > "$exp_file"
    : > "$tp_prods"
    : > "$tp_finds"

    SVC_TOTAL_COUNT="$(count_lines "$svcs_file")"
    SVC_ACTIVE_COUNT="$(awk -F'\t' '$6 == 1 { c++ } END { print c+0 }' "$svcs_file")"
    SVC_REPO_MANAGED_COUNT="$(awk -F'\t' '$10 == 1 { c++ } END { print c+0 }' "$svcs_file")"
    SVC_NON_REPO_COUNT="$(awk -F'\t' '$10 == 0 && $7 != "" && $7 != "-" { c++ } END { print c+0 }' "$svcs_file")"

    # 1. Distro Repo CVE / Güncelleme -> Servis Maruziyet Analizi
    if [[ -s "${SK_WORKDIR}/os_cves.tsv" && -s "$svcs_file" ]]; then
        awk -F'\t' -v sf="$svcs_file" -v out_e="$exp_file" '
        BEGIN {
            while ((getline l < sf) > 0) {
                split(l, s, "\t")
                pkg = s[8]
                if (pkg == "" || pkg == "-") continue
                unit = s[1]; st = s[3]; act = s[6] + 0
                entry = unit " [" st "]"
                pkg_svcs[pkg] = (pkg in pkg_svcs) ? (pkg_svcs[pkg] ", " entry) : entry
                if (act == 1) pkg_active[pkg] = 1
            }
            close(sf)
        }
        {
            cve = $1; sev = $2; pkg = $4; fixv = $6
            if (pkg in pkg_svcs) {
                exp_lvl = (pkg in pkg_active) ? "Yüksek (Servis Aktif)" : "Orta (Servis Kurulu / Pasif)"
                printf "%s\t%s\t%s\t%s\t%s\t%s\n", cve, pkg, pkg_svcs[pkg], exp_lvl, sev, fixv >> out_e
            }
        }' "${SK_WORKDIR}/os_cves.tsv"
    fi
    SVC_EXPOSURE_COUNT="$(count_lines "$exp_file")"

    # 2. 3. Parti / Repo Dışı ve Bilinen Uygulama Servisleri Ürün Listesi
    local up_pkgs_list="${SK_WORKDIR}/up_pkg_names.txt"
    awk -F'\t' '{ print $1 }' "${SK_WORKDIR}/upgradable.tsv" 2>/dev/null | sort -u > "$up_pkgs_list"

    declare -A seen_tp=()
    local unit desc state sub start_t is_act exec_p own_pkg own_ver is_repo_mgr is_tp
    while IFS=$'\t' read -r unit desc state sub start_t is_act exec_p own_pkg own_ver is_repo_mgr is_tp; do
        [[ "$is_tp" -ne 1 ]] && continue
        [[ "$exec_p" == "-" ]] && exec_p=""
        [[ "$own_pkg" == "-" ]] && own_pkg=""
        [[ "$own_ver" == "-" ]] && own_ver=""

        local hint vendor prod label kw rst is_known
        hint="$(resolve_service_cpe_hint "${unit} ${desc} ${exec_p} ${own_pkg}")"
        IFS='|' read -r vendor prod label kw rst is_known <<< "$hint"

        if [[ -z "$label" ]]; then
            label="${own_pkg:-$unit}"
            kw="$label"
        fi

        local dedup_key="${vendor:-$label}:${prod:-$unit}:${own_ver}"
        if [[ -n "${seen_tp[$dedup_key]+x}" ]]; then
            continue
        fi
        seen_tp["$dedup_key"]=1

        local repo_updatable=0
        if [[ "$is_repo_mgr" -eq 1 && -n "$own_pkg" ]] && grep -Fxq "$own_pkg" "$up_pkgs_list" 2>/dev/null; then
            repo_updatable=1
        fi

        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n' \
            "$unit" "$state" "$is_act" "${vendor:--}" "${prod:--}" "$label" "$kw" \
            "${own_ver:-Bilinmiyor}" "${own_pkg:--}" "$is_repo_mgr" "$repo_updatable" \
            "$rst" "$is_known" "${exec_p:--}" >> "$tp_prods"
    done < "$svcs_file"

    SVC_TP_PRODUCT_COUNT="$(count_lines "$tp_prods")"

    # 3. NVD API v2.0 Sorgusu (Öncelik: Repo dışı bilinen CPE > Aktif > Sürümü belli)
    if [[ "${OPT_SKIP_NVD:-0}" -eq 0 ]] && (( OPT_MAX_NVD_SERVICES > 0 || ${#OPT_OFFLINE_NVD} > 0 )) && [[ -s "$tp_prods" ]]; then
        if ! has_cmd jq && ! has_cmd python3; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf 'Skipped NVD API v2.0 JSON parsing because neither jq nor python3 is installed.\n' >> "${SK_WORKDIR}/nvd_errors.txt"
            else
                printf 'jq veya python3 kurulu olmadığı için NVD API v2.0 JSON ayrıştırması atlandı.\n' >> "${SK_WORKDIR}/nvd_errors.txt"
            fi
        else
            local prioritized="${SK_WORKDIR}/tp_prioritized.tsv"
            # Yalnızca repo dışı (is_repo_managed == 0) bilinen CPE servisleri NVD ile sorgulanır.
            # Distro reposundaki paketler backport yama aldığı için üst sürüm NVD karşılaştırması yanlış pozitif üretir;
            # distro paketlerinin güvenlik analizi Adım 2 (OS repo/CVE + maruziyet analizi) tarafından yapılır.
            awk -F'\t' '$13 == 1 && $10 == 0 {
                p1 = ($3 == 1) ? 0 : 1
                p2 = ($8 != "" && $8 != "Bilinmiyor") ? 0 : 1
                printf "%d\t%d\t%s\n", p1, p2, $0
            }' "$tp_prods" | sort -t$'\t' -k1,1n -k2,2n | cut -f3- > "$prioritized"

            local nvd_cache_dir="${SK_CACHE_DIR}/nvd"
            mkdir -p "$nvd_cache_dir" 2>/dev/null || true

            local checked_cnt=0 live_calls=0
            local p_unit p_state p_act p_vendor p_prod p_label p_kw p_ver p_pkg p_repo p_up p_rst p_known p_exec
            while IFS=$'\t' read -r p_unit p_state p_act p_vendor p_prod p_label p_kw p_ver p_pkg p_repo p_up p_rst p_known p_exec; do
                if [[ -z "${OPT_OFFLINE_NVD:-}" ]] && (( checked_cnt >= OPT_MAX_NVD_SERVICES )); then
                    break
                fi

                checked_cnt=$(( checked_cnt + 1 ))
                printf '%s (%s)\n' "$p_label" "$p_ver" >> "${SK_WORKDIR}/nvd_checked.txt"

                local nvd_file=""
                if [[ -n "${OPT_OFFLINE_NVD:-}" ]]; then
                    if [[ ! -r "$OPT_OFFLINE_NVD" ]]; then
                        SVC_SCAN_ERROR="Çevrimdışı NVD JSON dosyası okunamadı: ${OPT_OFFLINE_NVD}"
                        return 1
                    fi
                    nvd_file="$OPT_OFFLINE_NVD"
                else
                    local safe_key
                    safe_key="$(printf '%s_%s' "$p_vendor" "$p_prod" | tr -c 'a-zA-Z0-9_-' '_')"
                    local is_dmz_nvd=0
                    if [[ ( "${SK_NET_MODE:-direct}" == "dmz" || "${SK_NET_MODE:-direct}" == "local_manual" ) && -n "${SK_DMZ_URL:-}" ]]; then
                        is_dmz_nvd=1
                        nvd_file="${nvd_cache_dir}/dmz_${safe_key}.json"
                    else
                        nvd_file="${nvd_cache_dir}/${safe_key}.json"
                    fi

                    if ! is_cache_fresh "$nvd_file"; then
                        if [[ "${SYS_HAS_HTTP:-0}" -eq 0 ]]; then
                            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                                printf '%s: curl/wget not found\n' "$p_label" >> "${SK_WORKDIR}/nvd_errors.txt"
                            else
                                printf '%s: curl/wget bulunamadı\n' "$p_label" >> "${SK_WORKDIR}/nvd_errors.txt"
                            fi
                            continue
                        fi
                        local api_url="" api_hdr=""
                        if [[ "$is_dmz_nvd" -eq 1 ]]; then
                            api_url="${SK_DMZ_URL}/api/v1/nvd/cves?virtualMatchString=cpe%3A2.3%3Aa%3A${p_vendor}%3A${p_prod}&resultsPerPage=40"
                        else
                            # API anahtarı yoksa NVD rate limit (5 istek / 30 sn) için bekle (POSIX/BusyBox uyumlu tamsayı)
                            if (( live_calls > 0 )) && [[ -z "${OPT_NVD_API_KEY:-}" ]]; then
                                sleep 2
                            fi
                            api_url="https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe%3A2.3%3Aa%3A${p_vendor}%3A${p_prod}&resultsPerPage=40"
                            [[ -n "${OPT_NVD_API_KEY:-}" ]] && api_hdr="apiKey: ${OPT_NVD_API_KEY}"
                        fi

                        log_verbose "NVD API sorgulanıyor: ${p_label} (${p_vendor}:${p_prod}) [${api_url}]..."
                        local tmp_nvd="${SK_WORKDIR}/nvd_tmp_${safe_key}.json"
                        if http_get "$api_url" "$tmp_nvd" "$api_hdr" 25 && [[ -s "$tmp_nvd" ]]; then
                            mv "$tmp_nvd" "$nvd_file"
                            live_calls=$(( live_calls + 1 ))
                        else
                            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                                printf '%s: NVD API query failed\n' "$p_label" >> "${SK_WORKDIR}/nvd_errors.txt"
                            else
                                printf '%s: NVD API sorgusu başarısız oldu\n' "$p_label" >> "${SK_WORKDIR}/nvd_errors.txt"
                            fi
                            continue
                        fi
                    else
                        log_verbose "NVD önbellekten okunuyor: ${nvd_file}"
                    fi
                fi

                local match_tmp="${SK_WORKDIR}/nvd_match_cur.tsv"
                : > "$match_tmp"
                evaluate_nvd_json_for_product "$nvd_file" "$p_vendor" "$p_prod" "$p_ver" "$match_tmp"

                if [[ -s "$match_tmp" ]]; then
                    local m_cve m_sev m_score m_st m_fix m_rsn m_desc
                    while IFS=$'\t' read -r m_cve m_sev m_score m_st m_fix m_rsn m_desc; do
                        if [[ "${OPT_ONLY_MISSING:-0}" -eq 1 && "$m_st" != "Eksik" ]]; then
                            continue
                        fi
                        local rem_text
                        if [[ "$p_up" -eq 1 ]]; then
                            rem_text="Distro reposundan güncelle (${SYS_PKG_MANAGER}: ${p_pkg})"
                        elif [[ "$p_repo" -eq 1 ]]; then
                            rem_text="Repoda yeni sürüm yok (${m_fix}) - distro yaması bekleniyor"
                        else
                            rem_text="Repo dışı manuel güncelleme (${m_fix})"
                        fi

                        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\thttps://nvd.nist.gov/vuln/detail/%s\t%s\t%s\t%s\t%s\n' \
                            "$m_cve" "$m_sev" "$m_score" "$p_label" "$p_unit" "$p_state" "$p_ver" \
                            "$m_st" "$rem_text" "$m_rsn" "$m_cve" "$p_up" "$p_pkg" "$p_rst" "$m_desc" >> "$tp_finds"

                        # Repo dışından güncelleme gerekiyorsa non_repo.tsv'ye de ekle
                        if [[ "$m_st" == "Eksik" && "$p_up" -eq 0 ]]; then
                            local nr_svc_cat="Repo Dışı Savunmasız Servis"
                            [[ "${SK_LANG:-tr}" == "en" ]] && nr_svc_cat="Non-Repo Vulnerable Service"
                            printf '%s (%s)\t%s\t%s\tNVD API v2.0\t%s (%s)\t%s\n' \
                                "$p_label" "$m_cve" "$p_ver" "$nr_svc_cat" "$m_rsn" "$p_unit" "$rem_text" >> "${SK_WORKDIR}/non_repo.tsv"
                        fi
                    done < "$match_tmp"
                fi
            done < "$prioritized"
        fi
    fi

    # 3. Parti bulgularını tekilleştir ve CVSS / CVE sırasına koy
    if [[ -s "$tp_finds" ]]; then
        local tmp_tp="${SK_WORKDIR}/tp_findings.sorted"
        awk -F'\t' '!seen[$4 "|" $1]++ {
            sc = ($3 == "-" || $3 == "") ? -1 : ($3 + 0)
            printf "%06.2f\t%s\n", (100 - sc), $0
        }' "$tp_finds" | sort -t$'\t' -k1,1n -k2,2 | cut -f2- > "$tmp_tp"
        mv "$tmp_tp" "$tp_finds"
    fi

    SVC_MISSING_FINDINGS="$(awk -F'\t' '$8 == "Eksik" { c++ } END { print c+0 }' "$tp_finds")"

    # Distro reposundan güncellenebilir ve gerçek CVE kodu tespit edilmiş servis paketlerini cve_targets.tsv ile senkronla
    if [[ -s "$tp_finds" && -s "${SK_WORKDIR}/upgradable.tsv" ]]; then
        awk -F'\t' -v upf="${SK_WORKDIR}/upgradable.tsv" -v tgtf="${SK_WORKDIR}/cve_targets.tsv" '
        BEGIN {
            while ((getline l < tgtf) > 0) {
                split(l, t, "\t")
                if (t[1] != "") existing[t[1]] = 1
            }
            close(tgtf)
            while ((getline l < upf) > 0) {
                split(l, u, "\t")
                if (u[1] != "") up_row[u[1]] = l
            }
            close(upf)
        }
        $8 == "Eksik" && $12 == 1 && $13 != "" && $13 != "-" && $1 ~ /^CVE-[0-9]{4}-[0-9]+$/ {
            pkg = $13
            if (!(pkg in existing) && (pkg in up_row)) {
                existing[pkg] = 1
                split(up_row[pkg], u, "\t")
                printf "%s\t%s\t%s\t%s\t%s\t1\t%s\t%s\t%s\t%s\n", u[1], u[2], u[3], u[4], u[5], u[7], u[8], $2, $1 >> tgtf
            }
        }' "$tp_finds"
        OS_CVE_TARGET_COUNT="$(count_lines "${SK_WORKDIR}/cve_targets.tsv")"
    fi

    NON_REPO_COUNT="$(awk -F'\t' '!seen[$1 "|" $3]++ { c++ } END { print c+0 }' "${SK_WORKDIR}/non_repo.tsv")"
    return 0
}

# ------------------------------------------------------------------------------
# Konsol Görüntüleme Fonksiyonları
# ------------------------------------------------------------------------------

show_service_cve_report() {
    local max_rows="${1:-${OPT_MAX_CVE_ROWS:-0}}"
    local exp_file="${SK_WORKDIR}/svc_exposure.tsv"
    local tp_finds="${SK_WORKDIR}/tp_findings.tsv"
    local nvd_chk="${SK_WORKDIR}/nvd_checked.txt"
    local nvd_err="${SK_WORKDIR}/nvd_errors.txt"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"

    local nvd_chk_cnt nvd_err_cnt exp_cnt tp_miss_cnt
    nvd_chk_cnt="$(count_lines "$nvd_chk")"
    nvd_err_cnt="$(count_lines "$nvd_err")"
    exp_cnt="$(count_lines "$exp_file")"
    tp_miss_cnt="$(awk -F'\t' '$8 == "Eksik" { c++ } END { print c+0 }' "$tp_finds")"

    local is_en_s=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_s=1
    local miss_c="$C_GREEN"; (( tp_miss_cnt > 0 || exp_cnt > 0 )) && miss_c="$C_RED"

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if (( is_en_s == 1 )); then
        printf '%b            Sk Checker - Service CVE & Exposure Report                  %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %b%-21s%b: %b%s%b\n' "$C_GRAY" "Discovery Source" "$C_RESET" "$C_DARKGRAY" "$SVC_DISCOVERY_SOURCE" "$C_RESET"
        printf '  %b%-21s%b: %b%d services (Active: %d, Repo: %d, Non-Repo: %d, NVD: %d)%b\n' \
            "$C_GRAY" "Scanned Services" "$C_RESET" "$C_WHITE" \
            "$SVC_TOTAL_COUNT" "$SVC_ACTIVE_COUNT" "$SVC_REPO_MANAGED_COUNT" "$SVC_NON_REPO_COUNT" "$nvd_chk_cnt" "$C_RESET"
        printf '  %b%-21s%b: %b%d (Exposure: %d, NVD Missing: %d)%b\n' \
            "$C_GRAY" "Service Security Risk" "$C_RESET" "$miss_c" $(( exp_cnt + tp_miss_cnt )) "$exp_cnt" "$tp_miss_cnt" "$C_RESET"
    else
        printf '%b            Sk Checker - Eksik Servis CVE ve Maruziyet Raporu           %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %b%-21s%b: %b%s%b\n' "$C_GRAY" "Keşif Kaynağı" "$C_RESET" "$C_DARKGRAY" "$SVC_DISCOVERY_SOURCE" "$C_RESET"
        printf '  %b%-21s%b: %b%d servis (Aktif: %d, Repo: %d, Repo Dışı: %d, NVD: %d)%b\n' \
            "$C_GRAY" "İncelenen Servisler" "$C_RESET" "$C_WHITE" \
            "$SVC_TOTAL_COUNT" "$SVC_ACTIVE_COUNT" "$SVC_REPO_MANAGED_COUNT" "$SVC_NON_REPO_COUNT" "$nvd_chk_cnt" "$C_RESET"
        printf '  %b%-21s%b: %b%d (Maruziyet: %d, NVD Eksik: %d)%b\n' \
            "$C_GRAY" "Servis Güvenlik Riski" "$C_RESET" "$miss_c" $(( exp_cnt + tp_miss_cnt )) "$exp_cnt" "$tp_miss_cnt" "$C_RESET"
    fi

    # 1. Distro Repo CVE -> Servis Maruziyet Analizi
    if (( exp_cnt > 0 )); then
        if (( is_en_s == 1 )); then
            printf '\n  %b[i] MISSING DISTRO CVE SERVICE EXPOSURE ANALYSIS:%b\n' "$C_YELLOW" "$C_RESET"
        else
            printf '\n  %b[i] EKSİK DİSTRO CVE SERVİS MARUZİYET ANALİZİ:%b\n' "$C_YELLOW" "$C_RESET"
        fi
        printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
        local e_cve e_pkg e_svcs e_lvl e_sev e_fix
        while IFS=$'\t' read -r e_cve e_pkg e_svcs e_lvl e_sev e_fix; do
            local lc="$C_GREEN"
            [[ "$e_lvl" == Yüksek* ]] && lc="$C_RED"
            [[ "$e_lvl" == Orta* ]] && lc="$C_YELLOW"
            if (( is_en_s == 1 )); then
                printf '  %b* %-18s | Package: %s (%s)%b\n' "$C_WHITE" "$e_cve" "$e_pkg" "$e_sev" "$C_RESET"
                printf '    %bService Status  : %s -> %b%s%b\n' "$C_GRAY" "$e_svcs" "$lc" "$e_lvl" "$C_RESET"
                printf '    %bTarget Repo Ver : %s%b\n' "$C_CYAN" "$e_fix" "$C_RESET"
            else
                printf '  %b* %-18s | Paket: %s (%s)%b\n' "$C_WHITE" "$e_cve" "$e_pkg" "$e_sev" "$C_RESET"
                printf '    %bServis Durumu   : %s -> %b%s%b\n' "$C_GRAY" "$e_svcs" "$lc" "$e_lvl" "$C_RESET"
                printf '    %bHedef Repo Sürüm: %s%b\n' "$C_CYAN" "$e_fix" "$C_RESET"
            fi
        done < "$exp_file"
    fi

    # 2. 3. Parti / NVD Servis Bulguları
    if (( tp_miss_cnt > 0 )); then
        if (( is_en_s == 1 )); then
            printf '\n  %b[!] MISSING 3RD-PARTY / DAEMON SERVICE CVE FINDINGS (NVD API v2.0):%b\n' "$C_RED" "$C_RESET"
            printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-16s %-10s %-5s %-18s %s%b\n' "$C_GRAY" "CVE" "SEVERITY" "CVSS" "PRODUCT / VER" "REMEDIATION" "$C_RESET"
        else
            printf '\n  %b[!] EKSİK 3. PARTİ / DAEMON SERVİS CVE BULGULARI (NVD API v2.0):%b\n' "$C_RED" "$C_RESET"
            printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-16s %-10s %-5s %-18s %s%b\n' "$C_GRAY" "CVE" "ÖNEM" "CVSS" "ÜRÜN / SÜRÜM" "ÇÖZÜM" "$C_RESET"
        fi
        local shown=0
        local f_cve f_sev f_cvss f_comp f_unit f_st f_ver f_stat f_rem f_rsn f_url f_up f_pkg f_rst f_title
        while IFS=$'\t' read -r f_cve f_sev f_cvss f_comp f_unit f_st f_ver f_stat f_rem f_rsn f_url f_up f_pkg f_rst f_title; do
            [[ "$f_stat" != "Eksik" ]] && continue
            if (( max_rows > 0 && shown >= max_rows )); then
                if (( is_en_s == 1 )); then
                    printf '  %b... and %d more missing finding(s).%b\n' "$C_DARKGRAY" $(( tp_miss_cnt - shown )) "$C_RESET"
                else
                    printf '  %b... ve %d eksik bulgu daha.%b\n' "$C_DARKGRAY" $(( tp_miss_cnt - shown )) "$C_RESET"
                fi
                break
            fi
            local sc="$C_GRAY"
            [[ "$f_sev" == "Critical" ]] && sc="$C_RED"
            [[ "$f_sev" == "Important" ]] && sc="$C_YELLOW"
            local p_str
            p_str="$(truncate_str "${f_comp} ${f_ver}" 17)"
            printf '  %b%-16s%b %b%-10s%b %b%-5s %-18s %s%b\n' \
                "$C_WHITE" "$f_cve" "$C_RESET" "$sc" "$f_sev" "$C_RESET" \
                "$C_GRAY" "$f_cvss" "$p_str" "$f_rem" "$C_RESET"
            shown=$(( shown + 1 ))
        done < "$tp_finds"
    elif (( nvd_chk_cnt > 0 && nvd_err_cnt == 0 )); then
        if (( is_en_s == 1 )); then
            printf '\n  %b[OK] No missing CVEs found across %d service(s) checked via NVD.%b\n' "$C_GREEN" "$nvd_chk_cnt" "$C_RESET"
        else
            printf '\n  %b[OK] NVD üzerinden taranan %d adet serviste eksik CVE bulunmadı.%b\n' "$C_GREEN" "$nvd_chk_cnt" "$C_RESET"
        fi
    fi

    if (( nvd_err_cnt > 0 )); then
        if (( is_en_s == 1 )); then
            printf '\n  %b[WARN] NVD query notes (%d):%b\n' "$C_YELLOW" "$nvd_err_cnt" "$C_RESET"
        else
            printf '\n  %b[UYARI] NVD sorgusu notları (%d adet):%b\n' "$C_YELLOW" "$nvd_err_cnt" "$C_RESET"
        fi
        head -n 3 "$nvd_err" | while IFS= read -r err_l; do
            printf '          %b- %s%b\n' "$C_DARKGRAY" "$err_l" "$C_RESET"
        done
    fi

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}

show_third_party_inventory() {
    local max_rows="${1:-0}"
    local tp_prods="${SK_WORKDIR}/tp_products.tsv"
    local nvd_cnt
    nvd_cnt="$(count_lines "${SK_WORKDIR}/nvd_checked.txt")"
    local total
    total="$(count_lines "$tp_prods")"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"
    local is_en_s=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_s=1

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if (( is_en_s == 1 )); then
        printf '%b          Sk Checker - 3rd-Party & Application Service Inventory        %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bTotal Products/Services: %d  |  Non-Repo Services: %d  |  NVD Checked: %d%b\n\n' \
            "$C_GRAY" "$total" "$SVC_NON_REPO_COUNT" "$nvd_cnt" "$C_RESET"
    else
        printf '%b          Sk Checker - 3. Parti ve Uygulama Servis Envanteri            %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bToplam Ürün/Servis: %d  |  Repo Dışı Servis: %d  |  NVD Taranan: %d%b\n\n' \
            "$C_GRAY" "$total" "$SVC_NON_REPO_COUNT" "$nvd_cnt" "$C_RESET"
    fi

    if (( total == 0 )); then
        if (( is_en_s == 1 )); then
            printf '  %bNo 3rd-party or application services found to display.%b\n' "$C_GRAY" "$C_RESET"
        else
            printf '  %bListelenecek 3. parti veya uygulama servisi bulunmadı.%b\n' "$C_GRAY" "$C_RESET"
        fi
        printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
        return 0
    fi

    if (( is_en_s == 1 )); then
        printf '  %b%-22s %-14s %-10s %-11s %s%b\n' "$C_GRAY" "PRODUCT / SERVICE" "VERSION" "STATE" "SOURCE" "SERVICE NAME" "$C_RESET"
    else
        printf '  %b%-22s %-14s %-10s %-11s %s%b\n' "$C_GRAY" "ÜRÜN / SERVİS" "SÜRÜM" "DURUM" "KAYNAK" "SERVİS ADI" "$C_RESET"
    fi
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local shown=0
    local u st act v p lbl kw ver pkg repo up rst kn ex
    while IFS=$'\t' read -r u st act v p lbl kw ver pkg repo up rst kn ex; do
        if (( max_rows > 0 && shown >= max_rows )); then
            if (( is_en_s == 1 )); then
                printf '  %b... and %d more product(s).%b\n' "$C_DARKGRAY" $(( total - shown )) "$C_RESET"
            else
                printf '  %b... ve %d ürün daha.%b\n' "$C_DARKGRAY" $(( total - shown )) "$C_RESET"
            fi
            break
        fi
        local lbl_s ver_s st_s src_txt src_c
        lbl_s="$(truncate_str "$lbl" 21)"
        ver_s="$(truncate_str "$ver" 13)"
        st_s="$(truncate_str "$st" 9)"
        if [[ "$repo" -eq 1 ]]; then
            src_txt="Distro Repo"; src_c="$C_GREEN"
        else
            if (( is_en_s == 1 )); then src_txt="Non-Repo"; else src_txt="Repo Dışı"; fi
            src_c="$C_YELLOW"
        fi
        printf '  %b%-22s %-14s %-10s%b %b%-11s%b %b%s%b\n' \
            "$C_WHITE" "$lbl_s" "$ver_s" "$st_s" "$C_RESET" "$src_c" "$src_txt" "$C_RESET" "$C_DARKGRAY" "$u" "$C_RESET"
        shown=$(( shown + 1 ))
    done < "$tp_prods"

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}
