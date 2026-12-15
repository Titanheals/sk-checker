#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Distro Repo, CVE ve Repo-Dışı Analiz (modules/cve_checker.sh)
# Desteklenen paket yöneticileri: apt, dnf, yum, zypper, pacman, apk
# ==============================================================================

# ------------------------------------------------------------------------------
# Pure Output Parsers (Test Edilebilir Ayrıştırıcılar)
# upgradable.tsv formatı:
#   pkg  current_ver  cand_ver  repo  arch  is_security  restart_label  requires_restart  severity  cves
# ------------------------------------------------------------------------------

parse_apt_simulation() {
    local sim_file="$1"
    local out_upgradable="$2"
    local out_non_repo="$3"
    local is_en_a=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_a=1

    awk -v out_up="$out_upgradable" -v out_nr="$out_non_repo" -v is_en="$is_en_a" '
    function restart_info(pkg,    p) {
        p = tolower(pkg)
        if (p ~ /^(linux-image|linux-generic|linux-virtual|linux-aws|linux-azure|linux-gcp|linux-lts|linux-zen|linux-hardened|kernel|intel-microcode|amd64-microcode|linux-firmware)/) {
            return "Evet\t1"
        }
        if (p ~ /^(systemd|glibc|libc6|libc-bin|dbus|udev|libudev|openssl|libssl|openssh-server|libpam|pam|docker|containerd|grub|shim)/) {
            return "Muhtemel\t1"
        }
        return "Hayır\t0"
    }
    BEGIN { in_kept = 0 }
    /^The following packages have been kept back:/ { in_kept = 1; next }
    in_kept == 1 {
        if ($0 ~ /^[[:space:]]+[^[:space:]]/) {
            n = split($0, toks, /[[:space:]]+/)
            for (i = 1; i <= n; i++) {
                if (toks[i] != "") {
                    if (is_en == 1) {
                        printf "%s\t-\tHeld Back (Kept Back)\tapt\tCannot be auto-upgraded due to dependency changes or phased update\tInspect with: sudo apt-get dist-upgrade or apt-cache policy %s\n", toks[i], toks[i] >> out_nr
                    } else {
                        printf "%s\t-\tBekletilen (Kept Back)\tapt\tBağımlılık değişikliği veya phased update nedeniyle otomatik yükseltilemiyor\tsudo apt-get dist-upgrade veya apt-cache policy %s ile inceleyin\n", toks[i], toks[i] >> out_nr
                    }
                }
            }
            next
        } else {
            in_kept = 0
        }
    }
    /^Inst[[:space:]]+/ {
        line = $0
        sub(/^Inst[[:space:]]+/, "", line)
        idx_sp = index(line, " ")
        if (idx_sp == 0) next
        pkg = substr(line, 1, idx_sp - 1)
        rest = substr(line, idx_sp + 1)

        cur = "Yeni Bağımlılık"
        if (substr(rest, 1, 1) == "[") {
            idx_rb = index(rest, "]")
            if (idx_rb > 1) {
                cur = substr(rest, 2, idx_rb - 2)
                rest = substr(rest, idx_rb + 1)
                sub(/^[[:space:]]+/, "", rest)
            }
        }

        if (substr(rest, 1, 1) == "(") {
            idx_rp = index(rest, ")")
            if (idx_rp > 1) {
                inside = substr(rest, 2, idx_rp - 2)
                idx_sp2 = index(inside, " ")
                if (idx_sp2 > 0) {
                    cand = substr(inside, 1, idx_sp2 - 1)
                    repo = substr(inside, idx_sp2 + 1)
                } else {
                    cand = inside
                    repo = "apt"
                }

                arch = ""
                if (match(repo, /\[[^]]+\][[:space:]]*$/)) {
                    arch = substr(repo, RSTART + 1, RLENGTH - 2)
                    sub(/\]$/, "", arch)
                    repo = substr(repo, 1, RSTART - 1)
                    sub(/[[:space:]]+$/, "", repo)
                }
                if (arch == "") arch = "-"
                if (repo == "") repo = "apt"

                is_sec = (tolower(repo) ~ /(security|esm-infra|esm-apps|debian-security)/) ? 1 : 0
                sev = (is_sec == 1) ? "Important" : "Low"
                rst = restart_info(pkg)

                printf "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t-\n", pkg, cur, cand, repo, arch, is_sec, rst, sev >> out_up
            }
        }
    }' "$sim_file"
}

parse_apt_local_installed() {
    local list_file="$1"
    local out_non_repo="$2"
    local is_en_l=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_l=1

    awk -v out_nr="$out_non_repo" -v is_en="$is_en_l" '
    /\[installed,local\]/ {
        split($1, p, "/")
        pkg = p[1]
        ver = ($2 != "") ? $2 : "-"
        if (pkg != "") {
            if (is_en == 1) {
                printf "%s\t%s\tNon-Repo / Local Package\tdpkg (local)\tNot found in APT repos (manual .deb or removed repo)\tDownload updated .deb from vendor or add official repository\n", pkg, ver >> out_nr
            } else {
                printf "%s\t%s\tRepo Dışı / Yerel Paket\tdpkg (local)\tAPT depolarında karşılığı yok (manuel .deb veya kaldırılmış repo)\tÜretici sitesinden yeni .deb indirin veya resmi depoyu ekleyin\n", pkg, ver >> out_nr
            }
        }
    }' "$list_file"
}

parse_dnf_check_update() {
    local chk_file="$1"
    local installed_map_file="$2"
    local out_upgradable="$3"

    awk -v imap="$installed_map_file" -v out_up="$out_upgradable" '
    function restart_info(pkg,    p) {
        p = tolower(pkg)
        if (p ~ /^(kernel|kernel-core|kernel-modules|microcode_ctl|linux-firmware)/) return "Evet\t1"
        if (p ~ /^(systemd|glibc|dbus|openssl|openssh-server|pam|docker|containerd|grub|shim)/) return "Muhtemel\t1"
        return "Hayır\t0"
    }
    function emit_entry(full, cand, repo,    dot, i, pkg, arch, cur, rst) {
        dot = 0
        for (i = length(full); i >= 1; i--) {
            if (substr(full, i, 1) == ".") { dot = i; break }
        }
        if (dot > 1) {
            pkg = substr(full, 1, dot - 1)
            arch = substr(full, dot + 1)
            cur = (pkg in cur_map) ? cur_map[pkg] : "Kurulu"
            rst = restart_info(pkg)
            printf "%s\t%s\t%s\t%s\t%s\t0\t%s\tLow\t-\n", pkg, cur, cand, repo, arch, rst >> out_up
        }
    }
    BEGIN {
        pending_full = ""
        if (imap != "") {
            while ((getline line < imap) > 0) {
                split(line, kv, "\t")
                if (kv[1] != "") cur_map[kv[1]] = kv[2]
            }
            close(imap)
        }
    }
    /^Obsoleting Packages/ { exit }
    /^(Last metadata expiration|Security:|Updating Subscription|This system is|[[:space:]]*$)/ { next }
    {
        # Uzun paket adlarında dnf check-update çıktısı 2 satıra bölünebilir
        if (pending_full != "" && NF == 2) {
            emit_entry(pending_full, $1, $2)
            pending_full = ""
            next
        }
        pending_full = ""
        if (NF >= 3 && $1 ~ /\.[a-zA-Z0-9_]+$/) {
            emit_entry($1, $2, $3)
        } else if (NF == 1 && $1 ~ /\.[a-zA-Z0-9_]+$/) {
            pending_full = $1
        }
    }' "$chk_file"
}

parse_dnf_updateinfo_cves() {
    local cve_file="$1"
    local up_file="$2"
    local out_cves="$3"
    local pm_name="${4:-dnf}"

    awk -v upf="$up_file" -v out_c="$out_cves" -v pm="$pm_name" '
    function norm_sev(raw,    r) {
        r = tolower(raw)
        if (r ~ /critical/) return "Critical"
        if (r ~ /important|high/) return "Important"
        if (r ~ /moderate|medium/) return "Moderate"
        if (r ~ /low/) return "Low"
        return "Important"
    }
    function strip_nevra_pkg(nevra,    s) {
        s = nevra
        # .arch sil
        sub(/\.[a-zA-Z0-9_]+$/, "", s)
        # -release sil
        sub(/-[^-]+$/, "", s)
        # -epoch:version varsa onu sil; yoksa -version sil (çift silmeyi önle!)
        if (sub(/-[0-9]+:[^-]+$/, "", s) == 0) {
            sub(/-[0-9][^-]*$/, "", s)
        }
        return s
    }
    BEGIN {
        while ((getline line < upf) > 0) {
            n = split(line, f, "\t")
            if (n >= 7) {
                up_cur[f[1]]  = f[2]
                up_cand[f[1]] = f[3]
                up_repo[f[1]] = f[4]
                up_rst[f[1]]  = f[7]
            }
        }
        close(upf)
    }
    $1 ~ /^CVE-[0-9]{4}-[0-9]+$/ && NF >= 3 {
        cve = $1
        sev = norm_sev($2)
        nevra = $3
        pkg = strip_nevra_pkg(nevra)
        can_pull = (pkg in up_cand) ? 1 : 0
        cur_v = (can_pull == 1) ? up_cur[pkg] : "-"
        fix_v = (can_pull == 1) ? up_cand[pkg] : nevra
        repo  = (can_pull == 1) ? up_repo[pkg] : pm
        rst   = (can_pull == 1) ? up_rst[pkg] : "Muhtemel"
        reason = (can_pull == 1) ? ("Distro reposunda güncellenebilir (" fix_v ")") : "Repoda eşleşen paket adayı bulunamadı"
        title = pkg " güvenlik güncellemesi (" $2 ")"
        url = "repo://" pm "/" pkg
        printf "%s\t%s\t-\t%s\t%s\t%s\t%s\t%d\t%s\tEksik\t%s\t%s\t%s\n", cve, sev, pkg, cur_v, fix_v, repo, can_pull, rst, reason, url, title >> out_c
    }' "$cve_file"
}

parse_zypper_list_updates() {
    local lu_file="$1"
    local out_upgradable="$2"

    awk -F'|' -v out_up="$out_upgradable" '
    function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
    function restart_info(pkg,    p) {
        p = tolower(pkg)
        if (p ~ /^(kernel|ucode|linux-firmware)/) return "Evet\t1"
        if (p ~ /^(systemd|glibc|dbus|openssl|openssh|pam|docker|containerd|grub)/) return "Muhtemel\t1"
        return "Hayır\t0"
    }
    NF >= 6 {
        st = trim($1)
        if (st != "v") next
        repo = trim($2)
        pkg  = trim($3)
        cur  = trim($4)
        cand = trim($5)
        arch = trim($6)
        is_sec = (tolower(repo) ~ /(security|sle-update)/) ? 1 : 0
        sev = (is_sec == 1) ? "Important" : "Low"
        rst = restart_info(pkg)
        if (arch == "") arch = "-"
        printf "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t-\n", pkg, cur, cand, repo, arch, is_sec, rst, sev >> out_up
    }' "$lu_file"
}

parse_zypper_list_patches_cve() {
    local patch_file="$1"
    local out_cves="$2"

    awk -F'|' -v out_c="$out_cves" '
    function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
    function norm_sev(raw,    r) {
        r = tolower(raw)
        if (r ~ /critical/) return "Critical"
        if (r ~ /important|high/) return "Important"
        if (r ~ /moderate|medium/) return "Moderate"
        if (r ~ /low/) return "Low"
        return "Important"
    }
    NF >= 7 {
        issue = trim($2)
        if (issue !~ /^CVE-[0-9]{4}-[0-9]+$/) next
        status = tolower(trim($6))
        if (status !~ /needed/) next
        adv = trim($3)
        sev = norm_sev(trim($5))
        summary = trim($7)
        if (summary == "") summary = adv
        printf "%s\t%s\t-\t%s\t-\t%s\tzypper\t1\tMuhtemel\tEksik\tSUSE/openSUSE güvenlik yaması (%s)\trepo://zypper/%s\t%s\n", issue, sev, adv, adv, adv, adv, summary >> out_c
    }' "$patch_file"
}

parse_pacman_checkupdates() {
    local pac_file="$1"
    local out_upgradable="$2"

    awk -v out_up="$out_upgradable" '
    function restart_info(pkg,    p) {
        p = tolower(pkg)
        if (p ~ /^(linux|linux-lts|linux-zen|linux-hardened|intel-ucode|amd-ucode|linux-firmware)$/) return "Evet\t1"
        if (p ~ /^(systemd|glibc|dbus|openssl|openssh|pam|docker|containerd|grub)/) return "Muhtemel\t1"
        return "Hayır\t0"
    }
    NF >= 4 && $3 == "->" {
        pkg = $1; cur = $2; cand = $4
        rst = restart_info(pkg)
        printf "%s\t%s\t%s\tarch-sync\t-\t0\t%s\tLow\t-\n", pkg, cur, cand, rst >> out_up
    }' "$pac_file"
}

parse_apk_upgradable() {
    local apk_file="$1"
    local out_upgradable="$2"

    awk -v out_up="$out_upgradable" '
    function restart_info(pkg,    p) {
        p = tolower(pkg)
        if (p ~ /^(linux-lts|linux-virt|linux-edge|linux-firmware)/) return "Evet\t1"
        if (p ~ /^(musl|busybox|openssl|libssl|openssh|docker|containerd)/) return "Muhtemel\t1"
        return "Hayır\t0"
    }
    /^Installed:/ { next }
    NF >= 3 && $2 == "<" {
        left = $1; cand = $3
        if (match(left, /-[0-9][^-]*(-r[0-9]+)?$/)) {
            pkg = substr(left, 1, RSTART - 1)
            cur = substr(left, RSTART + 1)
            rst = restart_info(pkg)
            printf "%s\t%s\t%s\talpine\t-\t0\t%s\tLow\t-\n", pkg, cur, cand, rst >> out_up
        }
    }' "$apk_file"
}

parse_xbps_updates() {
    # Void Linux 'xbps-install -Sun': openssl-3.3.2_1 update x86_64 https://repo-default.voidlinux.org/current ...
    local xbps_file="$1"
    local out_upgradable="$2"

    awk -v out_up="$out_upgradable" '
    function restart_info(pkg,    p) {
        p = tolower(pkg)
        if (p ~ /^linux[0-9.-]*$|^linux-firmware/) return "Evet\t1"
        if (p ~ /^(glibc|openssl|openssh|dbus|elogind|runit|docker|containerd)/) return "Muhtemel\t1"
        return "Hayır\t0"
    }
    NF >= 4 && ($2 == "update" || $2 == "install") {
        full = $1; arch = $3; repo = $4
        if (match(full, /-[0-9][^-]*$/)) {
            pkg = substr(full, 1, RSTART - 1)
            cand = substr(full, RSTART + 1)
            rst = restart_info(pkg)
            printf "%s\tKurulu\t%s\t%s\t%s\t0\t%s\tLow\t-\n", pkg, cand, repo, arch, rst >> out_up
        }
    }' "$xbps_file"
}

parse_portage_updates() {
    # Gentoo 'emerge -pvuDN --color=n @world': [ebuild     U  ] dev-libs/openssl-3.3.2 [3.3.1]
    local em_file="$1"
    local out_upgradable="$2"

    awk -v out_up="$out_upgradable" '
    function restart_info(pkg,    p) {
        p = tolower(pkg)
        if (p ~ /(gentoo-sources|gentoo-kernel|linux-firmware|intel-microcode)/) return "Evet\t1"
        if (p ~ /(glibc|systemd|openrc|openssl|openssh|dbus|docker)/) return "Muhtemel\t1"
        return "Hayır\t0"
    }
    /^\[ebuild/ && $0 ~ /U/ {
        line = $0
        sub(/^\[ebuild[^\]]*\][[:space:]]*/, "", line)
        split(line, f, /[[:space:]]+/)
        full = f[1]
        cur = "Kurulu"
        if (match(line, /\[[^]]+\]/)) {
            cur = substr(line, RSTART + 1, RLENGTH - 2)
            sub(/:.*/, "", cur)
        }
        if (match(full, /-[0-9][^-]*$/)) {
            pkg = substr(full, 1, RSTART - 1)
            cand = substr(full, RSTART + 1)
            sub(/:.*/, "", cand)
            rst = restart_info(pkg)
            printf "%s\t%s\t%s\tportage\t-\t0\t%s\tLow\t-\n", pkg, cur, cand, rst >> out_up
        }
    }' "$em_file"
}

parse_rpm_ostree_check() {
    # Fedora Silverblue / CoreOS 'rpm-ostree upgrade --check'
    local ost_file="$1"
    local out_upgradable="$2"

    awk -v out_up="$out_upgradable" '
    /^[[:space:]]*Upgraded:/ { in_up = 1; next }
    /^[[:space:]]*(Added|Removed|Downgraded|Version|Timestamp|Commit|Diff):/ { in_up = 0; next }
    in_up == 1 && NF >= 4 && $(NF-1) == "->" {
        pkg = $1; cur = $(NF-2); cand = $NF
        printf "%s\t%s\t%s\trpm-ostree\t-\t0\tEvet\t1\tLow\t-\n", pkg, cur, cand >> out_up
    }' "$ost_file"
}

# ------------------------------------------------------------------------------
# OSV.dev Toplu CVE Zenginleştirmesi (24 Saat Önbellekli)
# ------------------------------------------------------------------------------

enrich_cves_with_osv() {
    local up_file="$1"
    local out_cves="$2"
    local ecosystem="$3"
    local cache_dir="$4"

    if [[ -z "$ecosystem" || ! -s "$up_file" || "${SYS_HAS_HTTP:-0}" -eq 0 ]]; then
        return 0
    fi

    local osv_dir="${cache_dir}/osv"
    mkdir -p "$osv_dir" 2>/dev/null || true

    # Sürümü bilinen tüm güncellenebilir paketleri 150'lik parçalar halinde sorgula (hiçbir CVE paketi atlanmaz)
    local all_query_pkgs="${SK_WORKDIR}/osv_all_query_pkgs.tsv"
    awk -F'\t' '$2 != "" && $2 != "Yeni Bağımlılık" && $2 != "Kurulu" { print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $7 }' "$up_file" > "$all_query_pkgs"
    if [[ ! -s "$all_query_pkgs" ]]; then
        return 0
    fi

    local total_q
    total_q="$(count_lines "$all_query_pkgs")"
    local chunk_size=150
    local start_line=1
    local safe_eco
    safe_eco="$(printf '%s' "$ecosystem" | tr -c 'a-zA-Z0-9_-' '_')"

    while (( start_line <= total_q )); do
        local end_line=$(( start_line + chunk_size - 1 ))
        local query_pkgs="${SK_WORKDIR}/osv_chunk_${start_line}.tsv"
        sed -n "${start_line},${end_line}p" "$all_query_pkgs" > "$query_pkgs"
        start_line=$(( end_line + 1 ))
        [[ ! -s "$query_pkgs" ]] && continue

        local osv_endpoint="https://api.osv.dev/v1/querybatch"
        local osv_cache_prefix=""
        if [[ ( "${SK_NET_MODE:-direct}" == "dmz" || "${SK_NET_MODE:-direct}" == "local_manual" ) && -n "${SK_DMZ_URL:-}" ]]; then
            osv_endpoint="${SK_DMZ_URL}/api/v1/osv/querybatch"
            osv_cache_prefix="dmz_"
        fi

        # Parça bazlı 24 saatlik önbellek anahtarı
        local sig_hash
        if has_cmd sha256sum; then
            sig_hash="$(printf '%s\n%s\n' "$osv_endpoint" "$ecosystem" | cat - "$query_pkgs" | sha256sum | cut -c1-16)"
        elif has_cmd md5sum; then
            sig_hash="$(printf '%s\n%s\n' "$osv_endpoint" "$ecosystem" | cat - "$query_pkgs" | md5sum | cut -c1-16)"
        else
            sig_hash="$(cksum "$query_pkgs" | awk '{print $1}')"
        fi
        local cache_file="${osv_dir}/${osv_cache_prefix}${safe_eco}_${sig_hash}.json"

        if ! is_cache_fresh "$cache_file"; then
            local payload_file="${SK_WORKDIR}/osv_payload.json"
            awk -F'\t' -v eco="$ecosystem" '
            function jesc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return s }
            BEGIN { printf "{\"queries\":[" }
            {
                if (NR > 1) printf ","
                printf "{\"version\":\"%s\",\"package\":{\"name\":\"%s\",\"ecosystem\":\"%s\"}}", jesc($2), jesc($1), jesc(eco)
            }
            END { printf "]}\n" }' "$query_pkgs" > "$payload_file"

            log_verbose "OSV API sorgulanıyor (${osv_endpoint} | ${ecosystem}, paket ${start_line}/${total_q})..."
            local tmp_resp="${SK_WORKDIR}/osv_resp.json"
            if http_post_json "$osv_endpoint" "$payload_file" "$tmp_resp" 25 && [[ -s "$tmp_resp" ]]; then
                cp "$tmp_resp" "$cache_file" 2>/dev/null || true
            else
                log_verbose "OSV API erişilemedi (${osv_endpoint}); sonraki parça atlanıyor."
                break
            fi
        else
            log_verbose "OSV yanıtı önbellekten okunuyor: ${cache_file}"
        fi

        [[ ! -s "$cache_file" ]] && continue

        local osv_hits="${SK_WORKDIR}/osv_hits.tsv"
        : > "$osv_hits"

        if has_cmd jq; then
            jq -r '
                .results // [] | to_entries[] |
                .key as $idx |
                (.value.vulns // [])[] |
                "\($idx)\t\(.id // "")"
            ' "$cache_file" 2>/dev/null > "$osv_hits" || true
        else
            # 100% POSIX/BusyBox/mawk/gawk uyumlu OSV JSON ayrıştırıcı
            awk '
            { s = s $0 }
            END {
                sub(/^.*"results"[[:space:]]*:[[:space:]]*\[/, "", s)
                idx = 0; depth = 0; in_str = 0; esc = 0; obj = ""
                n = length(s)
                for (i = 1; i <= n; i++) {
                    ch = substr(s, i, 1)
                    if (esc) { obj = obj ch; esc = 0; continue }
                    if (ch == "\\" && in_str) { obj = obj ch; esc = 1; continue }
                    if (ch == "\"") { in_str = !in_str; obj = obj ch; continue }
                    if (!in_str) {
                        if (ch == "{") { depth++; obj = obj ch; continue }
                        if (ch == "}") {
                            depth--; obj = obj ch
                            if (depth == 0) {
                                while (match(obj, /"id"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
                                    m = substr(obj, RSTART, RLENGTH)
                                    sub(/^"id"[[:space:]]*:[[:space:]]*"/, "", m)
                                    sub(/"$/, "", m)
                                    print idx "\t" m
                                    obj = substr(obj, RSTART + RLENGTH)
                                }
                                idx++; obj = ""
                            }
                            continue
                        }
                        if (depth == 0 && ch == "]") break
                    }
                    if (depth > 0) obj = obj ch
                }
            }' "$cache_file" 2>/dev/null > "$osv_hits" || true
        fi

        if [[ -s "$osv_hits" ]]; then
            awk -F'\t' -v qf="$query_pkgs" -v out_c="$out_cves" -v eco="$ecosystem" '
            BEGIN {
                i = 0
                while ((getline line < qf) > 0) {
                    split(line, q, "\t")
                    q_pkg[i]  = q[1]
                    q_cur[i]  = q[2]
                    q_cand[i] = q[3]
                    q_repo[i] = q[4]
                    q_rst[i]  = q[5]
                    i++
                }
                close(qf)
            }
            NF >= 2 && $2 != "" {
                idx = $1 + 0
                raw_id = $2
                # Yalnızca gerçek CVE-YYYY-NNNNN kodu içeren kayıtları al ve saf CVE koduna normalize et
                if (!match(raw_id, /CVE-[0-9]{4}-[0-9]+/)) next
                cve_id = substr(raw_id, RSTART, RLENGTH)
                if (idx in q_pkg) {
                    pkg  = q_pkg[idx]
                    cur  = q_cur[idx]
                    cand = q_cand[idx]
                    repo = q_repo[idx]
                    rst  = q_rst[idx]
                    printf "%s\tImportant\t-\t%s\t%s\t%s\t%s\t1\t%s\tEksik\tDistro reposunda güncellenebilir (%s -> %s)\thttps://osv.dev/vulnerability/%s\t%s paket açığı (%s)\n", cve_id, pkg, cur, cand, repo, rst, cur, cand, raw_id, pkg, eco >> out_c
                }
            }' "$osv_hits"
        fi
    done
}

# ------------------------------------------------------------------------------
# Repo Dışı / Çekilemeyen Öğelerin Tespiti
# non_repo.tsv formatı: name  version  category  source  reason  action
# ------------------------------------------------------------------------------

collect_non_repo_items() {
    local out_nr="$1"
    local pm="$SYS_PKG_MANAGER"
    local is_en_nr=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_nr=1

    case "$pm" in
        apt)
            # 1. apt-mark hold (kilitli paketler)
            if has_cmd apt-mark; then
                local hold_pkg
                while IFS= read -r hold_pkg; do
                    hold_pkg="$(trim_str "$hold_pkg")"
                    [[ -z "$hold_pkg" ]] && continue
                    if (( is_en_nr == 1 )); then
                        printf '%s\tHeld\tHeld Package (apt-mark hold)\tapt\tPackage is locked via apt-mark hold and will not be updated from repo\tTo unlock: sudo apt-mark unhold %s\n' \
                            "$hold_pkg" "$hold_pkg" >> "$out_nr"
                    else
                        printf '%s\tKilitli\tKilitli Paket (apt-mark hold)\tapt\tPaket apt-mark hold ile kilitlendiği için repodan güncellenmeyecek\tKilidi kaldırmak için: sudo apt-mark unhold %s\n' \
                            "$hold_pkg" "$hold_pkg" >> "$out_nr"
                    fi
                done < <(LC_ALL=C apt-mark showhold 2>/dev/null)
            fi

            # 2. Yerel / repo dışı paketler ([installed,local])
            # Önce APT depo indekslerinin dolu olduğunu doğrula; indeks boşsa tüm paketleri yanlışlıkla repo-dışı sayma
            local has_apt_lists=0
            if compgen -G "/var/lib/apt/lists/*_Packages*" >/dev/null 2>&1; then
                has_apt_lists=1
            fi

            if [[ "$has_apt_lists" -eq 0 ]]; then
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf 'APT local repository indexes (/var/lib/apt/lists) are empty; run with --refresh-repo (apt-get update) for accurate analysis.\n' >> "${SK_WORKDIR}/warnings.txt"
                else
                    printf 'APT yerel depo indeksleri (/var/lib/apt/lists) boş; doğru analiz için --refresh-repo (apt-get update) ile çalıştırın.\n' >> "${SK_WORKDIR}/warnings.txt"
                fi
            elif has_cmd apt; then
                local apt_list_tmp="${SK_WORKDIR}/apt_installed.txt"
                local apt_loc_cand="${SK_WORKDIR}/apt_local_candidates.tsv"
                : > "$apt_loc_cand"
                LC_ALL=C apt list --installed 2>/dev/null > "$apt_list_tmp" || true
                parse_apt_local_installed "$apt_list_tmp" "$apt_loc_cand"

                if [[ -s "$apt_loc_cand" ]]; then
                    if has_cmd apt-cache; then
                        # apt-cache policy ile bu paketlerin gerçekten hiçbir uzak APT deposunda olmadığını doğrula
                        local pol_tmp="${SK_WORKDIR}/apt_local_policy.txt"
                        awk -F'\t' '{ print $1 }' "$apt_loc_cand" | xargs env LC_ALL=C apt-cache policy 2>/dev/null > "$pol_tmp" || true
                        local in_repo_pkgs="${SK_WORKDIR}/apt_in_repo_verified.txt"
                        awk '
                        /^[^[:space:]].*:$/ {
                            cur_pkg = $1; sub(/:$/, "", cur_pkg); next
                        }
                        /[[:space:]]+[0-9]+[[:space:]]+(https?|ftp|mirror|cdrom|file):/ {
                            if (cur_pkg != "") print cur_pkg
                        }' "$pol_tmp" | sort -u > "$in_repo_pkgs"

                        awk -F'\t' -v inr="$in_repo_pkgs" '
                        BEGIN {
                            while ((getline p < inr) > 0) repo_ok[p] = 1
                            close(inr)
                        }
                        !($1 in repo_ok) { print $0 }' "$apt_loc_cand" >> "$out_nr"
                    else
                        cat "$apt_loc_cand" >> "$out_nr"
                    fi
                fi
            fi
            ;;

        dnf|yum)
            # 1. Extras (aktif hiçbir repoda olmayan yerel RPM paketleri; DNF5 --extras + DNF4/YUM extras uyumlu)
            local extras_tmp="${SK_WORKDIR}/dnf_extras.txt"
            if ! LC_ALL=C "$pm" list --extras -q 2>/dev/null > "$extras_tmp" || [[ ! -s "$extras_tmp" ]]; then
                LC_ALL=C "$pm" list extras -q 2>/dev/null > "$extras_tmp" || true
            fi
            awk -v pm="$pm" -v out_nr="$out_nr" -v is_en="$is_en_nr" '
            /^(Extra Packages|Installed Packages|Last metadata|[[:space:]]*$)/ { next }
            NF >= 3 && $1 ~ /\.[a-zA-Z0-9_]+$/ {
                pkg = $1; sub(/\.[a-zA-Z0-9_]+$/, "", pkg)
                ver = $2; src = $3
                if (is_en == 1) {
                    printf "%s\t%s\tNon-Repo / Local RPM\t%s\tNot found in configured %s repos (local RPM or disabled repo)\tEnable the repository or update manually with vendor RPM\n", pkg, ver, src, pm >> out_nr
                } else {
                    printf "%s\t%s\tRepo Dışı / Yerel RPM\t%s\tYapılandırılmış %s depolarında bulunmuyor (yerel RPM veya pasif repo)\tİlgili depoyu etkinleştirin veya üretici RPM paketi ile güncelleyin\n", pkg, ver, src, pm >> out_nr
                }
            }' "$extras_tmp"

            # 2. Versionlock kilitli paketler
            local vl_tmp="${SK_WORKDIR}/dnf_vlock.txt"
            LC_ALL=C "$pm" versionlock list 2>/dev/null > "$vl_tmp" || true
            awk -v pm="$pm" -v out_nr="$out_nr" -v is_en="$is_en_nr" '
            /^(Last metadata|Loaded plugins|versionlock|[[:space:]]*$)/ { next }
            {
                l = $0; gsub(/^[[:space:]]+|[[:space:]]+$/, "", l)
                if (l != "") {
                    if (is_en == 1) {
                        printf "%s\tLocked\tLocked Package (versionlock)\t%s\tPinned via versionlock and will not be updated from repo\tTo unlock: sudo %s versionlock delete %s\n", l, pm, pm, l >> out_nr
                    } else {
                        printf "%s\tKilitli\tKilitli Paket (versionlock)\t%s\tversionlock ile sabitlendiği için repodan güncellenmeyecek\tKilidi kaldırmak için: sudo %s versionlock delete %s\n", l, pm, pm, l >> out_nr
                    }
                }
            }' "$vl_tmp"
            ;;

        zypper)
            local orph_tmp="${SK_WORKDIR}/zypper_orphaned.txt"
            LC_ALL=C zypper --non-interactive --no-refresh packages --orphaned 2>/dev/null > "$orph_tmp" || true
            awk -F'|' -v out_nr="$out_nr" -v is_en="$is_en_nr" '
            function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
            NF >= 4 && trim($1) == "i" {
                if (is_en == 1) {
                    printf "%s\t%s\tNon-Repo / Orphan Package\tzypper\tNot found in active zypper repositories\tUpdate vendor package manually or add missing repository\n", trim($3), trim($4) >> out_nr
                } else {
                    printf "%s\t%s\tRepo Dışı / Orphan Paket\tzypper\tEtkin zypper depolarında karşılığı yok\tÜretici paketini manuel güncelleyin veya eksik depoyu ekleyin\n", trim($3), trim($4) >> out_nr
                }
            }' "$orph_tmp"

            local lock_tmp="${SK_WORKDIR}/zypper_locks.txt"
            LC_ALL=C zypper --non-interactive locks 2>/dev/null > "$lock_tmp" || true
            awk -F'|' -v out_nr="$out_nr" -v is_en="$is_en_nr" '
            function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
            NF >= 2 && trim($1) ~ /^[0-9]+$/ {
                p = trim($2)
                if (is_en == 1) {
                    printf "%s\tLocked\tLocked Package (zypper lock)\tzypper\tLocked via zypper lock and will not be updated\tTo unlock: sudo zypper removelock %s\n", p, p >> out_nr
                } else {
                    printf "%s\tKilitli\tKilitli Paket (zypper lock)\tzypper\tzypper lock ile kilitlendiği için güncellenmeyecek\tKilidi kaldırmak için: sudo zypper removelock %s\n", p, p >> out_nr
                }
            }' "$lock_tmp"
            ;;

        pacman)
            # Foreign (AUR / manuel) paketler
            local qm_tmp="${SK_WORKDIR}/pacman_qm.txt"
            LC_ALL=C pacman -Qm 2>/dev/null > "$qm_tmp" || true
            awk -v out_nr="$out_nr" -v is_en="$is_en_nr" '
            NF >= 2 {
                if (is_en == 1) {
                    printf "%s\t%s\tNon-Repo / AUR (Foreign)\tpacman (-Qm)\tNot in official Arch sync repos (AUR or manual makepkg)\tUpdate with an AUR helper (yay/paru) or manual PKGBUILD\n", $1, $2 >> out_nr
                } else {
                    printf "%s\t%s\tRepo Dışı / AUR (Foreign)\tpacman (-Qm)\tResmi Arch sync depolarında değil (AUR veya manuel makepkg)\tAUR yardımcısı (yay/paru) veya manuel PKGBUILD ile güncelleyin\n", $1, $2 >> out_nr
                }
            }' "$qm_tmp"

            # IgnorePkg satırları
            if [[ -r /etc/pacman.conf ]]; then
                awk -v out_nr="$out_nr" -v is_en="$is_en_nr" '
                /^[[:space:]]*IgnorePkg[[:space:]]*=/ {
                    sub(/^[[:space:]]*IgnorePkg[[:space:]]*=[[:space:]]*/, "")
                    n = split($0, pkgs, /[[:space:]]+/)
                    for (i = 1; i <= n; i++) {
                        if (pkgs[i] != "") {
                            if (is_en == 1) {
                                printf "%s\tIgnored\tLocked Package (IgnorePkg)\t/etc/pacman.conf\tListed in pacman.conf IgnorePkg and will not be updated\tRemove IgnorePkg entry from /etc/pacman.conf\n", pkgs[i] >> out_nr
                            } else {
                                printf "%s\tYoksayılan\tKilitli Paket (IgnorePkg)\t/etc/pacman.conf\tpacman.conf IgnorePkg listesinde olduğu için güncellenmeyecek\t/etc/pacman.conf dosyasından IgnorePkg girdisini kaldırın\n", pkgs[i] >> out_nr
                            }
                        }
                    }
                }' /etc/pacman.conf
            fi
            ;;

        apk)
            # Alpine: yapılandırılmış repolarda bulunmayan yerel/eski paketler (apk version -l '?')
            local apk_unk="${SK_WORKDIR}/apk_unknown.txt"
            LC_ALL=C apk version -l '?' 2>/dev/null > "$apk_unk" || true
            awk -v out_nr="$out_nr" -v is_en="$is_en_nr" '
            /^Installed:/ { next }
            NF >= 2 && $2 == "?" {
                left = $1; pkg = left; ver = "-"
                if (match(left, /-[0-9][^-]*(-r[0-9]+)?$/)) {
                    pkg = substr(left, 1, RSTART - 1)
                    ver = substr(left, RSTART + 1)
                }
                if (is_en == 1) {
                    printf "%s\t%s\tNon-Repo / Local APK\tapk\tNot found in configured Alpine repos (local .apk or removed repo)\tCheck /etc/apk/repositories or update manually\n", pkg, ver >> out_nr
                } else {
                    printf "%s\t%s\tRepo Dışı / Yerel APK\tapk\tYapılandırılmış Alpine repolarında bulunmuyor (yerel .apk veya kaldırılmış repo)\t/etc/apk/repositories dosyasını kontrol edin veya manuel güncelleyin\n", pkg, ver >> out_nr
                }
            }' "$apk_unk"
            ;;

        xbps)
            # Void Linux: hold (kilitli) paketler
            if has_cmd xbps-query; then
                local xh_tmp="${SK_WORKDIR}/xbps_hold.txt"
                LC_ALL=C xbps-query -H 2>/dev/null > "$xh_tmp" || true
                awk -v out_nr="$out_nr" -v is_en="$is_en_nr" '
                NF >= 1 {
                    if (is_en == 1) {
                        printf "%s\tHeld\tHeld Package (xbps hold)\txbps\tLocked via xbps-pkgdb -m hold and will not be updated\tTo unlock: sudo xbps-pkgdb -m unhold %s\n", $1, $1 >> out_nr
                    } else {
                        printf "%s\tKilitli\tKilitli Paket (xbps hold)\txbps\txbps-pkgdb -m hold ile kilitli olduğu için güncellenmeyecek\tKilidi kaldırmak için: sudo xbps-pkgdb -m unhold %s\n", $1, $1 >> out_nr
                    }
                }' "$xh_tmp"
            fi
            ;;

        rpm-ostree)
            # Atomic Fedora/CoreOS: katmanlanmış yerel RPM paketleri
            local ost_st="${SK_WORKDIR}/ostree_status.txt"
            LC_ALL=C rpm-ostree status 2>/dev/null > "$ost_st" || true
            awk -v out_nr="$out_nr" -v is_en="$is_en_nr" '
            /LocalPackages:/ {
                sub(/^.*LocalPackages:[[:space:]]*/, "")
                n = split($0, lp, /[[:space:]]+/)
                for (i = 1; i <= n; i++) {
                    if (lp[i] != "") {
                        if (is_en == 1) {
                            printf "%s\tLocal\tNon-Repo / Local RPM (ostree)\trpm-ostree\tLayered as local RPM; not updated from base ostree image\tReplace manually with new RPM via rpm-ostree\n", lp[i] >> out_nr
                        } else {
                            printf "%s\tYerel\tRepo Dışı / Yerel RPM (ostree)\trpm-ostree\tYerel RPM olarak katmanlanmış; base ostree imajından güncellenmez\tYeni RPM sürümünü manuel olarak rpm-ostree ile değiştirin\n", lp[i] >> out_nr
                        }
                    }
                }
            }' "$ost_st"
            ;;
    esac

    # Alternatif paket yöneticileri (Snap / Flatpak) - distro reposu dışındadır
    if has_cmd snap; then
        local snap_tmp="${SK_WORKDIR}/snap_list.txt"
        LC_ALL=C snap list 2>/dev/null > "$snap_tmp" || true
        awk -v pm="$pm" -v out_nr="$out_nr" -v is_en="$is_en_nr" '
        NR == 1 { next }
        NF >= 2 {
            name = $1; ver = $2
            if (name ~ /^(bare|core|core18|core20|core22|core24|snapd|gnome-.*|gtk-common-themes)$/) next
            if (is_en == 1) {
                printf "%s\t%s\tAlternative Package (Snap)\tsnapd\tInstalled via Snap Store outside distro (%s) repo\tTo update Snap: sudo snap refresh %s\n", name, ver, pm, name >> out_nr
            } else {
                printf "%s\t%s\tAlternatif Paket (Snap)\tsnapd\tDistro (%s) reposu dışında Snap Store üzerinden kurulmuş\tSnap güncellemesi için: sudo snap refresh %s\n", name, ver, pm, name >> out_nr
            }
        }' "$snap_tmp"
    fi

    if has_cmd flatpak; then
        local fp_tmp="${SK_WORKDIR}/flatpak_list.txt"
        LC_ALL=C flatpak list --app --columns=application,version 2>/dev/null > "$fp_tmp" || true
        awk -F'\t' -v pm="$pm" -v out_nr="$out_nr" -v is_en="$is_en_nr" '
        $1 != "" {
            name = $1; ver = ($2 != "") ? $2 : "-"
            if (is_en == 1) {
                printf "%s\t%s\tAlternative Package (Flatpak)\tflatpak\tInstalled via Flatpak outside distro (%s) repo\tTo update Flatpak: flatpak update %s\n", name, ver, pm, name >> out_nr
            } else {
                printf "%s\t%s\tAlternatif Paket (Flatpak)\tflatpak\tDistro (%s) reposu dışında Flatpak üzerinden kurulmuş\tFlatpak güncellemesi için: flatpak update %s\n", name, ver, pm, name >> out_nr
            }
        }' "$fp_tmp"
    fi
}

# Tarama öncesinde distro repo indekslerini sessiz modda günceller ve sonucunu bildirir
refresh_distro_repo_silent() {
    local pm="${SYS_PKG_MANAGER:-unknown}"
    [[ "$pm" == "unknown" ]] && return 0

    log_verbose "Distro repo metaverisi sessiz modda güncelleniyor (${pm})..."
    local err_file="${SK_WORKDIR}/repo_refresh.err"
    : > "$err_file"

    local ref_ok=0
    local ref_rc=0
    case "$pm" in
        apt)
            run_privileged_quiet_err "$err_file" env DEBIAN_FRONTEND=noninteractive LC_ALL=C apt-get update -qq || ref_rc=$?
            [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            ;;
        dnf)
            run_privileged_quiet_err "$err_file" env LC_ALL=C dnf makecache -q || ref_rc=$?
            if [[ "$ref_rc" -eq 0 ]]; then
                ref_ok=1
            else
                ref_rc=0
                LC_ALL=C dnf makecache -q >/dev/null 2>"$err_file" || ref_rc=$?
                [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            fi
            ;;
        yum)
            run_privileged_quiet_err "$err_file" env LC_ALL=C yum makecache fast -q || ref_rc=$?
            if [[ "$ref_rc" -eq 0 ]]; then
                ref_ok=1
            else
                ref_rc=0
                LC_ALL=C yum makecache fast -q >/dev/null 2>"$err_file" || ref_rc=$?
                [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            fi
            ;;
        zypper)
            run_privileged_quiet_err "$err_file" env LC_ALL=C zypper --non-interactive -q refresh || ref_rc=$?
            [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            ;;
        pacman)
            run_privileged_quiet_err "$err_file" env LC_ALL=C pacman -Sy --noconfirm || ref_rc=$?
            [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            ;;
        apk)
            run_privileged_quiet_err "$err_file" env LC_ALL=C apk update -q || ref_rc=$?
            [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            ;;
        xbps)
            run_privileged_quiet_err "$err_file" env LC_ALL=C xbps-install -S || ref_rc=$?
            [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            ;;
        portage)
            run_privileged_quiet_err "$err_file" env LC_ALL=C emerge --sync --quiet || ref_rc=$?
            [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            ;;
        rpm-ostree)
            run_privileged_quiet_err "$err_file" env LC_ALL=C rpm-ostree refresh-md || ref_rc=$?
            if [[ "$ref_rc" -eq 0 ]]; then
                ref_ok=1
            else
                ref_rc=0
                LC_ALL=C rpm-ostree refresh-md >/dev/null 2>"$err_file" || ref_rc=$?
                [[ "$ref_rc" -eq 0 ]] && ref_ok=1
            fi
            ;;
    esac

    if [[ "$ref_ok" -eq 1 ]]; then
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            REPO_REFRESH_STATUS="Updated"
            REPO_REFRESH_DETAIL="${pm} repo indexes updated"
        else
            REPO_REFRESH_STATUS="Güncellendi"
            REPO_REFRESH_DETAIL="${pm} repo indeksleri güncellendi"
        fi
        if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '      %b[OK] Distro repo metadata updated (%s).%b\n' "$C_GREEN" "$pm" "$C_RESET"
            else
                printf '      %b[OK] Distro repo metaverisi güncellendi (%s).%b\n' "$C_GREEN" "$pm" "$C_RESET"
            fi
        fi
    else
        local err_reason=""
        if [[ "$ref_rc" -eq 126 ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then err_reason="No root or passwordless sudo privileges"; else err_reason="Root veya şifresiz sudo yetkisi yok"; fi
        elif [[ -s "$err_file" ]]; then
            err_reason="$(awk 'NF { last=$0; if ($0 ~ /^(E:|Error:|ERROR:|HATA:)/) err=$0 } END { print (err != "" ? err : last) }' "$err_file" 2>/dev/null || true)"
            err_reason="$(sanitize_tsv_field "$err_reason")"
            err_reason="$(trim_str "$err_reason")"
        fi
        if [[ -z "$err_reason" ]]; then
            if ! is_root; then
                if [[ "${SK_LANG:-tr}" == "en" ]]; then err_reason="Could not refresh without root privileges"; else err_reason="Root yetkisi olmadan yenilenemedi"; fi
            else
                if [[ "${SK_LANG:-tr}" == "en" ]]; then err_reason="Could not reach repo server (code: ${ref_rc})"; else err_reason="Repo sunucusuna erişilemedi (kod: ${ref_rc})"; fi
            fi
        fi

        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            REPO_REFRESH_STATUS="Failed"
            REPO_REFRESH_DETAIL="${err_reason} (using existing local cache)"
            printf 'Failed to refresh repo metadata (%s): %s - using existing local cache.\n' "$pm" "$err_reason" >> "${SK_WORKDIR}/warnings.txt"
        else
            REPO_REFRESH_STATUS="Başarısız"
            REPO_REFRESH_DETAIL="${err_reason} (mevcut yerel önbellek kullanılıyor)"
            printf 'Repo metaverisi yenilenemedi (%s): %s - mevcut yerel önbellek kullanılıyor.\n' "$pm" "$err_reason" >> "${SK_WORKDIR}/warnings.txt"
        fi

        if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '      %b[WARN] Failed to update distro repo metadata (%s): %s%b\n' "$C_YELLOW" "$pm" "$(truncate_str "$err_reason" 90)" "$C_RESET"
                printf '             %bContinuing scan with existing local repo cache.%b\n' "$C_DARKGRAY" "$C_RESET"
            else
                printf '      %b[UYARI] Distro repo metaverisi güncellenemedi (%s): %s%b\n' "$C_YELLOW" "$pm" "$(truncate_str "$err_reason" 90)" "$C_RESET"
                printf '              %bMevcut yerel repo önbelleği ile taramaya devam ediliyor.%b\n' "$C_DARKGRAY" "$C_RESET"
            fi
        fi
    fi
    return 0
}

# ------------------------------------------------------------------------------
# Ana Linux OS Repo ve CVE Taraması
# ------------------------------------------------------------------------------

run_os_cve_scan() {
    OS_SCAN_ERROR=""
    OS_INSTALLED_COUNT=0
    OS_UPGRADABLE_COUNT=0
    OS_CVE_TARGET_COUNT=0
    OS_SECURITY_PKG_COUNT=0
    OS_CVE_COUNT=0
    OS_CRIT_COUNT=0
    OS_IMP_COUNT=0
    NON_REPO_COUNT=0
    REPO_REFRESH_STATUS=""
    REPO_REFRESH_DETAIL=""

    local up_file="${SK_WORKDIR}/upgradable.tsv"
    local cve_file="${SK_WORKDIR}/os_cves.tsv"
    local nr_file="${SK_WORKDIR}/non_repo.tsv"
    : > "$up_file"
    : > "$cve_file"
    : > "$nr_file"

    local pm="$SYS_PKG_MANAGER"
    if [[ "$pm" == "unknown" ]]; then
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            OS_SCAN_ERROR="No supported Linux package manager found (apt, dnf, yum, zypper, pacman, apk, xbps, portage, rpm-ostree)."
        else
            OS_SCAN_ERROR="Desteklenen bir Linux paket yöneticisi (apt, dnf, yum, zypper, pacman, apk, xbps, portage, rpm-ostree) bulunamadı."
        fi
        return 1
    fi

    # Varsayılan olarak tarama başlamadan önce sessiz modda distro reposunu güncelle (--no-refresh-repo ile kapatılabilir)
    if [[ "${OPT_REFRESH_REPO:-1}" -eq 1 ]]; then
        refresh_distro_repo_silent
    else
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            REPO_REFRESH_STATUS="Skipped"
            REPO_REFRESH_DETAIL="Skipped via --no-refresh-repo"
        else
            REPO_REFRESH_STATUS="Atlandı"
            REPO_REFRESH_DETAIL="--no-refresh-repo parametresi ile atlandı"
        fi
        if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '      %b[INFO] Distro repo refresh skipped (--no-refresh-repo); using existing local cache.%b\n' "$C_DARKGRAY" "$C_RESET"
            else
                printf '      %b[BİLGİ] Distro repo yenilemesi atlandı (--no-refresh-repo); mevcut yerel önbellek kullanılıyor.%b\n' "$C_DARKGRAY" "$C_RESET"
            fi
        fi
    fi

    # 1. Distro paket yöneticisinden güncellenebilir paketleri ve yerel CVE kayıtlarını topla
    case "$pm" in
        apt)
            if has_cmd dpkg-query; then
                OS_INSTALLED_COUNT="$(dpkg-query -f '${Package}\n' -W 2>/dev/null | wc -l | tr -d '[:space:]')"
            fi
            local apt_sim="${SK_WORKDIR}/apt_sim.txt"
            if ! LC_ALL=C apt-get -s -o Debug::NoLocking=true dist-upgrade 2>/dev/null > "$apt_sim"; then
                if [[ ! -s "$apt_sim" ]]; then
                    OS_SCAN_ERROR="apt-get simülasyonu çalıştırılamadı."
                    return 1
                fi
            fi
            parse_apt_simulation "$apt_sim" "$up_file" "$nr_file"
            ;;

        dnf|yum)
            local rpm_map="${SK_WORKDIR}/rpm_installed.tsv"
            if has_cmd rpm; then
                rpm -qa --qf '%{NAME}\t%{EVR}\n' 2>/dev/null > "$rpm_map" || true
                OS_INSTALLED_COUNT="$(count_lines "$rpm_map")"
            else
                : > "$rpm_map"
            fi

            local dnf_chk="${SK_WORKDIR}/dnf_chk.txt"
            local chk_rc=0
            LC_ALL=C "$pm" check-update -q 2>/dev/null > "$dnf_chk" || chk_rc=$?
            if [[ "$chk_rc" -ne 0 && "$chk_rc" -ne 100 && ! -s "$dnf_chk" ]]; then
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf '%s check-update exit code: %s\n' "$pm" "$chk_rc" >> "${SK_WORKDIR}/warnings.txt"
                else
                    printf '%s check-update çıkış kodu: %s\n' "$pm" "$chk_rc" >> "${SK_WORKDIR}/warnings.txt"
                fi
            fi
            parse_dnf_check_update "$dnf_chk" "$rpm_map" "$up_file"

            local dnf_cves="${SK_WORKDIR}/dnf_cves.txt"
            : > "$dnf_cves"
            # DNF4/DNF5 ve eski RHEL7/CentOS7 YUM uyumlu CVE listesi
            LC_ALL=C "$pm" updateinfo list --updates --cves -q 2>/dev/null > "$dnf_cves" || true
            if [[ ! -s "$dnf_cves" ]]; then
                LC_ALL=C "$pm" updateinfo list cves -q 2>/dev/null > "$dnf_cves" || true
            fi
            if [[ ! -s "$dnf_cves" && "$pm" == "dnf" ]]; then
                LC_ALL=C dnf advisory list --updates --with-cve -q 2>/dev/null \
                    | awk '{ for(i=1;i<=NF;i++) if($i ~ /^CVE-[0-9]{4}-[0-9]+$/) { print $i, $(i+1), $NF; break } }' > "$dnf_cves" || true
            fi
            if [[ -s "$dnf_cves" ]]; then
                parse_dnf_updateinfo_cves "$dnf_cves" "$up_file" "$cve_file" "$pm"
                # CVE eşleşen paketleri upgradable.tsv içinde is_security=1 olarak işaretle
                local tmp_up="${SK_WORKDIR}/upgradable.tmp"
                awk -F'\t' -v cf="$cve_file" '
                BEGIN {
                    while ((getline l < cf) > 0) {
                        split(l, c, "\t")
                        if (c[4] != "") {
                            sec_pkg[c[4]] = 1
                            if (c[2] == "Critical" || (c[2] == "Important" && sev_pkg[c[4]] != "Critical")) {
                                sev_pkg[c[4]] = c[2]
                            }
                            cve_pkg[c[4]] = (cve_pkg[c[4]] == "") ? c[1] : (cve_pkg[c[4]] "," c[1])
                        }
                    }
                    close(cf)
                }
                {
                    if ($1 in sec_pkg) {
                        $6 = 1
                        if ($1 in sev_pkg && sev_pkg[$1] != "") $9 = sev_pkg[$1]
                        $10 = cve_pkg[$1]
                    }
                    OFS = "\t"; print $1,$2,$3,$4,$5,$6,$7,$8,$9,$10
                }' "$up_file" > "$tmp_up" && mv "$tmp_up" "$up_file"
            fi
            ;;

        zypper)
            if has_cmd rpm; then
                OS_INSTALLED_COUNT="$(rpm -qa 2>/dev/null | wc -l | tr -d '[:space:]')"
            fi
            local zyp_lu="${SK_WORKDIR}/zypper_lu.txt"
            LC_ALL=C zypper --non-interactive --no-refresh list-updates 2>/dev/null > "$zyp_lu" || true
            parse_zypper_list_updates "$zyp_lu" "$up_file"

            local zyp_patch="${SK_WORKDIR}/zypper_patches.txt"
            LC_ALL=C zypper --non-interactive --no-refresh list-patches --cve 2>/dev/null > "$zyp_patch" || true
            parse_zypper_list_patches_cve "$zyp_patch" "$cve_file"
            ;;

        pacman)
            OS_INSTALLED_COUNT="$(pacman -Q 2>/dev/null | wc -l | tr -d '[:space:]')"
            local pac_up="${SK_WORKDIR}/pacman_up.txt"
            if has_cmd checkupdates; then
                LC_ALL=C checkupdates 2>/dev/null > "$pac_up" || true
            else
                LC_ALL=C pacman -Qu 2>/dev/null > "$pac_up" || true
            fi
            parse_pacman_checkupdates "$pac_up" "$up_file"

            if has_cmd arch-audit; then
                local aa_tmp="${SK_WORKDIR}/arch_audit.txt"
                LC_ALL=C arch-audit -u -f '%n|%c|%r|%v' 2>/dev/null > "$aa_tmp" || true
                awk -F'|' -v upf="$up_file" -v out_c="$cve_file" '
                function norm_sev(r) {
                    r = tolower(r)
                    if (r ~ /critical/) return "Critical"
                    if (r ~ /high/) return "Important"
                    if (r ~ /medium/) return "Moderate"
                    return "Low"
                }
                BEGIN {
                    while ((getline l < upf) > 0) {
                        split(l, f, "\t")
                        up_cur[f[1]] = f[2]; up_cand[f[1]] = f[3]; up_rst[f[1]] = f[7]
                    }
                    close(upf)
                }
                NF >= 3 {
                    pkg = $1; sev = norm_sev($3); fixv = ($4 != "") ? $4 : "-"
                    can_pull = (pkg in up_cand) ? 1 : 0
                    n = split($2, cves, /,[[:space:]]*/)
                    for (i = 1; i <= n; i++) {
                        if (cves[i] ~ /^CVE-/) {
                            cur = (can_pull == 1) ? up_cur[pkg] : "-"
                            fv  = (can_pull == 1) ? up_cand[pkg] : fixv
                            rst = (can_pull == 1) ? up_rst[pkg] : "Muhtemel"
                            rsn = (can_pull == 1) ? ("Arch reposunda güncellenebilir (" fv ")") : "Repoda henüz güncellenmiş paket yok"
                            printf "%s\t%s\t-\t%s\t%s\t%s\tarch-sync\t%d\t%s\tEksik\t%s\thttps://security.archlinux.org/%s\t%s (Arch Security Tracker)\n", cves[i], sev, pkg, cur, fv, can_pull, rst, rsn, cves[i], pkg >> out_c
                        }
                    }
                }' "$aa_tmp"
            fi
            ;;

        apk)
            OS_INSTALLED_COUNT="$(apk info 2>/dev/null | wc -l | tr -d '[:space:]')"
            local apk_up="${SK_WORKDIR}/apk_up.txt"
            LC_ALL=C apk version -l '<' 2>/dev/null > "$apk_up" || true
            parse_apk_upgradable "$apk_up" "$up_file"
            ;;

        xbps)
            if has_cmd xbps-query; then
                OS_INSTALLED_COUNT="$(xbps-query -l 2>/dev/null | wc -l | tr -d '[:space:]')"
            fi
            local xbps_up="${SK_WORKDIR}/xbps_up.txt"
            LC_ALL=C xbps-install -Sun 2>/dev/null > "$xbps_up" || true
            parse_xbps_updates "$xbps_up" "$up_file"
            ;;

        portage)
            if [[ -d /var/db/pkg ]]; then
                OS_INSTALLED_COUNT="$(find /var/db/pkg -mindepth 2 -maxdepth 2 -type d 2>/dev/null | wc -l | tr -d '[:space:]')"
            fi
            local em_up="${SK_WORKDIR}/emerge_up.txt"
            LC_ALL=C emerge -pvuDN --color=n @world 2>/dev/null > "$em_up" || true
            parse_portage_updates "$em_up" "$up_file"
            if has_cmd glsa-check; then
                local glsa_tmp="${SK_WORKDIR}/glsa.txt"
                LC_ALL=C glsa-check -t all 2>/dev/null > "$glsa_tmp" || true
                awk -v out_c="$cve_file" '
                /[0-9]{6}-[0-9]{2}/ {
                    glsa = $1
                    printf "GLSA-%s\tImportant\t-\tportage-glsa\t-\tGLSA-%s\tportage\t1\tMuhtemel\tEksik\tGentoo güvenlik uyarısı (GLSA %s)\thttps://security.gentoo.org/glsa/%s\tGentoo GLSA-%s\n", glsa, glsa, glsa, glsa, glsa >> out_c
                }' "$glsa_tmp"
            fi
            ;;

        rpm-ostree)
            if has_cmd rpm; then
                OS_INSTALLED_COUNT="$(rpm -qa 2>/dev/null | wc -l | tr -d '[:space:]')"
            fi
            local ost_chk="${SK_WORKDIR}/ostree_chk.txt"
            LC_ALL=C rpm-ostree upgrade --check 2>/dev/null > "$ost_chk" || true
            parse_rpm_ostree_check "$ost_chk" "$up_file"
            ;;
    esac

    # 2. OSV.dev ile CVE eşleştirmesi (apt, apk, pacman, xbps vb. yerel CVE vermediyse)
    if [[ ! -s "$cve_file" && -s "$up_file" && -n "${SYS_OSV_ECOSYSTEM:-}" ]]; then
        enrich_cves_with_osv "$up_file" "$cve_file" "$SYS_OSV_ECOSYSTEM" "$SK_CACHE_DIR"
    fi

    # 3. Yalnızca gerçek CVE-YYYY-NNNNN kodu taşıyan kayıtları tut, filtrele, tekilleştir ve sırala
    if [[ -s "$cve_file" ]]; then
        local tmp_cve="${SK_WORKDIR}/os_cves.sorted"
        awk -F'\t' -v f_cve="${OPT_CVE_ID:-}" -v f_sev="${OPT_SEVERITY:-}" '
        function sev_rank(s) {
            if (s == "Critical") return 0
            if (s == "Important") return 1
            if (s == "Moderate") return 2
            if (s == "Low") return 3
            return 4
        }
        BEGIN {
            if (f_sev != "") {
                n = split(tolower(f_sev), sa, ",")
                for (i = 1; i <= n; i++) allowed_sev[sa[i]] = 1
            }
        }
        {
            # Sadece gerçek CVE kodu taşıyan kayıtlar
            if ($1 !~ /^CVE-[0-9]{4}-[0-9]+$/) next
            if (f_cve != "" && index(tolower($1), tolower(f_cve)) == 0) next
            if (f_sev != "" && !(tolower($2) in allowed_sev)) next
            key = $1 "|" $4
            if (!(key in seen)) {
                seen[key] = 1
                printf "%d\t%s\n", sev_rank($2), $0
            }
        }' "$cve_file" | sort -t$'\t' -k1,1n -k2,2 | cut -f2- > "$tmp_cve"
        mv "$tmp_cve" "$cve_file"
    fi

    # 4. Sadece CVE kodu olan güncellenebilir distro paketlerini cve_targets.tsv içine derle (genel güncellemeler HARİÇ!)
    local cve_targets="${SK_WORKDIR}/cve_targets.tsv"
    : > "$cve_targets"

    if [[ -s "$up_file" && -s "$cve_file" ]]; then
        awk -F'\t' -v cf="$cve_file" -v out_t="$cve_targets" '
        function sev_rank(s) {
            if (s == "Critical") return 0
            if (s == "Important") return 1
            if (s == "Moderate") return 2
            if (s == "Low") return 3
            return 4
        }
        BEGIN {
            while ((getline l < cf) > 0) {
                split(l, c, "\t")
                if (c[4] != "" && c[8] == 1 && c[1] ~ /^CVE-[0-9]{4}-[0-9]+$/) {
                    p = c[4]
                    cve_cnt[p]++
                    if (cve_cnt[p] <= 3) {
                        cve_sample[p] = (cve_sample[p] == "") ? c[1] : (cve_sample[p] ", " c[1])
                    }
                    if (!(p in best_sev) || sev_rank(c[2]) < sev_rank(best_sev[p])) {
                        best_sev[p] = c[2]
                    }
                }
            }
            close(cf)
        }
        ($1 in cve_cnt) {
            p = $1
            sev = (p in best_sev) ? best_sev[p] : "Important"
            sample = cve_sample[p]
            if (cve_cnt[p] > 3) sample = sample " (+" (cve_cnt[p] - 3) ")"
            printf "%d\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", sev_rank(sev), $1, $2, $3, $4, $5, cve_cnt[p], $7, $8, sev, sample
        }' "$up_file" | sort -t$'\t' -k1,1n -k7,7nr -k2,2 | cut -f2- > "$cve_targets"
    fi

    # 5. Repo dışı / çekilemeyen öğeleri topla
    collect_non_repo_items "$nr_file"

    # Repoda karşılığı olmayan (can_pull_repo == 0) CVE'leri non_repo.tsv'ye ekle
    if [[ -s "$cve_file" ]]; then
        local is_en_unp=0
        [[ "${SK_LANG:-tr}" == "en" ]] && is_en_unp=1
        awk -F'\t' -v out_nr="$nr_file" -v pm="$pm" -v is_en="$is_en_unp" '
        $8 == 0 {
            if (is_en == 1) {
                printf "%s (%s)\t%s\tUnpatched CVE in Repo\t%s\t%s\tWait for distro security patch or update manually from vendor\n", $4, $1, $5, pm, $11 >> out_nr
            } else {
                printf "%s (%s)\t%s\tRepoda Yaması Olmayan CVE\t%s\t%s\tDistro güvenlik yamasını bekleyin veya üreticiden manuel güncelleyin\n", $4, $1, $5, pm, $11 >> out_nr
            }
        }' "$cve_file"
    fi

    # Sayaçları güncelle
    OS_UPGRADABLE_COUNT="$(count_lines "$up_file")"
    OS_CVE_TARGET_COUNT="$(count_lines "$cve_targets")"
    OS_SECURITY_PKG_COUNT="$OS_CVE_TARGET_COUNT"
    OS_CVE_COUNT="$(count_lines "$cve_file")"
    OS_CRIT_COUNT="$(awk -F'\t' '$2 == "Critical" { c++ } END { print c+0 }' "$cve_file")"
    OS_IMP_COUNT="$(awk -F'\t' '$2 == "Important" { c++ } END { print c+0 }' "$cve_file")"
    NON_REPO_COUNT="$(count_lines "$nr_file")"
    return 0
}

# ------------------------------------------------------------------------------
# Konsol Rapor Fonksiyonları
# ------------------------------------------------------------------------------

show_os_cve_report() {
    local max_rows="${1:-${OPT_MAX_CVE_ROWS:-0}}"
    local up_file="${SK_WORKDIR}/upgradable.tsv"
    local cve_file="${SK_WORKDIR}/os_cves.tsv"
    local nr_file="${SK_WORKDIR}/non_repo.tsv"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"

    local up_cnt sec_cnt cve_cnt nr_cnt
    up_cnt="$(count_lines "$up_file")"
    sec_cnt="$OS_SECURITY_PKG_COUNT"
    cve_cnt="$(count_lines "$cve_file")"
    nr_cnt="$(count_lines "$nr_file")"

    local up_color="$C_GREEN"; (( up_cnt > 0 )) && up_color="$C_YELLOW"
    local cve_color="$C_GREEN"; (( cve_cnt > 0 )) && cve_color="$C_RED"
    local nr_color="$C_GREEN"; (( nr_cnt > 0 )) && nr_color="$C_YELLOW"

    local is_en_r=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_r=1
    local tgt_cnt
    tgt_cnt="$(count_lines "${SK_WORKDIR}/cve_targets.tsv")"
    local gen_excl=$(( up_cnt - tgt_cnt ))
    (( gen_excl < 0 )) && gen_excl=0

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if (( is_en_r == 1 )); then
        printf '%b          Sk Checker - Linux Distro Repo & CVE Security Report          %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %b%-21s%b: %b%s [%s]%b\n' "$C_GRAY" "Distribution / Repo" "$C_RESET" "$C_WHITE" "$SYS_OS_NAME" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '  %b%-21s%b: %b%s installed%b\n' "$C_GRAY" "Installed Packages" "$C_RESET" "$C_DARKGRAY" "$OS_INSTALLED_COUNT" "$C_RESET"
        printf '  %b%-21s%b: %b%s package(s) (General upgrades: %s - excluded)%b\n' "$C_GRAY" "CVE Target Packages" "$C_RESET" "$up_color" "$tgt_cnt" "$gen_excl" "$C_RESET"
        printf '  %b%-21s%b: %b%s (Critical: %s, Important: %s)%b\n' "$C_GRAY" "Detected CVEs" "$C_RESET" "$cve_color" "$cve_cnt" "$OS_CRIT_COUNT" "$OS_IMP_COUNT" "$C_RESET"
        printf '  %b%-21s%b: %b%s item(s) (Local / Held / External / Service)%b\n' "$C_GRAY" "Non-Repo / Held" "$C_RESET" "$nr_color" "$nr_cnt" "$C_RESET"
    else
        printf '%b          Sk Checker - Linux Distro Repo ve CVE Güvenlik Raporu         %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %b%-21s%b: %b%s [%s]%b\n' "$C_GRAY" "Dağıtım / Repo" "$C_RESET" "$C_WHITE" "$SYS_OS_NAME" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '  %b%-21s%b: %b%s adet%b\n' "$C_GRAY" "Kurulu Paket Sayısı" "$C_RESET" "$C_DARKGRAY" "$OS_INSTALLED_COUNT" "$C_RESET"
        printf '  %b%-21s%b: %b%s paket (Genel güncelleme: %s - kapsam dışı)%b\n' "$C_GRAY" "CVE Hedef Paketler" "$C_RESET" "$up_color" "$tgt_cnt" "$gen_excl" "$C_RESET"
        printf '  %b%-21s%b: %b%s (Critical: %s, Important: %s)%b\n' "$C_GRAY" "Tespit Edilen CVE" "$C_RESET" "$cve_color" "$cve_cnt" "$OS_CRIT_COUNT" "$OS_IMP_COUNT" "$C_RESET"
        printf '  %b%-21s%b: %b%s öğe (Yerel / Kilitli / Alternatif / Servis)%b\n' "$C_GRAY" "Repodan Çekilemeyen" "$C_RESET" "$nr_color" "$nr_cnt" "$C_RESET"
    fi

    if [[ -s "${SK_WORKDIR}/warnings.txt" ]]; then
        printf '\n'
        local w
        while IFS= read -r w; do
            if (( is_en_r == 1 )); then printf '  %b[WARN] %s%b\n' "$C_YELLOW" "$w" "$C_RESET"; else printf '  %b[UYARI] %s%b\n' "$C_YELLOW" "$w" "$C_RESET"; fi
        done < "${SK_WORKDIR}/warnings.txt"
    fi

    if (( is_en_r == 1 )); then
        printf '\n  %bSECURITY / CVE DETAILS:%b\n' "$C_WHITE" "$C_RESET"
    else
        printf '\n  %bGÜVENLİK / CVE DETAYLARI:%b\n' "$C_WHITE" "$C_RESET"
    fi
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    if (( cve_cnt > 0 )); then
        if (( is_en_r == 1 )); then
            printf '  %b%-18s %-10s %-18s %-8s %s%b\n' "$C_GRAY" "CVE / ENTRY" "SEVERITY" "PACKAGE" "REPO" "TARGET VERSION" "$C_RESET"
        else
            printf '  %b%-18s %-10s %-18s %-8s %s%b\n' "$C_GRAY" "CVE / KAYIT" "ÖNEM" "PAKET" "REPO" "HEDEF SÜRÜM" "$C_RESET"
        fi
        printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

        local shown=0
        local cve sev cvss pkg cur fix repo can_pull rst st reason url title
        while IFS=$'\t' read -r cve sev cvss pkg cur fix repo can_pull rst st reason url title; do
            if (( max_rows > 0 && shown >= max_rows )); then
                if (( is_en_r == 1 )); then
                    printf '  %b... and %d more entry/entries. Use --max-cve-rows 0 to view all.%b\n' "$C_DARKGRAY" $(( cve_cnt - shown )) "$C_RESET"
                else
                    printf '  %b... ve %d kayıt daha. Tümünü görmek için --max-cve-rows 0 kullanın.%b\n' "$C_DARKGRAY" $(( cve_cnt - shown )) "$C_RESET"
                fi
                break
            fi
            local sev_c="$C_GRAY"
            [[ "$sev" == "Critical" ]] && sev_c="$C_RED"
            [[ "$sev" == "Important" ]] && sev_c="$C_YELLOW"
            local r_txt r_c="$C_GREEN"
            if (( is_en_r == 1 )); then
                r_txt="Avail"
                if [[ "$can_pull" -eq 0 ]]; then r_txt="NONE"; r_c="$C_RED"; fi
            else
                r_txt="Mevcut"
                if [[ "$can_pull" -eq 0 ]]; then r_txt="YOK"; r_c="$C_RED"; fi
            fi
            local pkg_s
            pkg_s="$(truncate_str "$pkg" 17)"
            local cve_s
            cve_s="$(truncate_str "$cve" 17)"
            printf '  %b%-18s%b %b%-10s%b %b%-18s%b %b%-8s%b %b%s%b\n' \
                "$C_WHITE" "$cve_s" "$C_RESET" "$sev_c" "$sev" "$C_RESET" \
                "$C_CYAN" "$pkg_s" "$C_RESET" "$r_c" "$r_txt" "$C_RESET" "$C_YELLOW" "$fix" "$C_RESET"
            shown=$(( shown + 1 ))
        done < "$cve_file"
    else
        if (( is_en_r == 1 )); then
            printf '  %b[OK] No missing security/CVE entries detected in distro repositories.%b\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %b[OK] Distro depolarında eksik güvenlik/CVE kaydı tespit edilmedi.%b\n' "$C_GREEN" "$C_RESET"
        fi
    fi

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}

show_non_repo_report() {
    local max_rows="${1:-0}"
    local nr_file="${SK_WORKDIR}/non_repo.tsv"
    local fail_file="${SK_WORKDIR}/install_failed_nonrepo.tsv"
    local merged="${SK_WORKDIR}/non_repo_merged.tsv"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"
    local is_en_r=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_r=1

    cat "$nr_file" "$fail_file" 2>/dev/null | awk -F'\t' '!seen[$1 "|" $3]++' > "$merged"
    local total
    total="$(count_lines "$merged")"
    local cnt_c="$C_GREEN"; (( total > 0 )) && cnt_c="$C_YELLOW"

    printf '\n%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
    if (( is_en_r == 1 )); then
        printf '%b           Sk Checker - NON-REPO / HELD / MANUAL ITEMS LIST             %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
        printf '  %bTotal Non-Repo / Held Items: %s%b\n' "$cnt_c" "$total" "$C_RESET"
    else
        printf '%b         Sk Checker - REPODAN ÇEKİLEMEYEN / MANUEL ÖĞE LİSTESİ          %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
        printf '  %bToplam Repodan Çekilemeyen Öğe: %s%b\n' "$cnt_c" "$total" "$C_RESET"
    fi

    if (( total == 0 )); then
        if (( is_en_r == 1 )); then
            printf '  %b[OK] All installed packages and services are managed by distro repositories.%b\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %b[OK] Tüm kurulu paketler ve servisler distro depoları üzerinden yönetilmektedir.%b\n' "$C_GREEN" "$C_RESET"
        fi
        printf '%b%s%b\n\n' "$C_YELLOW" "$line" "$C_RESET"
        return 0
    fi

    # Kategorileri topla
    local categories=()
    local cat_line
    while IFS= read -r cat_line; do
        [[ -n "$cat_line" ]] && categories+=( "$cat_line" )
    done < <(awk -F'\t' '!seen[$3]++ { print $3 }' "$merged")

    printf '\n'
    local shown=0
    local cat_name
    for cat_name in "${categories[@]}"; do
        local cat_count
        cat_count="$(awk -F'\t' -v c="$cat_name" '$3 == c { n++ } END { print n+0 }' "$merged")"
        if (( is_en_r == 1 )); then
            printf '  %b[%s] (%d item(s))%b\n' "$C_CYAN" "$cat_name" "$cat_count" "$C_RESET"
            printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-24s %-15s %s%b\n' "$C_GRAY" "NAME / PACKAGE" "VERSION" "REASON" "$C_RESET"
        else
            printf '  %b[%s] (%d adet)%b\n' "$C_CYAN" "$cat_name" "$cat_count" "$C_RESET"
            printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-24s %-15s %s%b\n' "$C_GRAY" "AD / PAKET" "SÜRÜM" "NEDEN" "$C_RESET"
        fi

        local name ver cat src reason action
        while IFS=$'\t' read -r name ver cat src reason action; do
            [[ "$cat" != "$cat_name" ]] && continue
            if (( max_rows > 0 && shown >= max_rows )); then
                if (( is_en_r == 1 )); then
                    printf '  %b... and %d more item(s).%b\n' "$C_DARKGRAY" $(( total - shown )) "$C_RESET"
                else
                    printf '  %b... ve %d öğe daha.%b\n' "$C_DARKGRAY" $(( total - shown )) "$C_RESET"
                fi
                break 2
            fi
            local n_s v_s
            n_s="$(truncate_str "$name" 23)"
            v_s="$(truncate_str "$ver" 14)"
            printf '  %b%-24s %-15s %s%b\n' "$C_WHITE" "$n_s" "$v_s" "$reason" "$C_RESET"
            if [[ -n "$action" ]]; then
                if (( is_en_r == 1 )); then
                    printf '    %b-> Action: %s%b\n' "$C_DARKGRAY" "$action" "$C_RESET"
                else
                    printf '    %b-> Öneri: %s%b\n' "$C_DARKGRAY" "$action" "$C_RESET"
                fi
            fi
            shown=$(( shown + 1 ))
        done < "$merged"
        printf '\n'
    done

    printf '%b%s%b\n\n' "$C_YELLOW" "$line" "$C_RESET"
}

show_upgradable_packages() {
    local max_rows="${1:-0}"
    local tgt_file="${SK_WORKDIR}/cve_targets.tsv"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"
    local is_en_r=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_r=1
    local total
    total="$(count_lines "$tgt_file")"
    local general_excluded=$(( OS_UPGRADABLE_COUNT - total ))
    (( general_excluded < 0 )) && general_excluded=0

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if (( is_en_r == 1 )); then
        printf '%b        Sk Checker - Updatable CVE Packages from Distro Repo            %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bCVE Target Packages: %d  |  Excluded General Upgrades: %d  |  Repo: %s%b\n' \
            "$C_GRAY" "$total" "$general_excluded" "$SYS_PKG_MANAGER" "$C_RESET"
    else
        printf '%b     Sk Checker - Distro Reposundan Güncellenecek CVE Paketleri         %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bCVE Hedef Paket: %d  |  Kapsam Dışı Genel Güncelleme: %d  |  Repo: %s%b\n' \
            "$C_GRAY" "$total" "$general_excluded" "$SYS_PKG_MANAGER" "$C_RESET"
    fi

    if (( total == 0 )); then
        if (( is_en_r == 1 )); then
            printf '  %b[OK] No pending package updates with CVE IDs in distro repos.%b\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %b[OK] Distro deposunda CVE kodu içeren bekleyen paket güncellemesi yok.%b\n' "$C_GREEN" "$C_RESET"
        fi
        printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
        return 0
    fi

    if (( is_en_r == 1 )); then
        printf '\n  %b%-20s %-14s %-7s %-9s %s%b\n' "$C_GRAY" "PACKAGE" "TARGET VER" "CVE" "RESTART" "CVE IDS" "$C_RESET"
    else
        printf '\n  %b%-20s %-14s %-7s %-9s %s%b\n' "$C_GRAY" "PAKET" "HEDEF SÜRÜM" "CVE" "RESTART" "CVE KODLARI" "$C_RESET"
    fi
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local shown=0
    local pkg cur cand repo arch cve_cnt rst req_rst sev sample
    while IFS=$'\t' read -r pkg cur cand repo arch cve_cnt rst req_rst sev sample; do
        if (( max_rows > 0 && shown >= max_rows )); then
            if (( is_en_r == 1 )); then
                printf '  %b... and %d more package(s).%b\n' "$C_DARKGRAY" $(( total - shown )) "$C_RESET"
            else
                printf '  %b... ve %d paket daha.%b\n' "$C_DARKGRAY" $(( total - shown )) "$C_RESET"
            fi
            break
        fi
        local p_s n_s smp_s rst_c="$C_GREEN" rst_disp="$rst"
        p_s="$(truncate_str "$pkg" 19)"
        n_s="$(truncate_str "$cand" 13)"
        smp_s="$(truncate_str "$sample" 24)"
        [[ "$rst" == "Evet" ]] && rst_c="$C_RED"
        [[ "$rst" == "Muhtemel" ]] && rst_c="$C_YELLOW"
        if (( is_en_r == 1 )); then
            case "$rst" in
                Evet)     rst_disp="Yes" ;;
                Muhtemel) rst_disp="Likely" ;;
                Hayır)    rst_disp="No" ;;
            esac
        fi

        printf '  %b%-20s %-14s%b %b%-7s%b %b%-9s%b %b%s%b\n' \
            "$C_WHITE" "$p_s" "$n_s" "$C_RESET" "$C_RED" "${cve_cnt} CVE" "$C_RESET" "$rst_c" "$rst_disp" "$C_RESET" "$C_YELLOW" "$smp_s" "$C_RESET"
        shown=$(( shown + 1 ))
    done < "$tgt_file"

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}
