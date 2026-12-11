#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Konteyner ve Kubernetes CVE Denetimi
# (modules/container_checker.sh)
# Docker, Podman, containerd (crictl) ve Kubernetes (kubectl) destekler.
# Trivy / Grype varsa tam imaj taraması; yoksa saf Bash + OSV.dev kullanır.
# ==============================================================================

# Konteyner/K8s CLI komutunu zaman aşımı korumasıyla (asla stdin beklemeden) çalıştırır
ctr_run_cli() {
    local secs="$1"
    shift
    local t_prefix=()
    has_cmd timeout && t_prefix=( timeout "$secs" )

    "${t_prefix[@]+"${t_prefix[@]}"}" "$@" </dev/null 2>/dev/null
    local rc=$?
    if [[ "$rc" -ne 0 ]] && ! is_root && has_sudo; then
        run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" "$@" </dev/null 2>/dev/null
        rc=$?
    fi
    return "$rc"
}

# /etc/os-release içeriğinden OSV.dev ekosistem adını ve özet OS bilgisini çıkarır
# Çıktı: ecosystem|os_label
resolve_container_os_ecosystem() {
    local os_rel_file="$1"
    local id="" ver="" pretty=""

    if [[ -s "$os_rel_file" ]]; then
        id="$(awk -F= '/^ID=/{gsub(/["\r]/,"",$2); print tolower($2); exit}' "$os_rel_file")"
        ver="$(awk -F= '/^VERSION_ID=/{gsub(/["\r]/,"",$2); print $2; exit}' "$os_rel_file")"
        pretty="$(awk -F= '/^PRETTY_NAME=/{gsub(/["\r]/,"",$2); print $2; exit}' "$os_rel_file")"
    fi

    local major="${ver%%.*}"
    local eco=""
    case "$id" in
        debian)
            eco="${major:+Debian:${major}}"
            [[ -z "$eco" ]] && eco="Debian"
            ;;
        ubuntu)
            eco="${ver:+Ubuntu:${ver}}"
            [[ -z "$eco" ]] && eco="Ubuntu"
            ;;
        alpine)
            local minor_ver
            minor_ver="$(printf '%s' "$ver" | awk -F. '{ if (NF >= 2) printf "v%s.%s", $1, $2 }')"
            eco="${minor_ver:+Alpine:${minor_ver}}"
            [[ -z "$eco" ]] && eco="Alpine"
            ;;
        almalinux)
            eco="${major:+AlmaLinux:${major}}"
            [[ -z "$eco" ]] && eco="AlmaLinux"
            ;;
        rocky)
            eco="${major:+Rocky Linux:${major}}"
            [[ -z "$eco" ]] && eco="Rocky Linux"
            ;;
        rhel|centos|ol)
            eco="Red Hat"
            ;;
        fedora)
            eco="Fedora"
            ;;
        opensuse*|sles)
            eco="SUSE"
            ;;
        arch)
            eco="Arch Linux"
            ;;
    esac

    local label="${pretty:-${id:-Bilinmiyor}}"
    printf '%s|%s' "$eco" "$(sanitize_tsv_field "$label")"
}

# Çalışan Docker, Podman, containerd (crictl) ve Kubernetes (kubectl) konteynerlerini keşfeder
# Çıktı: containers.tsv -> runtime  id  name  image  status  os_info  pkg_count  scan_note
discover_linux_containers() {
    local out_file="${SK_WORKDIR}/containers.tsv"
    : > "$out_file"

    local runtimes=()
    local found_docker=0

    # 1. Docker
    if has_cmd docker; then
        local d_out=""
        d_out="$(ctr_run_cli 8 docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}' || true)"
        if [[ -n "$d_out" ]]; then
            found_docker=1
            runtimes+=( "docker" )
            local cid cname cimg cstat
            while IFS=$'\t' read -r cid cname cimg cstat; do
                [[ -z "$cid" || -z "$cimg" ]] && continue
                printf 'docker\t%s\t%s\t%s\t%s\t-\t0\tBekliyor\n' \
                    "$(sanitize_tsv_field "$cid")" "$(sanitize_tsv_field "$cname")" \
                    "$(sanitize_tsv_field "$cimg")" "$(sanitize_tsv_field "$cstat")" >> "$out_file"
            done <<< "$d_out"
        fi
    fi

    # 2. Podman
    if has_cmd podman; then
        local p_out=""
        p_out="$(ctr_run_cli 8 podman ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}' || true)"
        if [[ -n "$p_out" ]]; then
            runtimes+=( "podman" )
            local cid cname cimg cstat
            while IFS=$'\t' read -r cid cname cimg cstat; do
                [[ -z "$cid" || -z "$cimg" ]] && continue
                printf 'podman\t%s\t%s\t%s\t%s\t-\t0\tBekliyor\n' \
                    "$(sanitize_tsv_field "$cid")" "$(sanitize_tsv_field "$cname")" \
                    "$(sanitize_tsv_field "$cimg")" "$(sanitize_tsv_field "$cstat")" >> "$out_file"
            done <<< "$p_out"
        fi
    fi

    # 3. containerd / CRI (crictl) - Docker yoksa veya ek CRI konteynerleri varsa
    if has_cmd crictl && [[ "$found_docker" -eq 0 ]]; then
        local cri_out=""
        cri_out="$(ctr_run_cli 8 crictl ps || true)"
        if [[ -n "$cri_out" ]]; then
            local parsed_cri=""
            parsed_cri="$(printf '%s\n' "$cri_out" | awk '
                NR == 1 { next }
                NF >= 6 {
                    cid = $1; img = $2
                    # crictl ps sütunları: CONTAINER IMAGE CREATED STATE NAME ATTEMPT POD ID
                    for (i = 3; i <= NF; i++) {
                        if ($i == "Running") {
                            name = (i + 1 <= NF) ? $(i + 1) : cid
                            printf "%s\t%s\t%s\tRunning\n", cid, name, img
                            break
                        }
                    }
                }')"
            if [[ -n "$parsed_cri" ]]; then
                runtimes+=( "containerd" )
                local cid cname cimg cstat
                while IFS=$'\t' read -r cid cname cimg cstat; do
                    [[ -z "$cid" || -z "$cimg" ]] && continue
                    printf 'containerd\t%s\t%s\t%s\t%s\t-\t0\tBekliyor\n' \
                        "$(sanitize_tsv_field "$cid")" "$(sanitize_tsv_field "$cname")" \
                        "$(sanitize_tsv_field "$cimg")" "$(sanitize_tsv_field "$cstat")" >> "$out_file"
                done <<< "$parsed_cri"
            fi
        fi
    fi

    # 4. Kubernetes (kubectl)
    if has_cmd kubectl; then
        local k_out=""
        k_out="$(ctr_run_cli 10 kubectl get pods -A --request-timeout=5s --field-selector=status.phase=Running \
            -o custom-columns='NS:.metadata.namespace,POD:.metadata.name,CONTAINERS:.spec.containers[*].name,IMAGES:.spec.containers[*].image' \
            --no-headers || true)"
        if [[ -n "$k_out" ]]; then
            runtimes+=( "kubernetes" )
            local k_ns k_pod k_ctrs k_imgs
            while read -r k_ns k_pod k_ctrs k_imgs; do
                [[ -z "$k_ns" || -z "$k_pod" || -z "$k_imgs" ]] && continue
                local IFS=','
                local c_arr=( $k_ctrs )
                local i_arr=( $k_imgs )
                unset IFS
                local idx
                for (( idx = 0; idx < ${#i_arr[@]}; idx++ )); do
                    local c_n="${c_arr[$idx]:-container${idx}}"
                    local c_i="${i_arr[$idx]:-}"
                    [[ -z "$c_i" ]] && continue
                    printf 'kubernetes\t%s/%s/%s\t%s/%s (%s)\t%s\tRunning\t-\t0\tBekliyor\n' \
                        "$(sanitize_tsv_field "$k_ns")" "$(sanitize_tsv_field "$k_pod")" "$(sanitize_tsv_field "$c_n")" \
                        "$(sanitize_tsv_field "$k_ns")" "$(sanitize_tsv_field "$k_pod")" "$(sanitize_tsv_field "$c_n")" \
                        "$(sanitize_tsv_field "$c_i")" >> "$out_file"
                done
            done <<< "$k_out"
        fi
    fi

    CTR_RUNTIMES_FOUND=""
    if (( ${#runtimes[@]} > 0 )); then
        local IFS=", "
        CTR_RUNTIMES_FOUND="${runtimes[*]}"
    fi
}

# Çalışan konteynerin OS ve kurulu paket veritabanını SALT-OKUNUR olarak okur (değişiklik yapmaz)
probe_container_os_and_packages() {
    local runtime="$1"
    local cid="$2"
    local out_os="$3"
    local out_pkgs="$4"
    : > "$out_os"
    : > "$out_pkgs"

    local probe_script='
echo "===OS==="
cat /etc/os-release 2>/dev/null || true
echo "===PKGS==="
if [ -r /var/lib/dpkg/status ]; then
    awk "/^Package:/{p=\$2} /^Version:/{v=\$2} /^$/{if(p!=\"\"&&v!=\"\") print p \"\t\" v; p=\"\"; v=\"\"} END{if(p!=\"\"&&v!=\"\") print p \"\t\" v}" /var/lib/dpkg/status 2>/dev/null | head -n 350
elif [ -r /lib/apk/db/installed ]; then
    awk "/^P:/{p=substr(\$0,3)} /^V:/{v=substr(\$0,3)} /^$/{if(p!=\"\"&&v!=\"\") print p \"\t\" v; p=\"\"; v=\"\"} END{if(p!=\"\"&&v!=\"\") print p \"\t\" v}" /lib/apk/db/installed 2>/dev/null | head -n 350
elif command -v rpm >/dev/null 2>&1; then
    rpm -qa --qf "%{NAME}\t%{EVR}\n" 2>/dev/null | head -n 350
fi
'
    local raw_out=""
    local rc=1
    case "$runtime" in
        docker)
            raw_out="$(ctr_run_cli 10 docker exec "$cid" sh -c "$probe_script")" && rc=0 || rc=$?
            ;;
        podman)
            raw_out="$(ctr_run_cli 10 podman exec "$cid" sh -c "$probe_script")" && rc=0 || rc=$?
            ;;
        containerd)
            raw_out="$(ctr_run_cli 10 crictl exec "$cid" sh -c "$probe_script")" && rc=0 || rc=$?
            ;;
        kubernetes)
            local k_ns k_pod k_ctr
            IFS='/' read -r k_ns k_pod k_ctr <<< "$cid"
            if [[ -n "$k_ns" && -n "$k_pod" ]]; then
                if [[ -n "$k_ctr" ]]; then
                    raw_out="$(ctr_run_cli 10 kubectl exec -n "$k_ns" "$k_pod" -c "$k_ctr" --request-timeout=5s -- sh -c "$probe_script")" && rc=0 || rc=$?
                else
                    raw_out="$(ctr_run_cli 10 kubectl exec -n "$k_ns" "$k_pod" --request-timeout=5s -- sh -c "$probe_script")" && rc=0 || rc=$?
                fi
            fi
            ;;
    esac

    if [[ "$rc" -ne 0 || -z "$raw_out" ]]; then
        return 2
    fi

    printf '%s\n' "$raw_out" | awk -v osf="$out_os" -v pkgf="$out_pkgs" '
        /^===OS===$/   { mode = 1; next }
        /^===PKGS===$/ { mode = 2; next }
        mode == 1 { print $0 >> osf }
        mode == 2 && /\t/ { print $0 >> pkgf }
    '
    return 0
}

# Trivy ile imaj taraması (24 saat önbellekli) -> cve  sev  pkg  inst_ver  fix_ver
scan_image_with_trivy() {
    local image="$1"
    local out_hits="$2"
    : > "$out_hits"

    local ctr_cache="${SK_CACHE_DIR}/containers"
    mkdir -p "$ctr_cache" 2>/dev/null || true
    local safe_key
    safe_key="$(printf '%s' "$image" | tr -c 'a-zA-Z0-9._-' '_')"
    local cache_file="${ctr_cache}/trivy_${safe_key}.json"

    if ! is_cache_fresh "$cache_file"; then
        local tmp_json="${SK_WORKDIR}/trivy_tmp.json"
        if ctr_run_cli 60 trivy image --quiet --no-progress --scanners vuln --format json "$image" > "$tmp_json" && [[ -s "$tmp_json" ]]; then
            cp "$tmp_json" "$cache_file" 2>/dev/null || true
        else
            return 1
        fi
    fi

    [[ ! -s "$cache_file" ]] && return 1

    if has_cmd jq; then
        jq -r '
            (.Results // [])[] | (.Vulnerabilities // [])[] |
            select((.VulnerabilityID // "") | test("^CVE-[0-9]{4}-[0-9]+$")) |
            (
                ((.Severity // "UNKNOWN") | ascii_upcase)
                | if . == "CRITICAL" then "Critical"
                  elif . == "HIGH" then "Important"
                  elif . == "MEDIUM" then "Moderate"
                  elif . == "LOW" then "Low"
                  else "Bilinmiyor" end
            ) as $sev |
            [
                .VulnerabilityID,
                $sev,
                (.PkgName // "-"),
                (.InstalledVersion // "-"),
                (.FixedVersion // "Yamasız")
            ] | @tsv
        ' "$cache_file" 2>/dev/null | awk -F'\t' '!seen[$1 "|" $3]++' > "$out_hits" || true
    elif has_cmd python3; then
        python3 - "$cache_file" <<'PYEOF' 2>/dev/null > "$out_hits" || true
import json, re, sys
with open(sys.argv[1], "r", encoding="utf-8", errors="ignore") as f:
    data = json.load(f)
smap = {"CRITICAL": "Critical", "HIGH": "Important", "MEDIUM": "Moderate", "LOW": "Low"}
seen = set()
for res in data.get("Results") or []:
    for v in res.get("Vulnerabilities") or []:
        vid = v.get("VulnerabilityID") or ""
        if not re.match(r"^CVE-\d{4}-\d+$", vid):
            continue
        pkg = v.get("PkgName") or "-"
        key = (vid, pkg)
        if key in seen:
            continue
        seen.add(key)
        sev = smap.get(str(v.get("Severity") or "").upper(), "Bilinmiyor")
        print("\t".join([vid, sev, pkg, v.get("InstalledVersion") or "-", v.get("FixedVersion") or "Yamasız"]))
PYEOF
    fi
    return 0
}

# Grype ile imaj taraması (24 saat önbellekli) -> cve  sev  pkg  inst_ver  fix_ver
scan_image_with_grype() {
    local image="$1"
    local out_hits="$2"
    : > "$out_hits"

    local ctr_cache="${SK_CACHE_DIR}/containers"
    mkdir -p "$ctr_cache" 2>/dev/null || true
    local safe_key
    safe_key="$(printf '%s' "$image" | tr -c 'a-zA-Z0-9._-' '_')"
    local cache_file="${ctr_cache}/grype_${safe_key}.json"

    if ! is_cache_fresh "$cache_file"; then
        local tmp_json="${SK_WORKDIR}/grype_tmp.json"
        if ctr_run_cli 60 grype -q -o json "$image" > "$tmp_json" && [[ -s "$tmp_json" ]]; then
            cp "$tmp_json" "$cache_file" 2>/dev/null || true
        else
            return 1
        fi
    fi

    [[ ! -s "$cache_file" ]] && return 1

    if has_cmd jq; then
        jq -r '
            (.matches // [])[] |
            select((.vulnerability.id // "") | test("^CVE-[0-9]{4}-[0-9]+$")) |
            (
                ((.vulnerability.severity // "UNKNOWN") | ascii_upcase)
                | if . == "CRITICAL" then "Critical"
                  elif . == "HIGH" then "Important"
                  elif . == "MEDIUM" then "Moderate"
                  elif . == "LOW" then "Low"
                  else "Bilinmiyor" end
            ) as $sev |
            [
                .vulnerability.id,
                $sev,
                (.artifact.name // "-"),
                (.artifact.version // "-"),
                ((.vulnerability.fix.versions // [])[0] // "Yamasız")
            ] | @tsv
        ' "$cache_file" 2>/dev/null | awk -F'\t' '!seen[$1 "|" $3]++' > "$out_hits" || true
    elif has_cmd python3; then
        python3 - "$cache_file" <<'PYEOF' 2>/dev/null > "$out_hits" || true
import json, re, sys
with open(sys.argv[1], "r", encoding="utf-8", errors="ignore") as f:
    data = json.load(f)
smap = {"CRITICAL": "Critical", "HIGH": "Important", "MEDIUM": "Moderate", "LOW": "Low"}
seen = set()
for m in data.get("matches") or []:
    v = m.get("vulnerability") or {}
    a = m.get("artifact") or {}
    vid = v.get("id") or ""
    if not re.match(r"^CVE-\d{4}-\d+$", vid):
        continue
    pkg = a.get("name") or "-"
    if (vid, pkg) in seen:
        continue
    seen.add((vid, pkg))
    sev = smap.get(str(v.get("severity") or "").upper(), "Bilinmiyor")
    fixes = (v.get("fix") or {}).get("versions") or []
    print("\t".join([vid, sev, pkg, a.get("version") or "-", fixes[0] if fixes else "Yamasız"]))
PYEOF
    fi
    return 0
}

# Saf Bash + OSV.dev API ile konteyner paket listesini CVE taramasından geçirir
scan_container_pkgs_with_osv() {
    local pkgs_file="$1"
    local ecosystem="$2"
    local out_hits="$3"
    : > "$out_hits"

    [[ ! -s "$pkgs_file" || -z "$ecosystem" ]] && return 0
    [[ "${SYS_HAS_HTTP:-0}" -eq 0 ]] && return 1

    local ctr_cache="${SK_CACHE_DIR}/containers"
    mkdir -p "$ctr_cache" 2>/dev/null || true
    local safe_eco
    safe_eco="$(printf '%s' "$ecosystem" | tr -c 'a-zA-Z0-9_-' '_')"

    local total_q
    total_q="$(count_lines "$pkgs_file")"
    (( total_q == 0 )) && return 0

    local chunk_size=100
    local start_line=1
    while (( start_line <= total_q )); do
        local end_line=$(( start_line + chunk_size - 1 ))
        local chunk_file="${SK_WORKDIR}/ctr_osv_chunk.tsv"
        sed -n "${start_line},${end_line}p" "$pkgs_file" > "$chunk_file"
        start_line=$(( end_line + 1 ))
        [[ ! -s "$chunk_file" ]] && continue

        local sig_hash
        if has_cmd sha256sum; then
            sig_hash="$(printf '%s\n' "$ecosystem" | cat - "$chunk_file" | sha256sum | cut -c1-16)"
        elif has_cmd md5sum; then
            sig_hash="$(printf '%s\n' "$ecosystem" | cat - "$chunk_file" | md5sum | cut -c1-16)"
        else
            sig_hash="$(cksum "$chunk_file" | awk '{print $1}')"
        fi
        local cache_file="${ctr_cache}/osv_${safe_eco}_${sig_hash}.json"

        if ! is_cache_fresh "$cache_file"; then
            local payload="${SK_WORKDIR}/ctr_osv_payload.json"
            awk -F'\t' -v eco="$ecosystem" '
            function jesc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return s }
            BEGIN { printf "{\"queries\":[" }
            {
                if (NR > 1) printf ","
                printf "{\"version\":\"%s\",\"package\":{\"name\":\"%s\",\"ecosystem\":\"%s\"}}", jesc($2), jesc($1), jesc(eco)
            }
            END { printf "]}\n" }' "$chunk_file" > "$payload"

            local tmp_resp="${SK_WORKDIR}/ctr_osv_resp.json"
            if http_post_json "https://api.osv.dev/v1/querybatch" "$payload" "$tmp_resp" 25 && [[ -s "$tmp_resp" ]]; then
                cp "$tmp_resp" "$cache_file" 2>/dev/null || true
            else
                break
            fi
        fi

        [[ ! -s "$cache_file" ]] && continue

        local raw_hits="${SK_WORKDIR}/ctr_osv_hits.tsv"
        : > "$raw_hits"
        if has_cmd jq; then
            jq -r '.results // [] | to_entries[] | .key as $idx | (.value.vulns // [])[] | "\($idx)\t\(.id // "")"' "$cache_file" 2>/dev/null > "$raw_hits" || true
        else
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
            }' "$cache_file" 2>/dev/null > "$raw_hits" || true
        fi

        if [[ -s "$raw_hits" ]]; then
            awk -F'\t' -v cf="$chunk_file" '
            BEGIN {
                i = 0
                while ((getline l < cf) > 0) {
                    split(l, q, "\t")
                    q_pkg[i] = q[1]; q_ver[i] = q[2]; i++
                }
                close(cf)
            }
            {
                idx = $1 + 0; vid = $2
                if (!(idx in q_pkg)) next
                if (match(vid, /CVE-[0-9]{4}-[0-9]+/)) {
                    cve = substr(vid, RSTART, RLENGTH)
                    key = cve "|" q_pkg[idx]
                    if (!(key in seen)) {
                        seen[key] = 1
                        printf "%s\tImportant\t%s\t%s\tİmaj güncellemesi\n", cve, q_pkg[idx], q_ver[idx]
                    }
                }
            }' "$raw_hits" >> "$out_hits"
        fi
    done

    if [[ -s "$out_hits" ]]; then
        local tmp_u="${SK_WORKDIR}/ctr_hits_uniq.tsv"
        awk -F'\t' '!seen[$1 "|" $3]++' "$out_hits" > "$tmp_u"
        mv "$tmp_u" "$out_hits"
    fi
    return 0
}

# Ana Linux Konteyner ve Kubernetes CVE Taraması
run_container_cve_scan() {
    CTR_SCAN_ERROR=""
    CTR_RUNTIMES_FOUND=""
    CTR_SCANNER_ENGINE=""
    CTR_TOTAL_COUNT=0
    CTR_UNIQUE_IMAGES=0
    CTR_CVE_COUNT=0
    CTR_CRIT_COUNT=0
    CTR_IMP_COUNT=0

    local ctr_file="${SK_WORKDIR}/containers.tsv"
    local cve_file="${SK_WORKDIR}/container_cves.tsv"
    : > "$ctr_file"
    : > "$cve_file"

    discover_linux_containers
    CTR_TOTAL_COUNT="$(count_lines "$ctr_file")"
    if (( CTR_TOTAL_COUNT == 0 )); then
        return 0
    fi

    local use_trivy=0 use_grype=0
    if has_cmd trivy && (has_cmd jq || has_cmd python3); then
        use_trivy=1
        CTR_SCANNER_ENGINE="trivy"
    elif has_cmd grype && (has_cmd jq || has_cmd python3); then
        use_grype=1
        CTR_SCANNER_ENGINE="grype"
    else
        CTR_SCANNER_ENGINE="OSV.dev (Saf Bash)"
    fi

    # İmaj bazlı tekilleştirerek her benzersiz imajı yalnızca 1 kez tara
    declare -A img_scanned=()
    declare -A img_hits_file=()
    declare -A img_os_label=()
    declare -A img_pkg_cnt=()
    declare -A img_note=()

    local updated_ctrs="${SK_WORKDIR}/containers_updated.tsv"
    : > "$updated_ctrs"

    local img_idx=0
    local rt cid cname cimg cstat cos cpc cnote
    while IFS=$'\t' read -r rt cid cname cimg cstat cos cpc cnote; do
        [[ -z "$cimg" ]] && continue

        if [[ -z "${img_scanned[$cimg]+x}" ]]; then
            img_idx=$(( img_idx + 1 ))
            img_scanned["$cimg"]=1
            local hits_f="${SK_WORKDIR}/ctr_img_hits_${img_idx}.tsv"
            : > "$hits_f"
            img_hits_file["$cimg"]="$hits_f"
            img_os_label["$cimg"]="-"
            img_pkg_cnt["$cimg"]=0
            img_note["$cimg"]="Tarandı (${CTR_SCANNER_ENGINE})"

            if [[ "$use_trivy" -eq 1 ]]; then
                if ! scan_image_with_trivy "$cimg" "$hits_f"; then
                    img_note["$cimg"]="Trivy imajı tarayamadı"
                fi
            elif [[ "$use_grype" -eq 1 ]]; then
                if ! scan_image_with_grype "$cimg" "$hits_f"; then
                    img_note["$cimg"]="Grype imajı tarayamadı"
                fi
            else
                local os_tmp="${SK_WORKDIR}/ctr_os_${img_idx}.txt"
                local pkg_tmp="${SK_WORKDIR}/ctr_pkgs_${img_idx}.tsv"
                if probe_container_os_and_packages "$rt" "$cid" "$os_tmp" "$pkg_tmp"; then
                    local eco_info eco_name os_lbl p_cnt
                    eco_info="$(resolve_container_os_ecosystem "$os_tmp")"
                    eco_name="${eco_info%%|*}"
                    os_lbl="${eco_info#*|}"
                    p_cnt="$(count_lines "$pkg_tmp")"
                    img_os_label["$cimg"]="${os_lbl:--}"
                    img_pkg_cnt["$cimg"]="$p_cnt"

                    if [[ -n "$eco_name" && "$p_cnt" -gt 0 ]]; then
                        scan_container_pkgs_with_osv "$pkg_tmp" "$eco_name" "$hits_f" || img_note["$cimg"]="OSV.dev sorgusu başarısız"
                    else
                        img_note["$cimg"]="Paket veritabanı/ekosistem saptanamadı (trivy önerilir)"
                    fi
                else
                    img_note["$cimg"]="Distroless/shell yok (tam tarama için trivy önerilir)"
                fi
            fi
        fi

        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$rt" "$cid" "$cname" "$cimg" "$cstat" \
            "${img_os_label[$cimg]}" "${img_pkg_cnt[$cimg]}" "${img_note[$cimg]}" >> "$updated_ctrs"

        local rem_hint=""
        if [[ "$rt" == "kubernetes" ]]; then
            rem_hint="İmajı güncelleyip rollout yapın (kubectl set image / rollout restart)"
        else
            rem_hint="İmajı güncelleyip konteyneri yeniden oluşturun (${rt} pull + recreate)"
        fi

        local hf="${img_hits_file[$cimg]}"
        if [[ -s "$hf" ]]; then
            local h_cve h_sev h_pkg h_inst h_fix
            while IFS=$'\t' read -r h_cve h_sev h_pkg h_inst h_fix; do
                [[ -z "$h_cve" ]] && continue
                if [[ -n "${OPT_CVE_ID:-}" ]] && [[ "${h_cve,,}" != *"${OPT_CVE_ID,,}"* ]]; then
                    continue
                fi
                printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                    "$rt" "$cname" "$cimg" "$h_cve" "$h_sev" "$h_pkg" "$h_inst" "$h_fix" "$CTR_SCANNER_ENGINE" "$rem_hint" >> "$cve_file"
            done < "$hf"
        fi
    done < "$ctr_file"

    mv "$updated_ctrs" "$ctr_file"
    CTR_UNIQUE_IMAGES="$img_idx"

    if [[ -s "$cve_file" ]]; then
        local sorted_c="${SK_WORKDIR}/container_cves.sorted"
        awk -F'\t' '
        function rank(s) {
            if (s == "Critical") return 0
            if (s == "Important") return 1
            if (s == "Moderate") return 2
            if (s == "Low") return 3
            return 4
        }
        { printf "%d\t%s\n", rank($5), $0 }' "$cve_file" | sort -t$'\t' -k1,1n -k5,5 | cut -f2- > "$sorted_c"
        mv "$sorted_c" "$cve_file"
    fi

    CTR_CVE_COUNT="$(count_lines "$cve_file")"
    CTR_CRIT_COUNT="$(awk -F'\t' '$5 == "Critical" { c++ } END { print c+0 }' "$cve_file")"
    CTR_IMP_COUNT="$(awk -F'\t' '$5 == "Important" { c++ } END { print c+0 }' "$cve_file")"
    return 0
}

# Konteyner ve Kubernetes CVE raporunu konsolda listeler
show_container_cve_report() {
    local max_rows="${1:-0}"
    local ctr_file="${SK_WORKDIR}/containers.tsv"
    local cve_file="${SK_WORKDIR}/container_cves.tsv"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    printf '%b          KONTEYNER & KUBERNETES CVE DENETİM RAPORU                     %b\n' "$C_WHITE" "$C_RESET"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"

    if (( CTR_TOTAL_COUNT == 0 )); then
        printf '  %b[BİLGİ] Çalışan Docker / Podman / containerd / Kubernetes konteyneri tespit edilmedi.%b\n' "$C_DARKGRAY" "$C_RESET"
        printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
        return 0
    fi

    printf '  %bOrtamlar          : %s  |  Tarayıcı: %s%b\n' "$C_WHITE" "${CTR_RUNTIMES_FOUND:--}" "${CTR_SCANNER_ENGINE:--}" "$C_RESET"
    printf '  %bÇalışan Konteyner : %d (%d benzersiz imaj)  |  CVE: %d (Critical: %d, Important: %d)%b\n\n' \
        "$C_WHITE" "$CTR_TOTAL_COUNT" "$CTR_UNIQUE_IMAGES" "$CTR_CVE_COUNT" "$CTR_CRIT_COUNT" "$CTR_IMP_COUNT" "$C_RESET"

    printf '  %b[Çalışan Konteyner / Pod Envanteri]%b\n' "$C_YELLOW" "$C_RESET"
    printf '  %b%-11s %-20s %-24s %s%b\n' "$C_GRAY" "ORTAM" "KONTEYNER / POD" "İMAJ" "DURUM / NOT" "$C_RESET"
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
    local rt cid cname cimg cstat cos cpc cnote
    while IFS=$'\t' read -r rt cid cname cimg cstat cos cpc cnote; do
        [[ -z "$cimg" ]] && continue
        printf '  %b%-11s%b %b%-20s%b %b%-24s%b %b%s%b\n' \
            "$C_CYAN" "$(truncate_str "$rt" 10)" "$C_RESET" \
            "$C_WHITE" "$(truncate_str "$cname" 19)" "$C_RESET" \
            "$C_YELLOW" "$(truncate_str "$cimg" 23)" "$C_RESET" \
            "$C_DARKGRAY" "$(truncate_str "$cnote" 30)" "$C_RESET"
    done < "$ctr_file"

    if [[ -s "$cve_file" ]]; then
        printf '\n  %b[Tespit Edilen Konteyner CVE Bulguları]%b\n' "$C_RED" "$C_RESET"
        printf '  %b%-16s %-10s %-16s %-18s %s%b\n' "$C_GRAY" "CVE KODU" "ÖNEM" "PAKET" "İMAJ" "ÇÖZÜM SÜRÜMÜ" "$C_RESET"
        printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

        local shown=0
        local r_rt r_cn r_im r_cve r_sev r_pkg r_in r_fx r_sc r_rm
        while IFS=$'\t' read -r r_rt r_cn r_im r_cve r_sev r_pkg r_in r_fx r_sc r_rm; do
            [[ -z "$r_cve" ]] && continue
            if (( max_rows > 0 && shown >= max_rows )); then
                printf '  %b... ve %d konteyner CVE daha.%b\n' "$C_DARKGRAY" $(( CTR_CVE_COUNT - shown )) "$C_RESET"
                break
            fi
            local sc="$C_GRAY"
            [[ "$r_sev" == "Critical" ]] && sc="$C_RED"
            [[ "$r_sev" == "Important" ]] && sc="$C_YELLOW"
            printf '  %b%-16s%b %b%-10s%b %b%-16s%b %b%-18s%b %b%s%b\n' \
                "$C_WHITE" "$(truncate_str "$r_cve" 15)" "$C_RESET" \
                "$sc" "$r_sev" "$C_RESET" \
                "$C_CYAN" "$(truncate_str "$r_pkg" 15)" "$C_RESET" \
                "$C_YELLOW" "$(truncate_str "$r_im" 17)" "$C_RESET" \
                "$C_GREEN" "$(truncate_str "$r_fx" 18)" "$C_RESET"
            shown=$(( shown + 1 ))
        done < "$cve_file"

        printf '\n  %b[i] Konteynerler immutable yapıda olduğundan içlerinde paket güncellemesi yapılmaz;%b\n' "$C_DARKGRAY" "$C_RESET"
        printf '      %bimajları güncelleyip konteyner/pod yeniden dağıtılmalıdır (pull + recreate / rollout).%b\n' "$C_DARKGRAY" "$C_RESET"
    else
        printf '\n  %b[OK] Taranan konteyner imajlarında eksik CVE kaydı tespit edilmedi.%b\n' "$C_GREEN" "$C_RESET"
    fi

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}
