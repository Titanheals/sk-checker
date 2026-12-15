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

# Hata çıktısını yakalayarak konteyner/K8s CLI komutu çalıştırır (gerçek hatayı kaybetmez)
ctr_run_cli_err() {
    local secs="$1"
    local err_file="$2"
    shift 2
    : > "$err_file"
    local t_prefix=()
    has_cmd timeout && t_prefix=( timeout "$secs" )

    "${t_prefix[@]+"${t_prefix[@]}"}" "$@" </dev/null 2>"$err_file"
    local rc=$?
    if [[ "$rc" -ne 0 ]] && ! is_root && has_sudo && sudo -n true 2>/dev/null; then
        local err_sudo="${err_file}.sudo"
        run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" "$@" </dev/null 2>"$err_sudo"
        local rc2=$?
        if [[ "$rc2" -eq 0 ]]; then
            mv "$err_sudo" "$err_file" 2>/dev/null || true
            return 0
        fi
        if grep -qiE 'permission denied|operation not permitted|cannot open|got permission' "$err_file" 2>/dev/null; then
            mv "$err_sudo" "$err_file" 2>/dev/null || true
            rc="$rc2"
        else
            rm -f "$err_sudo" 2>/dev/null || true
        fi
    fi
    return "$rc"
}

# Çalışan aynı Compose projesindeki konteynerlerden ve .env dosyalarından geçici (chmod 600) env-file üretir
# Böylece shell'den / dış betikten verilmiş zorunlu değişkenler (ör. RELAY_SECRET) interpolasyon hatası vermez
build_compose_runtime_env_file() {
    local wdir="$1"
    local cproj="$2"
    local cenvfiles="$3"
    local out_env="$4"
    local use_v2="${5:-1}"

    umask 077
    : > "$out_env"
    chmod 600 "$out_env" 2>/dev/null || true

    local cids=""
    if [[ -n "$wdir" ]]; then
        cids="$(ctr_run_cli 8 docker ps -q --filter "label=com.docker.compose.project.working_dir=${wdir}" || true)"
    fi
    if [[ -z "$cids" && -n "$cproj" ]]; then
        cids="$(ctr_run_cli 8 docker ps -q --filter "label=com.docker.compose.project=${cproj}" || true)"
    fi

    declare -A env_map=()
    local env_keys=()

    # 1. Çalışan proje konteynerlerindeki canlı ortam değişkenlerini topla (sistem değişkenlerini hariç tut)
    if [[ -n "$cids" ]]; then
        local cid_item raw_env line k v
        while IFS= read -r cid_item; do
            [[ -z "$cid_item" ]] && continue
            raw_env="$(ctr_run_cli 8 docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cid_item" || true)"
            while IFS= read -r line; do
                [[ -z "$line" || "$line" != *=* ]] && continue
                k="${line%%=*}"
                v="${line#*=}"
                [[ ! "$k" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] && continue
                case "$k" in
                    PATH|HOSTNAME|HOME|PWD|SHLVL|_|TERM|UID|GID|USER|LANG|LC_ALL|LC_CTYPE|TZ|DEBIAN_FRONTEND|GPG_KEY|PYTHON_VERSION|PYTHON_SHA256|PYTHON_PIP_VERSION|JAVA_HOME|CATALINA_HOME|TOMCAT_MAJOR|TOMCAT_VERSION)
                        continue ;;
                esac
                if [[ -z "${env_map[$k]+x}" ]]; then
                    env_keys+=( "$k" )
                fi
                env_map["$k"]="$v"
            done <<< "$raw_env"
        done <<< "$cids"
    fi

    # 2. Varsa proje .env / environment_file dosyalarını en sona yaz (resmi .env öncelikli olsun)
    local k_item val_item
    for k_item in "${env_keys[@]+"${env_keys[@]}"}"; do
        val_item="${env_map[$k_item]}"
        # Compose v2'de '$' içeren değerlerin tekrar interpolasyonunu önlemek için tek tırnakla koru
        if [[ "$use_v2" -eq 1 && "$val_item" == *'$'* && "$val_item" != *"'"* ]]; then
            printf "%s='%s'\n" "$k_item" "$val_item" >> "$out_env"
        else
            printf '%s=%s\n' "$k_item" "$val_item" >> "$out_env"
        fi
    done

    local ef_list=()
    if [[ -n "$wdir" ]] && { [[ -r "${wdir}/.env" ]] || { ! is_root && has_sudo && run_privileged_noninteractive test -r "${wdir}/.env" 2>/dev/null; }; }; then
        ef_list+=( "${wdir}/.env" )
    fi
    if [[ -n "$cenvfiles" ]]; then
        local old_ifs="$IFS"
        IFS=','
        local ef
        for ef in $cenvfiles; do
            [[ -z "$ef" || "$ef" == "${wdir}/.env" ]] && continue
            if [[ -r "$ef" ]] || { ! is_root && has_sudo && run_privileged_noninteractive test -r "$ef" 2>/dev/null; }; then
                ef_list+=( "$ef" )
            fi
        done
        IFS="$old_ifs"
    fi

    local ef_path
    for ef_path in "${ef_list[@]+"${ef_list[@]}"}"; do
        if [[ -r "$ef_path" ]]; then
            cat "$ef_path" >> "$out_env" 2>/dev/null || true
            printf '\n' >> "$out_env"
        elif ! is_root && has_sudo; then
            run_privileged_noninteractive cat "$ef_path" >> "$out_env" 2>/dev/null || true
            printf '\n' >> "$out_env"
        fi
    done

    [[ -s "$out_env" ]]
}

# Sabit tag / upstream yama almayan Compose servisinin taban OS paketlerini güvenli katmanla yamar;
# docker-compose.yml dosyasına veya klasöre hiç ekstra dosya bırakmadan aynı imaj etiketiyle uygular
# ve çalışmazsa yedek etiketten (sk-backup/...) orijinal imaja otomatik geri alır.
# Çıktı: 0=başarılı (SK_PATCH_TAG ve SK_PATCH_HEALTH doldurulur), 1=hata/geri alındı (SK_PATCH_ERR doldurulur)
patch_linux_compose_service_image() {
    local wdir="$1"
    local cproj="$2"
    local cenvfiles="$3"
    local csvc="$4"
    local cid="$5"
    local cimg="$6"
    local upstream_id="$7"
    local has_v2="$8"
    local meta="$9"
    shift 9
    # Kalan argümanlar: comp_cmd + clean_base_args
    local -a full_base=( "$@" )

    SK_PATCH_TAG=""
    SK_PATCH_HEALTH=""
    SK_PATCH_ERR=""
    SK_PATCH_ROLLED_BACK=0

    if [[ -z "$cimg" || "$cimg" =~ ^[0-9a-f]{12,64}$ || "$cimg" == sha256:* ]]; then
        SK_PATCH_ERR="Etiketsiz ham imaj ID'si (${cimg:-boş}) için yerinde OS yaması desteklenmiyor"
        return 1
    fi

    # Orijinal imajın çalışma kullanıcısını ve kaynak imaj ID'sini oku
    local orig_user=""
    orig_user="$(ctr_run_cli 8 docker inspect --format '{{.Config.User}}' "$cid" || true)"

    local safe_proj safe_svc backup_tag
    safe_proj="$(printf '%s' "${cproj:-local}" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9._-' '-' | sed 's/^-*//; s/-*$//')"
    safe_svc="$(printf '%s' "$csvc" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9._-' '-' | sed 's/^-*//; s/-*$//')"
    backup_tag="sk-backup/${safe_proj:-local}-${safe_svc:-svc}:pre-patch"
    local patch_dir="${SK_WORKDIR}/sk_patch_${safe_svc:-svc}"
    mkdir -p "$patch_dir"

    # Yedek etiket oluştur (geri alma ve katman yığılmasını önlemek için FROM kaynağı)
    local src_ref="${upstream_id:-$cimg}"
    if ! ctr_run_cli 15 docker tag "$src_ref" "$backup_tag"; then
        if ! ctr_run_cli 15 docker tag "$cimg" "$backup_tag"; then
            SK_PATCH_ERR="Orijinal imaj yedeklenemedi (${cimg})"
            return 1
        fi
    fi

    {
        printf 'FROM %s\n' "$backup_tag"
        printf 'LABEL sk.checker.patched="true"\n'
        printf 'LABEL sk.checker.upstream_id="%s"\n' "${upstream_id:-}"
        printf 'USER root\n'
        cat <<'DFEOF'
RUN set -e; \
    if command -v apt-get >/dev/null 2>&1; then \
        export DEBIAN_FRONTEND=noninteractive; \
        apt-get update && apt-get -y --no-install-recommends upgrade && rm -rf /var/lib/apt/lists/*; \
    elif command -v apk >/dev/null 2>&1; then \
        apk update && apk upgrade --no-cache; \
    elif command -v dnf >/dev/null 2>&1; then \
        dnf -y upgrade --refresh && dnf clean all; \
    elif command -v microdnf >/dev/null 2>&1; then \
        microdnf -y update && microdnf clean all; \
    elif command -v yum >/dev/null 2>&1; then \
        yum -y update && yum clean all; \
    else \
        echo "SK_NO_PKG_MGR" >&2; exit 42; \
    fi
DFEOF
        if [[ -n "$orig_user" ]]; then
            printf 'USER %s\n' "$orig_user"
        fi
    } > "${patch_dir}/Dockerfile"

    local is_en_p=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_p=1
    if (( is_en_p == 1 )); then
        printf '      %b[*] Pinned tag / no upstream patch; automatically patching base OS packages for %s (%s)...%b\n' \
            "$C_CYAN" "$csvc" "$cimg" "$C_RESET"
    else
        printf '      %b[*] Sabit tag / upstream yama yok; %s taban OS paketleri otomatik yamalanıyor (%s)...%b\n' \
            "$C_CYAN" "$csvc" "$cimg" "$C_RESET"
    fi

    local b_err="${SK_WORKDIR}/ctr_patch_build.err"
    local b_rc=0
    ctr_run_cli_err 300 "$b_err" docker build --no-cache -t "$cimg" "$patch_dir" >/dev/null || b_rc=$?
    if [[ "$b_rc" -ne 0 ]]; then
        ctr_run_cli 10 docker rmi "$backup_tag" >/dev/null || true
        if grep -q 'SK_NO_PKG_MGR' "$b_err" 2>/dev/null; then
            if (( is_en_p == 1 )); then
                SK_PATCH_ERR="Distroless / no package manager in image; automatic OS patching is not supported"
            else
                SK_PATCH_ERR="Distroless/paket yöneticisi olmayan imaj; otomatik OS yaması desteklenmiyor"
            fi
        else
            if (( is_en_p == 1 )); then
                SK_PATCH_ERR="Automatic OS patch build failed: $(extract_ctr_error_line "$b_err" "build=${b_rc}")"
            else
                SK_PATCH_ERR="Otomatik OS yama derlemesi başarısız: $(extract_ctr_error_line "$b_err" "build=${b_rc}")"
            fi
        fi
        return 1
    fi

    # Önceki sürümden kalma override dosyası varsa temizle (compose klasörü eski halinde kalsın)
    local legacy_ovr="${wdir}/docker-compose.sk-patched-${safe_svc:-svc}.yml"
    if [[ -e "$legacy_ovr" ]]; then
        if [[ -w "$wdir" ]]; then rm -f "$legacy_ovr" 2>/dev/null || true
        elif ! is_root && has_sudo; then run_privileged_noninteractive rm -f "$legacy_ovr" 2>/dev/null || true
        fi
    fi

    # Orijinal docker-compose.yml ile konteyneri yeniden oluştur (hiçbir dosya değiştirilmez)
    local p_up_err="${SK_WORKDIR}/ctr_patch_up.err"
    local p_env="${SK_WORKDIR}/compose_patch_runtime.env"
    : > "$p_up_err"
    rm -f "$p_env" 2>/dev/null || true

    local -a env_opt=()
    local p_rc=0
    if [[ -x "$wdir" && -r "$wdir" ]]; then
        ( cd "$wdir" && ctr_run_cli_err 90 "$p_up_err" "${full_base[@]}" up -d --no-deps --force-recreate "$csvc" >/dev/null ) || p_rc=$?
    else
        ctr_run_cli_err 90 "$p_up_err" "${full_base[@]}" up -d --no-deps --force-recreate "$csvc" >/dev/null || p_rc=$?
    fi

    if [[ "$p_rc" -ne 0 ]] && grep -qiE 'error while interpolating|required variable|is missing a value|is not set' "$p_up_err" 2>/dev/null; then
        if build_compose_runtime_env_file "$wdir" "$cproj" "$cenvfiles" "$p_env" "$has_v2"; then
            env_opt=( --env-file "$p_env" )
            p_rc=0
            if [[ -x "$wdir" && -r "$wdir" ]]; then
                ( cd "$wdir" && ctr_run_cli_err 90 "$p_up_err" "${full_base[@]}" "${env_opt[@]}" up -d --no-deps --force-recreate "$csvc" >/dev/null ) || p_rc=$?
            else
                ctr_run_cli_err 90 "$p_up_err" "${full_base[@]}" "${env_opt[@]}" up -d --no-deps --force-recreate "$csvc" >/dev/null || p_rc=$?
            fi
        fi
    fi

    if [[ "$p_rc" -eq 0 ]]; then
        local v_res v_ok v_msg
        v_res="$(verify_linux_container_running "docker-compose" "$meta" "$cid" || true)"
        v_ok="${v_res%%|*}"; v_msg="${v_res#*|}"
        if [[ "$v_ok" == "1" ]]; then
            rm -f "$p_env" 2>/dev/null || true
            ctr_run_cli 10 docker rmi "$backup_tag" >/dev/null || true
            SK_PATCH_TAG="$cimg"
            SK_PATCH_HEALTH="$v_msg"
            return 0
        fi
        if (( is_en_p == 1 )); then
            SK_PATCH_ERR="Patched container failed to stay running (${v_msg}); rolled back to original image"
        else
            SK_PATCH_ERR="Yamalı konteyner ayakta kalamadı (${v_msg}); orijinal imaja geri alındı"
        fi
    else
        if (( is_en_p == 1 )); then
            SK_PATCH_ERR="Failed to start patched service: $(extract_ctr_error_line "$p_up_err" "up=${p_rc}")"
        else
            SK_PATCH_ERR="Yamalı servis başlatılamadı: $(extract_ctr_error_line "$p_up_err" "up=${p_rc}")"
        fi
    fi

    # Otomatik geri alma (rollback): orijinal imajı geri etiketle ve konteyneri orijinal imajla yeniden başlat
    SK_PATCH_ROLLED_BACK=1
    if (( is_en_p == 1 )); then
        printf '      %b[WARN] Patched %s failed to start; rolling back automatically to original image...%b\n' "$C_YELLOW" "$csvc" "$C_RESET"
    else
        printf '      %b[UYARI] %s yamalı sürüm başlatılamadı; orijinal imaja otomatik geri alınıyor...%b\n' "$C_YELLOW" "$csvc" "$C_RESET"
    fi
    ctr_run_cli 15 docker tag "$backup_tag" "$cimg" >/dev/null || true
    local rb_err="${SK_WORKDIR}/ctr_rb.err"
    if [[ -x "$wdir" && -r "$wdir" ]]; then
        ( cd "$wdir" && ctr_run_cli_err 90 "$rb_err" "${full_base[@]}" "${env_opt[@]+"${env_opt[@]}"}" up -d --no-deps --force-recreate "$csvc" >/dev/null ) || true
    else
        ctr_run_cli_err 90 "$rb_err" "${full_base[@]}" "${env_opt[@]+"${env_opt[@]}"}" up -d --no-deps --force-recreate "$csvc" >/dev/null || true
    fi
    rm -f "$p_env" 2>/dev/null || true
    ctr_run_cli 10 docker rmi "$backup_tag" >/dev/null || true
    local rb_v rb_ok rb_msg
    rb_v="$(verify_linux_container_running "docker-compose" "$meta" "$cid" || true)"
    rb_ok="${rb_v%%|*}"; rb_msg="${rb_v#*|}"
    if [[ "$rb_ok" == "1" ]]; then
        if (( is_en_p == 1 )); then SK_PATCH_HEALTH="Rolled Back (Running)"; else SK_PATCH_HEALTH="Geri Alındı (Çalışıyor)"; fi
    else
        if (( is_en_p == 1 )); then SK_PATCH_HEALTH="NOT RUNNING (${rb_msg})"; else SK_PATCH_HEALTH="ÇALIŞMIYOR (${rb_msg})"; fi
    fi
    return 1
}

# Hata dosyasından tek satırlık anlamlı özet hata mesajı çıkarır
extract_ctr_error_line() {
    local err_file="$1"
    local fallback="${2:-Bilinmeyen hata}"
    if [[ ! -s "$err_file" ]]; then
        printf '%s' "$fallback"
        return 0
    fi
    local line=""
    line="$(awk 'NF { s=$0 } END { print s }' "$err_file" 2>/dev/null || true)"
    line="$(sanitize_tsv_field "$line")"
    line="$(trim_str "$line")"
    if [[ -z "$line" ]]; then
        printf '%s' "$fallback"
    else
        truncate_str "$line" 140
    fi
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

        local osv_endpoint="https://api.osv.dev/v1/querybatch"
        local osv_prefix="osv_"
        if [[ ( "${SK_NET_MODE:-direct}" == "dmz" || "${SK_NET_MODE:-direct}" == "local_manual" ) && -n "${SK_DMZ_URL:-}" ]]; then
            osv_endpoint="${SK_DMZ_URL}/api/v1/osv/querybatch"
            osv_prefix="osv_dmz_"
        fi

        local sig_hash
        if has_cmd sha256sum; then
            sig_hash="$(printf '%s\n%s\n' "$osv_endpoint" "$ecosystem" | cat - "$chunk_file" | sha256sum | cut -c1-16)"
        elif has_cmd md5sum; then
            sig_hash="$(printf '%s\n%s\n' "$osv_endpoint" "$ecosystem" | cat - "$chunk_file" | md5sum | cut -c1-16)"
        else
            sig_hash="$(cksum "$chunk_file" | awk '{print $1}')"
        fi
        local cache_file="${ctr_cache}/${osv_prefix}${safe_eco}_${sig_hash}.json"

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
            if http_post_json "$osv_endpoint" "$payload" "$tmp_resp" 25 && [[ -s "$tmp_resp" ]]; then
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
    if [[ "${SK_NET_MODE:-direct}" == "local_manual" && -n "${SK_DMZ_URL:-}" ]]; then
        CTR_SCANNER_ENGINE="Local Offline OSV (dmz-data)"
    elif [[ "${SK_NET_MODE:-direct}" == "dmz" && -n "${SK_DMZ_URL:-}" ]]; then
        CTR_SCANNER_ENGINE="DMZ OSV (${SK_DMZ_URL})"
    elif has_cmd trivy && (has_cmd jq || has_cmd python3); then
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

    local is_en_ctr=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_ctr=1

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if (( is_en_ctr == 1 )); then
        printf '%b             CONTAINER & KUBERNETES CVE AUDIT REPORT                    %b\n' "$C_WHITE" "$C_RESET"
    else
        printf '%b          KONTEYNER & KUBERNETES CVE DENETİM RAPORU                     %b\n' "$C_WHITE" "$C_RESET"
    fi
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"

    if (( CTR_TOTAL_COUNT == 0 )); then
        if (( is_en_ctr == 1 )); then
            printf '  %b[INFO] No running Docker / Podman / containerd / Kubernetes containers detected.%b\n' "$C_DARKGRAY" "$C_RESET"
        else
            printf '  %b[BİLGİ] Çalışan Docker / Podman / containerd / Kubernetes konteyneri tespit edilmedi.%b\n' "$C_DARKGRAY" "$C_RESET"
        fi
        printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
        return 0
    fi

    if (( is_en_ctr == 1 )); then
        printf '  %bRuntimes          : %s  |  Scanner: %s%b\n' "$C_WHITE" "${CTR_RUNTIMES_FOUND:--}" "${CTR_SCANNER_ENGINE:--}" "$C_RESET"
        printf '  %bRunning Containers: %d (%d unique images)  |  CVEs: %d (Critical: %d, Important: %d)%b\n\n' \
            "$C_WHITE" "$CTR_TOTAL_COUNT" "$CTR_UNIQUE_IMAGES" "$CTR_CVE_COUNT" "$CTR_CRIT_COUNT" "$CTR_IMP_COUNT" "$C_RESET"
        printf '  %b[Running Container / Pod Inventory]%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b%-11s %-20s %-24s %s%b\n' "$C_GRAY" "RUNTIME" "CONTAINER / POD" "IMAGE" "STATUS / NOTE" "$C_RESET"
    else
        printf '  %bOrtamlar          : %s  |  Tarayıcı: %s%b\n' "$C_WHITE" "${CTR_RUNTIMES_FOUND:--}" "${CTR_SCANNER_ENGINE:--}" "$C_RESET"
        printf '  %bÇalışan Konteyner : %d (%d benzersiz imaj)  |  CVE: %d (Critical: %d, Important: %d)%b\n\n' \
            "$C_WHITE" "$CTR_TOTAL_COUNT" "$CTR_UNIQUE_IMAGES" "$CTR_CVE_COUNT" "$CTR_CRIT_COUNT" "$CTR_IMP_COUNT" "$C_RESET"
        printf '  %b[Çalışan Konteyner / Pod Envanteri]%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b%-11s %-20s %-24s %s%b\n' "$C_GRAY" "ORTAM" "KONTEYNER / POD" "İMAJ" "DURUM / NOT" "$C_RESET"
    fi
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
        if (( is_en_ctr == 1 )); then
            printf '\n  %b[Detected Container CVE Findings]%b\n' "$C_RED" "$C_RESET"
            printf '  %b%-16s %-10s %-16s %-18s %s%b\n' "$C_GRAY" "CVE ID" "SEVERITY" "PACKAGE" "IMAGE" "FIXED VERSION" "$C_RESET"
        else
            printf '\n  %b[Tespit Edilen Konteyner CVE Bulguları]%b\n' "$C_RED" "$C_RESET"
            printf '  %b%-16s %-10s %-16s %-18s %s%b\n' "$C_GRAY" "CVE KODU" "ÖNEM" "PAKET" "İMAJ" "ÇÖZÜM SÜRÜMÜ" "$C_RESET"
        fi
        printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

        local shown=0
        local r_rt r_cn r_im r_cve r_sev r_pkg r_in r_fx r_sc r_rm
        while IFS=$'\t' read -r r_rt r_cn r_im r_cve r_sev r_pkg r_in r_fx r_sc r_rm; do
            [[ -z "$r_cve" ]] && continue
            if (( max_rows > 0 && shown >= max_rows )); then
                if (( is_en_ctr == 1 )); then
                    printf '  %b... and %d more container CVE(s).%b\n' "$C_DARKGRAY" $(( CTR_CVE_COUNT - shown )) "$C_RESET"
                else
                    printf '  %b... ve %d konteyner CVE daha.%b\n' "$C_DARKGRAY" $(( CTR_CVE_COUNT - shown )) "$C_RESET"
                fi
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

        if (( is_en_ctr == 1 )); then
            printf '\n  %b[i] Containers are immutable; packages are not upgraded inside running containers.%b\n' "$C_DARKGRAY" "$C_RESET"
            printf '      %bUpdate images and redeploy containers/pods (pull + recreate / rollout).%b\n' "$C_DARKGRAY" "$C_RESET"
        else
            printf '\n  %b[i] Konteynerler immutable yapıda olduğundan içlerinde paket güncellemesi yapılmaz;%b\n' "$C_DARKGRAY" "$C_RESET"
            printf '      %bimajları güncelleyip konteyner/pod yeniden dağıtılmalıdır (pull + recreate / rollout).%b\n' "$C_DARKGRAY" "$C_RESET"
        fi
    else
        if (( is_en_ctr == 1 )); then
            printf '\n  %b[OK] No missing CVE entries detected in scanned container images.%b\n' "$C_GREEN" "$C_RESET"
        else
            printf '\n  %b[OK] Taranan konteyner imajlarında eksik CVE kaydı tespit edilmedi.%b\n' "$C_GREEN" "$C_RESET"
        fi
    fi

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}

# ==============================================================================
# CVE Tespit Edilen Konteyner & Kubernetes İş Yüklerini Güvenli Güncelleme
# ==============================================================================

# CVE bulunan her konteyner için güvenli güncelleme stratejisini tespit eder
# Çıktı: container_update_targets.tsv -> runtime  cid  name  image  cve_cnt  method  meta
resolve_linux_container_update_targets() {
    local ctr_file="${SK_WORKDIR}/containers.tsv"
    local cve_file="${SK_WORKDIR}/container_cves.tsv"
    local out_tgt="${SK_WORKDIR}/container_update_targets.tsv"
    : > "$out_tgt"

    [[ ! -s "$cve_file" || ! -s "$ctr_file" ]] && return 0

    # Konteyner bazlı CVE sayısını topla ve containers.tsv ile eşleştir
    local vuln_list="${SK_WORKDIR}/ctr_vuln_pairs.tsv"
    awk -F'\t' -v cf="$cve_file" '
    BEGIN {
        while ((getline l < cf) > 0) {
            split(l, v, "\t")
            key = v[1] "|" v[2]
            cve_cnt[key]++
        }
        close(cf)
    }
    {
        key = $1 "|" $3
        if (key in cve_cnt) {
            printf "%s\t%s\t%s\t%s\t%d\n", $1, $2, $3, $4, cve_cnt[key]
        }
    }' "$ctr_file" > "$vuln_list"

    [[ ! -s "$vuln_list" ]] && return 0

    declare -A seen_workload=()
    local rt cid cname cimg ccnt
    while IFS=$'\t' read -r rt cid cname cimg ccnt; do
        [[ -z "$rt" || -z "$cid" ]] && continue
        local method="manual" meta="" display_name="$cname"

        case "$rt" in
            docker)
                local insp=""
                insp="$(ctr_run_cli 8 docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{.Image}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.environment_file"}}' "$cid" || true)"
                local wdir="" cfiles="" csvc="" cur_img_id="" cproj="" cenvfiles=""
                IFS='|' read -r wdir cfiles csvc cur_img_id cproj cenvfiles <<< "$insp"
                local wdir_ok=0
                if [[ -n "$wdir" ]]; then
                    if [[ -d "$wdir" ]]; then
                        wdir_ok=1
                    elif ! is_root && has_sudo && run_privileged_noninteractive test -d "$wdir" 2>/dev/null; then
                        wdir_ok=1
                    fi
                fi
                if [[ "$wdir_ok" -eq 1 && -n "$csvc" ]]; then
                    local wkey="compose|${wdir}|${csvc}"
                    [[ -n "${seen_workload[$wkey]+x}" ]] && continue
                    seen_workload["$wkey"]=1
                    method="docker-compose"
                    meta="${wdir}|${cfiles}|${csvc}|${cur_img_id}|${cproj}|${cenvfiles}"
                    display_name="${csvc} (${cname})"
                else
                    local wkey="docker|${cid}"
                    [[ -n "${seen_workload[$wkey]+x}" ]] && continue
                    seen_workload["$wkey"]=1
                    method="docker-standalone"
                    meta="${cur_img_id}"
                fi
                ;;
            kubernetes)
                local k_ns k_pod k_ctr
                IFS='/' read -r k_ns k_pod k_ctr <<< "$cid"
                local own_info="" own_kind="" own_name=""
                own_info="$(ctr_run_cli 8 kubectl get pod -n "$k_ns" "$k_pod" --request-timeout=5s -o jsonpath='{.metadata.ownerReferences[0].kind}|{.metadata.ownerReferences[0].name}' || true)"
                IFS='|' read -r own_kind own_name <<< "$own_info"

                if [[ "$own_kind" == "ReplicaSet" && -n "$own_name" ]]; then
                    local rs_own="" rs_kind="" rs_name=""
                    rs_own="$(ctr_run_cli 8 kubectl get rs -n "$k_ns" "$own_name" --request-timeout=5s -o jsonpath='{.metadata.ownerReferences[0].kind}|{.metadata.ownerReferences[0].name}' || true)"
                    IFS='|' read -r rs_kind rs_name <<< "$rs_own"
                    if [[ "$rs_kind" == "Deployment" && -n "$rs_name" ]]; then
                        own_kind="Deployment"
                        own_name="$rs_name"
                    fi
                fi

                if [[ "$own_kind" == "Deployment" || "$own_kind" == "StatefulSet" || "$own_kind" == "DaemonSet" ]] && [[ -n "$own_name" ]]; then
                    local wkey="k8s|${k_ns}|${own_kind}|${own_name}"
                    [[ -n "${seen_workload[$wkey]+x}" ]] && continue
                    seen_workload["$wkey"]=1
                    method="k8s-rollout"
                    meta="${k_ns}|${own_kind}|${own_name}"
                    display_name="${k_ns}/${own_kind}/${own_name}"
                else
                    local wkey="k8s-pod|${k_ns}|${k_pod}"
                    [[ -n "${seen_workload[$wkey]+x}" ]] && continue
                    seen_workload["$wkey"]=1
                    method="k8s-manual"
                    meta="${k_ns}|${k_pod}"
                fi
                ;;
            podman)
                local p_auto=""
                p_auto="$(ctr_run_cli 8 podman inspect --format '{{index .Config.Labels "io.containers.autoupdate"}}' "$cid" || true)"
                if [[ "$p_auto" == "registry" || "$p_auto" == "local" ]]; then
                    local wkey="podman-auto"
                    [[ -n "${seen_workload[$wkey]+x}" ]] && continue
                    seen_workload["$wkey"]=1
                    method="podman-autoupdate"
                    meta="$cid"
                else
                    local p_img=""
                    p_img="$(ctr_run_cli 8 podman inspect --format '{{.Image}}' "$cid" || true)"
                    method="podman-standalone"
                    meta="$p_img"
                fi
                ;;
            *)
                method="cri-manual"
                meta="$cid"
                ;;
        esac

        printf '%s\t%s\t%s\t%s\t%d\t%s\t%s\n' \
            "$rt" "$cid" "$(sanitize_tsv_field "$display_name")" "$cimg" "$ccnt" "$method" "$(sanitize_tsv_field "$meta")" >> "$out_tgt"
    done < "$vuln_list"
}

container_method_label() {
    if [[ "${SK_LANG:-tr}" == "en" ]]; then
        case "$1" in
            docker-compose)    printf 'Docker Compose (Auto)' ;;
            k8s-rollout)       printf 'Kubernetes Rollout (Auto)' ;;
            podman-autoupdate) printf 'Podman Auto-Update (Auto)' ;;
            docker-standalone) printf 'Standalone Docker (Safe Pull)' ;;
            podman-standalone) printf 'Standalone Podman (Safe Pull)' ;;
            *)                 printf 'Manual / Rebuild Required' ;;
        esac
    else
        case "$1" in
            docker-compose)    printf 'Docker Compose (Otomatik)' ;;
            k8s-rollout)       printf 'Kubernetes Rollout (Otomatik)' ;;
            podman-autoupdate) printf 'Podman Auto-Update (Otomatik)' ;;
            docker-standalone) printf 'Tekil Docker (Güvenli Pull)' ;;
            podman-standalone) printf 'Tekil Podman (Güvenli Pull)' ;;
            *)                 printf 'Manuel / Rebuild Gerekli' ;;
        esac
    fi
}

confirm_linux_container_updates() {
    resolve_linux_container_update_targets
    local tgt_file="${SK_WORKDIR}/container_update_targets.tsv"
    local tgt_cnt
    tgt_cnt="$(count_lines "$tgt_file")"
    local is_en_c=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_c=1

    if (( tgt_cnt == 0 )); then
        if (( is_en_c == 1 )); then
            printf '\n  %b[OK] No vulnerable running containers/pods found to update.%b\n\n' "$C_GREEN" "$C_RESET"
        else
            printf '\n  %b[OK] Güncellenecek CVE kodlu çalışan konteyner/pod bulunmadı.%b\n\n' "$C_GREEN" "$C_RESET"
        fi
        return 1
    fi

    local line="========================================================================"
    local dash="--------------------------------------------------------------------"
    printf '\n%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
    if (( is_en_c == 1 )); then
        printf '%b          CONTAINER & KUBERNETES AUTO-UPDATE CONFIRMATION               %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
        printf '  %b%-22s %-18s %-6s %s%b\n' "$C_GRAY" "CONTAINER / WORKLOAD" "IMAGE" "CVE" "UPDATE METHOD" "$C_RESET"
    else
        printf '%b         KONTEYNER & KUBERNETES OTOMATİK GÜNCELLEME ONAYI              %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
        printf '  %b%-22s %-18s %-6s %s%b\n' "$C_GRAY" "KONTEYNER / İŞ YÜKÜ" "İMAJ" "CVE" "GÜNCELLEME YÖNTEMİ" "$C_RESET"
    fi
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local rt cid cname cimg ccnt method meta
    while IFS=$'\t' read -r rt cid cname cimg ccnt method meta; do
        [[ -z "$rt" ]] && continue
        local m_lbl m_col="$C_YELLOW"
        m_lbl="$(container_method_label "$method")"
        [[ "$method" == "docker-compose" || "$method" == "k8s-rollout" || "$method" == "podman-autoupdate" ]] && m_col="$C_GREEN"
        printf '  %b%-22s%b %b%-18s%b %b%-6s%b %b%s%b\n' \
            "$C_WHITE" "$(truncate_str "$cname" 21)" "$C_RESET" \
            "$C_CYAN" "$(truncate_str "$cimg" 17)" "$C_RESET" \
            "$C_RED" "$ccnt" "$C_RESET" \
            "$m_col" "$m_lbl" "$C_RESET"
    done < "$tgt_file"

    if (( is_en_c == 1 )); then
        printf '\n  %b[i] Docker Compose / Kubernetes / Podman Auto-Update workloads are updated with zero data loss.%b\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %b[i] Standalone (docker run) containers are not deleted; new images are checked and pulled.%b\n\n' "$C_DARKGRAY" "$C_RESET"
        confirm_yes_no "Do you want to start updating the vulnerable containers/workloads above?" "Container update cancelled."
    else
        printf '\n  %b[i] Docker Compose / Kubernetes / Podman Auto-Update iş yükleri sıfır veri kaybıyla güncellenir.%b\n' "$C_DARKGRAY" "$C_RESET"
        printf '  %b[i] Tekil (docker run) konteynerler silinmez; yeni imaj kontrol edilip indirilir.%b\n\n' "$C_DARKGRAY" "$C_RESET"
        confirm_yes_no "Yukarıdaki CVE kodlu konteyner/iş yükleri için güncellemeyi başlatmak istiyor musunuz?" "Konteyner güncellemesi iptal edildi."
    fi
}

# Güncelleme/yeniden başlatma sonrası konteyner veya K8s iş yükünün çalıştığını doğrular
# Çıktı: "1|durum_metni" (çalışıyor) veya "0|durum_metni" (çalışmıyor)
verify_linux_container_running() {
    local method="$1"
    local meta="$2"
    local cid="${3:-}"

    case "$method" in
        docker-compose)
            local wdir cfiles csvc old_img_id cproj cenvfiles
            IFS='|' read -r wdir cfiles csvc old_img_id cproj cenvfiles <<< "$meta"
            local attempt st_line=""
            for attempt in 1 2 3; do
                sleep 1
                st_line="$(ctr_run_cli 8 docker ps --filter "label=com.docker.compose.project.working_dir=${wdir}" --filter "label=com.docker.compose.service=${csvc}" --filter "status=running" --format '{{.Status}}' | head -n 1 || true)"
                if [[ -n "$st_line" && "$st_line" != *unhealthy* && "$st_line" != *Restarting* ]]; then
                    printf '1|Çalışıyor (%s)' "$(sanitize_tsv_field "$st_line")"
                    return 0
                fi
            done
            local fail_st=""
            fail_st="$(ctr_run_cli 8 docker ps -a --filter "label=com.docker.compose.project.working_dir=${wdir}" --filter "label=com.docker.compose.service=${csvc}" --format '{{.Status}}' | head -n 1 || true)"
            printf '0|ÇALIŞMIYOR (%s)' "$(sanitize_tsv_field "${fail_st:-Konteyner çalışmıyor}")"
            return 1
            ;;
        k8s-rollout)
            local k_ns k_kind k_name
            IFS='|' read -r k_ns k_kind k_name <<< "$meta"
            local jp='{.status.readyReplicas}/{.spec.replicas}'
            [[ "$k_kind" == "DaemonSet" ]] && jp='{.status.numberReady}/{.status.desiredNumberScheduled}'
            local rep_info="" rdy="" des=""
            rep_info="$(ctr_run_cli 8 kubectl get "${k_kind}/${k_name}" -n "$k_ns" --request-timeout=5s -o "jsonpath=${jp}" || true)"
            IFS='/' read -r rdy des <<< "$rep_info"
            rdy="${rdy:-0}"; des="${des:-0}"
            if [[ "$rdy" =~ ^[0-9]+$ && "$des" =~ ^[0-9]+$ ]] && (( rdy > 0 && rdy >= des )); then
                printf '1|Çalışıyor (Ready: %s/%s)' "$rdy" "$des"
                return 0
            fi
            printf '0|ÇALIŞMIYOR (Ready: %s/%s)' "$rdy" "$des"
            return 1
            ;;
        podman-autoupdate|podman-standalone)
            local p_st=""
            p_st="$(ctr_run_cli 8 podman inspect --format '{{.State.Running}}' "$cid" || true)"
            if [[ "$p_st" == "true" ]]; then
                printf '1|Çalışıyor (Doğrulandı)'
                return 0
            fi
            printf '0|ÇALIŞMIYOR (Durum: %s)' "${p_st:-unknown}"
            return 1
            ;;
        docker-standalone)
            local d_st=""
            d_st="$(ctr_run_cli 8 docker inspect --format '{{.State.Running}}' "$cid" || true)"
            if [[ "$d_st" == "true" ]]; then
                printf '1|Çalışıyor (Dokunulmadı)'
                return 0
            fi
            printf '0|ÇALIŞMIYOR (Durum: %s)' "${d_st:-unknown}"
            return 1
            ;;
        *)
            printf '1|Kontrol edilmedi'
            return 0
            ;;
    esac
}

# CVE tespit edilen konteynerleri güvenli yöntemle günceller (--what-if destekli)
update_linux_vulnerable_containers() {
    local tgt_file="${SK_WORKDIR}/container_update_targets.tsv"
    local res_file="${SK_WORKDIR}/container_update_results.tsv"
    : > "$res_file"

    CTR_UPD_OK_COUNT=0
    CTR_UPD_MANUAL_COUNT=0
    CTR_UPD_FAIL_COUNT=0

    [[ ! -s "$tgt_file" ]] && resolve_linux_container_update_targets
    [[ ! -s "$tgt_file" ]] && return 0

    local what_if="${OPT_WHAT_IF:-0}"
    if [[ "$what_if" -eq 0 ]]; then
        ensure_privileged_session || true
    fi

    local has_compose_v2=0
    if has_cmd docker && ctr_run_cli 5 docker compose version >/dev/null 2>&1; then
        has_compose_v2=1
    fi

    local rt cid cname cimg ccnt method meta
    while IFS=$'\t' read -r rt cid cname cimg ccnt method meta; do
        [[ -z "$rt" ]] && continue
        local m_lbl
        m_lbl="$(container_method_label "$method")"

        case "$method" in
            docker-compose)
                local wdir cfiles csvc old_img_id cproj cenvfiles
                IFS='|' read -r wdir cfiles csvc old_img_id cproj cenvfiles <<< "$meta"
                local comp_cmd=()
                if [[ "$has_compose_v2" -eq 1 ]]; then
                    comp_cmd=( docker compose )
                elif has_cmd docker-compose; then
                    comp_cmd=( docker-compose )
                fi

                local base_args=()
                if [[ "$has_compose_v2" -eq 1 && -n "$wdir" ]]; then
                    base_args+=( --project-directory "$wdir" )
                fi
                if [[ -n "${cproj:-}" ]]; then
                    base_args+=( -p "$cproj" )
                fi
                if [[ -n "${cenvfiles:-}" ]]; then
                    local old_ifs="$IFS"
                    IFS=','
                    local cef
                    for cef in $cenvfiles; do
                        [[ -z "$cef" ]] && continue
                        if [[ -r "$cef" ]] || { ! is_root && has_sudo && run_privileged_noninteractive test -r "$cef" 2>/dev/null; }; then
                            base_args+=( --env-file "$cef" )
                        fi
                    done
                    IFS="$old_ifs"
                fi
                local orig_cfiles_args=()
                if [[ -n "$cfiles" ]]; then
                    local old_ifs="$IFS"
                    IFS=','
                    local cf
                    for cf in $cfiles; do
                        [[ -z "$cf" ]] && continue
                        if [[ -r "$cf" ]] || { ! is_root && has_sudo && run_privileged_noninteractive test -r "$cf" 2>/dev/null; }; then
                            base_args+=( -f "$cf" )
                            if [[ "$(basename "$cf")" != docker-compose.sk-patched-*.yml ]]; then
                                orig_cfiles_args+=( -f "$cf" )
                            fi
                        fi
                    done
                    IFS="$old_ifs"
                fi
                local clean_base_args=()
                if [[ "$has_compose_v2" -eq 1 && -n "$wdir" ]]; then
                    clean_base_args+=( --project-directory "$wdir" )
                fi
                if [[ -n "${cproj:-}" ]]; then
                    clean_base_args+=( -p "$cproj" )
                fi
                if [[ -n "${cenvfiles:-}" ]]; then
                    local old_ifs="$IFS"
                    IFS=','
                    local cef2
                    for cef2 in $cenvfiles; do
                        [[ -z "$cef2" ]] && continue
                        if [[ -r "$cef2" ]] || { ! is_root && has_sudo && run_privileged_noninteractive test -r "$cef2" 2>/dev/null; }; then
                            clean_base_args+=( --env-file "$cef2" )
                        fi
                    done
                    IFS="$old_ifs"
                fi
                if (( ${#orig_cfiles_args[@]} > 0 )); then
                    clean_base_args+=( "${orig_cfiles_args[@]}" )
                fi

                local is_en_u=0
                [[ "${SK_LANG:-tr}" == "en" ]] && is_en_u=1
                if [[ "$what_if" -eq 1 ]]; then
                    local sim_c="docker compose"
                    (( ${#comp_cmd[@]} > 0 )) && sim_c="${comp_cmd[*]}"
                    if (( is_en_u == 1 )); then
                        printf '  %b[WHAT-IF] (cd %s && %s pull %s && %s up -d --no-deps %s)%b\n' \
                            "$C_CYAN" "$wdir" "$sim_c" "$csvc" "$sim_c" "$csvc" "$C_RESET"
                    else
                        printf '  %b[TEST MODU] (cd %s && %s pull %s && %s up -d --no-deps %s)%b\n' \
                            "$C_CYAN" "$wdir" "$sim_c" "$csvc" "$sim_c" "$csvc" "$C_RESET"
                    fi
                    printf '%s\t%s\t%s\tSimüle Edildi\tTest modu: compose pull + up -d (%s)\tSimülasyon\n' "$rt" "$cname" "$m_lbl" "$csvc" >> "$res_file"
                    CTR_UPD_OK_COUNT=$(( CTR_UPD_OK_COUNT + 1 ))
                    continue
                fi

                if (( ${#comp_cmd[@]} == 0 )); then
                    printf '%s\t%s\t%s\tHata\tdocker compose komutu bulunamadı\t-\n' "$rt" "$cname" "$m_lbl" >> "$res_file"
                    CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                    continue
                fi

                if (( is_en_u == 1 )); then
                    printf '  %b[*] Updating Docker Compose service: %s (%s)...%b\n' "$C_CYAN" "$csvc" "$wdir" "$C_RESET"
                else
                    printf '  %b[*] Docker Compose güncelleniyor: %s (%s)...%b\n' "$C_CYAN" "$csvc" "$wdir" "$C_RESET"
                fi
                # Daha önce yamalanmışsa upstream ID'sini kaydet (pull sonrası eski yamalı imajı geriletmeyi önler)
                local prev_upstream_id=""
                prev_upstream_id="$(ctr_run_cli 8 docker inspect --format '{{index .Config.Labels "sk.checker.upstream_id"}}' "$cid" || true)"

                local pull_err="${SK_WORKDIR}/ctr_pull.err"
                local pull_out="${SK_WORKDIR}/ctr_pull.out"
                local up_err="${SK_WORKDIR}/ctr_up.err"
                local dpull_err="${SK_WORKDIR}/ctr_dpull.err"
                local runtime_env="${SK_WORKDIR}/compose_runtime.env"
                : > "$pull_err"; : > "$pull_out"; : > "$up_err"; : > "$dpull_err"
                rm -f "$runtime_env" 2>/dev/null || true

                local env_override_args=()
                local pull_rc=0 up_rc=0 pull_method="compose-pull"
                if [[ -x "$wdir" && -r "$wdir" ]]; then
                    ( cd "$wdir" && ctr_run_cli_err 120 "$pull_err" "${comp_cmd[@]}" "${clean_base_args[@]+"${clean_base_args[@]}"}" pull "$csvc" >"$pull_out" ) || pull_rc=$?
                else
                    ctr_run_cli_err 120 "$pull_err" "${comp_cmd[@]}" "${clean_base_args[@]+"${clean_base_args[@]}"}" pull "$csvc" >"$pull_out" || pull_rc=$?
                fi

                # Zorunlu ortam değişkeni eksikse (ör. RELAY_SECRET), çalışan proje konteynerlerinden geçici env-file üretip tekrar dene
                if [[ "$pull_rc" -ne 0 ]] && grep -qiE 'error while interpolating|required variable|is missing a value|is not set' "$pull_err" 2>/dev/null; then
                    if build_compose_runtime_env_file "$wdir" "${cproj:-}" "${cenvfiles:-}" "$runtime_env" "$has_compose_v2"; then
                        env_override_args=( --env-file "$runtime_env" )
                        pull_rc=0
                        if [[ -x "$wdir" && -r "$wdir" ]]; then
                            ( cd "$wdir" && ctr_run_cli_err 120 "$pull_err" "${comp_cmd[@]}" "${env_override_args[@]}" "${clean_base_args[@]+"${clean_base_args[@]}"}" pull "$csvc" >"$pull_out" ) || pull_rc=$?
                        else
                            ctr_run_cli_err 120 "$pull_err" "${comp_cmd[@]}" "${env_override_args[@]}" "${clean_base_args[@]+"${clean_base_args[@]}"}" pull "$csvc" >"$pull_out" || pull_rc=$?
                        fi
                    fi
                fi

                # Compose pull "No image to be pulled / Skipped" dediyse (yerel build servisi) build --pull uygula
                if [[ "$pull_rc" -eq 0 ]] && grep -qiE 'no image to be pulled|skipped.*build|skipped - no image' "$pull_out" "$pull_err" 2>/dev/null; then
                    local b0_rc=0
                    if [[ -x "$wdir" && -r "$wdir" ]]; then
                        ( cd "$wdir" && ctr_run_cli_err 180 "$dpull_err" "${comp_cmd[@]}" "${env_override_args[@]+"${env_override_args[@]}"}" "${base_args[@]+"${base_args[@]}"}" build --pull "$csvc" >/dev/null ) || b0_rc=$?
                    else
                        ctr_run_cli_err 180 "$dpull_err" "${comp_cmd[@]}" "${env_override_args[@]+"${env_override_args[@]}"}" "${base_args[@]+"${base_args[@]}"}" build --pull "$csvc" >/dev/null || b0_rc=$?
                    fi
                    if [[ "$b0_rc" -eq 0 ]]; then
                        pull_method="compose-build"
                    fi
                fi

                # Compose pull başarısızsa: yerel build servisi veya doğrudan docker pull yedeğini dene
                if [[ "$pull_rc" -ne 0 ]]; then
                    if grep -qiE 'build|does not have an image|pull access denied|manifest unknown|repository does not exist' "$pull_err" 2>/dev/null; then
                        local b_rc=0
                        if [[ -x "$wdir" && -r "$wdir" ]]; then
                            ( cd "$wdir" && ctr_run_cli_err 180 "$dpull_err" "${comp_cmd[@]}" "${env_override_args[@]+"${env_override_args[@]}"}" "${base_args[@]+"${base_args[@]}"}" build --pull "$csvc" >/dev/null ) || b_rc=$?
                        else
                            ctr_run_cli_err 180 "$dpull_err" "${comp_cmd[@]}" "${env_override_args[@]+"${env_override_args[@]}"}" "${base_args[@]+"${base_args[@]}"}" build --pull "$csvc" >/dev/null || b_rc=$?
                        fi
                        if [[ "$b_rc" -eq 0 ]]; then
                            pull_rc=0
                            pull_method="compose-build"
                        fi
                    fi

                    # Ham hex imaj ID'si (ör. 5789aa194f75) değilse doğrudan docker pull yedeğini dene
                    if [[ "$pull_rc" -ne 0 && -n "$cimg" && ! "$cimg" =~ ^[0-9a-f]{12,64}$ && "$cimg" != sha256:* ]]; then
                        local dp_rc=0
                        ctr_run_cli_err 120 "$dpull_err" docker pull "$cimg" >/dev/null || dp_rc=$?
                        if [[ "$dp_rc" -eq 0 ]]; then
                            pull_rc=0
                            pull_method="docker-pull"
                        fi
                    fi
                fi

                # Pull sonrası çekilen imajın ID'sini kontrol et (önceki upstream ile aynıysa gereksiz downgrade yapma)
                local pulled_img_id=""
                if [[ "$pull_rc" -eq 0 && "$pull_method" != "compose-build" && -n "$cimg" ]]; then
                    pulled_img_id="$(ctr_run_cli 8 docker image inspect --format '{{.Id}}' "$cimg" || true)"
                fi

                local same_upstream=0
                if [[ -n "$pulled_img_id" ]]; then
                    if [[ -n "$prev_upstream_id" && "$pulled_img_id" == "$prev_upstream_id" ]]; then
                        same_upstream=1
                    elif [[ -z "$prev_upstream_id" && -n "$old_img_id" && "$pulled_img_id" == "$old_img_id" ]]; then
                        same_upstream=1
                    fi
                fi

                if [[ "$pull_rc" -eq 0 && "$same_upstream" -eq 0 ]]; then
                    if [[ -x "$wdir" && -r "$wdir" ]]; then
                        ( cd "$wdir" && ctr_run_cli_err 90 "$up_err" "${comp_cmd[@]}" "${env_override_args[@]+"${env_override_args[@]}"}" "${clean_base_args[@]+"${clean_base_args[@]}"}" up -d --no-deps "$csvc" >/dev/null ) || up_rc=$?
                    else
                        ctr_run_cli_err 90 "$up_err" "${comp_cmd[@]}" "${env_override_args[@]+"${env_override_args[@]}"}" "${clean_base_args[@]+"${clean_base_args[@]}"}" up -d --no-deps "$csvc" >/dev/null || up_rc=$?
                    fi

                    # up -d aşamasında interpolasyon hatası çıktıysa ve henüz runtime_env kullanılmadıysa onunla tekrar dene
                    if [[ "$up_rc" -ne 0 && ${#env_override_args[@]} -eq 0 ]] && grep -qiE 'error while interpolating|required variable|is missing a value|is not set' "$up_err" 2>/dev/null; then
                        if build_compose_runtime_env_file "$wdir" "${cproj:-}" "${cenvfiles:-}" "$runtime_env" "$has_compose_v2"; then
                            env_override_args=( --env-file "$runtime_env" )
                            up_rc=0
                            if [[ -x "$wdir" && -r "$wdir" ]]; then
                                ( cd "$wdir" && ctr_run_cli_err 90 "$up_err" "${comp_cmd[@]}" "${env_override_args[@]}" "${clean_base_args[@]+"${clean_base_args[@]}"}" up -d --no-deps "$csvc" >/dev/null ) || up_rc=$?
                            else
                                ctr_run_cli_err 90 "$up_err" "${comp_cmd[@]}" "${env_override_args[@]}" "${clean_base_args[@]+"${clean_base_args[@]}"}" up -d --no-deps "$csvc" >/dev/null || up_rc=$?
                            fi
                        fi
                    fi
                fi

                rm -f "$runtime_env" 2>/dev/null || true

                if [[ "$pull_rc" -eq 0 && "$same_upstream" -eq 1 ]]; then
                    # Sabit tag / upstream yeni yama yoksa: doğrudan docker-compose.yml'e dokunmadan yerinde taban OS yaması uygula
                    local src_up_id="${pulled_img_id:-${prev_upstream_id:-$old_img_id}}"
                    if patch_linux_compose_service_image "$wdir" "${cproj:-}" "${cenvfiles:-}" "$csvc" "$cid" "$cimg" "$src_up_id" "$has_compose_v2" "$meta" "${comp_cmd[@]}" "${clean_base_args[@]+"${clean_base_args[@]}"}"; then
                        if [[ -n "${SK_CACHE_DIR:-}" ]]; then
                            local safe_img_k1
                            safe_img_k1="$(printf '%s' "$cimg" | tr -c 'a-zA-Z0-9._-' '_')"
                            rm -f "${SK_CACHE_DIR}/containers/trivy_${safe_img_k1}.json" "${SK_CACHE_DIR}/containers/grype_${safe_img_k1}.json" 2>/dev/null || true
                        fi
                        if (( is_en_u == 1 )); then
                            printf '      %b[OK] Base OS packages auto-patched for %s (%s, compose files untouched) -> Verification: %s.%b\n' "$C_GREEN" "$csvc" "$SK_PATCH_TAG" "$SK_PATCH_HEALTH" "$C_RESET"
                        else
                            printf '      %b[OK] %s taban OS paketleri otomatik yamalandı (%s, compose dosyaları değiştirilmedi) -> Doğrulama: %s.%b\n' "$C_GREEN" "$csvc" "$SK_PATCH_TAG" "$SK_PATCH_HEALTH" "$C_RESET"
                        fi
                        printf '%s\t%s\t%s\tGüncellendi\tTaban OS paketleri yerinde yamalandı (%s)\t%s\n' "$rt" "$cname" "$m_lbl" "$(sanitize_tsv_field "$SK_PATCH_TAG")" "$SK_PATCH_HEALTH" >> "$res_file"
                        CTR_UPD_OK_COUNT=$(( CTR_UPD_OK_COUNT + 1 ))
                    elif [[ "${SK_PATCH_ROLLED_BACK:-0}" -eq 1 ]]; then
                        if (( is_en_u == 1 )); then
                            printf '      %b[ERROR] %s rolled back after auto-patch: %s (Status: %s)%b\n' "$C_RED" "$csvc" "$SK_PATCH_ERR" "$SK_PATCH_HEALTH" "$C_RESET"
                        else
                            printf '      %b[HATA] %s otomatik yama sonrası geri alındı: %s (Durum: %s)%b\n' "$C_RED" "$csvc" "$SK_PATCH_ERR" "$SK_PATCH_HEALTH" "$C_RESET"
                        fi
                        printf '%s\t%s\t%s\tHata (Geri Alındı)\t%s\t%s\n' "$rt" "$cname" "$m_lbl" "$(sanitize_tsv_field "$SK_PATCH_ERR")" "$SK_PATCH_HEALTH" >> "$res_file"
                        CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                    else
                        local cur_v2 cur_ok2 cur_msg2
                        cur_v2="$(verify_linux_container_running "docker-compose" "$meta" "$cid" || true)"
                        cur_ok2="${cur_v2%%|*}"; cur_msg2="${cur_v2#*|}"
                        if (( is_en_u == 1 )); then
                            printf '      %b[INFO] Same image for %s and auto OS patch could not be applied (%s) -> Verification: %s.%b\n' "$C_YELLOW" "$csvc" "$SK_PATCH_ERR" "$cur_msg2" "$C_RESET"
                        else
                            printf '      %b[BİLGİ] %s için aynı imaj ve otomatik OS yaması uygulanamadı (%s) -> Doğrulama: %s.%b\n' "$C_YELLOW" "$csvc" "$SK_PATCH_ERR" "$cur_msg2" "$C_RESET"
                        fi
                        printf '%s\t%s\t%s\tAynı İmaj (Sabit Tag)\t%s\t%s\n' "$rt" "$cname" "$m_lbl" "$(sanitize_tsv_field "$SK_PATCH_ERR")" "$cur_msg2" >> "$res_file"
                        CTR_UPD_MANUAL_COUNT=$(( CTR_UPD_MANUAL_COUNT + 1 ))
                    fi
                elif [[ "$pull_rc" -eq 0 && "$up_rc" -eq 0 ]]; then
                    local v_res v_ok v_msg
                    v_res="$(verify_linux_container_running "docker-compose" "$meta" "$cid" || true)"
                    v_ok="${v_res%%|*}"; v_msg="${v_res#*|}"

                    if [[ "$v_ok" != "1" ]]; then
                        if (( is_en_u == 1 )); then
                            printf '      %b[ERROR] %s was updated but is NOT RUNNING (%s)!%b\n' "$C_RED" "$csvc" "$v_msg" "$C_RESET"
                        else
                            printf '      %b[HATA] %s güncellendi ancak şu anda ÇALIŞMIYOR (%s)!%b\n' "$C_RED" "$csvc" "$v_msg" "$C_RESET"
                        fi
                        printf '%s\t%s\t%s\tHata (Çalışmıyor)\tCompose up sonrası konteyner aktif değil\t%s\n' "$rt" "$cname" "$m_lbl" "$v_msg" >> "$res_file"
                        CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                    else
                        # Yeni çalışan konteynerin gerçek imaj ID'sini kontrol et (etiketsiz hex ID'lerde de doğru çalışır)
                        local new_cid="" new_img_id=""
                        new_cid="$(ctr_run_cli 8 docker ps -q --filter "label=com.docker.compose.project.working_dir=${wdir}" --filter "label=com.docker.compose.service=${csvc}" --filter "status=running" | head -n 1 || true)"
                        if [[ -n "$new_cid" ]]; then
                            new_img_id="$(ctr_run_cli 8 docker inspect --format '{{.Image}}' "$new_cid" || true)"
                        fi
                        if [[ -z "$new_img_id" ]]; then
                            new_img_id="$(ctr_run_cli 8 docker image inspect --format '{{.Id}}' "$cimg" || true)"
                        fi
                        if [[ "$same_upstream" -eq 0 ]] && { [[ "$pull_method" == "compose-build" ]] || [[ -n "$new_img_id" && -n "$old_img_id" && "$new_img_id" != "$old_img_id" ]]; }; then
                            if [[ -n "${SK_CACHE_DIR:-}" ]]; then
                                local safe_img_k
                                safe_img_k="$(printf '%s' "$cimg" | tr -c 'a-zA-Z0-9._-' '_')"
                                rm -f "${SK_CACHE_DIR}/containers/trivy_${safe_img_k}.json" "${SK_CACHE_DIR}/containers/grype_${safe_img_k}.json" 2>/dev/null || true
                            fi
                            if (( is_en_u == 1 )); then
                                printf '      %b[OK] %s updated with new image -> Verification: %s.%b\n' "$C_GREEN" "$csvc" "$v_msg" "$C_RESET"
                            else
                                printf '      %b[OK] %s yeni imajla güncellendi -> Doğrulama: %s.%b\n' "$C_GREEN" "$csvc" "$v_msg" "$C_RESET"
                            fi
                            printf '%s\t%s\t%s\tGüncellendi\tYeni imaj çekildi ve servis yeniden oluşturuldu\t%s\n' "$rt" "$cname" "$m_lbl" "$v_msg" >> "$res_file"
                            CTR_UPD_OK_COUNT=$(( CTR_UPD_OK_COUNT + 1 ))
                        else
                            # Sabit tag / upstream yeni yama yoksa: docker-compose.yml'e dokunmadan yerinde taban OS yaması uygula
                            local src_up_id="${pulled_img_id:-${prev_upstream_id:-$old_img_id}}"
                            if patch_linux_compose_service_image "$wdir" "${cproj:-}" "${cenvfiles:-}" "$csvc" "$cid" "$cimg" "$src_up_id" "$has_compose_v2" "$meta" "${comp_cmd[@]}" "${clean_base_args[@]+"${clean_base_args[@]}"}"; then
                                if [[ -n "${SK_CACHE_DIR:-}" ]]; then
                                    local safe_img_k1
                                    safe_img_k1="$(printf '%s' "$cimg" | tr -c 'a-zA-Z0-9._-' '_')"
                                    rm -f "${SK_CACHE_DIR}/containers/trivy_${safe_img_k1}.json" "${SK_CACHE_DIR}/containers/grype_${safe_img_k1}.json" 2>/dev/null || true
                                fi
                                if (( is_en_u == 1 )); then
                                    printf '      %b[OK] Base OS packages auto-patched for %s (%s, compose files untouched) -> Verification: %s.%b\n' "$C_GREEN" "$csvc" "$SK_PATCH_TAG" "$SK_PATCH_HEALTH" "$C_RESET"
                                else
                                    printf '      %b[OK] %s taban OS paketleri otomatik yamalandı (%s, compose dosyaları değiştirilmedi) -> Doğrulama: %s.%b\n' "$C_GREEN" "$csvc" "$SK_PATCH_TAG" "$SK_PATCH_HEALTH" "$C_RESET"
                                fi
                                printf '%s\t%s\t%s\tGüncellendi\tTaban OS paketleri yerinde yamalandı (%s)\t%s\n' "$rt" "$cname" "$m_lbl" "$(sanitize_tsv_field "$SK_PATCH_TAG")" "$SK_PATCH_HEALTH" >> "$res_file"
                                CTR_UPD_OK_COUNT=$(( CTR_UPD_OK_COUNT + 1 ))
                            elif [[ "${SK_PATCH_ROLLED_BACK:-0}" -eq 1 ]]; then
                                if (( is_en_u == 1 )); then
                                    printf '      %b[ERROR] %s rolled back after auto-patch: %s (Status: %s)%b\n' "$C_RED" "$csvc" "$SK_PATCH_ERR" "$SK_PATCH_HEALTH" "$C_RESET"
                                else
                                    printf '      %b[HATA] %s otomatik yama sonrası geri alındı: %s (Durum: %s)%b\n' "$C_RED" "$csvc" "$SK_PATCH_ERR" "$SK_PATCH_HEALTH" "$C_RESET"
                                fi
                                printf '%s\t%s\t%s\tHata (Geri Alındı)\t%s\t%s\n' "$rt" "$cname" "$m_lbl" "$(sanitize_tsv_field "$SK_PATCH_ERR")" "$SK_PATCH_HEALTH" >> "$res_file"
                                CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                            else
                                if (( is_en_u == 1 )); then
                                    printf '      %b[INFO] Same image for %s and auto OS patch could not be applied (%s) -> Verification: %s.%b\n' "$C_YELLOW" "$csvc" "$SK_PATCH_ERR" "$v_msg" "$C_RESET"
                                else
                                    printf '      %b[BİLGİ] %s için aynı imaj ve otomatik OS yaması uygulanamadı (%s) -> Doğrulama: %s.%b\n' "$C_YELLOW" "$csvc" "$SK_PATCH_ERR" "$v_msg" "$C_RESET"
                                fi
                                printf '%s\t%s\t%s\tAynı İmaj (Sabit Tag)\t%s\t%s\n' "$rt" "$cname" "$m_lbl" "$(sanitize_tsv_field "$SK_PATCH_ERR")" "$v_msg" >> "$res_file"
                                CTR_UPD_MANUAL_COUNT=$(( CTR_UPD_MANUAL_COUNT + 1 ))
                            fi
                        fi
                    fi
                else
                    local fail_reason=""
                    if [[ "$pull_rc" -ne 0 ]]; then
                        fail_reason="$(extract_ctr_error_line "$pull_err" "pull=${pull_rc}")"
                        if [[ -s "$dpull_err" ]]; then
                            local fb_err
                            fb_err="$(extract_ctr_error_line "$dpull_err" "")"
                            [[ -n "$fb_err" && "$fb_err" != "$fail_reason" ]] && fail_reason="${fail_reason} | fallback: ${fb_err}"
                        fi
                    else
                        fail_reason="$(extract_ctr_error_line "$up_err" "up=${up_rc}")"
                    fi
                    fail_reason="$(truncate_str "$fail_reason" 160)"
                    local cur_v cur_ok cur_msg
                    cur_v="$(verify_linux_container_running "docker-compose" "$meta" "$cid" || true)"
                    cur_ok="${cur_v%%|*}"; cur_msg="${cur_v#*|}"
                    [[ "$cur_ok" == "1" ]] && cur_msg="Çalışıyor (Eski İmaj)"
                    if (( is_en_u == 1 )); then
                        printf '      %b[ERROR] Compose update failed for %s (pull=%d, up=%d): %s%b\n' "$C_RED" "$csvc" "$pull_rc" "$up_rc" "$fail_reason" "$C_RESET"
                    else
                        printf '      %b[HATA] %s Compose güncellemesi başarısız oldu (pull=%d, up=%d): %s%b\n' "$C_RED" "$csvc" "$pull_rc" "$up_rc" "$fail_reason" "$C_RESET"
                    fi
                    printf '%s\t%s\t%s\tHata\t%s\t%s\n' "$rt" "$cname" "$m_lbl" "$(sanitize_tsv_field "$fail_reason")" "$cur_msg" >> "$res_file"
                    CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                fi
                ;;

            k8s-rollout)
                local is_en_k=0
                [[ "${SK_LANG:-tr}" == "en" ]] && is_en_k=1
                local k_ns k_kind k_name
                IFS='|' read -r k_ns k_kind k_name <<< "$meta"
                if [[ "$what_if" -eq 1 ]]; then
                    if (( is_en_k == 1 )); then printf '  %b[WHAT-IF] kubectl rollout restart %s/%s -n %s%b\n' "$C_CYAN" "$k_kind" "$k_name" "$k_ns" "$C_RESET"
                    else printf '  %b[TEST MODU] kubectl rollout restart %s/%s -n %s%b\n' "$C_CYAN" "$k_kind" "$k_name" "$k_ns" "$C_RESET"; fi
                    printf '%s\t%s\t%s\tSimüle Edildi\tTest modu: kubectl rollout restart\tSimülasyon\n' "$rt" "$cname" "$m_lbl" >> "$res_file"
                    CTR_UPD_OK_COUNT=$(( CTR_UPD_OK_COUNT + 1 ))
                    continue
                fi

                if (( is_en_k == 1 )); then printf '  %b[*] Starting Kubernetes rollout: %s/%s (-n %s)...%b\n' "$C_CYAN" "$k_kind" "$k_name" "$k_ns" "$C_RESET"
                else printf '  %b[*] Kubernetes rollout başlatılıyor: %s/%s (-n %s)...%b\n' "$C_CYAN" "$k_kind" "$k_name" "$k_ns" "$C_RESET"; fi
                local rr_rc=0 rs_rc=0
                ctr_run_cli 20 kubectl rollout restart "${k_kind}/${k_name}" -n "$k_ns" --request-timeout=10s >/dev/null || rr_rc=$?
                if [[ "$rr_rc" -eq 0 ]]; then
                    ctr_run_cli 100 kubectl rollout status "${k_kind}/${k_name}" -n "$k_ns" --timeout=90s >/dev/null || rs_rc=$?
                fi

                if [[ "$rr_rc" -eq 0 && "$rs_rc" -eq 0 ]]; then
                    local v_res v_ok v_msg
                    v_res="$(verify_linux_container_running "k8s-rollout" "$meta" "$cid" || true)"
                    v_ok="${v_res%%|*}"; v_msg="${v_res#*|}"
                    if [[ "$v_ok" == "1" ]]; then
                        if (( is_en_k == 1 )); then printf '      %b[OK] %s/%s rolled out successfully -> Verification: %s.%b\n' "$C_GREEN" "$k_kind" "$k_name" "$v_msg" "$C_RESET"
                        else printf '      %b[OK] %s/%s başarıyla yenilendi -> Doğrulama: %s.%b\n' "$C_GREEN" "$k_kind" "$k_name" "$v_msg" "$C_RESET"; fi
                        printf '%s\t%s\t%s\tGüncellendi\tkubectl rollout restart + status OK\t%s\n' "$rt" "$cname" "$m_lbl" "$v_msg" >> "$res_file"
                        CTR_UPD_OK_COUNT=$(( CTR_UPD_OK_COUNT + 1 ))
                    else
                        if (( is_en_k == 1 )); then printf '      %b[ERROR] %s/%s is not ready after rollout (%s)!%b\n' "$C_RED" "$k_kind" "$k_name" "$v_msg" "$C_RESET"
                        else printf '      %b[HATA] %s/%s rollout sonrası hazır değil (%s)!%b\n' "$C_RED" "$k_kind" "$k_name" "$v_msg" "$C_RESET"; fi
                        printf '%s\t%s\t%s\tHata (Çalışmıyor)\tPodlar hazır değil; geri al: kubectl rollout undo %s/%s -n %s\t%s\n' "$rt" "$cname" "$m_lbl" "$k_kind" "$k_name" "$k_ns" "$v_msg" >> "$res_file"
                        CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                    fi
                else
                    if (( is_en_k == 1 )); then printf '      %b[ERROR] Rollout failed for %s/%s (rollback: kubectl rollout undo %s/%s -n %s).%b\n' "$C_RED" "$k_kind" "$k_name" "$k_kind" "$k_name" "$k_ns" "$C_RESET"
                    else printf '      %b[HATA] %s/%s rollout hatası (geri al: kubectl rollout undo %s/%s -n %s).%b\n' "$C_RED" "$k_kind" "$k_name" "$k_kind" "$k_name" "$k_ns" "$C_RESET"; fi
                    printf '%s\t%s\t%s\tHata\tRollout hatası; geri almak için: kubectl rollout undo %s/%s -n %s\tÇALIŞMIYOR\n' "$rt" "$cname" "$m_lbl" "$k_kind" "$k_name" "$k_ns" >> "$res_file"
                    CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                fi
                ;;

            podman-autoupdate)
                local is_en_p=0
                [[ "${SK_LANG:-tr}" == "en" ]] && is_en_p=1
                if [[ "$what_if" -eq 1 ]]; then
                    if (( is_en_p == 1 )); then printf '  %b[WHAT-IF] podman auto-update --dry-run%b\n' "$C_CYAN" "$C_RESET"
                    else printf '  %b[TEST MODU] podman auto-update --dry-run%b\n' "$C_CYAN" "$C_RESET"; fi
                    printf '%s\t%s\t%s\tSimüle Edildi\tTest modu: podman auto-update\tSimülasyon\n' "$rt" "$cname" "$m_lbl" >> "$res_file"
                    CTR_UPD_OK_COUNT=$(( CTR_UPD_OK_COUNT + 1 ))
                    continue
                fi
                if (( is_en_p == 1 )); then printf '  %b[*] Running podman auto-update...%b\n' "$C_CYAN" "$C_RESET"
                else printf '  %b[*] Podman auto-update çalıştırılıyor...%b\n' "$C_CYAN" "$C_RESET"; fi
                if ctr_run_cli 120 podman auto-update >/dev/null; then
                    local v_res v_ok v_msg
                    v_res="$(verify_linux_container_running "podman-autoupdate" "$meta" "$cid" || true)"
                    v_ok="${v_res%%|*}"; v_msg="${v_res#*|}"
                    if [[ "$v_ok" == "1" ]]; then
                        if (( is_en_p == 1 )); then printf '      %b[OK] Podman auto-update completed -> Verification: %s.%b\n' "$C_GREEN" "$v_msg" "$C_RESET"
                        else printf '      %b[OK] Podman auto-update tamamlandı -> Doğrulama: %s.%b\n' "$C_GREEN" "$v_msg" "$C_RESET"; fi
                        printf '%s\t%s\t%s\tGüncellendi\tpodman auto-update tamamlandı\t%s\n' "$rt" "$cname" "$m_lbl" "$v_msg" >> "$res_file"
                        CTR_UPD_OK_COUNT=$(( CTR_UPD_OK_COUNT + 1 ))
                    else
                        if (( is_en_p == 1 )); then printf '      %b[ERROR] Container is not running after podman auto-update (%s)!%b\n' "$C_RED" "$v_msg" "$C_RESET"
                        else printf '      %b[HATA] Podman auto-update sonrası konteyner çalışmıyor (%s)!%b\n' "$C_RED" "$v_msg" "$C_RESET"; fi
                        printf '%s\t%s\t%s\tHata (Çalışmıyor)\tpodman auto-update sonrası aktif değil\t%s\n' "$rt" "$cname" "$m_lbl" "$v_msg" >> "$res_file"
                        CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                    fi
                else
                    if (( is_en_p == 1 )); then printf '      %b[ERROR] Podman auto-update failed.%b\n' "$C_RED" "$C_RESET"
                    else printf '      %b[HATA] Podman auto-update başarısız oldu.%b\n' "$C_RED" "$C_RESET"; fi
                    printf '%s\t%s\t%s\tHata\tpodman auto-update hata döndürdü\t-\n' "$rt" "$cname" "$m_lbl" >> "$res_file"
                    CTR_UPD_FAIL_COUNT=$(( CTR_UPD_FAIL_COUNT + 1 ))
                fi
                ;;

            docker-standalone|podman-standalone)
                local is_en_st=0
                [[ "${SK_LANG:-tr}" == "en" ]] && is_en_st=1
                local cli_bin="docker"
                [[ "$method" == "podman-standalone" ]] && cli_bin="podman"
                if [[ "$what_if" -eq 1 ]]; then
                    if (( is_en_st == 1 )); then printf '  %b[WHAT-IF] %s pull %s (standalone container not removed)%b\n' "$C_CYAN" "$cli_bin" "$cimg" "$C_RESET"
                    else printf '  %b[TEST MODU] %s pull %s (tekil konteyner silinmez)%b\n' "$C_CYAN" "$cli_bin" "$cimg" "$C_RESET"; fi
                    printf '%s\t%s\t%s\tSimüle Edildi\tTest modu: %s pull %s (manuel recreate)\tSimülasyon\n' "$rt" "$cname" "$m_lbl" "$cli_bin" "$cimg" >> "$res_file"
                    CTR_UPD_MANUAL_COUNT=$(( CTR_UPD_MANUAL_COUNT + 1 ))
                    continue
                fi

                if (( is_en_st == 1 )); then printf '  %b[*] Checking image for standalone container: %s (%s)...%b\n' "$C_GRAY" "$cimg" "$cname" "$C_RESET"
                else printf '  %b[*] Tekil konteyner için imaj kontrol ediliyor: %s (%s)...%b\n' "$C_GRAY" "$cimg" "$cname" "$C_RESET"; fi
                local v_res v_msg
                v_res="$(verify_linux_container_running "$method" "$meta" "$cid" || true)"
                v_msg="${v_res#*|}"
                if ctr_run_cli 120 "$cli_bin" pull "$cimg" >/dev/null; then
                    local new_id=""
                    new_id="$(ctr_run_cli 8 "$cli_bin" image inspect --format '{{.Id}}' "$cimg" || true)"
                    if [[ -n "$new_id" && -n "$meta" && "$new_id" != "$meta" ]]; then
                        if (( is_en_st == 1 )); then printf '      %b[INFO] New image pulled (%s); recreate the container manually to preserve settings.%b\n' "$C_YELLOW" "$cimg" "$C_RESET"
                        else printf '      %b[BİLGİ] Yeni imaj indirildi (%s); ayar kaybı olmaması için konteyneri manuel yeniden oluşturun.%b\n' "$C_YELLOW" "$cimg" "$C_RESET"; fi
                        printf '%s\t%s\t%s\tYeni İmaj İndirildi\tKonteyner silinmedi; yeni imajla yeniden oluşturun\t%s\n' "$rt" "$cname" "$m_lbl" "$v_msg" >> "$res_file"
                    else
                        if (( is_en_st == 1 )); then printf '      %b[INFO] Same image (pinned tag / local build): %s%b\n' "$C_YELLOW" "$cimg" "$C_RESET"
                        else printf '      %b[BİLGİ] Aynı imaj (sabit tag/yerel build): %s%b\n' "$C_YELLOW" "$cimg" "$C_RESET"; fi
                        printf '%s\t%s\t%s\tAynı İmaj (Sabit Tag)\tTag yükseltmesi veya Dockerfile rebuild gerekli\t%s\n' "$rt" "$cname" "$m_lbl" "$v_msg" >> "$res_file"
                    fi
                    CTR_UPD_MANUAL_COUNT=$(( CTR_UPD_MANUAL_COUNT + 1 ))
                else
                    if (( is_en_st == 1 )); then printf '      %b[WARN] Image could not be pulled (may be a local build or private registry): %s%b\n' "$C_YELLOW" "$cimg" "$C_RESET"
                    else printf '      %b[UYARI] İmaj çekilemedi (yerel build / özel registry olabilir): %s%b\n' "$C_YELLOW" "$cimg" "$C_RESET"; fi
                    printf '%s\t%s\t%s\tManuel / Rebuild\tRegistry erişilemedi veya yerel Dockerfile imajı\t%s\n' "$rt" "$cname" "$m_lbl" "$v_msg" >> "$res_file"
                    CTR_UPD_MANUAL_COUNT=$(( CTR_UPD_MANUAL_COUNT + 1 ))
                fi
                ;;

            *)
                printf '%s\t%s\t%s\tManuel Gerekli\tKontrolcü (Compose/Deployment) bulunamadı; manuel yeniden dağıtım gerekli\t-\n' "$rt" "$cname" "$m_lbl" >> "$res_file"
                CTR_UPD_MANUAL_COUNT=$(( CTR_UPD_MANUAL_COUNT + 1 ))
                ;;
        esac
    done < "$tgt_file"
}

show_linux_container_update_summary() {
    local res_file="${SK_WORKDIR}/container_update_results.tsv"
    [[ ! -s "$res_file" ]] && return 0

    local is_en_s=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_s=1
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"
    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if (( is_en_s == 1 )); then
        printf '%b            CONTAINER & KUBERNETES UPDATE SUMMARY                       %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bUpdated: %d  |  Manual/Pinned Tag: %d  |  Failed: %d%b\n\n' \
            "$C_WHITE" "${CTR_UPD_OK_COUNT:-0}" "${CTR_UPD_MANUAL_COUNT:-0}" "${CTR_UPD_FAIL_COUNT:-0}" "$C_RESET"
        printf '  %b%-20s %-23s %-25s %s%b\n' "$C_GRAY" "CONTAINER / WORKLOAD" "STATUS" "VERIFICATION" "NOTE" "$C_RESET"
    else
        printf '%b            KONTEYNER & KUBERNETES GÜNCELLEME ÖZETİ                     %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bGüncellenen: %d  |  Manuel/Sabit Tag: %d  |  Hata: %d%b\n\n' \
            "$C_WHITE" "${CTR_UPD_OK_COUNT:-0}" "${CTR_UPD_MANUAL_COUNT:-0}" "${CTR_UPD_FAIL_COUNT:-0}" "$C_RESET"
        printf '  %b%-20s %-23s %-25s %s%b\n' "$C_GRAY" "KONTEYNER / İŞ YÜKÜ" "DURUM" "DOĞRULAMA" "NOT" "$C_RESET"
    fi
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local rt cname mlbl st det health
    while IFS=$'\t' read -r rt cname mlbl st det health; do
        [[ -z "$cname" ]] && continue
        local sc="$C_YELLOW"
        case "$st" in
            Güncellendi)       sc="$C_GREEN" ;;
            "Simüle Edildi")   sc="$C_CYAN" ;;
            Hata*)             sc="$C_RED" ;;
        esac
        local hc="$C_DARKGRAY"
        case "${health:-}" in
            Çalışıyor*)  hc="$C_GREEN" ;;
            ÇALIŞMIYOR*) hc="$C_RED" ;;
        esac
        local st_disp="$st" h_disp="${health:--}"
        if (( is_en_s == 1 )) && declare -F sk_disp_status >/dev/null 2>&1; then
            st_disp="$(sk_disp_status "$st")"
            h_disp="$(sk_disp_status "${health:--}")"
        fi
        printf '  %b%-20s%b %b%-23s%b %b%-25s%b %b%s%b\n' \
            "$C_WHITE" "$(truncate_str "$cname" 19)" "$C_RESET" \
            "$sc" "$(truncate_str "$st_disp" 22)" "$C_RESET" \
            "$hc" "$(truncate_str "$h_disp" 24)" "$C_RESET" \
            "$C_DARKGRAY" "$(truncate_str "$det" 24)" "$C_RESET"
    done < "$res_file"

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}
