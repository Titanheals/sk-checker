#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Distro Repo Otomatik Güncelleyici (modules/repo_updater.sh)
# Güncellemeleri dağıtımın kendi depolarından çeker; çekilemeyenleri ayrı listeler.
# ==============================================================================

# Belirli bir paket yöneticisi ve paket dizisi için insan-okunur komut metni üretir
format_repo_install_command() {
    local pm="$1"
    local dl_only="$2"
    shift 2
    local pkgs=( "$@" )

    case "$pm" in
        apt)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'apt-get install -y --only-upgrade --download-only %s' "${pkgs[*]}"
            else
                printf 'apt-get install -y --only-upgrade %s' "${pkgs[*]}"
            fi
            ;;
        dnf)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'dnf upgrade -y --downloadonly %s' "${pkgs[*]}"
            else
                printf 'dnf upgrade -y %s' "${pkgs[*]}"
            fi
            ;;
        yum)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'yum update -y --downloadonly %s' "${pkgs[*]}"
            else
                printf 'yum update -y %s' "${pkgs[*]}"
            fi
            ;;
        zypper)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'zypper --non-interactive update --download-only %s' "${pkgs[*]}"
            else
                printf 'zypper --non-interactive update %s' "${pkgs[*]}"
            fi
            ;;
        pacman)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'pacman -Sw --noconfirm %s' "${pkgs[*]}"
            else
                printf 'pacman -S --noconfirm %s' "${pkgs[*]}"
            fi
            ;;
        apk)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'apk fetch %s' "${pkgs[*]}"
            else
                printf 'apk upgrade %s' "${pkgs[*]}"
            fi
            ;;
        xbps)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'xbps-install -D -y -u %s' "${pkgs[*]}"
            else
                printf 'xbps-install -y -u %s' "${pkgs[*]}"
            fi
            ;;
        portage)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'emerge --fetchonly -u1 %s' "${pkgs[*]}"
            else
                printf 'emerge -u1 %s' "${pkgs[*]}"
            fi
            ;;
        rpm-ostree)
            if [[ "$dl_only" -eq 1 ]]; then
                printf 'rpm-ostree upgrade --check'
            else
                printf 'rpm-ostree upgrade'
            fi
            ;;
        *)
            printf 'unsupported'
            ;;
    esac
}

# Distro paket yöneticisini güvenli/etkileşimsiz modda çalıştırır
exec_distro_repo_command() {
    local pm="$1"
    local dl_only="$2"
    local err_log="$3"
    shift 3
    local pkgs=( "$@" )

    local rc=0
    case "$pm" in
        apt)
            local apt_opts=(
                env LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l APT_LISTCHANGES_FRONTEND=none
                apt-get install -y --only-upgrade
                -o Dpkg::Options::=--force-confdef
                -o Dpkg::Options::=--force-confold
            )
            [[ "$dl_only" -eq 1 ]] && apt_opts+=( --download-only )
            run_privileged_noninteractive "${apt_opts[@]}" "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            ;;
        dnf)
            local dnf_opts=( env LC_ALL=C dnf upgrade -y )
            [[ "$dl_only" -eq 1 ]] && dnf_opts+=( --downloadonly )
            run_privileged_noninteractive "${dnf_opts[@]}" "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            ;;
        yum)
            local yum_opts=( env LC_ALL=C yum update -y )
            [[ "$dl_only" -eq 1 ]] && yum_opts+=( --downloadonly )
            run_privileged_noninteractive "${yum_opts[@]}" "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            ;;
        zypper)
            local zyp_opts=( env LC_ALL=C zypper --non-interactive update )
            [[ "$dl_only" -eq 1 ]] && zyp_opts+=( --download-only )
            run_privileged_noninteractive "${zyp_opts[@]}" "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            ;;
        pacman)
            if [[ "$dl_only" -eq 1 ]]; then
                run_privileged_noninteractive env LC_ALL=C pacman -Sw --noconfirm "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            else
                run_privileged_noninteractive env LC_ALL=C pacman -S --noconfirm "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        apk)
            if [[ "$dl_only" -eq 1 ]]; then
                mkdir -p "$SK_DOWNLOAD_DIR" 2>/dev/null || true
                ( cd "$SK_DOWNLOAD_DIR" && run_privileged_noninteractive env LC_ALL=C apk fetch "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" ) || rc=$?
            else
                run_privileged_noninteractive env LC_ALL=C apk upgrade "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        xbps)
            if [[ "$dl_only" -eq 1 ]]; then
                run_privileged_noninteractive env LC_ALL=C xbps-install -D -y -u "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            else
                run_privileged_noninteractive env LC_ALL=C xbps-install -y -u "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        portage)
            if [[ "$dl_only" -eq 1 ]]; then
                run_privileged_noninteractive env LC_ALL=C emerge --fetchonly -u1 "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            else
                run_privileged_noninteractive env LC_ALL=C emerge -u1 "${pkgs[@]}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        rpm-ostree)
            if [[ "$dl_only" -eq 1 ]]; then
                run_privileged_noninteractive env LC_ALL=C rpm-ostree upgrade --check </dev/null >/dev/null 2>"$err_log" || rc=$?
            else
                run_privileged_noninteractive env LC_ALL=C rpm-ostree upgrade </dev/null >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        *)
            printf 'Desteklenmeyen paket yöneticisi: %s\n' "$pm" > "$err_log"
            rc=1
            ;;
    esac
    return "$rc"
}

# Yeniden başlatma sonrasında servisin gerçekten çalıştığını (aktif olduğunu) doğrular (en fazla 3 deneme)
verify_service_running_after_restart() {
    local svc="$1"
    local attempt
    for attempt in 1 2 3; do
        sleep 1
        if is_service_currently_active "$svc"; then
            return 0
        fi
    done
    return 1
}

# Ana Linux distro repo güncelleme akışı (YALNIZCA CVE kodu olan paket ve servisler!)
install_linux_repo_updates() {
    local tgt_file="${SK_WORKDIR}/cve_targets.tsv"
    local res_file="${SK_WORKDIR}/install_results.tsv"
    local fail_nr="${SK_WORKDIR}/install_failed_nonrepo.tsv"
    local installed_file="${SK_WORKDIR}/installed_pkgs.txt"
    : > "$res_file"
    : > "$fail_nr"
    : > "$installed_file"

    INSTALL_OK_COUNT=0
    INSTALL_ALREADY_COUNT=0
    INSTALL_FAILED_COUNT=0

    local pm="$SYS_PKG_MANAGER"
    local dl_only="${OPT_DOWNLOAD_ONLY:-0}"
    local what_if="${OPT_WHAT_IF:-0}"

    if [[ ! -s "$tgt_file" ]]; then
        return 0
    fi

    # Hedef CVE paket listesini ve metaverisini oku
    local pkg_names=()
    declare -A pkg_cand=()

    local pkg cur cand repo arch cve_cnt rst req_rst sev sample
    while IFS=$'\t' read -r pkg cur cand repo arch cve_cnt rst req_rst sev sample; do
        [[ -z "$pkg" ]] && continue
        pkg_names+=( "$pkg" )
        pkg_cand["$pkg"]="$cand"
    done < "$tgt_file"

    if (( ${#pkg_names[@]} == 0 )); then
        return 0
    fi

    local display_cmd
    display_cmd="$(format_repo_install_command "$pm" "$dl_only" "${pkg_names[@]}")"

    local is_en_ru=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_ru=1

    # 1. Test Modu (--what-if)
    if [[ "$what_if" -eq 1 ]]; then
        if (( is_en_ru == 1 )); then
            printf '\n  %b[WHAT-IF] Distro repo command to execute:%b\n' "$C_CYAN" "$C_RESET"
        else
            printf '\n  %b[TEST MODU] Çalıştırılacak distro repo komutu:%b\n' "$C_CYAN" "$C_RESET"
        fi
        printf '  %b%s%b\n' "$C_DARKGRAY" "$display_cmd" "$C_RESET"
        local p sim_detail
        for p in "${pkg_names[@]}"; do
            printf '%s\n' "$p" >> "$installed_file"
            if (( is_en_ru == 1 )); then
                sim_detail="What-if mode (would pull from ${pm} repo -> ${pkg_cand[$p]})"
            else
                sim_detail="Test modu (${pm} reposundan çekilecek -> ${pkg_cand[$p]})"
            fi
            printf '%s\trepo (%s)\tSimüle Edildi\t0\t0\tHayır\t%s\n' \
                "$p" "$pm" "$sim_detail" >> "$res_file"
            INSTALL_OK_COUNT=$(( INSTALL_OK_COUNT + 1 ))
        done
        return 0
    fi

    # 2. Yetki kontrolü ve sudo oturum tazeleme (yönlendirilmiş çıktıda şifre bekleme kilitlenmesini önler)
    if ! is_root && ! has_sudo; then
        if (( is_en_ru == 1 )); then
            printf '\n  %b[ERROR] Root or sudo privileges are required to install packages from distro repos!%b\n' "$C_RED" "$C_RESET"
        else
            printf '\n  %b[HATA] Distro reposundan paket kurmak için root veya sudo yetkisi gereklidir!%b\n' "$C_RED" "$C_RESET"
        fi
        local p
        for p in "${pkg_names[@]}"; do
            if (( is_en_ru == 1 )); then
                printf '%s\trepo (%s)\tYetki Yok\t126\t0\tHayır\tCould not pull without root or sudo privileges\n' "$p" "$pm" >> "$res_file"
                printf '%s\t%s\tRepo Pull Failed During Install\t%s\tNo root or sudo privileges\tRun the script with sudo: sudo ./start.cmd\n' \
                    "$p" "${pkg_cand[$p]}" "$pm" >> "$fail_nr"
            else
                printf '%s\trepo (%s)\tYetki Yok\t126\t0\tHayır\tRoot veya sudo yetkisi bulunmadığı için çekilemedi\n' "$p" "$pm" >> "$res_file"
                printf '%s\t%s\tKurulumda Repodan Çekilemeyen\t%s\tRoot veya sudo yetkisi yok\tBetiği sudo ile çalıştırın: sudo ./start.cmd\n' \
                    "$p" "${pkg_cand[$p]}" "$pm" >> "$fail_nr"
            fi
            INSTALL_FAILED_COUNT=$(( INSTALL_FAILED_COUNT + 1 ))
        done
        return 1
    fi
    ensure_privileged_session || true

    # 3. Önce toplu (batch) distro repo güncellemesi dene
    if (( is_en_ru == 1 )); then
        printf '\n  %b[*] Installing updates from distro repo (%d package(s), %s)...%b\n' "$C_CYAN" "${#pkg_names[@]}" "$pm" "$C_RESET"
    else
        printf '\n  %b[*] Distro reposundan güncellemeler çekiliyor (%d paket, %s)...%b\n' "$C_CYAN" "${#pkg_names[@]}" "$pm" "$C_RESET"
    fi
    local batch_err="${SK_WORKDIR}/repo_batch.err"
    : > "$batch_err"

    local batch_rc=0
    exec_distro_repo_command "$pm" "$dl_only" "$batch_err" "${pkg_names[@]}" || batch_rc=$?

    if [[ "$batch_rc" -eq 0 ]]; then
        local base_st="Kuruldu"
        [[ "$dl_only" -eq 1 ]] && base_st="İndirildi"

        local p
        for p in "${pkg_names[@]}"; do
            local msg="${pm} reposundan güncellendi -> ${pkg_cand[$p]}"
            if [[ "$dl_only" -eq 1 ]]; then
                msg="${pm} reposundan indirildi (--download-only)"
            else
                printf '%s\n' "$p" >> "$installed_file"
            fi

            printf '%s\trepo (%s)\t%s\t0\t0\tHayır\t%s\n' "$p" "$pm" "$base_st" "$msg" >> "$res_file"
            INSTALL_OK_COUNT=$(( INSTALL_OK_COUNT + 1 ))
        done
        if (( is_en_ru == 1 )); then
            printf '  %b[OK] %d package(s) processed successfully via %s.%b\n' "$C_GREEN" "${#pkg_names[@]}" "$pm" "$C_RESET"
        else
            printf '  %b[OK] %d paket %s reposundan başarıyla işlendi.%b\n' "$C_GREEN" "${#pkg_names[@]}" "$pm" "$C_RESET"
        fi
    elif [[ "$pm" == "rpm-ostree" ]]; then
        # Atomik imaj tabanlı sistemlerde tekil paket denemesi yapılmaz
        local err_msg
        err_msg="$(tail -n 1 "$batch_err" 2>/dev/null || echo "Exit code: ${batch_rc}")"
        err_msg="$(sanitize_tsv_field "${err_msg:-Exit code: ${batch_rc}}")"
        if (( is_en_ru == 1 )); then
            printf '  %b[ERROR] rpm-ostree upgrade failed: %s%b\n' "$C_RED" "$err_msg" "$C_RESET"
        else
            printf '  %b[HATA] rpm-ostree güncellemesi başarısız oldu: %s%b\n' "$C_RED" "$err_msg" "$C_RESET"
        fi
        local p
        for p in "${pkg_names[@]}"; do
            printf '%s\trepo (%s)\tRepodan Çekilemedi\t%s\t0\tHayır\t%s\n' "$p" "$pm" "$batch_rc" "$err_msg" >> "$res_file"
            printf '%s\t%s\tKurulumda Repodan Çekilemeyen\t%s\t%s\t%s güncelleme hatasını kontrol edin: %s\n' \
                "$p" "${pkg_cand[$p]}" "$pm" "$err_msg" "$pm" "$display_cmd" >> "$fail_nr"
            INSTALL_FAILED_COUNT=$(( INSTALL_FAILED_COUNT + 1 ))
        done
    else
        # 4. Toplu işlem başarısız olduysa paket bazlı dene -> sağlam olanlar kurulsun, çekilemeyenler kesin ayrılsın!
        if (( is_en_ru == 1 )); then
            printf '  %b[WARN] Batch repo upgrade failed (code: %s). Retrying packages individually...%b\n' "$C_YELLOW" "$batch_rc" "$C_RESET"
        else
            printf '  %b[UYARI] Toplu repo güncellemesi hata verdi (kod: %s). Paketler tek tek denenerek çekilemeyenler ayrıştırılıyor...%b\n' "$C_YELLOW" "$batch_rc" "$C_RESET"
        fi

        local p
        for p in "${pkg_names[@]}"; do
            local single_err="${SK_WORKDIR}/repo_single.err"
            : > "$single_err"

            if (( is_en_ru == 1 )); then
                printf '  %b[*] Processing: %s...%b\n' "$C_GRAY" "$p" "$C_RESET"
            else
                printf '  %b[*] İşleniyor: %s...%b\n' "$C_GRAY" "$p" "$C_RESET"
            fi
            local s_rc=0
            exec_distro_repo_command "$pm" "$dl_only" "$single_err" "$p" || s_rc=$?

            if [[ "$s_rc" -eq 0 ]]; then
                local st="Kuruldu"
                local msg="${pm} reposundan güncellendi -> ${pkg_cand[$p]}"
                if [[ "$dl_only" -eq 1 ]]; then
                    st="İndirildi"
                    msg="${pm} reposundan indirildi (--download-only)"
                else
                    printf '%s\n' "$p" >> "$installed_file"
                fi
                if (( is_en_ru == 1 )); then
                    printf '      %b[OK] %s -> %s%b\n' "$C_GREEN" "$p" "$( [[ "$dl_only" -eq 1 ]] && echo 'Downloaded' || echo 'Installed' )" "$C_RESET"
                else
                    printf '      %b[OK] %s -> %s%b\n' "$C_GREEN" "$p" "$st" "$C_RESET"
                fi
                printf '%s\trepo (%s)\t%s\t0\t0\tHayır\t%s\n' "$p" "$pm" "$st" "$msg" >> "$res_file"
                INSTALL_OK_COUNT=$(( INSTALL_OK_COUNT + 1 ))
            else
                local s_err
                s_err="$(tail -n 1 "$single_err" 2>/dev/null || echo "Exit code: ${s_rc}")"
                s_err="$(sanitize_tsv_field "${s_err:-Exit code: ${s_rc}}")"
                if (( is_en_ru == 1 )); then
                    printf '      %b[ERROR] Failed to pull from repo: %s (%s)%b\n' "$C_RED" "$p" "$s_err" "$C_RESET"
                else
                    printf '      %b[HATA] Repodan çekilemedi: %s (%s)%b\n' "$C_RED" "$p" "$s_err" "$C_RESET"
                fi
                printf '%s\trepo (%s)\tRepodan Çekilemedi\t%s\t0\tHayır\t%s\n' "$p" "$pm" "$s_rc" "$s_err" >> "$res_file"
                printf '%s\t%s\tKurulumda Repodan Çekilemeyen\t%s\t%s\tPaket kaynağını, repo bağlantısını ve bağımlılıklarını kontrol edin (%s)\n' \
                    "$p" "${pkg_cand[$p]}" "$pm" "$s_err" "$pm" >> "$fail_nr"
                INSTALL_FAILED_COUNT=$(( INSTALL_FAILED_COUNT + 1 ))
            fi
        done
    fi

    return 0
}

# ==============================================================================
# Güncelleme Sonrası Etkilenen Aktif Servisleri Yeniden Başlatma (Reboot Yok)
# ==============================================================================

# Sistem kararlılığını, aktif oturumu, depolamayı veya ağ bağlantısını bozabilecek/kilitleyebilecek kritik servisleri korur
is_protected_system_service() {
    local svc_lower
    svc_lower="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')"
    svc_lower="${svc_lower%.service}"

    case "$svc_lower" in
        dbus|dbus-broker|dbus-daemon|\
        systemd-*|\
        user@*|session-*|getty@*|serial-getty@*|console-getty*|container-getty@*|\
        gdm|gdm3|sddm|lightdm|lxdm|xdm|ly|display-manager|slim|\
        polkit|polkitd|plymouth*|emergency|rescue|kmod-static-nodes|\
        networking|network|networkmanager|wicked*|netplan*|wpa_supplicant*|dhcpcd*|dhclient*|\
        unattended-upgrades|apt-daily*|packagekit|dpkg*|dnf-makecache*|yum-cron*|\
        multipathd|iscsid|open-iscsi|lvm2-*|dm-event)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# SSH servisi olup olmadığını kontrol eder (en sona alınır ve yeniden başlatmadan önce onay istenir)
is_ssh_service() {
    local svc_lower
    svc_lower="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')"
    svc_lower="${svc_lower%.service}"

    case "$svc_lower" in
        ssh|sshd|openssh|openssh-server|dropbear)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# Init sistemine göre servis adını normalize eder
normalize_service_name() {
    local svc="${1:-}"
    svc="$(trim_str "$svc")"
    [[ -z "$svc" ]] && return 0

    if [[ "$SYS_INIT_SYSTEM" == "systemd" ]]; then
        if [[ "$svc" != *.* ]]; then
            svc="${svc}.service"
        fi
    else
        svc="${svc%.service}"
    fi
    printf '%s' "$svc"
}

# Init sistemine göre insan-okunur servis yeniden başlatma komutunu üretir
format_service_restart_command() {
    local svc="$1"
    case "$SYS_INIT_SYSTEM" in
        systemd)  printf 'systemctl restart %s' "$svc" ;;
        openrc)   printf 'rc-service %s restart' "$svc" ;;
        runit)    printf 'sv restart /var/service/%s' "$svc" ;;
        sysvinit)
            if has_cmd service; then
                printf 'service %s restart' "$svc"
            else
                printf '/etc/init.d/%s restart' "$svc"
            fi
            ;;
        *)        printf 'unsupported (%s)' "$svc" ;;
    esac
}

# Servisin şu anda gerçekten aktif/çalışıyor olup olmadığını doğrular (asla stdin beklemez)
is_service_currently_active() {
    local svc="$1"
    local t_prefix=()
    has_cmd timeout && t_prefix=( timeout 8 )

    case "$SYS_INIT_SYSTEM" in
        systemd)
            has_cmd systemctl && "${t_prefix[@]+"${t_prefix[@]}"}" systemctl is-active --quiet "$svc" </dev/null 2>/dev/null
            ;;
        openrc)
            has_cmd rc-service && "${t_prefix[@]+"${t_prefix[@]}"}" rc-service "$svc" status </dev/null >/dev/null 2>&1
            ;;
        runit)
            has_cmd sv && [[ -d "/var/service/${svc}" ]] && "${t_prefix[@]+"${t_prefix[@]}"}" sv status "/var/service/${svc}" </dev/null 2>/dev/null | grep -q '^run:'
            ;;
        sysvinit)
            if has_cmd service; then
                "${t_prefix[@]+"${t_prefix[@]}"}" service "$svc" status </dev/null >/dev/null 2>&1
            elif [[ -x "/etc/init.d/${svc}" ]]; then
                "${t_prefix[@]+"${t_prefix[@]}"}" "/etc/init.d/${svc}" status </dev/null >/dev/null 2>&1
            else
                return 1
            fi
            ;;
        *)
            return 1
            ;;
    esac
}

# Tek bir servisi aktif init sistemi üzerinden zaman aşımı korumasıyla (30 sn) yeniden başlatır
restart_single_service() {
    local svc="$1"
    local err_log="$2"
    local rc=0
    local t_prefix=()
    has_cmd timeout && t_prefix=( timeout 30 )

    case "$SYS_INIT_SYSTEM" in
        systemd)
            run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" systemctl --no-ask-password restart "$svc" </dev/null >/dev/null 2>"$err_log" || rc=$?
            ;;
        openrc)
            run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" rc-service "$svc" restart </dev/null >/dev/null 2>"$err_log" || rc=$?
            ;;
        runit)
            run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" sv restart "/var/service/${svc}" </dev/null >/dev/null 2>"$err_log" || rc=$?
            ;;
        sysvinit)
            if has_cmd service; then
                run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" service "$svc" restart </dev/null >/dev/null 2>"$err_log" || rc=$?
            elif [[ -x "/etc/init.d/${svc}" ]]; then
                run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" "/etc/init.d/${svc}" restart </dev/null >/dev/null 2>"$err_log" || rc=$?
            else
                printf 'Init betiği bulunamadı: %s\n' "$svc" > "$err_log"
                rc=127
            fi
            ;;
        *)
            printf 'Desteklenmeyen init sistemi: %s\n' "$SYS_INIT_SYSTEM" > "$err_log"
            rc=1
            ;;
    esac
    return "$rc"
}

# Yeniden başlatma sonrasında servisin gerçekten çalıştığını (aktif olduğunu) doğrular (en fazla 3 deneme)
verify_service_running_after_restart() {
    local svc="$1"
    local attempt
    for attempt in 1 2 3; do
        sleep 1
        if is_service_currently_active "$svc"; then
            return 0
        fi
    done
    return 1
}

# Güncellenen paketin dosya listesinden aktif servis birimlerini bulur
collect_pkg_file_services() {
    local pkg="$1"
    local files_out=""

    case "$SYS_PKG_MANAGER" in
        apt)
            has_cmd dpkg-query && files_out="$(LC_ALL=C dpkg-query -L "$pkg" 2>/dev/null || true)"
            ;;
        dnf|yum|zypper|rpm-ostree)
            has_cmd rpm && files_out="$(LC_ALL=C rpm -ql "$pkg" 2>/dev/null || true)"
            ;;
        pacman)
            has_cmd pacman && files_out="$(LC_ALL=C pacman -Qlq "$pkg" 2>/dev/null || true)"
            ;;
        apk)
            has_cmd apk && files_out="$(LC_ALL=C apk info -L "$pkg" 2>/dev/null | sed 's|^|/|' || true)"
            ;;
        xbps)
            has_cmd xbps-query && files_out="$(LC_ALL=C xbps-query -f "$pkg" 2>/dev/null | awk '{print $1}' || true)"
            ;;
        portage)
            has_cmd equery && files_out="$(LC_ALL=C equery -q f "$pkg" 2>/dev/null || true)"
            ;;
    esac

    [[ -z "$files_out" ]] && return 0

    local line
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if [[ "$SYS_INIT_SYSTEM" == "systemd" ]]; then
            case "$line" in
                /lib/systemd/system/*.service|/usr/lib/systemd/system/*.service|/etc/systemd/system/*.service)
                    local unit
                    unit="$(basename "$line")"
                    if [[ "$unit" == *@.service ]]; then
                        # Şablon servisin (örn. postgresql@.service) aktif örneklerini bul
                        local tmpl_prefix="${unit%@.service}"
                        if has_cmd systemctl; then
                            LC_ALL=C systemctl list-units --type=service --state=active --no-pager --no-legend "${tmpl_prefix}@*.service" 2>/dev/null \
                                | awk '{ u=$1; sub(/^[^a-zA-Z0-9@_.-]+/, "", u); if (u ~ /\.service$/) print u }' || true
                        fi
                    elif is_service_currently_active "$unit"; then
                        printf '%s\n' "$unit"
                    fi
                    ;;
            esac
        elif [[ "$SYS_INIT_SYSTEM" == "openrc" || "$SYS_INIT_SYSTEM" == "sysvinit" ]]; then
            case "$line" in
                /etc/init.d/*)
                    local svc
                    svc="$(basename "$line")"
                    [[ "$svc" == "README" || "$svc" == "rc" || "$svc" == "rcS" || "$svc" == "functions" ]] && continue
                    if is_service_currently_active "$svc"; then
                        printf '%s\n' "$svc"
                    fi
                    ;;
            esac
        elif [[ "$SYS_INIT_SYSTEM" == "runit" ]]; then
            case "$line" in
                /etc/sv/*/run|/etc/runit/sv/*/run)
                    local svc
                    svc="$(basename "$(dirname "$line")")"
                    if is_service_currently_active "$svc"; then
                        printf '%s\n' "$svc"
                    fi
                    ;;
            esac
        fi
    done <<< "$files_out"
}

# Paylaşımlı kütüphane (openssl, glibc vb.) güncellemesinden etkilenen servisleri tespit eder
# Çıktı formatı: service_name \t reason
collect_deleted_lib_services() {
    local out_file="$1"
    : > "$out_file"
    local t_prefix=()
    has_cmd timeout && t_prefix=( timeout 25 )

    if has_cmd needrestart; then
        run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" env LC_ALL=C DEBIAN_FRONTEND=noninteractive needrestart -b -r l </dev/null 2>/dev/null \
            | awk '/^NEEDRESTART-SVC:[[:space:]]*/ { sub(/^NEEDRESTART-SVC:[[:space:]]*/, ""); if ($0 != "") printf "%s\tGüncellenen kütüphane (needrestart)\n", $0 }' \
            >> "$out_file" || true
        return 0
    fi

    if has_cmd needs-restarting; then
        run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" env LC_ALL=C needs-restarting -s </dev/null 2>/dev/null \
            | awk 'NF > 0 { printf "%s\tGüncellenen kütüphane (needs-restarting)\n", $1 }' \
            >> "$out_file" || true
        return 0
    fi

    if [[ "$SYS_PKG_MANAGER" == "zypper" ]] && has_cmd zypper; then
        run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" env LC_ALL=C zypper --non-interactive ps -sss </dev/null 2>/dev/null \
            | awk 'NF > 0 { printf "%s\tGüncellenen kütüphane (zypper ps)\n", $1 }' \
            >> "$out_file" || true
        return 0
    fi

    # Evrensel yedek (systemd): çalışan servislerin /proc/<MainPID>/maps kayıtlarında silinmiş kütüphane/ikili kontrolü
    if [[ "$SYS_INIT_SYSTEM" == "systemd" ]] && has_cmd systemctl; then
        local run_units="${SK_WORKDIR}/running_units.txt"
        local run_pids="${SK_WORKDIR}/running_pids.tsv"
        : > "$run_units"
        : > "$run_pids"

        "${t_prefix[@]+"${t_prefix[@]}"}" env LC_ALL=C systemctl list-units --type=service --state=running --no-pager --no-legend </dev/null 2>/dev/null \
            | awk '{ u=$1; sub(/^[^a-zA-Z0-9@_.-]+/, "", u); if (u ~ /\.service$/) print u }' \
            | sort -u > "$run_units" || true

        if [[ -s "$run_units" ]]; then
            xargs -n 100 systemctl show --property=Id,MainPID -- < "$run_units" 2>/dev/null \
                | awk '
                /^Id=/      { u = substr($0, 4); next }
                /^MainPID=/ { p = substr($0, 9); if (u != "" && p ~ /^[0-9]+$/ && p != "0") printf "%s\t%s\n", u, p; u = ""; p = "" }' \
                > "$run_pids" || true
        fi

        if [[ -s "$run_pids" ]]; then
            run_privileged_noninteractive "${t_prefix[@]+"${t_prefix[@]}"}" awk -F'\t' '
            {
                unit = $1; pid = $2
                if (pid == "" || pid == "0") next
                maps = "/proc/" pid "/maps"
                found = 0
                while ((getline line < maps) > 0) {
                    if (line ~ /(\/usr\/|\/lib\/|\/lib64\/|\/bin\/|\/sbin\/).*\(deleted\)/) {
                        found = 1
                        break
                    }
                }
                close(maps)
                if (found) printf "%s\tGüncellenen kütüphane/ikili (proc/maps)\n", unit
            }' "$run_pids" </dev/null 2>/dev/null >> "$out_file" || true
        fi
    fi
}

# Güncelleme sonrası etkilenen aktif servisleri tespit edip güvenli şekilde yeniden başlatır
# $1 = defer_ssh (1 ise SSH servisini hemen başlatmaz; doğrulama taraması sonrası için pending_ssh_restarts.tsv'ye erteler)
restart_affected_services() {
    local defer_ssh="${1:-0}"
    local installed_file="${SK_WORKDIR}/installed_pkgs.txt"
    local svcs_file="${SK_WORKDIR}/services.tsv"
    local out_file="${SK_WORKDIR}/service_restarts.tsv"
    local ssh_pending_file="${SK_WORKDIR}/pending_ssh_restarts.tsv"
    : > "$out_file"
    : > "$ssh_pending_file"

    SVC_RESTART_OK_COUNT=0
    SVC_RESTART_SKIP_COUNT=0
    SVC_RESTART_FAIL_COUNT=0
    SVC_DAEMON_REEXEC=0

    local what_if="${OPT_WHAT_IF:-0}"

    if [[ ! -s "$installed_file" ]]; then
        return 0
    fi

    local is_en_rst=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_rst=1

    if [[ "$SYS_INIT_SYSTEM" == "unknown" ]]; then
        if (( is_en_rst == 1 )); then
            printf '  %b[INFO] No supported init system detected; service restart skipped.%b\n\n' "$C_DARKGRAY" "$C_RESET"
        else
            printf '  %b[BİLGİ] Desteklenen bir init sistemi tespit edilemedi; servis yeniden başlatma atlandı.%b\n\n' "$C_DARKGRAY" "$C_RESET"
        fi
        return 0
    fi

    # Uzun süren paket kurulumu sonrası sudo oturumu zaman aşımına uğradıysa görünür biçimde tazele
    if [[ "$what_if" -eq 0 ]]; then
        ensure_privileged_session || true
    fi

    # systemd birim dosyaları güncellendiyse daemon-reload (ve systemd paketiyse daemon-reexec) uygula
    if [[ "$what_if" -eq 0 && "$SYS_INIT_SYSTEM" == "systemd" ]] && has_cmd systemctl; then
        local t_sd=()
        has_cmd timeout && t_sd=( timeout 20 )
        run_privileged_noninteractive "${t_sd[@]+"${t_sd[@]}"}" systemctl --no-ask-password daemon-reload </dev/null 2>/dev/null || true
        if grep -Eq '^(systemd|systemd-sysv)$' "$installed_file" 2>/dev/null; then
            if run_privileged_noninteractive "${t_sd[@]+"${t_sd[@]}"}" systemctl --no-ask-password daemon-reexec </dev/null 2>/dev/null; then
                SVC_DAEMON_REEXEC=1
            fi
        fi
    fi

    declare -A svc_reasons=()
    local svc_order=()

    # 1. Katman: Adım 3'te keşfedilen aktif servislerden (services.tsv) güncellenen paketlere ait olanlar
    if [[ -s "$svcs_file" ]]; then
        local s_unit s_pkg
        while IFS=$'\t' read -r s_unit s_pkg; do
            [[ -z "$s_unit" ]] && continue
            local norm_s
            norm_s="$(normalize_service_name "$s_unit")"
            [[ -z "$norm_s" ]] && continue
            if [[ -z "${svc_reasons[$norm_s]+x}" ]]; then
                svc_reasons["$norm_s"]="Güncellenen paket: ${s_pkg}"
                svc_order+=( "$norm_s" )
            fi
        done < <(awk -F'\t' -v ipf="$installed_file" '
            BEGIN {
                while ((getline p < ipf) > 0) {
                    if (p != "") inst[p] = 1
                }
                close(ipf)
            }
            $6 == 1 && ($8 in inst) {
                printf "%s\t%s\n", $1, $8
            }' "$svcs_file")
    fi

    # 2. Katman: Güncellenen paketlerin sahip olduğu aktif unit / init.d dosyaları (--skip-services dahil çalışır)
    local pkg f_svc
    while IFS= read -r pkg; do
        [[ -z "$pkg" ]] && continue
        while IFS= read -r f_svc; do
            [[ -z "$f_svc" ]] && continue
            local norm_s
            norm_s="$(normalize_service_name "$f_svc")"
            [[ -z "$norm_s" ]] && continue
            if [[ -z "${svc_reasons[$norm_s]+x}" ]]; then
                svc_reasons["$norm_s"]="Güncellenen paket: ${pkg}"
                svc_order+=( "$norm_s" )
            fi
        done < <(collect_pkg_file_services "$pkg")
    done < "$installed_file"

    # 3. Katman: Paylaşımlı kütüphane güncellemesinden etkilenen aktif servisler (gerçek kurulumda)
    if [[ "$what_if" -eq 0 ]]; then
        local del_svcs="${SK_WORKDIR}/deleted_lib_svcs.tsv"
        collect_deleted_lib_services "$del_svcs"
        if [[ -s "$del_svcs" ]]; then
            local d_svc d_reason
            while IFS=$'\t' read -r d_svc d_reason; do
                [[ -z "$d_svc" ]] && continue
                local norm_s
                norm_s="$(normalize_service_name "$d_svc")"
                [[ -z "$norm_s" ]] && continue
                if [[ -z "${svc_reasons[$norm_s]+x}" ]]; then
                    svc_reasons["$norm_s"]="${d_reason:-Güncellenen kütüphane}"
                    svc_order+=( "$norm_s" )
                fi
            done < "$del_svcs"
        fi
    fi

    if (( ${#svc_order[@]} == 0 )); then
        return 0
    fi

    # SSH servisi varsa her zaman en sona al
    local non_ssh_order=()
    local ssh_order=()
    local s_item
    for s_item in "${svc_order[@]}"; do
        if is_ssh_service "$s_item"; then
            ssh_order+=( "$s_item" )
        else
            non_ssh_order+=( "$s_item" )
        fi
    done
    svc_order=( "${non_ssh_order[@]+"${non_ssh_order[@]}"}" "${ssh_order[@]+"${ssh_order[@]}"}" )

    if [[ "$what_if" -eq 1 ]]; then
        if (( is_en_rst == 1 )); then
            printf '  %b[WHAT-IF] Simulating post-update restart of affected active services (%d service(s), %s)...%b\n' \
                "$C_CYAN" "${#svc_order[@]}" "$SYS_INIT_SYSTEM" "$C_RESET"
        else
            printf '  %b[TEST MODU] Güncelleme sonrası yeniden başlatılacak aktif servisler simüle ediliyor (%d servis, %s)...%b\n' \
                "$C_CYAN" "${#svc_order[@]}" "$SYS_INIT_SYSTEM" "$C_RESET"
        fi
    else
        if (( is_en_rst == 1 )); then
            printf '  %b[*] Restarting affected active services (%d service(s), %s)...%b\n' \
                "$C_CYAN" "${#svc_order[@]}" "$SYS_INIT_SYSTEM" "$C_RESET"
        else
            printf '  %b[*] Güncellemeden etkilenen aktif servisler yeniden başlatılıyor (%d servis, %s)...%b\n' \
                "$C_CYAN" "${#svc_order[@]}" "$SYS_INIT_SYSTEM" "$C_RESET"
        fi
    fi

    local svc
    for svc in "${svc_order[@]}"; do
        local reason="${svc_reasons[$svc]}"
        local cmd_str
        cmd_str="$(format_service_restart_command "$svc")"

        if ! is_service_currently_active "$svc"; then
            continue
        fi

        if is_protected_system_service "$svc"; then
            local prot_note="Oturum/ağ/sistem kararlılığı için atlandı"
            (( is_en_rst == 1 )) && prot_note="Skipped for session/network/system stability"
            printf '%s\tAtlandı (Kritik)\t%s\t%s\tDokunulmadı (Aktif)\n' \
                "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$prot_note" >> "$out_file"
            SVC_RESTART_SKIP_COUNT=$(( SVC_RESTART_SKIP_COUNT + 1 ))
            continue
        fi

        if is_ssh_service "$svc" && [[ "${OPT_SCHEDULED_RUN:-0}" -eq 0 ]]; then
            local ssh_ot_note="Tek seferlik çalıştırmada SSH yeniden başlatılmaz (manuel: ${cmd_str})"
            if (( is_en_rst == 1 )); then
                printf '      %b[INFO] SSH service (%s) was not restarted in one-time run to prevent disconnecting your session.%b\n' "$C_YELLOW" "$svc" "$C_RESET"
                ssh_ot_note="SSH is not restarted during one-time run (manual: ${cmd_str})"
            else
                printf '      %b[BİLGİ] Tek seferlik çalıştırmada bağlantı kopmaması için SSH servisi (%s) yeniden başlatılmadı.%b\n' "$C_YELLOW" "$svc" "$C_RESET"
            fi
            printf '%s\tAtlandı (SSH)\t%s\t%s\tDokunulmadı (Aktif)\n' \
                "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$(sanitize_tsv_field "$ssh_ot_note")" >> "$out_file"
            SVC_RESTART_SKIP_COUNT=$(( SVC_RESTART_SKIP_COUNT + 1 ))
            continue
        fi

        if [[ "$what_if" -eq 1 ]]; then
            local sim_note="Test modu: ${cmd_str}"
            (( is_en_rst == 1 )) && sim_note="What-if mode: ${cmd_str}"
            printf '%s\tSimüle Edildi\t%s\t%s\tSimülasyon\n' \
                "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$(sanitize_tsv_field "$sim_note")" >> "$out_file"
            SVC_RESTART_OK_COUNT=$(( SVC_RESTART_OK_COUNT + 1 ))
            continue
        fi

        if is_ssh_service "$svc"; then
            if [[ "$defer_ssh" -eq 1 ]]; then
                if (( is_en_rst == 1 )); then
                    printf '      %b[INFO] %s queued for restart after verification scan completes.%b\n' "$C_YELLOW" "$svc" "$C_RESET"
                else
                    printf '      %b[BİLGİ] %s doğrulama taraması tamamlandıktan sonra yeniden başlatılmak üzere sıraya alındı.%b\n' "$C_YELLOW" "$svc" "$C_RESET"
                fi
                printf '%s\t%s\t%s\n' \
                    "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$(sanitize_tsv_field "$cmd_str")" >> "$ssh_pending_file"
                continue
            fi

            printf '\n  %b====================================================================%b\n' "$C_YELLOW" "$C_RESET"
            if (( is_en_rst == 1 )); then
                printf '  %b[WARN] SSH SERVICE WILL BE RESTARTED: %s%b\n' "$C_RED" "$svc" "$C_RESET"
                printf '  %b       Restarting SSH may disconnect your active remote session!%b\n' "$C_YELLOW" "$C_RESET"
            else
                printf '  %b[UYARI] SSH SERVİSİ YENİDEN BAŞLATILACAK: %s%b\n' "$C_RED" "$svc" "$C_RESET"
                printf '  %b        SSH servisi yeniden başlatılırken mevcut uzak bağlantınız kopabilir!%b\n' "$C_YELLOW" "$C_RESET"
            fi
            printf '  %b====================================================================%b\n\n' "$C_YELLOW" "$C_RESET"

            if [[ "${OPT_SCHEDULED_RUN:-0}" -eq 1 ]]; then
                local ssh_sch_note="Zamanlanmış görevde SSH restart manuel bırakıldı (${cmd_str})"
                if (( is_en_rst == 1 )); then
                    printf '  %b[INFO] SSH service (%s) was not restarted automatically since restarts are always manual (included in email/log report).%b\n' "$C_YELLOW" "$svc" "$C_RESET"
                    ssh_sch_note="SSH restart left manual in scheduled task (${cmd_str})"
                else
                    printf '  %b[BİLGİ] Restart her koşulda manuel yapılacağından SSH servisi (%s) otomatik yeniden başlatılmadı (e-posta/log raporuna eklenecek).%b\n' "$C_YELLOW" "$svc" "$C_RESET"
                fi
                printf '%s\tAtlandı (SSH - Manuel)\t%s\t%s\tDokunulmadı (Aktif)\n' \
                    "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$(sanitize_tsv_field "$ssh_sch_note")" >> "$out_file"
                SVC_RESTART_SKIP_COUNT=$(( SVC_RESTART_SKIP_COUNT + 1 ))
                continue
            elif [[ "${OPT_JSON:-0}" -eq 0 && -t 0 ]]; then
                local ssh_q ssh_c ssh_den_note
                if (( is_en_rst == 1 )); then
                    ssh_q="Do you want to restart the SSH service (${svc}) now?"
                    ssh_c="SSH service (${svc}) restart postponed by user."
                    ssh_den_note="User declined due to disconnect risk"
                else
                    ssh_q="SSH servisini (${svc}) şimdi yeniden başlatmak istiyor musunuz?"
                    ssh_c="SSH servisi (${svc}) kullanıcı tarafından ertelendi."
                    ssh_den_note="Bağlantı kopma riski nedeniyle kullanıcı onayı verilmedi"
                fi
                if ! confirm_yes_no "$ssh_q" "$ssh_c"; then
                    printf '%s\tAtlandı (SSH)\t%s\t%s\tDokunulmadı (Aktif)\n' \
                        "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$ssh_den_note" >> "$out_file"
                    SVC_RESTART_SKIP_COUNT=$(( SVC_RESTART_SKIP_COUNT + 1 ))
                    continue
                fi
            else
                local ssh_ni_note="Etkileşimsiz oturumda bağlantı kopma riski nedeniyle atlandı"
                if (( is_en_rst == 1 )); then
                    printf '  %b[INFO] Skipping %s in non-interactive session to prevent disconnecting SSH.%b\n' "$C_YELLOW" "$svc" "$C_RESET"
                    ssh_ni_note="Skipped in non-interactive session due to disconnect risk"
                else
                    printf '  %b[BİLGİ] Etkileşimsiz oturumda SSH bağlantısı kopmaması için %s atlandı.%b\n' "$C_YELLOW" "$svc" "$C_RESET"
                fi
                printf '%s\tAtlandı (SSH)\t%s\t%s\tDokunulmadı (Aktif)\n' \
                    "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$ssh_ni_note" >> "$out_file"
                SVC_RESTART_SKIP_COUNT=$(( SVC_RESTART_SKIP_COUNT + 1 ))
                continue
            fi
        fi

        if (( is_en_rst == 1 )); then printf '      %b[*] Restarting: %s...%b\n' "$C_GRAY" "$svc" "$C_RESET"; else printf '      %b[*] Yeniden başlatılıyor: %s...%b\n' "$C_GRAY" "$svc" "$C_RESET"; fi
        local svc_err="${SK_WORKDIR}/svc_restart.err"
        : > "$svc_err"
        local r_rc=0
        restart_single_service "$svc" "$svc_err" || r_rc=$?

        if [[ "$r_rc" -eq 0 ]]; then
            if verify_service_running_after_restart "$svc"; then
                if (( is_en_rst == 1 )); then
                    printf '      %b[OK] %s restarted -> Verification: RUNNING (Active).%b\n' "$C_GREEN" "$svc" "$C_RESET"
                else
                    printf '      %b[OK] %s yeniden başlatıldı -> Doğrulama: ÇALIŞIYOR (Aktif).%b\n' "$C_GREEN" "$svc" "$C_RESET"
                fi
                printf '%s\tYeniden Başlatıldı\t%s\t%s\tÇalışıyor (Doğrulandı)\n' \
                    "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$(sanitize_tsv_field "$cmd_str")" >> "$out_file"
                SVC_RESTART_OK_COUNT=$(( SVC_RESTART_OK_COUNT + 1 ))
            else
                local nr_err_note="Yeniden başlatma sonrası servis aktif değil"
                if (( is_en_rst == 1 )); then
                    printf '      %b[ERROR] %s was restarted but is NOT RUNNING!%b\n' "$C_RED" "$svc" "$C_RESET"
                    nr_err_note="Service is not active after restart"
                else
                    printf '      %b[HATA] %s yeniden başlatıldı ancak şu anda ÇALIŞMIYOR!%b\n' "$C_RED" "$svc" "$C_RESET"
                fi
                printf '%s\tHata (Çalışmıyor)\t%s\t%s\tÇALIŞMIYOR\n' \
                    "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$nr_err_note" >> "$out_file"
                SVC_RESTART_FAIL_COUNT=$(( SVC_RESTART_FAIL_COUNT + 1 ))
            fi
        else
            local err_msg=""
            if [[ "$r_rc" -eq 124 ]]; then
                if (( is_en_rst == 1 )); then err_msg="Timeout (30s)"; else err_msg="Zaman aşımı (30 sn)"; fi
            else
                err_msg="$(tail -n 1 "$svc_err" 2>/dev/null || echo "Exit code: ${r_rc}")"
                err_msg="$(sanitize_tsv_field "${err_msg:-Exit code: ${r_rc}}")"
            fi
            local post_health="ÇALIŞMIYOR"
            if is_service_currently_active "$svc"; then
                post_health="Aktif (Restart Hatalı)"
            fi
            if (( is_en_rst == 1 )); then
                printf '      %b[ERROR] Failed to restart %s (%s | Status: %s)%b\n' "$C_RED" "$svc" "$err_msg" "$post_health" "$C_RESET"
            else
                printf '      %b[HATA] %s yeniden başlatılamadı (%s | Durum: %s)%b\n' "$C_RED" "$svc" "$err_msg" "$post_health" "$C_RESET"
            fi
            printf '%s\tHata\t%s\t%s\t%s\n' \
                "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$err_msg" "$post_health" >> "$out_file"
            SVC_RESTART_FAIL_COUNT=$(( SVC_RESTART_FAIL_COUNT + 1 ))
        fi
    done

    return 0
}

# Doğrulama taraması tamamlandıktan sonra ertelenmiş SSH servislerini uyarı ve onayla yeniden başlatır
restart_deferred_ssh_services() {
    local ssh_pending_file="${SK_WORKDIR}/pending_ssh_restarts.tsv"
    local out_file="${SK_WORKDIR}/service_restarts.tsv"
    if [[ "${OPT_SCHEDULED_RUN:-0}" -eq 0 ]]; then
        : > "$ssh_pending_file"
        return 0
    fi
    [[ ! -s "$ssh_pending_file" ]] && return 0

    local is_en_d=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_d=1
    local svc reason cmd_str
    while IFS=$'\t' read -r svc reason cmd_str; do
        [[ -z "$svc" ]] && continue
        if ! is_service_currently_active "$svc"; then
            continue
        fi

        printf '\n  %b====================================================================%b\n' "$C_YELLOW" "$C_RESET"
        if (( is_en_d == 1 )); then
            printf '  %b[WARN] SSH SERVICE WILL BE RESTARTED: %s%b\n' "$C_RED" "$svc" "$C_RESET"
            printf '  %b       Updates and verification scan are complete.%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b       Restarting SSH may disconnect your active remote session!%b\n' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[UYARI] SSH SERVİSİ YENİDEN BAŞLATILACAK: %s%b\n' "$C_RED" "$svc" "$C_RESET"
            printf '  %b        Güncellemeler ve doğrulama taraması tamamlandı.%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b        SSH servisi yeniden başlatılırken mevcut uzak bağlantınız kopabilir!%b\n' "$C_YELLOW" "$C_RESET"
        fi
        printf '  %b====================================================================%b\n\n' "$C_YELLOW" "$C_RESET"

        if [[ "${OPT_SCHEDULED_RUN:-0}" -eq 1 ]]; then
            if (( is_en_d == 1 )); then
                printf '  %b[INFO] Deferred SSH service (%s) was not restarted automatically since restarts are always manual (included in email/log report).%b\n' "$C_YELLOW" "$svc" "$C_RESET"
            else
                printf '  %b[BİLGİ] Restart her koşulda manuel yapılacağından ertelenmiş SSH servisi (%s) otomatik yeniden başlatılmadı (e-posta/log raporuna eklenecek).%b\n' "$C_YELLOW" "$svc" "$C_RESET"
            fi
            printf '%s\tAtlandı (SSH - Manuel)\t%s\tZamanlanmış görevde SSH restart manuel bırakıldı (%s)\tDokunulmadı (Aktif)\n' \
                "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$(sanitize_tsv_field "$cmd_str")" >> "$out_file"
            SVC_RESTART_SKIP_COUNT=$(( SVC_RESTART_SKIP_COUNT + 1 ))
            continue
        elif [[ "${OPT_JSON:-0}" -eq 0 && -t 0 ]]; then
            local dq dc
            if (( is_en_d == 1 )); then
                dq="Do you want to restart the SSH service (${svc}) now?"
                dc="SSH service (${svc}) restart postponed by user."
            else
                dq="SSH servisini (${svc}) şimdi yeniden başlatmak istiyor musunuz?"
                dc="SSH servisi (${svc}) kullanıcı tarafından ertelendi."
            fi
            if ! confirm_yes_no "$dq" "$dc"; then
                printf '%s\tAtlandı (SSH)\t%s\tBağlantı kopma riski nedeniyle kullanıcı onayı verilmedi\tDokunulmadı (Aktif)\n' \
                    "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" >> "$out_file"
                SVC_RESTART_SKIP_COUNT=$(( SVC_RESTART_SKIP_COUNT + 1 ))
                continue
            fi
        else
            if (( is_en_d == 1 )); then
                printf '  %b[INFO] Skipping %s in non-interactive session to prevent disconnecting SSH.%b\n' "$C_YELLOW" "$svc" "$C_RESET"
            else
                printf '  %b[BİLGİ] Etkileşimsiz oturumda SSH bağlantısı kopmaması için %s atlandı.%b\n' "$C_YELLOW" "$svc" "$C_RESET"
            fi
            printf '%s\tAtlandı (SSH)\t%s\tEtkileşimsiz oturumda bağlantı kopma riski nedeniyle atlandı\tDokunulmadı (Aktif)\n' \
                "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" >> "$out_file"
            SVC_RESTART_SKIP_COUNT=$(( SVC_RESTART_SKIP_COUNT + 1 ))
            continue
        fi

        ensure_privileged_session || true
        if (( is_en_d == 1 )); then printf '      %b[*] Restarting: %s...%b\n' "$C_GRAY" "$svc" "$C_RESET"; else printf '      %b[*] Yeniden başlatılıyor: %s...%b\n' "$C_GRAY" "$svc" "$C_RESET"; fi
        local svc_err="${SK_WORKDIR}/svc_restart.err"
        : > "$svc_err"
        local r_rc=0
        restart_single_service "$svc" "$svc_err" || r_rc=$?

        if [[ "$r_rc" -eq 0 ]]; then
            if verify_service_running_after_restart "$svc"; then
                if (( is_en_d == 1 )); then printf '      %b[OK] %s restarted -> Verification: RUNNING (Active).%b\n\n' "$C_GREEN" "$svc" "$C_RESET"
                else printf '      %b[OK] %s yeniden başlatıldı -> Doğrulama: ÇALIŞIYOR (Aktif).%b\n\n' "$C_GREEN" "$svc" "$C_RESET"; fi
                printf '%s\tYeniden Başlatıldı\t%s\t%s\tÇalışıyor (Doğrulandı)\n' \
                    "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$(sanitize_tsv_field "$cmd_str")" >> "$out_file"
                SVC_RESTART_OK_COUNT=$(( SVC_RESTART_OK_COUNT + 1 ))
            else
                if (( is_en_d == 1 )); then printf '      %b[ERROR] %s was restarted but is NOT RUNNING!%b\n\n' "$C_RED" "$svc" "$C_RESET"
                else printf '      %b[HATA] %s yeniden başlatıldı ancak şu anda ÇALIŞMIYOR!%b\n\n' "$C_RED" "$svc" "$C_RESET"; fi
                printf '%s\tHata (Çalışmıyor)\t%s\tYeniden başlatma sonrası servis aktif değil\tÇALIŞMIYOR\n' \
                    "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" >> "$out_file"
                SVC_RESTART_FAIL_COUNT=$(( SVC_RESTART_FAIL_COUNT + 1 ))
            fi
        else
            local err_msg=""
            if [[ "$r_rc" -eq 124 ]]; then
                if (( is_en_d == 1 )); then err_msg="Timeout (30s)"; else err_msg="Zaman aşımı (30 sn)"; fi
            else
                err_msg="$(tail -n 1 "$svc_err" 2>/dev/null || echo "Exit code: ${r_rc}")"
                err_msg="$(sanitize_tsv_field "${err_msg:-Exit code: ${r_rc}}")"
            fi
            local post_health="ÇALIŞMIYOR"
            if is_service_currently_active "$svc"; then
                post_health="Aktif (Restart Hatalı)"
            fi
            if (( is_en_d == 1 )); then printf '      %b[ERROR] Failed to restart %s (%s | Status: %s)%b\n\n' "$C_RED" "$svc" "$err_msg" "$post_health" "$C_RESET"
            else printf '      %b[HATA] %s yeniden başlatılamadı (%s | Durum: %s)%b\n\n' "$C_RED" "$svc" "$err_msg" "$post_health" "$C_RESET"; fi
            printf '%s\tHata\t%s\t%s\t%s\n' \
                "$(sanitize_tsv_field "$svc")" "$(sanitize_tsv_field "$reason")" "$err_msg" "$post_health" >> "$out_file"
            SVC_RESTART_FAIL_COUNT=$(( SVC_RESTART_FAIL_COUNT + 1 ))
        fi
    done < "$ssh_pending_file"

    : > "$ssh_pending_file"
    return 0
}
