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
            run_privileged "${apt_opts[@]}" "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            ;;
        dnf)
            local dnf_opts=( env LC_ALL=C dnf upgrade -y )
            [[ "$dl_only" -eq 1 ]] && dnf_opts+=( --downloadonly )
            run_privileged "${dnf_opts[@]}" "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            ;;
        yum)
            local yum_opts=( env LC_ALL=C yum update -y )
            [[ "$dl_only" -eq 1 ]] && yum_opts+=( --downloadonly )
            run_privileged "${yum_opts[@]}" "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            ;;
        zypper)
            local zyp_opts=( env LC_ALL=C zypper --non-interactive update )
            [[ "$dl_only" -eq 1 ]] && zyp_opts+=( --download-only )
            run_privileged "${zyp_opts[@]}" "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            ;;
        pacman)
            if [[ "$dl_only" -eq 1 ]]; then
                run_privileged env LC_ALL=C pacman -Sw --noconfirm "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            else
                run_privileged env LC_ALL=C pacman -S --noconfirm "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        apk)
            if [[ "$dl_only" -eq 1 ]]; then
                mkdir -p "$SK_DOWNLOAD_DIR" 2>/dev/null || true
                ( cd "$SK_DOWNLOAD_DIR" && run_privileged env LC_ALL=C apk fetch "${pkgs[@]}" >/dev/null 2>"$err_log" ) || rc=$?
            else
                run_privileged env LC_ALL=C apk upgrade "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        xbps)
            if [[ "$dl_only" -eq 1 ]]; then
                run_privileged env LC_ALL=C xbps-install -D -y -u "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            else
                run_privileged env LC_ALL=C xbps-install -y -u "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        portage)
            if [[ "$dl_only" -eq 1 ]]; then
                run_privileged env LC_ALL=C emerge --fetchonly -u1 "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            else
                run_privileged env LC_ALL=C emerge -u1 "${pkgs[@]}" >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        rpm-ostree)
            if [[ "$dl_only" -eq 1 ]]; then
                run_privileged env LC_ALL=C rpm-ostree upgrade --check >/dev/null 2>"$err_log" || rc=$?
            else
                run_privileged env LC_ALL=C rpm-ostree upgrade >/dev/null 2>"$err_log" || rc=$?
            fi
            ;;
        *)
            printf 'Desteklenmeyen paket yöneticisi: %s\n' "$pm" > "$err_log"
            rc=1
            ;;
    esac
    return "$rc"
}

# Ana Linux distro repo güncelleme akışı (YALNIZCA CVE kodu olan paket ve servisler!)
install_linux_repo_updates() {
    local tgt_file="${SK_WORKDIR}/cve_targets.tsv"
    local res_file="${SK_WORKDIR}/install_results.tsv"
    local fail_nr="${SK_WORKDIR}/install_failed_nonrepo.tsv"
    : > "$res_file"
    : > "$fail_nr"

    INSTALL_OK_COUNT=0
    INSTALL_ALREADY_COUNT=0
    INSTALL_FAILED_COUNT=0
    INSTALL_REBOOT_REQUIRED=0
    INSTALL_REBOOT_ITEMS=""

    local pm="$SYS_PKG_MANAGER"
    local dl_only="${OPT_DOWNLOAD_ONLY:-0}"
    local what_if="${OPT_WHAT_IF:-0}"

    if [[ ! -s "$tgt_file" ]]; then
        return 0
    fi

    # Hedef CVE paket listesini ve metaverisini oku
    local pkg_names=()
    declare -A pkg_cand=()
    declare -A pkg_rst_lbl=()
    declare -A pkg_req_rst=()

    local pkg cur cand repo arch cve_cnt rst req_rst sev sample
    while IFS=$'\t' read -r pkg cur cand repo arch cve_cnt rst req_rst sev sample; do
        [[ -z "$pkg" ]] && continue
        pkg_names+=( "$pkg" )
        pkg_cand["$pkg"]="$cand"
        pkg_rst_lbl["$pkg"]="$rst"
        pkg_req_rst["$pkg"]="$req_rst"
    done < "$tgt_file"

    if (( ${#pkg_names[@]} == 0 )); then
        return 0
    fi

    local display_cmd
    display_cmd="$(format_repo_install_command "$pm" "$dl_only" "${pkg_names[@]}")"

    # 1. Test Modu (--what-if)
    if [[ "$what_if" -eq 1 ]]; then
        printf '\n  %b[TEST MODU] Çalıştırılacak distro repo komutu:%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b%s%b\n' "$C_DARKGRAY" "$display_cmd" "$C_RESET"
        local p
        for p in "${pkg_names[@]}"; do
            local r_flag="${pkg_req_rst[$p]:-0}"
            local r_lbl="${pkg_rst_lbl[$p]:-Hayır}"
            printf '%s\trepo (%s)\tSimüle Edildi\t0\t%s\t%s\tTest modu (%s reposundan çekilecek -> %s)\n' \
                "$p" "$pm" "$r_flag" "$r_lbl" "$pm" "${pkg_cand[$p]}" >> "$res_file"
            INSTALL_OK_COUNT=$(( INSTALL_OK_COUNT + 1 ))
            if [[ "$r_flag" -eq 1 ]]; then
                INSTALL_REBOOT_REQUIRED=1
                INSTALL_REBOOT_ITEMS="${INSTALL_REBOOT_ITEMS:+${INSTALL_REBOOT_ITEMS}, }${p}"
            fi
        done
        return 0
    fi

    # 2. Yetki kontrolü
    if ! is_root && ! has_sudo; then
        printf '\n  %b[HATA] Distro reposundan paket kurmak için root veya sudo yetkisi gereklidir!%b\n' "$C_RED" "$C_RESET"
        local p
        for p in "${pkg_names[@]}"; do
            printf '%s\trepo (%s)\tYetki Yok\t126\t0\tHayır\tRoot veya sudo yetkisi bulunmadığı için çekilemedi\n' "$p" "$pm" >> "$res_file"
            printf '%s\t%s\tKurulumda Repodan Çekilemeyen\t%s\tRoot veya sudo yetkisi yok\tBetiği sudo ile çalıştırın: sudo ./sk-checker.sh\n' \
                "$p" "${pkg_cand[$p]}" "$pm" >> "$fail_nr"
            INSTALL_FAILED_COUNT=$(( INSTALL_FAILED_COUNT + 1 ))
        done
        return 1
    fi

    # 3. Önce toplu (batch) distro repo güncellemesi dene
    printf '\n  %b[*] Distro reposundan güncellemeler çekiliyor (%d paket, %s)...%b\n' "$C_CYAN" "${#pkg_names[@]}" "$pm" "$C_RESET"
    local batch_err="${SK_WORKDIR}/repo_batch.err"
    : > "$batch_err"

    local batch_rc=0
    exec_distro_repo_command "$pm" "$dl_only" "$batch_err" "${pkg_names[@]}" || batch_rc=$?

    local sys_reboot_now=0
    if [[ "$dl_only" -eq 0 ]] && check_reboot_pending; then
        sys_reboot_now=1
    fi

    if [[ "$batch_rc" -eq 0 ]]; then
        local base_st="Kuruldu"
        [[ "$dl_only" -eq 1 ]] && base_st="İndirildi"

        local p
        for p in "${pkg_names[@]}"; do
            local r_flag="${pkg_req_rst[$p]:-0}"
            local r_lbl="${pkg_rst_lbl[$p]:-Hayır}"
            local needs_r=0
            if [[ "$dl_only" -eq 0 ]] && (( r_flag == 1 || (sys_reboot_now == 1 && "$r_lbl" != "Hayır") )); then
                needs_r=1
            fi
            local st="$base_st"
            [[ "$needs_r" -eq 1 ]] && st="Kuruldu (Restart Gerekli)"
            local msg="${pm} reposundan güncellendi -> ${pkg_cand[$p]}"
            [[ "$dl_only" -eq 1 ]] && msg="${pm} reposundan indirildi (--download-only)"

            printf '%s\trepo (%s)\t%s\t0\t%d\t%s\t%s\n' "$p" "$pm" "$st" "$needs_r" "$r_lbl" "$msg" >> "$res_file"
            INSTALL_OK_COUNT=$(( INSTALL_OK_COUNT + 1 ))
            if [[ "$needs_r" -eq 1 ]]; then
                INSTALL_REBOOT_REQUIRED=1
                INSTALL_REBOOT_ITEMS="${INSTALL_REBOOT_ITEMS:+${INSTALL_REBOOT_ITEMS}, }${p}"
            fi
        done
        printf '  %b[OK] %d paket %s reposundan başarıyla işlendi.%b\n' "$C_GREEN" "${#pkg_names[@]}" "$pm" "$C_RESET"
    elif [[ "$pm" == "rpm-ostree" ]]; then
        # Atomik imaj tabanlı sistemlerde tekil paket denemesi yapılmaz
        local err_msg
        err_msg="$(tail -n 1 "$batch_err" 2>/dev/null || echo "Çıkış kodu: ${batch_rc}")"
        err_msg="$(sanitize_tsv_field "${err_msg:-Çıkış kodu: ${batch_rc}}")"
        printf '  %b[HATA] rpm-ostree güncellemesi başarısız oldu: %s%b\n' "$C_RED" "$err_msg" "$C_RESET"
        local p
        for p in "${pkg_names[@]}"; do
            printf '%s\trepo (%s)\tRepodan Çekilemedi\t%s\t0\tHayır\t%s\n' "$p" "$pm" "$batch_rc" "$err_msg" >> "$res_file"
            printf '%s\t%s\tKurulumda Repodan Çekilemeyen\t%s\t%s\t%s güncelleme hatasını kontrol edin: %s\n' \
                "$p" "${pkg_cand[$p]}" "$pm" "$err_msg" "$pm" "$display_cmd" >> "$fail_nr"
            INSTALL_FAILED_COUNT=$(( INSTALL_FAILED_COUNT + 1 ))
        done
    else
        # 4. Toplu işlem başarısız olduysa paket bazlı dene -> sağlam olanlar kurulsun, çekilemeyenler kesin ayrılsın!
        printf '  %b[UYARI] Toplu repo güncellemesi hata verdi (kod: %s). Paketler tek tek denenerek çekilemeyenler ayrıştırılıyor...%b\n' "$C_YELLOW" "$batch_rc" "$C_RESET"

        local p
        for p in "${pkg_names[@]}"; do
            local r_flag="${pkg_req_rst[$p]:-0}"
            local r_lbl="${pkg_rst_lbl[$p]:-Hayır}"
            local single_err="${SK_WORKDIR}/repo_single.err"
            : > "$single_err"

            printf '  %b[*] İşleniyor: %s...%b\n' "$C_GRAY" "$p" "$C_RESET"
            local s_rc=0
            exec_distro_repo_command "$pm" "$dl_only" "$single_err" "$p" || s_rc=$?

            if [[ "$s_rc" -eq 0 ]]; then
                local needs_r=0
                [[ "$dl_only" -eq 0 && "$r_flag" -eq 1 ]] && needs_r=1
                local st="Kuruldu"
                if [[ "$dl_only" -eq 1 ]]; then
                    st="İndirildi"
                elif [[ "$needs_r" -eq 1 ]]; then
                    st="Kuruldu (Restart Gerekli)"
                fi
                printf '      %b[OK] %s -> %s%b\n' "$C_GREEN" "$p" "$st" "$C_RESET"
                printf '%s\trepo (%s)\t%s\t0\t%d\t%s\t%s reposundan güncellendi -> %s\n' \
                    "$p" "$pm" "$st" "$needs_r" "$r_lbl" "$pm" "${pkg_cand[$p]}" >> "$res_file"
                INSTALL_OK_COUNT=$(( INSTALL_OK_COUNT + 1 ))
                if [[ "$needs_r" -eq 1 ]]; then
                    INSTALL_REBOOT_REQUIRED=1
                    INSTALL_REBOOT_ITEMS="${INSTALL_REBOOT_ITEMS:+${INSTALL_REBOOT_ITEMS}, }${p}"
                fi
            else
                local s_err
                s_err="$(tail -n 1 "$single_err" 2>/dev/null || echo "Çıkış kodu: ${s_rc}")"
                s_err="$(sanitize_tsv_field "${s_err:-Çıkış kodu: ${s_rc}}")"
                printf '      %b[HATA] Repodan çekilemedi: %s (%s)%b\n' "$C_RED" "$p" "$s_err" "$C_RESET"
                printf '%s\trepo (%s)\tRepodan Çekilemedi\t%s\t0\t%s\t%s\n' \
                    "$p" "$pm" "$s_rc" "$r_lbl" "$s_err" >> "$res_file"
                printf '%s\t%s\tKurulumda Repodan Çekilemeyen\t%s\t%s\tPaket kaynağını, repo bağlantısını ve bağımlılıklarını kontrol edin (%s)\n' \
                    "$p" "${pkg_cand[$p]}" "$pm" "$s_err" "$pm" >> "$fail_nr"
                INSTALL_FAILED_COUNT=$(( INSTALL_FAILED_COUNT + 1 ))
            fi
        done
    fi

    if [[ "$dl_only" -eq 0 ]] && check_reboot_pending; then
        INSTALL_REBOOT_REQUIRED=1
    fi

    return 0
}
