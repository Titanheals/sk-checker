#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Konsol Arayüzü ve Etkileşimli Menü (modules/console_ui.sh)
# ==============================================================================

show_banner() {
    local version="${1:-2.0}"
    local line="========================================================================"

    printf '\n'
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    printf '%b   ____  _  __    ____ _   _ _____ ____ _  _______ ____  %b\n' "$C_CYAN" "$C_RESET"
    printf '%b  / ___|| |/ /   / ___| | | | ____/ ___| |/ / ____|  _ \ %b\n' "$C_CYAN" "$C_RESET"
    printf '%b  \___ \| '\'' /   | |   | |_| |  _|| |   | '\'' /|  _| | |_) |%b\n' "$C_CYAN" "$C_RESET"
    printf '%b   ___) | . \   | |___|  _  | |__| |___| . \| |___|  _ < %b\n' "$C_CYAN" "$C_RESET"
    printf '%b  |____/|_|\_\   \____|_| |_|_____\____|_|\_\_____|_| \_\\%b\n' "$C_CYAN" "$C_RESET"
    printf '%b  Linux Güvenlik, Distro Repo CVE ve Servis Denetim Aracı  |  v%s%b\n' "$C_WHITE" "$version" "$C_RESET"
    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"

    printf '  %bBU ARAÇ NE İŞE YARAR?%b\n' "$C_YELLOW" "$C_RESET"
    printf '  %b- Linux dağıtımını, çekirdek (kernel) sürümünü ve paket yöneticisini%b\n' "$C_GRAY" "$C_RESET"
    printf '  %b  (apt/dnf/yum/zypper/pacman/apk/xbps/portage/rpm-ostree) tespit eder.%b\n' "$C_GRAY" "$C_RESET"
    printf '  %b- Yalnızca gerçek CVE kodu (CVE-YYYY-NNNNN) tespit edilen paket ve servisleri%b\n' "$C_GRAY" "$C_RESET"
    printf '  %b  distro reposundan hedefli günceller (genel sistem güncellemesi yapmaz).%b\n' "$C_GRAY" "$C_RESET"
    printf '  %b- Repodan çekilemeyen öğeleri (yerel paketler, kilitli/kept-back paketler,%b\n' "$C_GRAY" "$C_RESET"
    printf '  %b  AUR/Snap/Flatpak, repo dışı servisler ve yamasız CVE'\''ler) ayrı listeler.%b\n' "$C_GRAY" "$C_RESET"
    printf '  %b- Sistemdeki servisleri tarayarak maruziyet ve NIST NVD v2.0 analizi yapar.%b\n\n' "$C_GRAY" "$C_RESET"
    printf '%b%s%b\n\n' "$C_DARKCYAN" "$line" "$C_RESET"
}

confirm_yes_no() {
    local prompt="$1"
    local cancel_msg="${2:-İşlem kullanıcı tarafından iptal edildi.}"
    local answer trimmed upper

    while true; do
        printf '  %b%s (E/H): %b' "$C_YELLOW" "$prompt" "$C_RESET"
        if ! IFS= read -r answer; then
            return 1
        fi
        trimmed="$(trim_str "$answer")"
        upper="$(printf '%s' "$trimmed" | tr '[:lower:]' '[:upper:]')"
        case "$upper" in
            E|EVET|Y|YES)
                printf '\n'
                return 0
                ;;
            H|HAYIR|HAYİR|N|NO)
                printf '\n  %b[BİLGİ] %s%b\n\n' "$C_YELLOW" "$cancel_msg" "$C_RESET"
                return 1
                ;;
            *)
                printf '  %bLütfen yalnızca E (Evet) veya H (Hayır) girin.%b\n' "$C_RED" "$C_RESET"
                ;;
        esac
    done
}

write_step() {
    local step_num="$1"
    local total="$2"
    local phase="$3"
    local msg=""

    case "$phase" in
        System)   msg="Linux dağıtımı, çekirdek sürümü ve paket yöneticisi tespit ediliyor..." ;;
        OsCve)    msg="Distro depolarından CVE/güncelleme ve repo-dışı öğeler taranıyor..." ;;
        Services) msg="Makinedeki servisler, paket sahipliği ve servis CVE durumları inceleniyor..." ;;
    esac
    printf '  %b[%d/%d] %s%b\n' "$C_CYAN" "$step_num" "$total" "$msg" "$C_RESET"
}

write_scan_error() {
    local scope="$1"
    local message="$2"
    printf '\n'
    if [[ "$scope" == "OsCve" ]]; then
        printf '  %b[HATA] İşletim sistemi repo/CVE kontrolü tamamlanamadı: %s%b\n' "$C_RED" "$message" "$C_RESET"
    else
        printf '  %b[HATA] Servis CVE kontrolü tamamlanamadı: %s%b\n' "$C_RED" "$message" "$C_RESET"
    fi
    printf '\n'
}

show_completion_summary() {
    local elapsed_sec="$1"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"
    local tgt_file="${SK_WORKDIR}/cve_targets.tsv"
    local cve_file="${SK_WORKDIR}/os_cves.tsv"
    local nr_file="${SK_WORKDIR}/non_repo.tsv"
    local tp_finds="${SK_WORKDIR}/tp_findings.tsv"

    local tgt_cnt cve_cnt nr_cnt tp_miss_cnt gen_excl
    tgt_cnt="$(count_lines "$tgt_file")"
    cve_cnt="$(count_lines "$cve_file")"
    nr_cnt="$(awk -F'\t' '!seen[$1 "|" $3]++ { c++ } END { print c+0 }' "$nr_file")"
    tp_miss_cnt="$(awk -F'\t' '$8 == "Eksik" { c++ } END { print c+0 }' "$tp_finds")"
    gen_excl=$(( OS_UPGRADABLE_COUNT - tgt_cnt ))
    (( gen_excl < 0 )) && gen_excl=0

    printf '\n%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
    printf '%b          İŞLEM TAMAMLANDI - DİSTRO REPO & CVE ÇÖZÜM ÖZETİ             %b\n' "$C_WHITE" "$C_RESET"
    printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
    printf '  %bSistem            : %s (Kernel: %s, Repo: %s)%b\n' "$C_WHITE" "$SYS_OS_NAME" "$SYS_KERNEL_VERSION" "$SYS_PKG_MANAGER" "$C_RESET"
    printf '  %bTamamlanma Süresi : %s sn%b\n' "$C_DARKGRAY" "$elapsed_sec" "$C_RESET"
    if [[ "${OPT_SKIP_CVE:-0}" -eq 0 && -n "${REPO_REFRESH_STATUS:-}" ]]; then
        local ref_c="$C_DARKGRAY"
        [[ "$REPO_REFRESH_STATUS" == "Güncellendi" ]] && ref_c="$C_GREEN"
        [[ "$REPO_REFRESH_STATUS" == "Başarısız" ]] && ref_c="$C_YELLOW"
        printf '  %bRepo Güncelleme   : %b%s%b%b (%s)%b\n' \
            "$C_WHITE" "$ref_c" "$REPO_REFRESH_STATUS" "$C_RESET" \
            "$C_DARKGRAY" "$(truncate_str "${REPO_REFRESH_DETAIL:-$SYS_PKG_MANAGER}" 68)" "$C_RESET"
    fi

    # 1. Distro Repo CVE Özeti (Yalnızca CVE kodlu paketler)
    if [[ "${OPT_SKIP_CVE:-0}" -eq 1 || -n "${OS_SCAN_ERROR:-}" ]]; then
        printf '  %bLinux CVE Durumu  : OS repo/CVE kontrolü atlandı veya tamamlanamadı.%b\n' "$C_YELLOW" "$C_RESET"
    elif (( cve_cnt > 0 )); then
        printf '  %bLinux CVE Durumu  : %d adet CVE tespit edildi -> %d hedef paket güncellenecek (%s):%b\n' \
            "$C_RED" "$cve_cnt" "$tgt_cnt" "$SYS_PKG_MANAGER" "$C_RESET"
        if (( gen_excl > 0 )); then
            printf '  %b                    (%d genel paket güncellemesi CVE kodu olmadığı için kapsam dışı bırakıldı.)%b\n' \
                "$C_DARKGRAY" "$gen_excl" "$C_RESET"
        fi
        printf '\n  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
        printf '  %b%-18s %-10s %-18s %-8s %s%b\n' "$C_GRAY" "CVE KODU" "ÖNEM" "PAKET" "REPO" "HEDEF SÜRÜM" "$C_RESET"
        printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

        local shown=0
        local cve sev cvss pkg cur fix repo can_pull rst st reason url title
        while IFS=$'\t' read -r cve sev cvss pkg cur fix repo can_pull rst st reason url title; do
            if (( shown >= 15 )); then
                printf '  %b... ve %d CVE daha (tümü için menüden [2] seçin).%b\n' "$C_DARKGRAY" $(( cve_cnt - shown )) "$C_RESET"
                break
            fi
            local sev_c="$C_GRAY"
            [[ "$sev" == "Critical" ]] && sev_c="$C_RED"
            [[ "$sev" == "Important" ]] && sev_c="$C_YELLOW"
            local r_txt="Mevcut" r_c="$C_GREEN"
            [[ "$can_pull" -eq 0 ]] && { r_txt="YOK"; r_c="$C_RED"; }
            printf '  %b%-18s%b %b%-10s%b %b%-18s%b %b%-8s%b %b%s%b\n' \
                "$C_WHITE" "$(truncate_str "$cve" 17)" "$C_RESET" \
                "$sev_c" "$sev" "$C_RESET" \
                "$C_CYAN" "$(truncate_str "$pkg" 17)" "$C_RESET" \
                "$r_c" "$r_txt" "$C_RESET" \
                "$C_YELLOW" "$(truncate_str "$fix" 18)" "$C_RESET"
            shown=$(( shown + 1 ))
        done < "$cve_file"
    else
        printf '  %bLinux CVE Durumu  : Eksik CVE kodu tespit edilmedi (güncellenecek CVE paketi yok).%b\n' \
            "$C_GREEN" "$C_RESET"
        if (( gen_excl > 0 )); then
            printf '  %b                    (Repodaki %d genel paket güncellemesi CVE kodu olmadığı için atlandı.)%b\n' \
                "$C_DARKGRAY" "$gen_excl" "$C_RESET"
        fi
    fi

    # 2. Repodan Çekilemeyenler Özeti (Kullanıcının temel talebi!)
    if (( nr_cnt > 0 )); then
        printf '\n  %bRepodan Çekilemeyenler: %d adet öğe %s depolarından otomatik güncellenemiyor:%b\n' \
            "$C_YELLOW" "$nr_cnt" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
        printf '  %b%-22s %-26s %s%b\n' "$C_GRAY" "ÖĞE / PAKET" "KATEGORİ" "NEDEN" "$C_RESET"

        local nr_shown=0
        local n_name n_ver n_cat n_src n_rsn n_act
        while IFS=$'\t' read -r n_name n_ver n_cat n_src n_rsn n_act; do
            if (( nr_shown >= 10 )); then
                printf '  %b... ve %d öğe daha (tam liste için menüden [3] seçin).%b\n' "$C_DARKGRAY" $(( nr_cnt - nr_shown )) "$C_RESET"
                break
            fi
            printf '  %b%-22s%b %b%-26s%b %b%s%b\n' \
                "$C_WHITE" "$(truncate_str "$n_name" 21)" "$C_RESET" \
                "$C_YELLOW" "$(truncate_str "$n_cat" 25)" "$C_RESET" \
                "$C_GRAY" "$(truncate_str "$n_rsn" 34)" "$C_RESET"
            nr_shown=$(( nr_shown + 1 ))
        done < <(awk -F'\t' '!seen[$1 "|" $3]++' "$nr_file")
    else
        printf '  %bRepodan Çekilemeyenler: Yok (tüm paket ve servisler distro reposundan yönetiliyor).%b\n' "$C_GREEN" "$C_RESET"
    fi

    # 3. Servis Bazlı Eksik CVE Özeti
    if [[ "${OPT_SKIP_SERVICES:-0}" -eq 0 && -z "${SVC_SCAN_ERROR:-}" ]]; then
        if (( tp_miss_cnt > 0 )); then
            printf '\n  %b3. Parti / Daemon : %d adet eksik servis CVE bulundu:%b\n' "$C_RED" "$tp_miss_cnt" "$C_RESET"
            printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-16s %-10s %-20s %s%b\n' "$C_GRAY" "CVE KODU" "ÖNEM" "SERVİS / ÜRÜN" "ÖNERİLEN ÇÖZÜM" "$C_RESET"
            local f_cve f_sev f_cvss f_comp f_unit f_st f_ver f_stat f_rem f_rsn f_url f_up f_pkg f_rst f_title
            while IFS=$'\t' read -r f_cve f_sev f_cvss f_comp f_unit f_st f_ver f_stat f_rem f_rsn f_url f_up f_pkg f_rst f_title; do
                [[ "$f_stat" != "Eksik" ]] && continue
                printf '  %b%-16s %-10s %-20s %s%b\n' "$C_YELLOW" "$f_cve" "$f_sev" "$(truncate_str "$f_comp" 19)" "$f_rem" "$C_RESET"
            done < "$tp_finds"
        else
            printf '  %bServis Durumu     : Taranan servislerde ek NVD açığı tespit edilmedi (%d servis, %d repo dışı).%b\n' \
                "$C_GREEN" "$SVC_TOTAL_COUNT" "$SVC_NON_REPO_COUNT" "$C_RESET"
        fi
    fi

    printf '%b%s%b\n\n' "$C_GREEN" "$line" "$C_RESET"
}

confirm_repo_install() {
    local tgt_file="${SK_WORKDIR}/cve_targets.tsv"
    local nr_file="${SK_WORKDIR}/non_repo.tsv"
    local tgt_cnt nr_cnt
    tgt_cnt="$(count_lines "$tgt_file")"
    nr_cnt="$(awk -F'\t' '!seen[$1 "|" $3]++ { c++ } END { print c+0 }' "$nr_file")"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"

    if (( tgt_cnt == 0 )); then
        printf '\n  %b[OK] Distro deposundan (%s) kurulacak CVE kodlu paket/servis güncellemesi yok.%b\n' "$C_GREEN" "$SYS_PKG_MANAGER" "$C_RESET"
        if (( nr_cnt > 0 )); then
            printf '  %b[i]  Ancak repodan çekilemeyen %d adet öğe var; görmek için menüden [3] seçin.%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
        fi
        printf '\n'
        return 1
    fi

    printf '\n%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
    printf '%b       OTOMATİK CVE GÜNCELLEME ONAYI (DİSTRO REPOSU: %s)        %b\n' "$C_WHITE" "$SYS_PKG_MANAGER" "$C_RESET"
    printf '%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
    printf '  %b[Yalnızca CVE Kodlu Hedef Paketler (%d adet) - Genel Güncellemeler Hariç]%b\n' "$C_CYAN" "$tgt_cnt" "$C_RESET"
    printf '  %b%-20s %-14s %-8s %-10s %s%b\n' "$C_GRAY" "PAKET" "HEDEF SÜRÜM" "CVE" "RESTART" "CVE KODLARI" "$C_RESET"
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local shown=0
    local pkg cur cand repo arch cve_cnt rst req_rst sev sample
    while IFS=$'\t' read -r pkg cur cand repo arch cve_cnt rst req_rst sev sample; do
        if (( shown >= 20 )); then
            printf '  %b... ve %d CVE paketi daha.%b\n' "$C_DARKGRAY" $(( tgt_cnt - shown )) "$C_RESET"
            break
        fi
        local rst_c="$C_GREEN"
        [[ "$rst" == "Evet" ]] && rst_c="$C_RED"
        [[ "$rst" == "Muhtemel" ]] && rst_c="$C_YELLOW"
        printf '  %b%-20s %-14s%b %b%-8s%b %b%-10s%b %b%s%b\n' \
            "$C_WHITE" "$(truncate_str "$pkg" 19)" "$(truncate_str "$cand" 13)" "$C_RESET" \
            "$C_RED" "${cve_cnt} CVE" "$C_RESET" "$rst_c" "$rst" "$C_RESET" \
            "$C_YELLOW" "$(truncate_str "$sample" 22)" "$C_RESET"
        shown=$(( shown + 1 ))
    done < "$tgt_file"

    if [[ "$SYS_PKG_MANAGER" == "pacman" ]]; then
        printf '\n  %b[NOT] Arch/pacman üzerinde yalnızca CVE paketleri (pacman -S) hedeflenir; kısmi güncelleme bağımlılık notuna dikkat edin.%b\n' "$C_YELLOW" "$C_RESET"
    elif [[ "$SYS_PKG_MANAGER" == "rpm-ostree" ]]; then
        printf '\n  %b[NOT] Atomik ostree sistemlerde güncelleme temel imaj üzerinden uygulanır ve yeniden başlatma gerektirir.%b\n' "$C_YELLOW" "$C_RESET"
    fi

    if (( nr_cnt > 0 )); then
        printf '\n  %b[!] BİLGİ: %d adet öğe distro reposunda olmadığı/kilitli olduğu için BU İŞLEME DAHİL DEĞİLDİR.%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
        printf '      %b(Menüden [3] ile repodan çekilemeyen öğelerin tam listesini görebilirsiniz.)%b\n' "$C_DARKGRAY" "$C_RESET"
    fi

    if [[ "$SYS_IS_ROOT" -eq 0 ]]; then
        printf '\n  %b[UYARI] Oturum root yetkisinde değil!%b\n' "$C_RED" "$C_RESET"
        if [[ "$SYS_HAS_SUDO" -eq 1 ]]; then
            printf '          %bKurulum sırasında sudo şifresi istenebilir.%b\n' "$C_DARKGRAY" "$C_RESET"
        else
            printf '          %bsudo bulunamadı; paket kurulumu yetki hatası verebilir.%b\n' "$C_DARKGRAY" "$C_RESET"
        fi
    fi

    if [[ "${OPT_DOWNLOAD_ONLY:-0}" -eq 1 ]]; then
        printf '\n  %b[i] --download-only aktif: paketler yalnızca indirilecek, kurulum ve servis yeniden başlatma yapılmayacak.%b\n\n' "$C_DARKGRAY" "$C_RESET"
    elif [[ "${OPT_NO_RESTART:-0}" -eq 1 ]]; then
        printf '\n  %b[i] --no-restart aktif: kurulum sonrası ilgili servisler yeniden başlatılmayacak.%b\n\n' "$C_DARKGRAY" "$C_RESET"
    else
        printf '\n  %b[i] Kurulum sonrası etkilenen aktif servisler otomatik yeniden başlatılır (sistem reboot edilmez).%b\n\n' "$C_DARKGRAY" "$C_RESET"
    fi

    confirm_yes_no "Yalnızca yukarıdaki CVE kodlu paketleri distro reposundan (${SYS_PKG_MANAGER}) çekip kurmak istiyor musunuz?" "Otomatik CVE güncellemesi iptal edildi."
}

show_install_summary() {
    local res_file="${SK_WORKDIR}/install_results.tsv"
    local fail_nr="${SK_WORKDIR}/install_failed_nonrepo.tsv"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    printf '%b             OTOMATİK GÜNCELLEME KURULUM ÖZETİ (%s)              %b\n' "$C_WHITE" "$SYS_PKG_MANAGER" "$C_RESET"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    printf '  %bKurulan/İndirilen: %d  |  Zaten Güncel: %d  |  Repodan Çekilemeyen/Hata: %d%b\n\n' \
        "$C_WHITE" "$INSTALL_OK_COUNT" "$INSTALL_ALREADY_COUNT" "$INSTALL_FAILED_COUNT" "$C_RESET"
    printf '  %b%-22s %-20s %s%b\n' "$C_GRAY" "PAKET" "DURUM" "NOT" "$C_RESET"
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local pkg src st code req_r rst_l msg
    while IFS=$'\t' read -r pkg src st code req_r rst_l msg; do
        local st_c="$C_RED"
        case "$st" in
            Kuruldu*)           st_c="$C_GREEN" ;;
            "Simüle Edildi"|İndirildi|"Zaten Güncel") st_c="$C_CYAN" ;;
        esac
        printf '  %b%-22s%b %b%-20s%b %b%s%b\n' \
            "$C_WHITE" "$(truncate_str "$pkg" 21)" "$C_RESET" \
            "$st_c" "$(truncate_str "$st" 19)" "$C_RESET" \
            "$C_DARKGRAY" "$(truncate_str "$msg" 36)" "$C_RESET"
    done < "$res_file"

    if [[ -s "$fail_nr" ]]; then
        local f_cnt
        f_cnt="$(count_lines "$fail_nr")"
        printf '\n  %b[!] Kurulum sırasında repodan çekilemeyen %d paket tespit edildi:%b\n' "$C_RED" "$f_cnt" "$C_RESET"
        local fn fv fc fs fr fa
        while IFS=$'\t' read -r fn fv fc fs fr fa; do
            printf '      %b* %-20s -> %s%b\n' "$C_YELLOW" "$fn" "$fr" "$C_RESET"
        done < "$fail_nr"
    fi

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}

show_service_restart_summary() {
    local rst_file="${SK_WORKDIR}/service_restarts.tsv"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"

    if [[ ! -s "$rst_file" ]]; then
        if [[ "${SVC_DAEMON_REEXEC:-0}" -eq 1 ]]; then
            printf '  %b[OK] systemd daemon-reexec uygulandı; ek yeniden başlatılacak aktif servis bulunmadı.%b\n\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %b[OK] Güncellemeden etkilenen yeniden başlatılacak aktif servis bulunmadı (reboot gerekmez).%b\n\n' "$C_GREEN" "$C_RESET"
        fi
        return 0
    fi

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    printf '%b              SERVİS YENİDEN BAŞLATMA ÖZETİ (%s)                %b\n' "$C_WHITE" "$SYS_INIT_SYSTEM" "$C_RESET"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    printf '  %bYeniden Başlatılan: %d  |  Atlanan (Kritik): %d  |  Hata: %d%b\n' \
        "$C_WHITE" "${SVC_RESTART_OK_COUNT:-0}" "${SVC_RESTART_SKIP_COUNT:-0}" "${SVC_RESTART_FAIL_COUNT:-0}" "$C_RESET"
    if [[ "${SVC_DAEMON_REEXEC:-0}" -eq 1 ]]; then
        printf '  %b[OK] systemd PID 1 yeniden yürütüldü (systemctl daemon-reexec).%b\n' "$C_GREEN" "$C_RESET"
    fi
    printf '\n  %b%-24s %-22s %s%b\n' "$C_GRAY" "SERVİS" "DURUM" "NEDEN / NOT" "$C_RESET"
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local svc st reason detail
    while IFS=$'\t' read -r svc st reason detail; do
        [[ -z "$svc" ]] && continue
        local st_c="$C_RED"
        case "$st" in
            "Yeniden Başlatıldı") st_c="$C_GREEN" ;;
            "Simüle Edildi")      st_c="$C_CYAN" ;;
            "Atlandı"*)           st_c="$C_YELLOW" ;;
        esac
        local note="$reason"
        [[ -n "$detail" && "$st" == "Hata" ]] && note="${reason} -> ${detail}"
        [[ -n "$detail" && "$st" == "Atlandı"* ]] && note="${detail}"
        [[ -n "$detail" && "$st" == "Simüle Edildi" ]] && note="${detail}"
        printf '  %b%-24s%b %b%-22s%b %b%s%b\n' \
            "$C_WHITE" "$(truncate_str "$svc" 23)" "$C_RESET" \
            "$st_c" "$(truncate_str "$st" 22)" "$C_RESET" \
            "$C_DARKGRAY" "$(truncate_str "$note" 40)" "$C_RESET"
    done < "$rst_file"

    printf '%b%s%b\n\n' "$C_CYAN" "$line" "$C_RESET"
}

show_interactive_menu() {
    local tgt_cnt cve_cnt nr_cnt svc_risk tp_cnt
    tgt_cnt="$(count_lines "${SK_WORKDIR}/cve_targets.tsv")"
    cve_cnt="$(count_lines "${SK_WORKDIR}/os_cves.tsv")"
    nr_cnt="$(cat "${SK_WORKDIR}/non_repo.tsv" "${SK_WORKDIR}/install_failed_nonrepo.tsv" 2>/dev/null | awk -F'\t' '!seen[$1 "|" $3]++ { c++ } END { print c+0 }')"
    svc_risk=$(( SVC_EXPOSURE_COUNT + SVC_MISSING_FINDINGS ))
    tp_cnt="$SVC_TP_PRODUCT_COUNT"

    local line="========================================================================"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    printf '%b                         SK CHECKER - İŞLEM MENÜSÜ                      %b\n' "$C_WHITE" "$C_RESET"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    printf '  %b[1] CVE Kodlu Paket & Servisleri Güncelle (%d Paket / %d CVE - %s)%b\n' "$C_YELLOW" "$tgt_cnt" "$cve_cnt" "$SYS_PKG_MANAGER" "$C_RESET"
    printf '  %b[2] Eksik CVE ve Hedef Paket Detaylarını Göster (%d CVE / %d Paket)%b\n' "$C_WHITE" "$cve_cnt" "$tgt_cnt" "$C_RESET"
    printf '  %b[3] Repodan Çekilemeyenleri Listele (%d Öğe: Yerel / Kilitli / Repo Dışı)%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
    printf '  %b[4] Eksik Servis CVE ve Maruziyet Raporunu Göster (%d Risk)%b\n' "$C_WHITE" "$svc_risk" "$C_RESET"
    printf '  %b[5] 3. Parti ve Uygulama Servis Envanterini Listele (%d Ürün)%b\n' "$C_WHITE" "$tp_cnt" "$C_RESET"
    printf '  %b[6] Güncellenecek CVE Paket Listesini Göster (%d Paket)%b\n' "$C_WHITE" "$tgt_cnt" "$C_RESET"
    printf '  %b[0] Çıkış%b\n' "$C_DARKGRAY" "$C_RESET"
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"

    local choice trimmed
    while true; do
        printf '  %bSeçiminiz (0-6): %b' "$C_CYAN" "$C_RESET"
        if ! IFS= read -r choice; then
            MENU_CHOICE="0"
            return 0
        fi
        trimmed="$(trim_str "$choice")"
        case "$trimmed" in
            0|1|2|3|4|5|6)
                MENU_CHOICE="$trimmed"
                return 0
                ;;
            *)
                printf '  %bLütfen 0 ile 6 arasında geçerli bir seçenek girin.%b\n' "$C_RED" "$C_RESET"
                ;;
        esac
    done
}

# --json çıktısını saf Bash ile (jq gereksinimi olmadan) üretir
emit_json_report() {
    local elapsed_sec="$1"

    printf '{\n'
    printf '  "SystemInfo": {\n'
    printf '    "Platform": "Linux",\n'
    printf '    "OSName": "%s",\n' "$(json_escape "$SYS_OS_NAME")"
    printf '    "DistroId": "%s",\n' "$(json_escape "$SYS_DISTRO_ID")"
    printf '    "DistroFamily": "%s",\n' "$(json_escape "$SYS_DISTRO_FAMILY")"
    printf '    "DisplayVersion": "%s",\n' "$(json_escape "$SYS_DISPLAY_VERSION")"
    printf '    "KernelVersion": "%s",\n' "$(json_escape "$SYS_KERNEL_VERSION")"
    printf '    "Architecture": "%s",\n' "$(json_escape "$SYS_ARCH")"
    printf '    "PackageManager": "%s",\n' "$(json_escape "$SYS_PKG_MANAGER")"
    printf '    "InitSystem": "%s",\n' "$(json_escape "$SYS_INIT_SYSTEM")"
    printf '    "IsRoot": %s,\n' "$( [[ "$SYS_IS_ROOT" -eq 1 ]] && echo true || echo false )"
    printf '    "RebootPending": %s\n' "$( [[ "$SYS_REBOOT_PENDING" -eq 1 ]] && echo true || echo false )"
    printf '  },\n'

    printf '  "RepoReport": {\n'
    printf '    "RepoRefreshStatus": "%s",\n' "$(json_escape "${REPO_REFRESH_STATUS:-}")"
    printf '    "RepoRefreshDetail": "%s",\n' "$(json_escape "${REPO_REFRESH_DETAIL:-}")"
    printf '    "InstalledPackageCount": %d,\n' "$OS_INSTALLED_COUNT"
    printf '    "TotalRepoUpgradableCount": %d,\n' "$OS_UPGRADABLE_COUNT"
    printf '    "CveTargetPackageCount": %d,\n' "${OS_CVE_TARGET_COUNT:-0}"
    printf '    "CveCount": %d,\n' "$OS_CVE_COUNT"
    printf '    "CriticalCount": %d,\n' "$OS_CRIT_COUNT"
    printf '    "ImportantCount": %d,\n' "$OS_IMP_COUNT"
    printf '    "Error": "%s",\n' "$(json_escape "${OS_SCAN_ERROR:-}")"

    # CveTargetPackages (Yalnızca CVE kodu taşıyan ve güncellenecek paketler)
    printf '    "CveTargetPackages": [\n'
    local first=1 pkg cur cand repo arch cve_cnt rst req_rst sev sample
    while IFS=$'\t' read -r pkg cur cand repo arch cve_cnt rst req_rst sev sample; do
        [[ -z "$pkg" ]] && continue
        (( first == 0 )) && printf ',\n'
        first=0
        printf '      {"Package":"%s","CurrentVersion":"%s","CandidateVersion":"%s","Repository":"%s","CveCount":%d,"CveSample":"%s","Severity":"%s","RestartRequired":"%s"}' \
            "$(json_escape "$pkg")" "$(json_escape "$cur")" "$(json_escape "$cand")" "$(json_escape "$repo")" \
            "$cve_cnt" "$(json_escape "$sample")" "$(json_escape "$sev")" "$(json_escape "$rst")"
    done < "${SK_WORKDIR}/cve_targets.tsv"
    printf '\n    ],\n'

    # Cves
    printf '    "Cves": [\n'
    first=1
    local cve c_sev c_cvss c_pkg c_cur c_fix c_repo c_pull c_rst c_st c_rsn c_url c_ttl
    while IFS=$'\t' read -r cve c_sev c_cvss c_pkg c_cur c_fix c_repo c_pull c_rst c_st c_rsn c_url c_ttl; do
        [[ -z "$cve" ]] && continue
        (( first == 0 )) && printf ',\n'
        first=0
        printf '      {"CVE":"%s","Severity":"%s","Package":"%s","FixedVersion":"%s","CanPullFromRepo":%s,"Status":"%s","Reason":"%s"}' \
            "$(json_escape "$cve")" "$(json_escape "$c_sev")" "$(json_escape "$c_pkg")" "$(json_escape "$c_fix")" \
            "$( [[ "$c_pull" -eq 1 ]] && echo true || echo false )" "$(json_escape "$c_st")" "$(json_escape "$c_rsn")"
    done < "${SK_WORKDIR}/os_cves.tsv"
    printf '\n    ]\n'
    printf '  },\n'

    # NonRepoItems (Repodan çekilemeyenler)
    printf '  "NonRepoItems": [\n'
    first=1
    local n_name n_ver n_cat n_src n_rsn n_act
    while IFS=$'\t' read -r n_name n_ver n_cat n_src n_rsn n_act; do
        [[ -z "$n_name" ]] && continue
        (( first == 0 )) && printf ',\n'
        first=0
        printf '    {"Name":"%s","Version":"%s","Category":"%s","Source":"%s","Reason":"%s","Action":"%s"}' \
            "$(json_escape "$n_name")" "$(json_escape "$n_ver")" "$(json_escape "$n_cat")" \
            "$(json_escape "$n_src")" "$(json_escape "$n_rsn")" "$(json_escape "$n_act")"
    done < <(cat "${SK_WORKDIR}/non_repo.tsv" "${SK_WORKDIR}/install_failed_nonrepo.tsv" 2>/dev/null | awk -F'\t' '!seen[$1 "|" $3]++')
    printf '\n  ],\n'

    # ServiceReport
    printf '  "ServiceReport": {\n'
    printf '    "DiscoverySource": "%s",\n' "$(json_escape "${SVC_DISCOVERY_SOURCE:-}")"
    printf '    "TotalServices": %d,\n' "${SVC_TOTAL_COUNT:-0}"
    printf '    "ActiveServices": %d,\n' "${SVC_ACTIVE_COUNT:-0}"
    printf '    "RepoManagedServices": %d,\n' "${SVC_REPO_MANAGED_COUNT:-0}"
    printf '    "NonRepoServices": %d,\n' "${SVC_NON_REPO_COUNT:-0}"
    printf '    "ExposureCount": %d,\n' "${SVC_EXPOSURE_COUNT:-0}"
    printf '    "MissingThirdPartyFindings": %d,\n' "${SVC_MISSING_FINDINGS:-0}"
    printf '    "Error": "%s"\n' "$(json_escape "${SVC_SCAN_ERROR:-}")"
    printf '  },\n'
    printf '  "ElapsedSeconds": %s\n' "$elapsed_sec"
    printf '}\n'
}
