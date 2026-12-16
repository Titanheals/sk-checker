#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Konsol Arayüzü ve Etkileşimli Menü (modules/console_ui.sh)
# ==============================================================================

is_en() {
    [[ "${SK_LANG:-tr}" == "en" ]]
}

# İç mantığı (TSV karşılaştırmaları) bozmadan durum/sağlık etiketlerini İngilizce modda çevirir
sk_disp_status() {
    local val="${1:-}"
    if ! is_en || [[ -z "$val" ]]; then
        printf '%s' "$val"
        return 0
    fi
    case "$val" in
        "Güncellendi")                printf 'Updated' ;;
        "Kuruldu")                    printf 'Installed' ;;
        "İndirildi")                  printf 'Downloaded' ;;
        "Zaten Güncel")               printf 'Already Up-to-Date' ;;
        "Simüle Edildi")              printf 'Simulated' ;;
        "Yetki Yok")                  printf 'No Privileges' ;;
        "Repodan Çekilemedi")         printf 'Repo Pull Failed' ;;
        "Yeniden Başlatıldı")         printf 'Restarted' ;;
        "Atlandı (Kritik)")           printf 'Skipped (Critical)' ;;
        "Atlandı (SSH)")              printf 'Skipped (SSH)' ;;
        "Atlandı (SSH - Manuel)")     printf 'Skipped (SSH - Manual)' ;;
        "Hata (Çalışmıyor)")          printf 'Error (Not Running)' ;;
        "Hata (Geri Alındı)")         printf 'Error (Rolled Back)' ;;
        "Aynı İmaj (Sabit Tag)")      printf 'Same Image (Pinned Tag)' ;;
        "Manuel Gerekli")             printf 'Manual Required' ;;
        "Hata")                       printf 'Error' ;;
        "Eksik")                      printf 'Missing' ;;
        "Yamalı")                     printf 'Patched' ;;
        "Evet")                       printf 'Yes' ;;
        "Hayır")                      printf 'No' ;;
        "Muhtemel")                   printf 'Likely' ;;
        "Bilinmiyor")                 printf 'Unknown' ;;
        "Dokunulmadı (Aktif)")        printf 'Untouched (Active)' ;;
        "Simülasyon")                 printf 'Simulation' ;;
        "Çalışıyor (Doğrulandı)")     printf 'Running (Verified)' ;;
        "Çalışıyor (Dokunulmadı)")    printf 'Running (Untouched)' ;;
        "Çalışıyor ("*)               printf 'Running (%s' "${val#Çalışıyor (}" ;;
        "ÇALIŞMIYOR ("*)              printf 'NOT RUNNING (%s' "${val#ÇALIŞMIYOR (}" ;;
        "ÇALIŞMIYOR")                 printf 'NOT RUNNING' ;;
        *)                            printf '%s' "$val" ;;
    esac
}

lang_config_path() {
    printf '%s/config/lang.conf' "${SK_ROOT_DIR:-.}"
}

load_linux_lang_config() {
    local cfg
    cfg="$(lang_config_path)"
    if [[ -r "$cfg" ]]; then
        local val=""
        val="$(head -n 1 "$cfg" 2>/dev/null | sed '1s/^\xef\xbb\xbf//' | tr -d '[:space:]\r' | tr '[:upper:]' '[:lower:]' || true)"
        if [[ "$val" == "en" || "$val" == "tr" ]]; then
            SK_LANG="$val"
            return 0
        fi
    fi
    return 1
}

save_linux_lang_config() {
    local cfg
    cfg="$(lang_config_path)"
    mkdir -p "$(dirname "$cfg")" 2>/dev/null || true
    printf '%s\n' "${SK_LANG:-tr}" > "$cfg" 2>/dev/null || true
}

select_linux_language() {
    local line="========================================================================"
    local cur_lbl="Türkçe (TR)"
    is_en && cur_lbl="English (EN)"
    printf '\n%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
    printf '%b                     SK-CHECKER  |  DİL / LANGUAGE                      %b\n' "$C_WHITE" "$C_RESET"
    printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
    printf '  %bMevcut Dil / Current Language : %b%s%b\n' "$C_GRAY" "$C_CYAN" "$cur_lbl" "$C_RESET"
    printf '  %b[1] Türkçe%b\n' "$C_WHITE" "$C_RESET"
    printf '  %b[2] English%b\n' "$C_CYAN" "$C_RESET"
    printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"

    local def_num="1"
    is_en && def_num="2"
    local lch=""
    while true; do
        printf '  %bSeçiminiz / Choice (1-2) [%s]: %b' "$C_YELLOW" "$def_num" "$C_RESET"
        if ! IFS= read -r lch; then
            return 0
        fi
        lch="$(trim_str "$lch")"
        [[ -z "$lch" ]] && lch="$def_num"
        case "$lch" in
            1|tr|TR) SK_LANG="tr"; save_linux_lang_config; return 0 ;;
            2|en|EN) SK_LANG="en"; save_linux_lang_config; return 0 ;;
            *) printf '  %bLütfen 1 veya 2 girin / Please enter 1 or 2.%b\n' "$C_RED" "$C_RESET" ;;
        esac
    done
}

show_banner() {
    local version="${1:-3.0}"
    local line="========================================================================"

    printf '\n'
    printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
    printf '%b%s%b\n' "$C_GREEN" '   ____  _  __           ____ _   _ _____ ____ _  _______ ____  ' "$C_RESET"
    printf '%b%s%b\n' "$C_GREEN" '  / ___|| |/ /          / ___| | | | ____/ ___| |/ / ____|  _ \ ' "$C_RESET"
    printf '%b%s%b\n' "$C_GREEN" '  \___ \| '\'' /   _____  | |   | |_| |  _|| |   | '\'' /|  _| | |_) |' "$C_RESET"
    printf '%b%s%b\n' "$C_GREEN" '   ___) | . \  |_____| | |___|  _  | |__| |___| . \| |___|  _ < ' "$C_RESET"
    printf '%b%s%b\n' "$C_GREEN" '  |____/|_|\_\          \____|_| |_|_____\____|_|\_\_____|_| \_\' "$C_RESET"
    if is_en; then
        printf '%b  Linux Security, Distro Repo CVE & Service Audit Tool  |  v%s%b\n' "$C_WHITE" "$version" "$C_RESET"
        printf '%b%s%b\n\n' "$C_GREEN" "$line" "$C_RESET"
        printf '  %bWHAT DOES THIS TOOL DO?%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b- Detects Linux distro, kernel version, and package manager%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b  (apt/dnf/yum/zypper/pacman/apk/xbps/portage/rpm-ostree).%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b- Updates only packages and services with confirmed CVE IDs%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b  from distro repos (never performs full blind upgrades).%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b- Separately lists non-repo items (local/held/Snap/Flatpak/AUR).%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b- Audits services (NVD API v2.0) and containers/Kubernetes (OSV.dev).%b\n\n' "$C_GRAY" "$C_RESET"
    else
        printf '%b  Linux Güvenlik, Distro Repo CVE ve Servis Denetim Aracı  |  v%s%b\n' "$C_WHITE" "$version" "$C_RESET"
        printf '%b%s%b\n\n' "$C_GREEN" "$line" "$C_RESET"
        printf '  %bBU ARAÇ NE İŞE YARAR?%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b- Linux dağıtımını, çekirdek (kernel) sürümünü ve paket yöneticisini%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b  (apt/dnf/yum/zypper/pacman/apk/xbps/portage/rpm-ostree) tespit eder.%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b- Yalnızca gerçek CVE kodu (CVE-YYYY-NNNNN) tespit edilen paket ve servisleri%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b  distro reposundan hedefli günceller (genel sistem güncellemesi yapmaz).%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b- Repodan çekilemeyen öğeleri (yerel paketler, kilitli/kept-back paketler,%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b  AUR/Snap/Flatpak, repo dışı servisler ve yamasız CVE'\''ler) ayrı listeler.%b\n' "$C_GRAY" "$C_RESET"
        printf '  %b- Sistemdeki servisleri tarayarak maruziyet ve NIST NVD v2.0 analizi yapar.%b\n\n' "$C_GRAY" "$C_RESET"
    fi
    printf '%b%s%b\n\n' "$C_GREEN" "$line" "$C_RESET"
}

confirm_yes_no() {
    local prompt="$1"
    local cancel_msg="${2:-}"
    if [[ -z "$cancel_msg" ]]; then
        if is_en; then cancel_msg="Operation cancelled by user."; else cancel_msg="İşlem kullanıcı tarafından iptal edildi."; fi
    fi
    local yn_hint="(E/H)"
    is_en && yn_hint="(Y/N)"
    local answer trimmed upper

    while true; do
        printf '  %b%s %s: %b' "$C_YELLOW" "$prompt" "$yn_hint" "$C_RESET"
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
                if is_en; then
                    printf '\n  %b[INFO] %s%b\n\n' "$C_YELLOW" "$cancel_msg" "$C_RESET"
                else
                    printf '\n  %b[BİLGİ] %s%b\n\n' "$C_YELLOW" "$cancel_msg" "$C_RESET"
                fi
                return 1
                ;;
            *)
                if is_en; then
                    printf '  %bPlease enter Y (Yes) or N (No).%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen yalnızca E (Evet) veya H (Hayır) girin.%b\n' "$C_RED" "$C_RESET"
                fi
                ;;
        esac
    done
}

select_linux_run_mode() {
    if is_en; then
        printf '  %bActive Language : %bEnglish (EN)%b\n\n' "$C_GRAY" "$C_CYAN" "$C_RESET" >&2
        printf '  %bSELECT RUN MODE:%b\n' "$C_YELLOW" "$C_RESET" >&2
        printf '  %b[1] One-Time Run%b\n' "$C_WHITE" "$C_RESET" >&2
        printf '  %b[2] Setup Scheduled Task (Crontab + Optional Email/Graph)%b\n' "$C_CYAN" "$C_RESET" >&2
        printf '  %b[3] DMZ Server Mode (Central CVE Download & Intranet Mirror)%b\n' "$C_CYAN" "$C_RESET" >&2
        printf '  %b[4] Manual CVE Import & Offline Download Guide (Offline / Custom CVE)%b\n' "$C_YELLOW" "$C_RESET" >&2
        printf '  %b[5] Change Language / Dil Değiştir (Türkçe <-> English)%b\n' "$C_GREEN" "$C_RESET" >&2
        printf '  %b[0] Exit%b\n\n' "$C_DARKGRAY" "$C_RESET" >&2
    else
        printf '  %bAktif Dil       : %bTürkçe (TR)%b\n\n' "$C_GRAY" "$C_CYAN" "$C_RESET" >&2
        printf '  %bÇALIŞMA TÜRÜ SEÇİN:%b\n' "$C_YELLOW" "$C_RESET" >&2
        printf '  %b[1] Tek Seferlik Çalıştır%b\n' "$C_WHITE" "$C_RESET" >&2
        printf '  %b[2] Zamanlanmış Görev Olarak Kur (Crontab + İsteğe Bağlı E-Posta)%b\n' "$C_CYAN" "$C_RESET" >&2
        printf '  %b[3] DMZ Sunucu Modu (Merkezi CVE İndirme & İntranet Sunucusu)%b\n' "$C_CYAN" "$C_RESET" >&2
        printf '  %b[4] Manuel CVE Ekleme & İndirme Rehberi (Çevrimdışı / Özel CVE)%b\n' "$C_YELLOW" "$C_RESET" >&2
        printf '  %b[5] Dil Değiştir / Change Language (Türkçe <-> English)%b\n' "$C_GREEN" "$C_RESET" >&2
        printf '  %b[0] Çıkış%b\n\n' "$C_DARKGRAY" "$C_RESET" >&2
    fi

    local choice trimmed
    while true; do
        if is_en; then
            printf '  %bYour choice (0-5): %b' "$C_YELLOW" "$C_RESET" >&2
        else
            printf '  %bSeçiminiz (0-5): %b' "$C_YELLOW" "$C_RESET" >&2
        fi
        if ! IFS= read -r choice; then
            printf 'exit'
            return 0
        fi
        trimmed="$(trim_str "$choice")"
        case "$trimmed" in
            1)
                printf '\n' >&2
                printf 'once'
                return 0
                ;;
            2)
                printf '\n' >&2
                printf 'schedule'
                return 0
                ;;
            3)
                printf '\n' >&2
                printf 'dmz_server'
                return 0
                ;;
            4)
                printf '\n' >&2
                printf 'manual_cve'
                return 0
                ;;
            5)
                printf '\n' >&2
                printf 'lang'
                return 0
                ;;
            0)
                if is_en; then
                    printf '\n  %b[INFO] Operation cancelled by user.%b\n\n' "$C_YELLOW" "$C_RESET" >&2
                else
                    printf '\n  %b[BİLGİ] İşlem kullanıcı tarafından iptal edildi.%b\n\n' "$C_YELLOW" "$C_RESET" >&2
                fi
                printf 'exit'
                return 0
                ;;
            *)
                if is_en; then
                    printf '  %bPlease enter a number between 0 and 5.%b\n' "$C_RED" "$C_RESET" >&2
                else
                    printf '  %bLütfen 0 ile 5 arasında bir sayı girin.%b\n' "$C_RED" "$C_RESET" >&2
                fi
                ;;
        esac
    done
}

write_step() {
    local step_num="$1"
    local total="$2"
    local phase="$3"
    local msg=""

    if is_en; then
        case "$phase" in
            System)     msg="Detecting Linux distribution, kernel version, and package manager..." ;;
            OsCve)      msg="Scanning distro repos for CVEs/updates and non-repo items..." ;;
            Services)   msg="Auditing local services, package ownership, and service CVEs..." ;;
            Containers) msg="Scanning running Docker/Podman/containerd and Kubernetes containers..." ;;
        esac
    else
        case "$phase" in
            System)     msg="Linux dağıtımı, çekirdek sürümü ve paket yöneticisi tespit ediliyor..." ;;
            OsCve)      msg="Distro depolarından CVE/güncelleme ve repo-dışı öğeler taranıyor..." ;;
            Services)   msg="Makinedeki servisler, paket sahipliği ve servis CVE durumları inceleniyor..." ;;
            Containers) msg="Çalışan Docker/Podman/containerd ve Kubernetes konteynerleri taranıyor..." ;;
        esac
    fi
    printf '  %b[%d/%d] %s%b\n' "$C_CYAN" "$step_num" "$total" "$msg" "$C_RESET"
}

write_scan_error() {
    local scope="$1"
    local message="$2"
    printf '\n'
    if is_en; then
        if [[ "$scope" == "OsCve" ]]; then
            printf '  %b[ERROR] Operating system repo/CVE check failed: %s%b\n' "$C_RED" "$message" "$C_RESET"
        else
            printf '  %b[ERROR] Service CVE check failed: %s%b\n' "$C_RED" "$message" "$C_RESET"
        fi
    else
        if [[ "$scope" == "OsCve" ]]; then
            printf '  %b[HATA] İşletim sistemi repo/CVE kontrolü tamamlanamadı: %s%b\n' "$C_RED" "$message" "$C_RESET"
        else
            printf '  %b[HATA] Servis CVE kontrolü tamamlanamadı: %s%b\n' "$C_RED" "$message" "$C_RESET"
        fi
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
    if is_en; then
        printf '%b          SCAN COMPLETED - DISTRO REPO & CVE REMEDIATION SUMMARY        %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
        printf '  %bSystem            : %s (Kernel: %s, Repo: %s)%b\n' "$C_WHITE" "$SYS_OS_NAME" "$SYS_KERNEL_VERSION" "$SYS_PKG_MANAGER" "$C_RESET"
        if [[ "${SK_NET_MODE:-direct}" == "local_manual" ]]; then
            printf '  %bCVE Source        : %bLocal / Manual Offline Repo (dmz-data/)%b\n' "$C_WHITE" "$C_YELLOW" "$C_RESET"
        elif [[ "${SK_NET_MODE:-direct}" == "dmz" && -n "${SK_DMZ_URL:-}" ]]; then
            printf '  %bCVE Source        : %bIntranet / DMZ -> %s%b\n' "$C_WHITE" "$C_CYAN" "$SK_DMZ_URL" "$C_RESET"
        else
            printf '  %bCVE Source        : %bDirect Internet%b\n' "$C_WHITE" "$C_GREEN" "$C_RESET"
        fi
        printf '  %bElapsed Time      : %s sec%b\n' "$C_DARKGRAY" "$elapsed_sec" "$C_RESET"
    else
        printf '%b          İŞLEM TAMAMLANDI - DİSTRO REPO & CVE ÇÖZÜM ÖZETİ             %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
        printf '  %bSistem            : %s (Kernel: %s, Repo: %s)%b\n' "$C_WHITE" "$SYS_OS_NAME" "$SYS_KERNEL_VERSION" "$SYS_PKG_MANAGER" "$C_RESET"
        if [[ "${SK_NET_MODE:-direct}" == "local_manual" ]]; then
            printf '  %bCVE Kaynağı       : %bYerel / Manuel Çevrimdışı Depo (dmz-data/)%b\n' "$C_WHITE" "$C_YELLOW" "$C_RESET"
        elif [[ "${SK_NET_MODE:-direct}" == "dmz" && -n "${SK_DMZ_URL:-}" ]]; then
            printf '  %bCVE Kaynağı       : %bİntranet / DMZ -> %s%b\n' "$C_WHITE" "$C_CYAN" "$SK_DMZ_URL" "$C_RESET"
        else
            printf '  %bCVE Kaynağı       : %bDoğrudan İnternet%b\n' "$C_WHITE" "$C_GREEN" "$C_RESET"
        fi
        printf '  %bTamamlanma Süresi : %s sn%b\n' "$C_DARKGRAY" "$elapsed_sec" "$C_RESET"
    fi
    if [[ "${OPT_SKIP_CVE:-0}" -eq 0 && -n "${REPO_REFRESH_STATUS:-}" ]]; then
        local ref_c="$C_DARKGRAY"
        local ref_lbl="$REPO_REFRESH_STATUS"
        [[ "$REPO_REFRESH_STATUS" == "Güncellendi" ]] && ref_c="$C_GREEN"
        [[ "$REPO_REFRESH_STATUS" == "Başarısız" ]] && ref_c="$C_YELLOW"
        if is_en; then
            case "$REPO_REFRESH_STATUS" in
                "Güncellendi") ref_lbl="Updated" ;;
                "Başarısız")   ref_lbl="Failed" ;;
                "Atlandı")     ref_lbl="Skipped" ;;
            esac
            printf '  %bRepo Refresh      : %b%s%b%b (%s)%b\n' \
                "$C_WHITE" "$ref_c" "$ref_lbl" "$C_RESET" \
                "$C_DARKGRAY" "$(truncate_str "${REPO_REFRESH_DETAIL:-$SYS_PKG_MANAGER}" 68)" "$C_RESET"
        else
            printf '  %bRepo Güncelleme   : %b%s%b%b (%s)%b\n' \
                "$C_WHITE" "$ref_c" "$REPO_REFRESH_STATUS" "$C_RESET" \
                "$C_DARKGRAY" "$(truncate_str "${REPO_REFRESH_DETAIL:-$SYS_PKG_MANAGER}" 68)" "$C_RESET"
        fi
    fi

    # 1. Distro Repo CVE Özeti (Yalnızca CVE kodlu paketler)
    if [[ "${OPT_SKIP_CVE:-0}" -eq 1 || -n "${OS_SCAN_ERROR:-}" ]]; then
        if is_en; then
            printf '  %bLinux CVE Status  : OS repo/CVE scan was skipped or could not be completed.%b\n' "$C_YELLOW" "$C_RESET"
        else
            printf '  %bLinux CVE Durumu  : OS repo/CVE kontrolü atlandı veya tamamlanamadı.%b\n' "$C_YELLOW" "$C_RESET"
        fi
    elif (( cve_cnt > 0 )); then
        if is_en; then
            printf '  %bLinux CVE Status  : %d CVE(s) detected -> %d target package(s) to update (%s):%b\n' \
                "$C_RED" "$cve_cnt" "$tgt_cnt" "$SYS_PKG_MANAGER" "$C_RESET"
            if (( gen_excl > 0 )); then
                printf '  %b                    (%d general package upgrade(s) excluded due to no CVE ID.)%b\n' \
                    "$C_DARKGRAY" "$gen_excl" "$C_RESET"
            fi
            printf '\n  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-18s %-10s %-18s %-8s %s%b\n' "$C_GRAY" "CVE ID" "SEVERITY" "PACKAGE" "REPO" "TARGET VERSION" "$C_RESET"
        else
            printf '  %bLinux CVE Durumu  : %d adet CVE tespit edildi -> %d hedef paket güncellenecek (%s):%b\n' \
                "$C_RED" "$cve_cnt" "$tgt_cnt" "$SYS_PKG_MANAGER" "$C_RESET"
            if (( gen_excl > 0 )); then
                printf '  %b                    (%d genel paket güncellemesi CVE kodu olmadığı için kapsam dışı bırakıldı.)%b\n' \
                    "$C_DARKGRAY" "$gen_excl" "$C_RESET"
            fi
            printf '\n  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-18s %-10s %-18s %-8s %s%b\n' "$C_GRAY" "CVE KODU" "ÖNEM" "PAKET" "REPO" "HEDEF SÜRÜM" "$C_RESET"
        fi
        printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

        local shown=0
        local cve sev cvss pkg cur fix repo can_pull rst st reason url title
        while IFS=$'\t' read -r cve sev cvss pkg cur fix repo can_pull rst st reason url title; do
            if (( shown >= 15 )); then
                if is_en; then
                    printf '  %b... and %d more CVE(s) (select [2] from the menu for the full list).%b\n' "$C_DARKGRAY" $(( cve_cnt - shown )) "$C_RESET"
                else
                    printf '  %b... ve %d CVE daha (tümü için menüden [2] seçin).%b\n' "$C_DARKGRAY" $(( cve_cnt - shown )) "$C_RESET"
                fi
                break
            fi
            local sev_c="$C_GRAY"
            [[ "$sev" == "Critical" ]] && sev_c="$C_RED"
            [[ "$sev" == "Important" ]] && sev_c="$C_YELLOW"
            local r_txt r_c="$C_GREEN"
            if is_en; then
                r_txt="Avail"
                [[ "$can_pull" -eq 0 ]] && { r_txt="NONE"; r_c="$C_RED"; }
            else
                r_txt="Mevcut"
                [[ "$can_pull" -eq 0 ]] && { r_txt="YOK"; r_c="$C_RED"; }
            fi
            printf '  %b%-18s%b %b%-10s%b %b%-18s%b %b%-8s%b %b%s%b\n' \
                "$C_WHITE" "$(truncate_str "$cve" 17)" "$C_RESET" \
                "$sev_c" "$sev" "$C_RESET" \
                "$C_CYAN" "$(truncate_str "$pkg" 17)" "$C_RESET" \
                "$r_c" "$r_txt" "$C_RESET" \
                "$C_YELLOW" "$(truncate_str "$fix" 18)" "$C_RESET"
            shown=$(( shown + 1 ))
        done < "$cve_file"
    else
        if is_en; then
            printf '  %bLinux CVE Status  : No missing CVE IDs detected (no CVE packages to update).%b\n' "$C_GREEN" "$C_RESET"
            if (( gen_excl > 0 )); then
                printf '  %b                    (%d general repo package upgrade(s) skipped due to no CVE ID.)%b\n' "$C_DARKGRAY" "$gen_excl" "$C_RESET"
            fi
        else
            printf '  %bLinux CVE Durumu  : Eksik CVE kodu tespit edilmedi (güncellenecek CVE paketi yok).%b\n' "$C_GREEN" "$C_RESET"
            if (( gen_excl > 0 )); then
                printf '  %b                    (Repodaki %d genel paket güncellemesi CVE kodu olmadığı için atlandı.)%b\n' "$C_DARKGRAY" "$gen_excl" "$C_RESET"
            fi
        fi
    fi

    # 2. Repodan Çekilemeyenler Özeti (Kullanıcının temel talebi!)
    if (( nr_cnt > 0 )); then
        if is_en; then
            printf '\n  %bNon-Repo / Held   : %d item(s) cannot be automatically updated from %s repos:%b\n' \
                "$C_YELLOW" "$nr_cnt" "$SYS_PKG_MANAGER" "$C_RESET"
            printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-22s %-26s %s%b\n' "$C_GRAY" "ITEM / PACKAGE" "CATEGORY" "REASON" "$C_RESET"
        else
            printf '\n  %bRepodan Çekilemeyenler: %d adet öğe %s depolarından otomatik güncellenemiyor:%b\n' \
                "$C_YELLOW" "$nr_cnt" "$SYS_PKG_MANAGER" "$C_RESET"
            printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
            printf '  %b%-22s %-26s %s%b\n' "$C_GRAY" "ÖĞE / PAKET" "KATEGORİ" "NEDEN" "$C_RESET"
        fi

        local nr_shown=0
        local n_name n_ver n_cat n_src n_rsn n_act
        while IFS=$'\t' read -r n_name n_ver n_cat n_src n_rsn n_act; do
            if (( nr_shown >= 10 )); then
                if is_en; then
                    printf '  %b... and %d more item(s) (select [3] from the menu for the full list).%b\n' "$C_DARKGRAY" $(( nr_cnt - nr_shown )) "$C_RESET"
                else
                    printf '  %b... ve %d öğe daha (tam liste için menüden [3] seçin).%b\n' "$C_DARKGRAY" $(( nr_cnt - nr_shown )) "$C_RESET"
                fi
                break
            fi
            printf '  %b%-22s%b %b%-26s%b %b%s%b\n' \
                "$C_WHITE" "$(truncate_str "$n_name" 21)" "$C_RESET" \
                "$C_YELLOW" "$(truncate_str "$n_cat" 25)" "$C_RESET" \
                "$C_GRAY" "$(truncate_str "$n_rsn" 34)" "$C_RESET"
            nr_shown=$(( nr_shown + 1 ))
        done < <(awk -F'\t' '!seen[$1 "|" $3]++' "$nr_file")
    else
        if is_en; then
            printf '  %bNon-Repo / Held   : None (all packages and services are managed by distro repos).%b\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %bRepodan Çekilemeyenler: Yok (tüm paket ve servisler distro reposundan yönetiliyor).%b\n' "$C_GREEN" "$C_RESET"
        fi
    fi

    # 3. Servis Bazlı Eksik CVE Özeti
    if [[ "${OPT_SKIP_SERVICES:-0}" -eq 0 && -z "${SVC_SCAN_ERROR:-}" ]]; then
        if (( tp_miss_cnt > 0 )); then
            if is_en; then
                printf '\n  %b3rd-Party / Daemon: %d missing service CVE(s) found:%b\n' "$C_RED" "$tp_miss_cnt" "$C_RESET"
                printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
                printf '  %b%-16s %-10s %-20s %s%b\n' "$C_GRAY" "CVE ID" "SEVERITY" "SERVICE / PRODUCT" "RECOMMENDED ACTION" "$C_RESET"
            else
                printf '\n  %b3. Parti / Daemon : %d adet eksik servis CVE bulundu:%b\n' "$C_RED" "$tp_miss_cnt" "$C_RESET"
                printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"
                printf '  %b%-16s %-10s %-20s %s%b\n' "$C_GRAY" "CVE KODU" "ÖNEM" "SERVİS / ÜRÜN" "ÖNERİLEN ÇÖZÜM" "$C_RESET"
            fi
            local f_cve f_sev f_cvss f_comp f_unit f_st f_ver f_stat f_rem f_rsn f_url f_up f_pkg f_rst f_title
            while IFS=$'\t' read -r f_cve f_sev f_cvss f_comp f_unit f_st f_ver f_stat f_rem f_rsn f_url f_up f_pkg f_rst f_title; do
                [[ "$f_stat" != "Eksik" ]] && continue
                printf '  %b%-16s %-10s %-20s %s%b\n' "$C_YELLOW" "$f_cve" "$f_sev" "$(truncate_str "$f_comp" 19)" "$f_rem" "$C_RESET"
            done < "$tp_finds"
        else
            if is_en; then
                printf '  %bService Status    : No additional NVD vulnerabilities detected (%d services, %d non-repo).%b\n' \
                    "$C_GREEN" "$SVC_TOTAL_COUNT" "$SVC_NON_REPO_COUNT" "$C_RESET"
            else
                printf '  %bServis Durumu     : Taranan servislerde ek NVD açığı tespit edilmedi (%d servis, %d repo dışı).%b\n' \
                    "$C_GREEN" "$SVC_TOTAL_COUNT" "$SVC_NON_REPO_COUNT" "$C_RESET"
            fi
        fi
    fi

    # 4. Konteyner / Kubernetes CVE Özeti
    if [[ "${OPT_SKIP_CONTAINERS:-0}" -eq 0 ]]; then
        if (( ${CTR_TOTAL_COUNT:-0} == 0 )); then
            if is_en; then
                printf '  %bContainers / K8s  : No running containers or pods detected.%b\n' "$C_DARKGRAY" "$C_RESET"
            else
                printf '  %bKonteyner / K8s   : Çalışan konteyner/pod tespit edilmedi.%b\n' "$C_DARKGRAY" "$C_RESET"
            fi
        elif (( ${CTR_CVE_COUNT:-0} > 0 )); then
            if is_en; then
                printf '  %bContainers / K8s  : %d CVE(s) detected (%d containers, %d images | %s - %s)%b\n' \
                    "$C_RED" "$CTR_CVE_COUNT" "$CTR_TOTAL_COUNT" "$CTR_UNIQUE_IMAGES" "${CTR_RUNTIMES_FOUND:--}" "${CTR_SCANNER_ENGINE:--}" "$C_RESET"
                printf '  %b                    (Select [7] from the menu for details and image update recommendations.)%b\n' "$C_DARKGRAY" "$C_RESET"
            else
                printf '  %bKonteyner / K8s   : %d CVE tespit edildi (%d konteyner, %d imaj | %s - %s)%b\n' \
                    "$C_RED" "$CTR_CVE_COUNT" "$CTR_TOTAL_COUNT" "$CTR_UNIQUE_IMAGES" "${CTR_RUNTIMES_FOUND:--}" "${CTR_SCANNER_ENGINE:--}" "$C_RESET"
                printf '  %b                    (Detay ve imaj güncelleme önerileri için menüden [7] seçin.)%b\n' "$C_DARKGRAY" "$C_RESET"
            fi
        else
            if is_en; then
                printf '  %bContainers / K8s  : %d running container(s) (%d image(s) | %s) scanned, no missing CVEs found.%b\n' \
                    "$C_GREEN" "$CTR_TOTAL_COUNT" "$CTR_UNIQUE_IMAGES" "${CTR_RUNTIMES_FOUND:--}" "$C_RESET"
            else
                printf '  %bKonteyner / K8s   : %d çalışan konteyner (%d imaj | %s) tarandı, eksik CVE bulunmadı.%b\n' \
                    "$C_GREEN" "$CTR_TOTAL_COUNT" "$CTR_UNIQUE_IMAGES" "${CTR_RUNTIMES_FOUND:--}" "$C_RESET"
            fi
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
        if is_en; then
            printf '\n  %b[OK] No CVE-tagged package/service updates to install from distro repo (%s).%b\n' "$C_GREEN" "$SYS_PKG_MANAGER" "$C_RESET"
            if (( nr_cnt > 0 )); then
                printf '  %b[i]  However, %d non-repo/held item(s) exist; select [3] from the menu to view.%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
            fi
        else
            printf '\n  %b[OK] Distro deposundan (%s) kurulacak CVE kodlu paket/servis güncellemesi yok.%b\n' "$C_GREEN" "$SYS_PKG_MANAGER" "$C_RESET"
            if (( nr_cnt > 0 )); then
                printf '  %b[i]  Ancak repodan çekilemeyen %d adet öğe var; görmek için menüden [3] seçin.%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
            fi
        fi
        printf '\n'
        return 1
    fi

    printf '\n%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
    if is_en; then
        printf '%b       AUTOMATIC CVE UPDATE CONFIRMATION (DISTRO REPO: %s)         %b\n' "$C_WHITE" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
        printf '  %b[CVE-Tagged Target Packages Only (%d) - General Upgrades Excluded]%b\n' "$C_CYAN" "$tgt_cnt" "$C_RESET"
        printf '  %b%-20s %-14s %-8s %-10s %s%b\n' "$C_GRAY" "PACKAGE" "TARGET VER" "CVE" "RESTART" "CVE IDS" "$C_RESET"
    else
        printf '%b       OTOMATİK CVE GÜNCELLEME ONAYI (DİSTRO REPOSU: %s)        %b\n' "$C_WHITE" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '%b%s%b\n' "$C_YELLOW" "$line" "$C_RESET"
        printf '  %b[Yalnızca CVE Kodlu Hedef Paketler (%d adet) - Genel Güncellemeler Hariç]%b\n' "$C_CYAN" "$tgt_cnt" "$C_RESET"
        printf '  %b%-20s %-14s %-8s %-10s %s%b\n' "$C_GRAY" "PAKET" "HEDEF SÜRÜM" "CVE" "RESTART" "CVE KODLARI" "$C_RESET"
    fi
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local shown=0
    local pkg cur cand repo arch cve_cnt rst req_rst sev sample
    while IFS=$'\t' read -r pkg cur cand repo arch cve_cnt rst req_rst sev sample; do
        if (( shown >= 20 )); then
            if is_en; then
                printf '  %b... and %d more CVE package(s).%b\n' "$C_DARKGRAY" $(( tgt_cnt - shown )) "$C_RESET"
            else
                printf '  %b... ve %d CVE paketi daha.%b\n' "$C_DARKGRAY" $(( tgt_cnt - shown )) "$C_RESET"
            fi
            break
        fi
        local rst_c="$C_GREEN" rst_d="$rst"
        [[ "$rst" == "Evet" ]] && rst_c="$C_RED"
        [[ "$rst" == "Muhtemel" ]] && rst_c="$C_YELLOW"
        if is_en; then
            case "$rst" in Evet) rst_d="Yes" ;; Muhtemel) rst_d="Likely" ;; Hayır) rst_d="No" ;; esac
        fi
        printf '  %b%-20s %-14s%b %b%-8s%b %b%-10s%b %b%s%b\n' \
            "$C_WHITE" "$(truncate_str "$pkg" 19)" "$(truncate_str "$cand" 13)" "$C_RESET" \
            "$C_RED" "${cve_cnt} CVE" "$C_RESET" "$rst_c" "$rst_d" "$C_RESET" \
            "$C_YELLOW" "$(truncate_str "$sample" 22)" "$C_RESET"
        shown=$(( shown + 1 ))
    done < "$tgt_file"

    if [[ "$SYS_PKG_MANAGER" == "pacman" ]]; then
        if is_en; then
            printf '\n  %b[NOTE] On Arch/pacman only CVE packages (pacman -S) are targeted; be mindful of partial upgrade dependencies.%b\n' "$C_YELLOW" "$C_RESET"
        else
            printf '\n  %b[NOT] Arch/pacman üzerinde yalnızca CVE paketleri (pacman -S) hedeflenir; kısmi güncelleme bağımlılık notuna dikkat edin.%b\n' "$C_YELLOW" "$C_RESET"
        fi
    elif [[ "$SYS_PKG_MANAGER" == "rpm-ostree" ]]; then
        if is_en; then
            printf '\n  %b[NOTE] On atomic ostree systems updates apply to the base image and require a reboot.%b\n' "$C_YELLOW" "$C_RESET"
        else
            printf '\n  %b[NOT] Atomik ostree sistemlerde güncelleme temel imaj üzerinden uygulanır ve yeniden başlatma gerektirir.%b\n' "$C_YELLOW" "$C_RESET"
        fi
    fi

    if (( nr_cnt > 0 )); then
        if is_en; then
            printf '\n  %b[!] INFO: %d item(s) are NOT included because they are non-repo or held.%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
            printf '      %b(Select [3] from the menu to see the full list of non-repo items.)%b\n' "$C_DARKGRAY" "$C_RESET"
        else
            printf '\n  %b[!] BİLGİ: %d adet öğe distro reposunda olmadığı/kilitli olduğu için BU İŞLEME DAHİL DEĞİLDİR.%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
            printf '      %b(Menüden [3] ile repodan çekilemeyen öğelerin tam listesini görebilirsiniz.)%b\n' "$C_DARKGRAY" "$C_RESET"
        fi
    fi

    if [[ "$SYS_IS_ROOT" -eq 0 ]]; then
        if is_en; then
            printf '\n  %b[WARN] Session is not running as root!%b\n' "$C_RED" "$C_RESET"
            if [[ "$SYS_HAS_SUDO" -eq 1 ]]; then
                printf '         %bA sudo password may be prompted during installation.%b\n' "$C_DARKGRAY" "$C_RESET"
            else
                printf '         %bsudo not found; package installation may fail due to permissions.%b\n' "$C_DARKGRAY" "$C_RESET"
            fi
        else
            printf '\n  %b[UYARI] Oturum root yetkisinde değil!%b\n' "$C_RED" "$C_RESET"
            if [[ "$SYS_HAS_SUDO" -eq 1 ]]; then
                printf '          %bKurulum sırasında sudo şifresi istenebilir.%b\n' "$C_DARKGRAY" "$C_RESET"
            else
                printf '          %bsudo bulunamadı; paket kurulumu yetki hatası verebilir.%b\n' "$C_DARKGRAY" "$C_RESET"
            fi
        fi
    fi

    if [[ "${OPT_DOWNLOAD_ONLY:-0}" -eq 1 ]]; then
        if is_en; then printf '\n  %b[i] --download-only active: packages will only be downloaded; no install or service restart.%b\n\n' "$C_DARKGRAY" "$C_RESET"
        else printf '\n  %b[i] --download-only aktif: paketler yalnızca indirilecek, kurulum ve servis yeniden başlatma yapılmayacak.%b\n\n' "$C_DARKGRAY" "$C_RESET"; fi
    elif [[ "${OPT_NO_RESTART:-0}" -eq 1 ]]; then
        if is_en; then printf '\n  %b[i] --no-restart active: affected services will not be restarted after installation.%b\n\n' "$C_DARKGRAY" "$C_RESET"
        else printf '\n  %b[i] --no-restart aktif: kurulum sonrası ilgili servisler yeniden başlatılmayacak.%b\n\n' "$C_DARKGRAY" "$C_RESET"; fi
    else
        if is_en; then printf '\n  %b[i] Affected active services are restarted automatically after installation (no system reboot).%b\n\n' "$C_DARKGRAY" "$C_RESET"
        else printf '\n  %b[i] Kurulum sonrası etkilenen aktif servisler otomatik yeniden başlatılır (sistem reboot edilmez).%b\n\n' "$C_DARKGRAY" "$C_RESET"; fi
    fi

    if is_en; then
        confirm_yes_no "Do you want to install only the CVE-tagged packages above from distro repo (${SYS_PKG_MANAGER})?" "Automatic CVE update cancelled."
    else
        confirm_yes_no "Yalnızca yukarıdaki CVE kodlu paketleri distro reposundan (${SYS_PKG_MANAGER}) çekip kurmak istiyor musunuz?" "Otomatik CVE güncellemesi iptal edildi."
    fi
}

show_install_summary() {
    local res_file="${SK_WORKDIR}/install_results.tsv"
    local fail_nr="${SK_WORKDIR}/install_failed_nonrepo.tsv"
    local line="========================================================================"
    local dash="--------------------------------------------------------------------"

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if is_en; then
        printf '%b             AUTOMATIC UPDATE INSTALLATION SUMMARY (%s)          %b\n' "$C_WHITE" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bInstalled/Downloaded: %d  |  Already Current: %d  |  Failed/Non-Repo: %d%b\n\n' \
            "$C_WHITE" "$INSTALL_OK_COUNT" "$INSTALL_ALREADY_COUNT" "$INSTALL_FAILED_COUNT" "$C_RESET"
        printf '  %b%-22s %-20s %s%b\n' "$C_GRAY" "PACKAGE" "STATUS" "NOTE" "$C_RESET"
    else
        printf '%b             OTOMATİK GÜNCELLEME KURULUM ÖZETİ (%s)              %b\n' "$C_WHITE" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bKurulan/İndirilen: %d  |  Zaten Güncel: %d  |  Repodan Çekilemeyen/Hata: %d%b\n\n' \
            "$C_WHITE" "$INSTALL_OK_COUNT" "$INSTALL_ALREADY_COUNT" "$INSTALL_FAILED_COUNT" "$C_RESET"
        printf '  %b%-22s %-20s %s%b\n' "$C_GRAY" "PAKET" "DURUM" "NOT" "$C_RESET"
    fi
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
            "$st_c" "$(truncate_str "$(sk_disp_status "$st")" 19)" "$C_RESET" \
            "$C_DARKGRAY" "$(truncate_str "$msg" 36)" "$C_RESET"
    done < "$res_file"

    if [[ -s "$fail_nr" ]]; then
        local f_cnt
        f_cnt="$(count_lines "$fail_nr")"
        if is_en; then
            printf '\n  %b[!] %d package(s) could not be pulled from repo during installation:%b\n' "$C_RED" "$f_cnt" "$C_RESET"
        else
            printf '\n  %b[!] Kurulum sırasında repodan çekilemeyen %d paket tespit edildi:%b\n' "$C_RED" "$f_cnt" "$C_RESET"
        fi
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
        if [[ -s "${SK_WORKDIR}/pending_ssh_restarts.tsv" ]]; then
            if is_en; then printf '  %b[i] SSH service is queued to restart after the verification scan completes.%b\n\n' "$C_YELLOW" "$C_RESET"
            else printf '  %b[i] SSH servisi doğrulama taraması tamamlandıktan sonra yeniden başlatılmak üzere sıraya alındı.%b\n\n' "$C_YELLOW" "$C_RESET"; fi
        elif [[ "${SVC_DAEMON_REEXEC:-0}" -eq 1 ]]; then
            if is_en; then printf '  %b[OK] systemd daemon-reexec applied; no additional active services require restart.%b\n\n' "$C_GREEN" "$C_RESET"
            else printf '  %b[OK] systemd daemon-reexec uygulandı; ek yeniden başlatılacak aktif servis bulunmadı.%b\n\n' "$C_GREEN" "$C_RESET"; fi
        else
            if is_en; then printf '  %b[OK] No affected active services require restart (no reboot needed).%b\n\n' "$C_GREEN" "$C_RESET"
            else printf '  %b[OK] Güncellemeden etkilenen yeniden başlatılacak aktif servis bulunmadı (reboot gerekmez).%b\n\n' "$C_GREEN" "$C_RESET"; fi
        fi
        return 0
    fi

    printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
    if is_en; then
        printf '%b               SERVICE RESTART SUMMARY (%s)                        %b\n' "$C_WHITE" "$SYS_INIT_SYSTEM" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bRestarted: %d  |  Skipped (Critical): %d  |  Failed: %d%b\n' \
            "$C_WHITE" "${SVC_RESTART_OK_COUNT:-0}" "${SVC_RESTART_SKIP_COUNT:-0}" "${SVC_RESTART_FAIL_COUNT:-0}" "$C_RESET"
        if [[ "${SVC_DAEMON_REEXEC:-0}" -eq 1 ]]; then
            printf '  %b[OK] systemd PID 1 re-executed (systemctl daemon-reexec).%b\n' "$C_GREEN" "$C_RESET"
        fi
        printf '\n  %b%-22s %-23s %-25s %s%b\n' "$C_GRAY" "SERVICE" "STATUS" "VERIFICATION" "REASON / NOTE" "$C_RESET"
    else
        printf '%b              SERVİS YENİDEN BAŞLATMA ÖZETİ (%s)                %b\n' "$C_WHITE" "$SYS_INIT_SYSTEM" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %bYeniden Başlatılan: %d  |  Atlanan (Kritik): %d  |  Hata: %d%b\n' \
            "$C_WHITE" "${SVC_RESTART_OK_COUNT:-0}" "${SVC_RESTART_SKIP_COUNT:-0}" "${SVC_RESTART_FAIL_COUNT:-0}" "$C_RESET"
        if [[ "${SVC_DAEMON_REEXEC:-0}" -eq 1 ]]; then
            printf '  %b[OK] systemd PID 1 yeniden yürütüldü (systemctl daemon-reexec).%b\n' "$C_GREEN" "$C_RESET"
        fi
        printf '\n  %b%-22s %-23s %-25s %s%b\n' "$C_GRAY" "SERVİS" "DURUM" "DOĞRULAMA" "NEDEN / NOT" "$C_RESET"
    fi
    printf '  %b%s%b\n' "$C_DARKGRAY" "$dash" "$C_RESET"

    local svc st reason detail health
    while IFS=$'\t' read -r svc st reason detail health; do
        [[ -z "$svc" ]] && continue
        local st_c="$C_RED"
        case "$st" in
            "Yeniden Başlatıldı") st_c="$C_GREEN" ;;
            "Simüle Edildi")      st_c="$C_CYAN" ;;
            "Atlandı"*)           st_c="$C_YELLOW" ;;
        esac
        local h_c="$C_DARKGRAY"
        case "${health:-}" in
            Çalışıyor*)  h_c="$C_GREEN" ;;
            ÇALIŞMIYOR*) h_c="$C_RED" ;;
            Dokunulmadı*) h_c="$C_YELLOW" ;;
        esac
        local note="$reason"
        [[ -n "$detail" && "$st" == Hata* ]] && note="${reason} -> ${detail}"
        [[ -n "$detail" && "$st" == "Atlandı"* ]] && note="${detail}"
        [[ -n "$detail" && "$st" == "Simüle Edildi" ]] && note="${detail}"
        printf '  %b%-22s%b %b%-23s%b %b%-25s%b %b%s%b\n' \
            "$C_WHITE" "$(truncate_str "$svc" 21)" "$C_RESET" \
            "$st_c" "$(truncate_str "$(sk_disp_status "$st")" 22)" "$C_RESET" \
            "$h_c" "$(truncate_str "$(sk_disp_status "${health:--}")" 24)" "$C_RESET" \
            "$C_DARKGRAY" "$(truncate_str "$note" 28)" "$C_RESET"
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
    if is_en; then
        printf '%b                        SK CHECKER - ACTION MENU                        %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %b[1] Apply All CVE Updates (%d Packages, %d Container CVEs - %s)%b\n' "$C_YELLOW" "$tgt_cnt" "${CTR_CVE_COUNT:-0}" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '  %b[2] Show Missing CVE & Target Package Details (%d CVEs / %d Packages)%b\n' "$C_WHITE" "$cve_cnt" "$tgt_cnt" "$C_RESET"
        printf '  %b[3] List Non-Repo / Held Items (%d Items: Local / Held / External)%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
        printf '  %b[4] Show Service CVE & Exposure Report (%d Risks)%b\n' "$C_WHITE" "$svc_risk" "$C_RESET"
        printf '  %b[5] List 3rd-Party & Application Service Inventory (%d Products)%b\n' "$C_WHITE" "$tp_cnt" "$C_RESET"
        printf '  %b[6] Show Updatable CVE Package List (%d Packages)%b\n' "$C_WHITE" "$tgt_cnt" "$C_RESET"
        printf '  %b[7] Show Container / Kubernetes CVE Report (%d CVEs / %d Containers)%b\n' "$C_CYAN" "${CTR_CVE_COUNT:-0}" "${CTR_TOTAL_COUNT:-0}" "$C_RESET"
        printf '  %b[8] Update Vulnerable Containers (Compose / K8s Rollout / Podman)%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[9] Rescan System (Latest CVEs / Services / Containers)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[0] Exit%b\n' "$C_DARKGRAY" "$C_RESET"
    else
        printf '%b                         SK CHECKER - İŞLEM MENÜSÜ                      %b\n' "$C_WHITE" "$C_RESET"
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        printf '  %b[1] Tüm CVE Güncellemelerini Yap (%d Paket, %d Konteyner CVE - %s)%b\n' "$C_YELLOW" "$tgt_cnt" "${CTR_CVE_COUNT:-0}" "$SYS_PKG_MANAGER" "$C_RESET"
        printf '  %b[2] Eksik CVE ve Hedef Paket Detaylarını Göster (%d CVE / %d Paket)%b\n' "$C_WHITE" "$cve_cnt" "$tgt_cnt" "$C_RESET"
        printf '  %b[3] Repodan Çekilemeyenleri Listele (%d Öğe: Yerel / Kilitli / Repo Dışı)%b\n' "$C_YELLOW" "$nr_cnt" "$C_RESET"
        printf '  %b[4] Eksik Servis CVE ve Maruziyet Raporunu Göster (%d Risk)%b\n' "$C_WHITE" "$svc_risk" "$C_RESET"
        printf '  %b[5] 3. Parti ve Uygulama Servis Envanterini Listele (%d Ürün)%b\n' "$C_WHITE" "$tp_cnt" "$C_RESET"
        printf '  %b[6] Güncellenecek CVE Paket Listesini Göster (%d Paket)%b\n' "$C_WHITE" "$tgt_cnt" "$C_RESET"
        printf '  %b[7] Konteyner / Kubernetes CVE Raporunu Göster (%d CVE / %d Konteyner)%b\n' "$C_CYAN" "${CTR_CVE_COUNT:-0}" "${CTR_TOTAL_COUNT:-0}" "$C_RESET"
        printf '  %b[8] CVE Bulunan Konteynerleri Güncelle (Compose / K8s Rollout / Podman)%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[9] Sistemi Tekrar Tara (Güncel CVE / Servis / Konteyner)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[0] Çıkış%b\n' "$C_DARKGRAY" "$C_RESET"
    fi
    printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"

    local choice trimmed
    while true; do
        if is_en; then
            printf '  %bYour choice (0-9): %b' "$C_CYAN" "$C_RESET"
        else
            printf '  %bSeçiminiz (0-9): %b' "$C_CYAN" "$C_RESET"
        fi
        if ! IFS= read -r choice; then
            MENU_CHOICE="0"
            return 0
        fi
        trimmed="$(trim_str "$choice")"
        case "$trimmed" in
            0|1|2|3|4|5|6|7|8|9)
                MENU_CHOICE="$trimmed"
                return 0
                ;;
            *)
                if is_en; then
                    printf '  %bPlease enter a valid option between 0 and 9.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0 ile 9 arasında geçerli bir seçenek girin.%b\n' "$C_RED" "$C_RESET"
                fi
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
    printf '  "ContainerReport": {\n'
    printf '    "Runtimes": "%s",\n' "$(json_escape "${CTR_RUNTIMES_FOUND:-}")"
    printf '    "Scanner": "%s",\n' "$(json_escape "${CTR_SCANNER_ENGINE:-}")"
    printf '    "TotalContainers": %d,\n' "${CTR_TOTAL_COUNT:-0}"
    printf '    "UniqueImages": %d,\n' "${CTR_UNIQUE_IMAGES:-0}"
    printf '    "CveCount": %d,\n' "${CTR_CVE_COUNT:-0}"
    printf '    "CriticalCount": %d,\n' "${CTR_CRIT_COUNT:-0}"
    printf '    "ImportantCount": %d\n' "${CTR_IMP_COUNT:-0}"
    printf '  },\n'
    printf '  "ElapsedSeconds": %s\n' "$elapsed_sec"
    printf '}\n'
}

# İşlem sonunda yapılan tüm tarama, güncelleme ve servis yeniden başlatma işlemlerini tarih-saatli .log dosyasına raporlar
write_linux_execution_log() {
    local elapsed_sec="${1:-0}"
    local ts_file ts_human host_name log_dir log_path
    ts_file="$(date '+%Y-%m-%d_%H-%M-%S' 2>/dev/null || echo 'unknown')"
    ts_human="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')"
    host_name="$(hostname 2>/dev/null || uname -n 2>/dev/null || echo 'unknown')"

    log_dir="${SK_LOG_DIR:-${SK_ROOT_DIR:-.}/logs}"
    mkdir -p "$log_dir" 2>/dev/null || true
    if [[ ! -d "$log_dir" || ! -w "$log_dir" ]]; then
        if [[ -w "${SK_ROOT_DIR:-.}" ]]; then
            log_dir="${SK_ROOT_DIR:-.}"
        elif [[ -w "${PWD:-/tmp}" ]]; then
            log_dir="$PWD"
        else
            log_dir="/tmp"
        fi
    fi
    log_path="${log_dir}/sk-checker-linux-${ts_file}.log"

    local mode_flags=()
    [[ "${OPT_SCHEDULED_RUN:-0}" -eq 1 ]] && mode_flags+=( "Zamanlanmış Görev (--scheduled-run)" )
    [[ "${OPT_WHAT_IF:-0}" -eq 1 ]] && mode_flags+=( "Test Modu (--what-if)" )
    [[ "${OPT_DOWNLOAD_ONLY:-0}" -eq 1 ]] && mode_flags+=( "Sadece İndirme (--download-only)" )
    [[ "${OPT_AUTO_INSTALL:-0}" -eq 1 ]] && mode_flags+=( "Otomatik Kurulum (--auto-install)" )
    [[ "${OPT_AUTO_UPDATE_CONTAINERS:-0}" -eq 1 ]] && mode_flags+=( "Otomatik Konteyner Güncelleme (--auto-update-containers)" )
    [[ "${OPT_NO_RESTART:-0}" -eq 1 ]] && mode_flags+=( "Servis Restart Kapalı (--no-restart)" )
    [[ "${OPT_SECURITY_ONLY:-0}" -eq 1 ]] && mode_flags+=( "Sadece Güvenlik (--security-only)" )
    [[ "${OPT_JSON:-0}" -eq 1 ]] && mode_flags+=( "JSON Çıktı (--json)" )
    local mode_text="Normal"
    if (( ${#mode_flags[@]} > 0 )); then
        local IFS=", "
        mode_text="${mode_flags[*]}"
    fi

    local cve_file="${SK_WORKDIR}/os_cves.tsv"
    local nr_file="${SK_WORKDIR}/non_repo.tsv"
    local fail_nr="${SK_WORKDIR}/install_failed_nonrepo.tsv"
    local exp_file="${SK_WORKDIR}/svc_exposure.tsv"
    local tp_finds="${SK_WORKDIR}/tp_findings.tsv"
    local res_file="${SK_WORKDIR}/install_results.tsv"
    local rst_file="${SK_WORKDIR}/service_restarts.tsv"
    local warn_file="${SK_WORKDIR}/warnings.txt"

    local line="========================================================================"
    local dash="------------------------------------------------------------------------"

    local host_ip="Bilinmiyor"
    if declare -F get_linux_host_ip >/dev/null 2>&1; then
        host_ip="$(get_linux_host_ip)"
    fi

    {
        printf '%s\n' "$line"
        if is_en; then
            printf 'SK-CHECKER (LINUX) v%s - EXECUTION REPORT\n' "${SK_VERSION:-3.0}"
            printf '%s\n' "$line"
            printf 'Date / Time        : %s\n' "$ts_human"
            printf 'Hostname           : %s\n' "$host_name"
            printf 'IP                 : %s\n' "$host_ip"
            printf 'OS                 : %s (Kernel: %s, Arch: %s)\n' "${SYS_OS_NAME:-Unknown}" "${SYS_KERNEL_VERSION:-Unknown}" "${SYS_ARCH:-Unknown}"
            printf 'Package Manager    : %s | Init: %s | Root: %s\n' "${SYS_PKG_MANAGER:-unknown}" "${SYS_INIT_SYSTEM:-unknown}" "$( [[ "${SYS_IS_ROOT:-0}" -eq 1 ]] && echo 'Yes' || echo 'No' )"
            printf 'Scan Duration      : %s s\n' "$elapsed_sec"
            printf 'Run Mode           : %s\n' "$mode_text"
            if [[ "${SK_NET_MODE:-direct}" == "local_manual" ]]; then
                printf 'CVE Source         : Local / Manual Offline Repo (dmz-data/)\n'
            elif [[ "${SK_NET_MODE:-direct}" == "dmz" && -n "${SK_DMZ_URL:-}" ]]; then
                printf 'CVE Source         : Intranet / DMZ (%s)\n' "$SK_DMZ_URL"
            else
                printf 'CVE Source         : Direct Internet\n'
            fi
            printf '\n%s\n' "$dash"
            printf '1. DISTRO REPO REFRESH & OS CVE SCAN\n'
            printf '%s\n' "$dash"
        else
            printf 'SK-CHECKER (LINUX) v%s - İŞLEM RAPORU\n' "${SK_VERSION:-3.0}"
            printf '%s\n' "$line"
            printf 'Tarih / Saat       : %s\n' "$ts_human"
            printf 'Ana Makine         : %s\n' "$host_name"
            printf 'IP                 : %s\n' "$host_ip"
            printf 'OS                 : %s (Kernel: %s, Mimari: %s)\n' "${SYS_OS_NAME:-Bilinmiyor}" "${SYS_KERNEL_VERSION:-Bilinmiyor}" "${SYS_ARCH:-Bilinmiyor}"
            printf 'Paket Yöneticisi   : %s | Init: %s | Root: %s\n' "${SYS_PKG_MANAGER:-unknown}" "${SYS_INIT_SYSTEM:-unknown}" "$( [[ "${SYS_IS_ROOT:-0}" -eq 1 ]] && echo 'Evet' || echo 'Hayır' )"
            printf 'Tarama Süresi      : %s sn\n' "$elapsed_sec"
            printf 'Çalışma Modu       : %s\n' "$mode_text"
            if [[ "${SK_NET_MODE:-direct}" == "local_manual" ]]; then
                printf 'CVE Kaynağı        : Yerel / Manuel Çevrimdışı Depo (dmz-data/)\n'
            elif [[ "${SK_NET_MODE:-direct}" == "dmz" && -n "${SK_DMZ_URL:-}" ]]; then
                printf 'CVE Kaynağı        : İntranet / DMZ (%s)\n' "$SK_DMZ_URL"
            else
                printf 'CVE Kaynağı        : Doğrudan İnternet\n'
            fi
            printf '\n%s\n' "$dash"
            printf '1. DİSTRO REPO GÜNCELLEME VE OS CVE TARAMASI\n'
            printf '%s\n' "$dash"
        fi
        if [[ "${OPT_SKIP_CVE:-0}" -eq 1 ]]; then
            if is_en; then printf 'Status             : Skipped (--skip-cve)\n'; else printf 'Durum              : Atlandı (--skip-cve)\n'; fi
        elif [[ -n "${OS_SCAN_ERROR:-}" ]]; then
            if is_en; then
                printf 'Repo Refresh       : %s (%s)\n' "${REPO_REFRESH_STATUS:--}" "${REPO_REFRESH_DETAIL:--}"
                printf 'Error              : %s\n' "$OS_SCAN_ERROR"
            else
                printf 'Repo Yenileme      : %s (%s)\n' "${REPO_REFRESH_STATUS:--}" "${REPO_REFRESH_DETAIL:--}"
                printf 'Hata               : %s\n' "$OS_SCAN_ERROR"
            fi
        else
            if is_en; then
                printf 'Repo Refresh       : %s (%s)\n' "${REPO_REFRESH_STATUS:--}" "${REPO_REFRESH_DETAIL:--}"
                printf 'Installed Packages : %d\n' "${OS_INSTALLED_COUNT:-0}"
                printf 'Upgradable         : %d (CVE Target Packages: %d)\n' "${OS_UPGRADABLE_COUNT:-0}" "${OS_CVE_TARGET_COUNT:-0}"
                printf 'Detected CVEs      : %d (Critical: %d, Important: %d)\n' "${OS_CVE_COUNT:-0}" "${OS_CRIT_COUNT:-0}" "${OS_IMP_COUNT:-0}"
            else
                printf 'Repo Yenileme      : %s (%s)\n' "${REPO_REFRESH_STATUS:--}" "${REPO_REFRESH_DETAIL:--}"
                printf 'Kurulu Paket       : %d\n' "${OS_INSTALLED_COUNT:-0}"
                printf 'Güncellenebilir    : %d (CVE Hedef Paket: %d)\n' "${OS_UPGRADABLE_COUNT:-0}" "${OS_CVE_TARGET_COUNT:-0}"
                printf 'Tespit Edilen CVE  : %d (Critical: %d, Important: %d)\n' "${OS_CVE_COUNT:-0}" "${OS_CRIT_COUNT:-0}" "${OS_IMP_COUNT:-0}"
            fi
            if [[ -s "$cve_file" ]]; then
                if is_en; then
                    printf '\n%-18s %-10s %-6s %-20s %-18s %s\n' "CVE ID" "SEVERITY" "CVSS" "PACKAGE" "TARGET VERSION" "REPO"
                else
                    printf '\n%-18s %-10s %-6s %-20s %-18s %s\n' "CVE KODU" "ÖNEM" "CVSS" "PAKET" "HEDEF SÜRÜM" "REPO"
                fi
                local cve sev cvss pkg cur fix repo can_pull rst st reason url title
                while IFS=$'\t' read -r cve sev cvss pkg cur fix repo can_pull rst st reason url title; do
                    [[ -z "$cve" ]] && continue
                    local repo_disp
                    if is_en; then
                        [[ "$can_pull" -eq 1 ]] && repo_disp="Available" || repo_disp="NO"
                    else
                        [[ "$can_pull" -eq 1 ]] && repo_disp="Mevcut" || repo_disp="YOK"
                    fi
                    printf '%-18s %-10s %-6s %-20s %-18s %s\n' "$cve" "$sev" "$cvss" "$pkg" "$fix" "$repo_disp"
                done < "$cve_file"
            fi
        fi

        printf '\n%s\n' "$dash"
        if is_en; then printf '2. SERVICE INVENTORY, EXPOSURE & 3RD-PARTY CVE ANALYSIS\n'; else printf '2. SERVİS ENVANTERİ, MARUZİYET VE 3. PARTİ CVE ANALİZİ\n'; fi
        printf '%s\n' "$dash"
        if [[ "${OPT_SKIP_SERVICES:-0}" -eq 1 ]]; then
            if is_en; then printf 'Status             : Skipped (--skip-services)\n'; else printf 'Durum              : Atlandı (--skip-services)\n'; fi
        elif [[ -n "${SVC_SCAN_ERROR:-}" ]]; then
            if is_en; then printf 'Error              : %s\n' "$SVC_SCAN_ERROR"; else printf 'Hata               : %s\n' "$SVC_SCAN_ERROR"; fi
        else
            if is_en; then
                printf 'Total Services     : %d (Active: %d, Repo: %d, Non-Repo: %d)\n' \
                    "${SVC_TOTAL_COUNT:-0}" "${SVC_ACTIVE_COUNT:-0}" "${SVC_REPO_MANAGED_COUNT:-0}" "${SVC_NON_REPO_COUNT:-0}"
                printf 'Exposure Risks     : %d\n' "${SVC_EXPOSURE_COUNT:-0}"
                printf '3rd-Party Missing  : %d\n' "${SVC_MISSING_FINDINGS:-0}"
            else
                printf 'Toplam Servis      : %d (Aktif: %d, Repo: %d, Repo Dışı: %d)\n' \
                    "${SVC_TOTAL_COUNT:-0}" "${SVC_ACTIVE_COUNT:-0}" "${SVC_REPO_MANAGED_COUNT:-0}" "${SVC_NON_REPO_COUNT:-0}"
                printf 'Maruziyet Riski    : %d\n' "${SVC_EXPOSURE_COUNT:-0}"
                printf '3. Parti Eksik CVE : %d\n' "${SVC_MISSING_FINDINGS:-0}"
            fi
            if [[ -s "$exp_file" ]]; then
                if is_en; then printf '\n[Service Exposure List]\n'; else printf '\n[Servis Maruziyet Listesi]\n'; fi
                local e_cve e_pkg e_svcs e_lvl e_sev e_fix
                while IFS=$'\t' read -r e_cve e_pkg e_svcs e_lvl e_sev e_fix; do
                    [[ -z "$e_cve" ]] && continue
                    if is_en; then
                        printf '* %s (%s) | Package: %s | Services: %s | Level: %s\n' "$e_cve" "$e_sev" "$e_pkg" "$e_svcs" "$e_lvl"
                    else
                        printf '* %s (%s) | Paket: %s | Servisler: %s | Seviye: %s\n' "$e_cve" "$e_sev" "$e_pkg" "$e_svcs" "$e_lvl"
                    fi
                done < "$exp_file"
            fi
            if [[ -s "$tp_finds" ]]; then
                if is_en; then printf '\n[3rd-Party Service CVE Findings]\n'; else printf '\n[3. Parti Servis CVE Bulguları]\n'; fi
                local f_cve f_sev f_cvss f_comp f_unit f_st f_ver f_stat f_rem f_rsn f_url f_up f_pkg f_rst f_title
                while IFS=$'\t' read -r f_cve f_sev f_cvss f_comp f_unit f_st f_ver f_stat f_rem f_rsn f_url f_up f_pkg f_rst f_title; do
                    [[ -z "$f_cve" ]] && continue
                    if is_en; then
                        printf '* %s (%s, CVSS: %s) | %s [%s] | Status: %s | Fix: %s\n' "$f_cve" "$f_sev" "$f_cvss" "$f_comp" "$f_unit" "$(sk_disp_status "$f_stat")" "$f_rem"
                    else
                        printf '* %s (%s, CVSS: %s) | %s [%s] | Durum: %s | Çözüm: %s\n' "$f_cve" "$f_sev" "$f_cvss" "$f_comp" "$f_unit" "$f_stat" "$f_rem"
                    fi
                done < "$tp_finds"
            fi
        fi

        printf '\n%s\n' "$dash"
        if is_en; then printf '3. APPLIED PACKAGE UPDATES\n'; else printf '3. UYGULANAN PAKET GÜNCELLEMELERİ\n'; fi
        printf '%s\n' "$dash"
        if [[ "${UPDATE_FLOW_RAN:-0}" -eq 1 && -s "$res_file" ]]; then
            if is_en; then
                printf 'Installed/Downld.  : %d | Already Up-to-Date: %d | Failed: %d\n\n' \
                    "${INSTALL_OK_COUNT:-0}" "${INSTALL_ALREADY_COUNT:-0}" "${INSTALL_FAILED_COUNT:-0}"
                printf '%-24s %-22s %s\n' "PACKAGE" "STATUS" "NOTE"
            else
                printf 'Kurulan/İndirilen  : %d | Zaten Güncel: %d | Başarısız: %d\n\n' \
                    "${INSTALL_OK_COUNT:-0}" "${INSTALL_ALREADY_COUNT:-0}" "${INSTALL_FAILED_COUNT:-0}"
                printf '%-24s %-22s %s\n' "PAKET" "DURUM" "NOT"
            fi
            local r_pkg r_src r_st r_code r_rr r_rl r_msg
            while IFS=$'\t' read -r r_pkg r_src r_st r_code r_rr r_rl r_msg; do
                [[ -z "$r_pkg" ]] && continue
                printf '%-24s %-22s %s\n' "$r_pkg" "$(sk_disp_status "$r_st")" "$r_msg"
            done < "$res_file"
        else
            if is_en; then printf 'No package updates were applied in this session.\n'; else printf 'Bu oturumda paket güncellemesi uygulanmadı.\n'; fi
        fi

        printf '\n%s\n' "$dash"
        if is_en; then printf '4. RESTARTED SERVICES\n'; else printf '4. YENİDEN BAŞLATILAN SERVİSLER\n'; fi
        printf '%s\n' "$dash"
        if [[ "${SVC_RESTART_RAN:-0}" -eq 1 ]]; then
            if is_en; then
                printf 'Restarted          : %d | Skipped (Critical): %d | Failed: %d\n' \
                    "${SVC_RESTART_OK_COUNT:-0}" "${SVC_RESTART_SKIP_COUNT:-0}" "${SVC_RESTART_FAIL_COUNT:-0}"
                if [[ "${SVC_DAEMON_REEXEC:-0}" -eq 1 ]]; then
                    printf 'systemd PID 1      : systemctl daemon-reexec applied\n'
                fi
            else
                printf 'Yeniden Başlatılan : %d | Atlanan (Kritik): %d | Hata: %d\n' \
                    "${SVC_RESTART_OK_COUNT:-0}" "${SVC_RESTART_SKIP_COUNT:-0}" "${SVC_RESTART_FAIL_COUNT:-0}"
                if [[ "${SVC_DAEMON_REEXEC:-0}" -eq 1 ]]; then
                    printf 'systemd PID 1      : systemctl daemon-reexec uygulandı\n'
                fi
            fi
            if [[ -s "$rst_file" ]]; then
                if is_en; then
                    printf '\n%-24s %-20s %-24s %s\n' "SERVICE" "STATUS" "VERIFICATION" "REASON / NOTE"
                else
                    printf '\n%-24s %-20s %-24s %s\n' "SERVİS" "DURUM" "DOĞRULAMA" "NEDEN / NOT"
                fi
                local rs_svc rs_st rs_rsn rs_det rs_hlt
                while IFS=$'\t' read -r rs_svc rs_st rs_rsn rs_det rs_hlt; do
                    [[ -z "$rs_svc" ]] && continue
                    printf '%-24s %-20s %-24s %s (%s)\n' "$rs_svc" "$(sk_disp_status "$rs_st")" "$(sk_disp_status "${rs_hlt:--}")" "$rs_rsn" "$rs_det"
                done < "$rst_file"
            else
                if is_en; then printf 'No active services affected by updates required restart.\n'; else printf 'Güncellemeden etkilenen yeniden başlatılacak aktif servis bulunmadı.\n'; fi
            fi
        else
            if is_en; then printf 'No service restarts were performed in this session.\n'; else printf 'Bu oturumda servis yeniden başlatma yapılmadı.\n'; fi
        fi

        printf '\n%s\n' "$dash"
        if is_en; then printf '5. CONTAINER & KUBERNETES CVE SCAN\n'; else printf '5. KONTEYNER VE KUBERNETES CVE TARAMASI\n'; fi
        printf '%s\n' "$dash"
        local ctr_f="${SK_WORKDIR}/containers.tsv"
        local ctr_cf="${SK_WORKDIR}/container_cves.tsv"
        if [[ "${OPT_SKIP_CONTAINERS:-0}" -eq 1 ]]; then
            if is_en; then printf 'Status             : Skipped (--skip-containers)\n'; else printf 'Durum              : Atlandı (--skip-containers)\n'; fi
        elif (( ${CTR_TOTAL_COUNT:-0} == 0 )); then
            if is_en; then printf 'No running containers or Kubernetes pods detected.\n'; else printf 'Çalışan konteyner veya Kubernetes podu tespit edilmedi.\n'; fi
        else
            if is_en; then
                printf 'Runtimes           : %s | Scanner: %s\n' "${CTR_RUNTIMES_FOUND:--}" "${CTR_SCANNER_ENGINE:--}"
                printf 'Containers / Images: %d containers (%d unique images) | CVEs: %d (Critical: %d, Important: %d)\n' \
                    "${CTR_TOTAL_COUNT:-0}" "${CTR_UNIQUE_IMAGES:-0}" "${CTR_CVE_COUNT:-0}" "${CTR_CRIT_COUNT:-0}" "${CTR_IMP_COUNT:-0}"
            else
                printf 'Ortamlar           : %s | Tarayıcı: %s\n' "${CTR_RUNTIMES_FOUND:--}" "${CTR_SCANNER_ENGINE:--}"
                printf 'Konteyner / İmaj   : %d konteyner (%d benzersiz imaj) | CVE: %d (Critical: %d, Important: %d)\n' \
                    "${CTR_TOTAL_COUNT:-0}" "${CTR_UNIQUE_IMAGES:-0}" "${CTR_CVE_COUNT:-0}" "${CTR_CRIT_COUNT:-0}" "${CTR_IMP_COUNT:-0}"
            fi
            if [[ -s "$ctr_f" ]]; then
                if is_en; then printf '\n[Container Inventory]\n'; else printf '\n[Konteyner Envanteri]\n'; fi
                local l_rt l_cid l_cn l_im l_st l_os l_pc l_nt
                while IFS=$'\t' read -r l_rt l_cid l_cn l_im l_st l_os l_pc l_nt; do
                    [[ -z "$l_im" ]] && continue
                    if is_en; then
                        printf '* [%s] %s | Image: %s | %s\n' "$l_rt" "$l_cn" "$l_im" "$l_nt"
                    else
                        printf '* [%s] %s | İmaj: %s | %s\n' "$l_rt" "$l_cn" "$l_im" "$l_nt"
                    fi
                done < "$ctr_f"
            fi
            if [[ -s "$ctr_cf" ]]; then
                if is_en; then printf '\n[Container CVE Findings]\n'; else printf '\n[Konteyner CVE Bulguları]\n'; fi
                local c_rt c_cn c_im c_cve c_sev c_pkg c_in c_fx c_sc c_rm
                while IFS=$'\t' read -r c_rt c_cn c_im c_cve c_sev c_pkg c_in c_fx c_sc c_rm; do
                    [[ -z "$c_cve" ]] && continue
                    if is_en; then
                        printf '* %s (%s) | [%s] %s | Package: %s %s -> %s | %s\n' \
                            "$c_cve" "$c_sev" "$c_rt" "$c_im" "$c_pkg" "$c_in" "$c_fx" "$c_rm"
                    else
                        printf '* %s (%s) | [%s] %s | Paket: %s %s -> %s | %s\n' \
                            "$c_cve" "$c_sev" "$c_rt" "$c_im" "$c_pkg" "$c_in" "$c_fx" "$c_rm"
                    fi
                done < "$ctr_cf"
            fi
            local ctr_uf="${SK_WORKDIR}/container_update_results.tsv"
            if [[ "${CTR_UPDATE_RAN:-0}" -eq 1 && -s "$ctr_uf" ]]; then
                if is_en; then
                    printf '\n[Applied Container Updates]\n'
                    printf 'Updated: %d | Manual/Pinned Tag: %d | Failed: %d\n' \
                        "${CTR_UPD_OK_COUNT:-0}" "${CTR_UPD_MANUAL_COUNT:-0}" "${CTR_UPD_FAIL_COUNT:-0}"
                else
                    printf '\n[Uygulanan Konteyner Güncellemeleri]\n'
                    printf 'Güncellenen: %d | Manuel/Sabit Tag: %d | Hata: %d\n' \
                        "${CTR_UPD_OK_COUNT:-0}" "${CTR_UPD_MANUAL_COUNT:-0}" "${CTR_UPD_FAIL_COUNT:-0}"
                fi
                local u_rt u_cn u_ml u_st u_dt u_hl
                while IFS=$'\t' read -r u_rt u_cn u_ml u_st u_dt u_hl; do
                    [[ -z "$u_cn" ]] && continue
                    if is_en; then
                        printf '* [%s] %s | %s | Status: %s | Verify: %s | Note: %s\n' "$u_rt" "$u_cn" "$u_ml" "$(sk_disp_status "$u_st")" "$(sk_disp_status "${u_hl:--}")" "$u_dt"
                    else
                        printf '* [%s] %s | %s | Durum: %s | Doğrulama: %s | Not: %s\n' "$u_rt" "$u_cn" "$u_ml" "$u_st" "${u_hl:--}" "$u_dt"
                    fi
                done < "$ctr_uf"
            fi
        fi

        printf '\n%s\n' "$dash"
        if is_en; then printf '6. WARNINGS & NOTES\n'; else printf '6. UYARILAR VE NOTLAR\n'; fi
        printf '%s\n' "$dash"
        if [[ -s "$warn_file" ]]; then
            local w_line
            while IFS= read -r w_line; do
                [[ -z "$w_line" ]] && continue
                printf '* %s\n' "$w_line"
            done < "$warn_file"
        else
            if is_en; then printf 'No warnings.\n'; else printf 'Uyarı yok.\n'; fi
        fi

        printf '\n%s\n' "$dash"
        local nr_cnt=0
        nr_cnt="$(cat "$nr_file" "$fail_nr" 2>/dev/null | awk -F'\t' 'NF > 0 && !seen[$1 "|" $3]++ { c++ } END { print c+0 }')"
        if is_en; then
            printf '7. NON-REPO / HELD ITEMS (%d items)\n' "$nr_cnt"
        else
            printf '7. REPODAN ÇEKİLEMEYEN ÖĞELER (%d adet)\n' "$nr_cnt"
        fi
        printf '%s\n' "$dash"
        if (( nr_cnt > 0 )); then
            local n_name n_ver n_cat n_src n_rsn n_act
            while IFS=$'\t' read -r n_name n_ver n_cat n_src n_rsn n_act; do
                [[ -z "$n_name" ]] && continue
                printf '* %s (%s) | %s | %s | %s: %s\n' "$n_name" "$n_ver" "$n_cat" "$n_rsn" "$( is_en && echo 'Action' || echo 'Öneri' )" "$n_act"
            done < <(cat "$nr_file" "$fail_nr" 2>/dev/null | awk -F'\t' 'NF > 0 && !seen[$1 "|" $3]++')
        else
            if is_en; then printf 'No non-repo items.\n'; else printf 'Repodan çekilemeyen öğe yok.\n'; fi
        fi
        printf '%s\n' "$line"
    } > "$log_path" 2>/dev/null || {
        if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
            if is_en; then
                printf '  %b[WARN] Failed to write log file: %s%b\n\n' "$C_YELLOW" "$log_path" "$C_RESET"
            else
                printf '  %b[UYARI] Log dosyası yazılamadı: %s%b\n\n' "$C_YELLOW" "$log_path" "$C_RESET"
            fi
        fi
        return 1
    }

    SK_LAST_LOG_PATH="$log_path"
    if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
        if is_en; then
            printf '  %b[LOG] Execution report saved: %s%b\n\n' "$C_GREEN" "$log_path" "$C_RESET"
        else
            printf '  %b[LOG] İşlem raporu kaydedildi: %s%b\n\n' "$C_GREEN" "$log_path" "$C_RESET"
        fi
    fi
    return 0
}
