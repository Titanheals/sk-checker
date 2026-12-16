#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Dağıtım Repo CVE/Güncelleme, Servis ve Repo-Dışı Denetim
# Sk Updater projesinin Linux dağıtımları için saf Bash ile yeniden yazımı (v3.0)
# ==============================================================================

# POSIX sh / dash / BusyBox ash ile yanlışlıkla çalıştırılırsa açık uyarı ver
if [ -z "${BASH_VERSION:-}" ]; then
    printf '[HATA] Sk Checker Bash 4+ gerektirir. Lütfen "bash %s" şeklinde çalıştırın.\n' "$0" >&2
    exit 1
fi
if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
    printf '[HATA] Bash 4.0 veya üstü gereklidir (mevcut: %s).\n' "${BASH_VERSION}" >&2
    exit 1
fi

set -uo pipefail

# Ondalık ayırıcı (CVSS / awk) için Türkçe vb. yerel ayar kaynaklı virgül sorununu önle;
# cron ortamında Python UTF-8 kodlamasının bozulmamasını (UnicodeEncodeError: surrogates) garanti et
export LC_NUMERIC=C
export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8
# Debian/RHEL non-root ve cron oturumlarında standart bin/sbin yollarının eksiksiz olmasını sağla
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}"

SK_VERSION="3.0"

# Betik dizinini (symlink destekli) tespit et
SOURCE="${BASH_SOURCE[0]}"
while [[ -L "$SOURCE" ]]; do
    DIR="$(cd -P "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
    SOURCE="$(readlink "$SOURCE")"
    [[ "$SOURCE" != /* ]] && SOURCE="${DIR}/${SOURCE}"
done
SK_MODULES_DIR="$(cd -P "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
SK_ROOT_DIR="$(cd -P "${SK_MODULES_DIR}/.." >/dev/null 2>&1 && pwd)"
SK_CACHE_DIR="${SK_ROOT_DIR}/cache"
SK_DOWNLOAD_DIR="${SK_ROOT_DIR}/downloads"
SK_LOG_DIR="${SK_ROOT_DIR}/logs"

# Varsayılan seçenekler
OPT_YES=0
OPT_SKIP_CVE=0
OPT_SKIP_SERVICES=0
OPT_SKIP_CONTAINERS=0
OPT_ONLY_ACTIVE_SERVICES=0
OPT_SKIP_NVD=0
OPT_MAX_NVD_SERVICES=5
OPT_NVD_API_KEY=""
OPT_OFFLINE_NVD=""
OPT_REFRESH_REPO=1
OPT_SECURITY_ONLY=0
OPT_CVE_ID=""
OPT_SEVERITY=""
OPT_ONLY_MISSING=0
OPT_NO_CACHE=0
OPT_MAX_CVE_ROWS=0
OPT_MIN_KERNEL=""
OPT_SKIP_MENU=0
OPT_SKIP_UPDATE_PROMPT=0
OPT_AUTO_INSTALL=0
OPT_AUTO_UPDATE_CONTAINERS=0
OPT_DOWNLOAD_ONLY=0
OPT_WHAT_IF=0
OPT_NO_RESTART=0
OPT_SCHEDULE=0
OPT_SCHEDULED_RUN=0
OPT_SEND_MAIL=0
OPT_DMZ_SERVER=""
OPT_DMZ_TOKEN=""
OPT_DIRECT_INTERNET=0
OPT_DMZ_SERVER_MENU=0
OPT_DMZ_SYNC=0
OPT_DMZ_PROFILE=""
OPT_SKIP_MSRC=0
OPT_SKIP_OSV=0
OPT_MSRC_MONTHS=""
OPT_OSV_ECOSYSTEMS=""
OPT_NVD_SCOPE=""
OPT_DMZ_SERVE=0
OPT_MANUAL_CVE_MENU=0
OPT_IMPORT_CVE=""
OPT_EXPORT_CVE_BUNDLE=""
OPT_LOCAL_CVE_DB=0
OPT_JSON=0
OPT_VERBOSE=0
SK_LANG="${SK_LANG:-tr}"
OPT_LANG_SET=0

show_usage() {
    if [[ "${SK_LANG:-tr}" == "en" ]]; then
        cat <<'EOF'
Sk Checker (Linux) v3.0 - Distro Repo CVE/Update, Service & Container Audit Tool

USAGE:
  ./start.cmd [OPTIONS]
  ./modules/sk-checker.sh [OPTIONS]

OPTIONS:
  -y, --yes                   Skip confirmation prompt at startup.
  --refresh-repo              Refresh distro repo metadata before scanning (default: on).
  --no-refresh-repo           Skip automatic repo metadata refresh (offline mode).
  --security-only             Target only security/CVE-tagged distro packages.
  --skip-cve                  Skip OS distro repo / CVE scan.
  --skip-services             Skip service inventory and service CVE scan.
  --skip-containers           Skip Docker/Podman/containerd/Kubernetes container scan.
  --only-active-services      Inspect only active/running services.
  --skip-nvd                  Skip NIST NVD API v2.0 queries for 3rd-party services.
  --max-nvd-services <N>      Max 3rd-party products to query via NVD (default: 5).
  --nvd-api-key <KEY>         Optional NIST NVD API key (higher rate limit).
  --offline-nvd <FILE>        Offline service scan using a local NVD API v2.0 JSON file.
  --cve <CVE-ID>              Filter by a specific CVE ID (e.g. CVE-2026-12345).
  --severity <LIST>           Filter by severity (e.g. Critical,Important).
  --only-missing              Show only confirmed missing CVE findings.
  --no-cache                  Bypass the 24-hour local OSV/NVD cache.
  --max-cve-rows <N>          Max CVE rows displayed in console table (0 = all).
  --min-kernel <VERSION>      Optional minimum kernel version check (e.g. 6.8.0).
  --skip-menu                 Exit without opening the interactive post-scan menu.
  --skip-update-prompt        Skip automatic update prompt (scan-only).
  --auto-install              Automatically install distro repo updates without prompting.
  --auto-update-containers    Update vulnerable Docker Compose / K8s / Podman containers.
  --download-only             Download updates without installing them.
  --what-if                   Simulation/dry-run mode (no system changes).
  --no-restart                Skip restarting affected services after installation.
  --lang <tr|en>              Set UI/report language (tr: Turkish, en: English).
  --schedule                  Open crontab scheduled task & SMTP/Graph setup wizard.
  --send-mail                 Email the report if a verified SMTP/Graph config exists.
  --dmz-server <IP[:PORT]>    Intranet / DMZ mode: fetch CVE data from this DMZ server.
  --dmz-token <TOKEN>         Optional X-Sk-Token authentication key for DMZ server.
  --direct-internet           Ignore saved DMZ config and use direct Internet access.
  --dmz-server-menu           Open central DMZ CVE mirror server management menu.
  --dmz-sync                  Download/sync CVE databases for DMZ/offline use.
  --dmz-profile <PROFILE>     Fast sync profile: all|windows-fast|windows|linux-fast|linux|nvd-core.
  --msrc-months <N>           Recent Windows MSRC months for --dmz-sync (e.g. 3).
  --osv-ecosystems <LIST>     OSV distros for --dmz-sync (e.g. "Ubuntu,Alpine").
  --nvd-scope <SCOPE>         NVD scope for --dmz-sync: all|core|windows|linux.
  --skip-msrc / --skip-osv    Skip MSRC or OSV download during --dmz-sync.
  --dmz-serve                 Run DMZ HTTP mirror server in the foreground.
  --manual-cve                Open Manual CVE Import & Offline Download Guide menu.
  --import-cve <PATH>         Import CVE file, folder, or archive into dmz-data/.
  --export-cve-bundle <PATH>  Export dmz-data/ into a portable offline bundle (.tar.gz / .zip).
  --local-cve-db              Scan offline using local dmz-data/ without a DMZ server.
  --json                      Output structured JSON.
  -v, --verbose               Show verbose diagnostic output.
  -h, --help                  Show this help message.

EXAMPLES:
  ./start.cmd
  sudo ./start.cmd --lang en --refresh-repo
  sudo ./start.cmd -y --security-only --auto-install --no-restart
  ./start.cmd --dmz-sync --dmz-profile windows-fast
  ./start.cmd -y --skip-menu --json
EOF
        return 0
    fi
    cat <<'EOF'
Sk Checker (Linux) v3.0 - Distro Repo CVE/Güncelleme ve Servis Denetim Aracı

KULLANIM:
  ./start.cmd [SEÇENEKLER]
  ./modules/sk-checker.sh [SEÇENEKLER]

SEÇENEKLER:
  -y, --yes                   Giriş ekranındaki onay sorusunu atlar.
  --refresh-repo              Tarama öncesi distro repo metaverisini sessizce yeniler (varsayılan: açık).
  --no-refresh-repo           Tarama öncesi otomatik sessiz repo yenilemesini atlar (çevrimdışı mod).
  --security-only             Yalnızca güvenlik/CVE etiketli distro paketlerini hedefler.
  --skip-cve                  İşletim sistemi distro repo / CVE taramasını atlar.
  --skip-services             Servis envanteri ve servis CVE taramasını atlar.
  --skip-containers           Docker/Podman/containerd/Kubernetes konteyner taramasını atlar.
  --only-active-services      Yalnızca aktif/çalışan servisleri inceler.
  --skip-nvd                  3. parti servisler için NIST NVD API v2.0 sorgusunu atlar.
  --max-nvd-services <N>      NVD üzerinden sorgulanacak maks. 3. parti ürün (varsayılan: 5).
  --nvd-api-key <ANAHTAR>     İsteğe bağlı NIST NVD API anahtarı (rate limit artırımı).
  --offline-nvd <DOSYA>       Yerel NVD API v2.0 JSON dosyasından çevrimdışı servis taraması.
  --cve <CVE-KODU>            Belirli bir CVE koduna göre filtreler (ör. CVE-2026-12345).
  --severity <LİSTE>          Önem derecesi filtresi (ör. Critical,Important).
  --only-missing              Yalnızca kesinleşmiş eksik CVE bulgularını listeler.
  --no-cache                  24 saatlik yerel OSV/NVD önbelleğini atlar.
  --max-cve-rows <N>          Konsol tablosunda gösterilecek maks. CVE satırı (0 = tümü).
  --min-kernel <SÜRÜM>        İsteğe bağlı minimum çekirdek sürümü kontrolü (ör. 6.8.0).
  --skip-menu                 Tarama sonrası etkileşimli menüyü açmadan çıkar.
  --skip-update-prompt        Otomatik güncelleme adımını atlar.
  --auto-install              Distro repo güncellemelerini onaysız otomatik kurar.
  --auto-update-containers    CVE bulunan Docker Compose / Kubernetes / Podman konteynerlerini günceller.
  --download-only             Güncellemeleri kurmadan yalnızca distro reposundan indirir.
  --what-if                   Test/simülasyon modu (sistemde hiçbir değişiklik yapmaz).
  --no-restart                Kurulum sonrası ilgili servisleri yeniden başlatma işlemini atlar.
  --lang <tr|en>              Menü dilini belirler (tr: Türkçe, en: English).
  --schedule                  Crontab zamanlanmış görev ve isteğe bağlı SMTP kurulum sihirbazını açar.
  --send-mail                 Tarama tamamlandığında kayıtlı/doğrulanmış SMTP varsa raporu e-posta ile gönderir.
  --dmz-server <IP[:PORT]>    İntranet / DMZ modu: CVE sorgularını belirtilen DMZ sunucusundan çeker.
  --dmz-token <TOKEN>         DMZ sunucusu için isteğe bağlı X-Sk-Token kimlik doğrulama anahtarı.
  --direct-internet           Kayıtlı DMZ ayarını yoksayarak doğrudan internet erişimi kullanır.
  --dmz-server-menu           Merkezi DMZ CVE indirme ve HTTP ayna sunucu yönetim menüsünü açar.
  --dmz-sync                  DMZ/çevrimdışı için CVE veritabanlarını indirir/günceller.
  --dmz-profile <PROFİL>      Hızlı indirme profili: all|windows-fast|windows|linux-fast|linux|nvd-core.
  --msrc-months <N>           --dmz-sync için indirilecek son Windows MSRC ay sayısı (ör. 3).
  --osv-ecosystems <LİSTE>    --dmz-sync için OSV dağıtımları (ör. "Ubuntu,Alpine").
  --nvd-scope <KAPSAM>        --dmz-sync için NVD kapsamı: all|core|windows|linux.
  --skip-msrc / --skip-osv    --dmz-sync sırasında MSRC veya OSV indirmesini atlar.
  --dmz-serve                 DMZ HTTP ayna sunucusunu ön planda başlatır (systemd / servis kullanımı).
  --manual-cve                Manuel CVE ekleme, dosyadan içe aktarma ve indirme rehberi menüsünü açar.
  --import-cve <YOL>          İndirilen CVE dosyasını, klasörünü veya paketini dmz-data/ deposuna aktarır.
  --export-cve-bundle <YOL>   dmz-data/ deposunu taşınabilir çevrimdışı pakete (.tar.gz / .zip) dışa aktarır.
  --local-cve-db              Uzak DMZ sunucusu olmadan yerel dmz-data/ deposuyla çevrimdışı tarar.
  --json                      Çıktıyı yapılandırılmış JSON formatında döndürür.
  -v, --verbose               Ayrıntılı tanılama mesajlarını gösterir.
  -h, --help                  Bu yardım metnini gösterir.

ÖRNEKLER:
  ./start.cmd
  sudo ./start.cmd --refresh-repo
  sudo ./start.cmd -y --security-only --auto-install --no-restart
  ./start.cmd -y --skip-menu --json
  ./start.cmd -y --auto-install --what-if
EOF
}

parse_args() {
    while (( $# > 0 )); do
        case "$1" in
            -y|--yes|--force|--auto-confirm) OPT_YES=1 ;;
            --skip-cve)             OPT_SKIP_CVE=1 ;;
            --skip-services)        OPT_SKIP_SERVICES=1 ;;
            --skip-containers)      OPT_SKIP_CONTAINERS=1 ;;
            --only-active-services) OPT_ONLY_ACTIVE_SERVICES=1 ;;
            --skip-nvd)             OPT_SKIP_NVD=1 ;;
            --max-nvd-services)
                shift; OPT_MAX_NVD_SERVICES="${1:-5}" ;;
            --nvd-api-key)
                shift; OPT_NVD_API_KEY="${1:-}" ;;
            --offline-nvd)
                shift; OPT_OFFLINE_NVD="${1:-}" ;;
            --refresh-repo)         OPT_REFRESH_REPO=1 ;;
            --no-refresh-repo)      OPT_REFRESH_REPO=0 ;;
            --security-only)        OPT_SECURITY_ONLY=1 ;;
            --cve)
                shift; OPT_CVE_ID="${1:-}" ;;
            --severity)
                shift; OPT_SEVERITY="${1:-}" ;;
            --only-missing)         OPT_ONLY_MISSING=1 ;;
            --no-cache)             OPT_NO_CACHE=1 ;;
            --max-cve-rows)
                shift; OPT_MAX_CVE_ROWS="${1:-0}" ;;
            --min-kernel)
                shift; OPT_MIN_KERNEL="${1:-}" ;;
            --skip-menu)            OPT_SKIP_MENU=1 ;;
            --skip-update-prompt|--scan-only) OPT_SKIP_UPDATE_PROMPT=1 ;;
            --auto-install)             OPT_AUTO_INSTALL=1 ;;
            --auto-update-containers)   OPT_AUTO_UPDATE_CONTAINERS=1 ;;
            --download-only)            OPT_DOWNLOAD_ONLY=1 ;;
            --what-if|--what-if-install) OPT_WHAT_IF=1 ;;
            --no-restart)           OPT_NO_RESTART=1 ;;
            --lang)
                shift
                case "$(printf '%s' "${1:-tr}" | tr '[:upper:]' '[:lower:]')" in
                    en|english|2) SK_LANG="en" ;;
                    *)            SK_LANG="tr" ;;
                esac
                OPT_LANG_SET=1
                ;;
            --schedule)             OPT_SCHEDULE=1 ;;
            --scheduled-run)        OPT_SCHEDULED_RUN=1; OPT_YES=1; OPT_SKIP_MENU=1 ;;
            --send-mail)            OPT_SEND_MAIL=1 ;;
            --dmz-server)
                shift; OPT_DMZ_SERVER="${1:-}" ;;
            --dmz-token)
                shift; OPT_DMZ_TOKEN="${1:-}" ;;
            --direct-internet)      OPT_DIRECT_INTERNET=1 ;;
            --dmz-server-menu)      OPT_DMZ_SERVER_MENU=1 ;;
            --dmz-sync)             OPT_DMZ_SYNC=1 ;;
            --dmz-profile)
                shift; OPT_DMZ_PROFILE="${1:-}" ;;
            --msrc-months)
                shift; OPT_MSRC_MONTHS="${1:-}" ;;
            --osv-ecosystems)
                shift; OPT_OSV_ECOSYSTEMS="${1:-}" ;;
            --nvd-scope)
                shift; OPT_NVD_SCOPE="${1:-}" ;;
            --skip-msrc)            OPT_SKIP_MSRC=1 ;;
            --skip-osv)             OPT_SKIP_OSV=1 ;;
            --dmz-serve)            OPT_DMZ_SERVE=1 ;;
            --manual-cve)           OPT_MANUAL_CVE_MENU=1 ;;
            --import-cve)
                shift; OPT_IMPORT_CVE="${1:-}" ;;
            --export-cve-bundle)
                shift; OPT_EXPORT_CVE_BUNDLE="${1:-}" ;;
            --local-cve-db)         OPT_LOCAL_CVE_DB=1 ;;
            --json)                 OPT_JSON=1 ;;
            -v|--verbose)           OPT_VERBOSE=1 ;;
            -h|--help)
                if [[ "$OPT_LANG_SET" -eq 0 && -r "${SK_ROOT_DIR}/config/lang.conf" ]]; then
                    local _hl=""
                    _hl="$(head -n 1 "${SK_ROOT_DIR}/config/lang.conf" 2>/dev/null | sed '1s/^\xef\xbb\xbf//' | tr -d '[:space:]\r' | tr '[:upper:]' '[:lower:]' || true)"
                    [[ "$_hl" == "en" || "$_hl" == "tr" ]] && SK_LANG="$_hl"
                fi
                show_usage
                exit 0
                ;;
            *)
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf 'Unknown parameter: %s\nFor help: %s --help\n' "$1" "$0" >&2
                else
                    printf 'Bilinmeyen parametre: %s\nYardım için: %s --help\n' "$1" "$0" >&2
                fi
                exit 1
                ;;
        esac
        (( $# > 0 )) && shift
    done

    if [[ "$OPT_SCHEDULED_RUN" -eq 1 ]]; then
        if [[ "$OPT_SKIP_UPDATE_PROMPT" -eq 1 ]]; then
            OPT_AUTO_INSTALL=0
            OPT_AUTO_UPDATE_CONTAINERS=0
        else
            OPT_AUTO_INSTALL=1
            [[ "$OPT_SKIP_CONTAINERS" -eq 0 ]] && OPT_AUTO_UPDATE_CONTAINERS=1
        fi
    fi
}

# Modülleri yükle
# shellcheck source=modules/common.sh
source "${SK_MODULES_DIR}/common.sh"
# shellcheck source=modules/system_info.sh
source "${SK_MODULES_DIR}/system_info.sh"
# shellcheck source=modules/cve_checker.sh
source "${SK_MODULES_DIR}/cve_checker.sh"
# shellcheck source=modules/service_checker.sh
source "${SK_MODULES_DIR}/service_checker.sh"
# shellcheck source=modules/container_checker.sh
source "${SK_MODULES_DIR}/container_checker.sh"
# shellcheck source=modules/repo_updater.sh
source "${SK_MODULES_DIR}/repo_updater.sh"
# shellcheck source=modules/console_ui.sh
source "${SK_MODULES_DIR}/console_ui.sh"
# shellcheck source=modules/dmz.sh
source "${SK_MODULES_DIR}/dmz.sh"
# shellcheck source=modules/scheduler_smtp.sh
source "${SK_MODULES_DIR}/scheduler_smtp.sh"

# Güncelleme sonrası doğrulama taraması (güncel CVE, servis ve konteyner durumlarını tazeler)
run_post_update_rescan() {
    local r_start r_end r_elapsed
    r_start="$(date +%s)"

    printf '  %b====================================================================%b\n' "$C_CYAN" "$C_RESET"
    if is_en; then
        printf '  %b[*] Starting post-update verification scan...%b\n' "$C_WHITE" "$C_RESET"
    else
        printf '  %b[*] Güncelleme sonrası doğrulama taraması başlatılıyor...%b\n' "$C_WHITE" "$C_RESET"
    fi
    printf '  %b====================================================================%b\n' "$C_CYAN" "$C_RESET"

    collect_system_info

    local prev_refresh="$OPT_REFRESH_REPO"
    OPT_REFRESH_REPO=0

    if [[ "$OPT_SKIP_CVE" -eq 0 ]]; then
        if is_en; then printf '  %b[1/3] Rechecking current packages and CVE status...%b\n' "$C_CYAN" "$C_RESET"
        else printf '  %b[1/3] Güncel paket ve CVE durumu yeniden kontrol ediliyor...%b\n' "$C_CYAN" "$C_RESET"; fi
        run_os_cve_scan || true
    fi
    if [[ "$OPT_SKIP_SERVICES" -eq 0 ]]; then
        if is_en; then printf '  %b[2/3] Rechecking service inventory and exposure...%b\n' "$C_CYAN" "$C_RESET"
        else printf '  %b[2/3] Servis envanteri ve maruziyet durumu yeniden kontrol ediliyor...%b\n' "$C_CYAN" "$C_RESET"; fi
        run_service_cve_scan || true
    fi
    if [[ "$OPT_SKIP_CONTAINERS" -eq 0 ]]; then
        if is_en; then printf '  %b[3/3] Rechecking container / Kubernetes status...%b\n' "$C_CYAN" "$C_RESET"
        else printf '  %b[3/3] Konteyner / Kubernetes durumu yeniden kontrol ediliyor...%b\n' "$C_CYAN" "$C_RESET"; fi
        local prev_no_cache="$OPT_NO_CACHE"
        OPT_NO_CACHE=1
        run_container_cve_scan || true
        OPT_NO_CACHE="$prev_no_cache"
    fi

    OPT_REFRESH_REPO="$prev_refresh"

    r_end="$(date +%s)"
    r_elapsed=$(( r_end - r_start ))
    show_completion_summary "$r_elapsed"
}

invoke_auto_update_flow() {
    local skip_confirm="${1:-0}"
    local defer_post_steps="${2:-0}"

    if [[ "$skip_confirm" -eq 0 ]]; then
        if ! confirm_repo_install; then
            return 0
        fi
    else
        local tgt_cnt
        tgt_cnt="$(count_lines "${SK_WORKDIR}/cve_targets.tsv")"
        if (( tgt_cnt == 0 )); then
            if is_en; then printf '  %b[OK] No CVE-tagged package/service updates in distro repo (%s).%b\n\n' "$C_GREEN" "$SYS_PKG_MANAGER" "$C_RESET"
            else printf '  %b[OK] Distro deposunda (%s) güncellenecek CVE kodlu paket/servis yok.%b\n\n' "$C_GREEN" "$SYS_PKG_MANAGER" "$C_RESET"; fi
            return 0
        fi
    fi

    UPDATE_FLOW_RAN=1
    cp -f "${SK_WORKDIR}/cve_targets.tsv" "${SK_WORKDIR}/pre_update_cve_targets.tsv" 2>/dev/null || true
    install_linux_repo_updates || true
    show_install_summary

    # 1. SSH dışındaki etkilenen servisleri hemen yeniden başlat; SSH varsa doğrulama taramasından sonraya ertele
    if [[ "$OPT_DOWNLOAD_ONLY" -eq 0 && "$OPT_NO_RESTART" -eq 0 && "${INSTALL_OK_COUNT:-0}" -gt 0 ]]; then
        SVC_RESTART_RAN=1
        restart_affected_services 1 || true
        show_service_restart_summary
    elif [[ "$OPT_DOWNLOAD_ONLY" -eq 0 && "$OPT_NO_RESTART" -eq 1 && "${INSTALL_OK_COUNT:-0}" -gt 0 ]]; then
        if is_en; then printf '  %b[INFO] Services were not restarted after update due to --no-restart.%b\n\n' "$C_DARKGRAY" "$C_RESET"
        else printf '  %b[BİLGİ] --no-restart parametresi nedeniyle güncelleme sonrası servisler yeniden başlatılmadı.%b\n\n' "$C_DARKGRAY" "$C_RESET"; fi
    fi

    if [[ "$defer_post_steps" -eq 1 ]]; then
        return 0
    fi

    # 2. Tüm güncellemeler bittikten sonra sistemi yeniden tara (menü ve özet güncel duruma geçsin)
    if [[ "$OPT_DOWNLOAD_ONLY" -eq 0 && "$OPT_WHAT_IF" -eq 0 && "${INSTALL_OK_COUNT:-0}" -gt 0 ]]; then
        run_post_update_rescan
    fi

    # 3. Doğrulama taraması tamamlandıktan sonra ertelenmiş SSH servisi varsa (zamanlanmış modda) yeniden başlat
    if [[ "$OPT_DOWNLOAD_ONLY" -eq 0 && "$OPT_NO_RESTART" -eq 0 && "$OPT_WHAT_IF" -eq 0 ]]; then
        restart_deferred_ssh_services || true
    fi
}

main() {
    parse_args "$@"
    init_colors
    init_workdir
    trap cleanup_workdir EXIT

    local is_interactive=1
    [[ "$OPT_JSON" -eq 1 || "$OPT_SCHEDULED_RUN" -eq 1 ]] && is_interactive=0

    # Kayıtlı dil tercihini yükle (config/lang.conf; --lang verilmediyse geçerlidir)
    local has_saved_lang=0
    if [[ "$OPT_LANG_SET" -eq 0 ]]; then
        if load_linux_lang_config; then
            has_saved_lang=1
        fi
    fi

    # Başsız DMZ Sunucu komutları (--dmz-sync / --dmz-serve)
    if [[ "$OPT_DMZ_SYNC" -eq 1 ]]; then
        run_linux_dmz_sync_cli
        exit $?
    fi
    if [[ "$OPT_DMZ_SERVE" -eq 1 ]]; then
        run_linux_dmz_serve_cli
        exit $?
    fi
    if [[ -n "$OPT_IMPORT_CVE" ]]; then
        python3 "${SK_ROOT_DIR}/modules/dmz_server.py" import --data-dir "$SK_DMZ_DATA_DIR" --source "$OPT_IMPORT_CVE" --lang "${SK_LANG:-tr}"
        exit $?
    fi
    if [[ -n "$OPT_EXPORT_CVE_BUNDLE" ]]; then
        python3 "${SK_ROOT_DIR}/modules/dmz_server.py" export --data-dir "$SK_DMZ_DATA_DIR" --output "$OPT_EXPORT_CVE_BUNDLE" --lang "${SK_LANG:-tr}"
        exit $?
    fi
    if [[ "$OPT_MANUAL_CVE_MENU" -eq 1 ]]; then
        if [[ "$is_interactive" -eq 1 && "$OPT_LANG_SET" -eq 0 && "$has_saved_lang" -eq 0 ]]; then
            select_linux_language
        fi
        show_banner "$SK_VERSION"
        run_linux_manual_cve_menu
        exit 0
    fi
    if [[ "$OPT_DMZ_SERVER_MENU" -eq 1 ]]; then
        if [[ "$is_interactive" -eq 1 && "$OPT_LANG_SET" -eq 0 && "$has_saved_lang" -eq 0 ]]; then
            select_linux_language
        fi
        show_banner "$SK_VERSION"
        run_linux_dmz_server_menu
        exit 0
    fi

    # Doğrudan --schedule ile çağrıldıysa ilk kurulumda dil seçimi + zamanlayıcı sihirbazı
    if [[ "$OPT_SCHEDULE" -eq 1 ]]; then
        if [[ "$is_interactive" -eq 1 && "$OPT_LANG_SET" -eq 0 && "$has_saved_lang" -eq 0 ]]; then
            select_linux_language
        fi
        show_banner "$SK_VERSION"
        run_linux_schedule_wizard
        exit 0
    fi

    # Giriş dil seçimi (yalnızca ilk açılışta), banner, çalışma türü / DMZ / dil değiştirme menüsü ve başlangıç onayı
    if [[ "$is_interactive" -eq 1 ]]; then
        if [[ "$OPT_YES" -eq 0 && "$OPT_LANG_SET" -eq 0 && "$has_saved_lang" -eq 0 ]]; then
            select_linux_language
        fi
        while true; do
            show_banner "$SK_VERSION"
            if [[ "$OPT_YES" -eq 1 ]]; then
                break
            fi
            local run_mode=""
            run_mode="$(select_linux_run_mode)"
            case "$run_mode" in
                schedule)
                    run_linux_schedule_wizard
                    exit 0
                    ;;
                dmz_server)
                    run_linux_dmz_server_menu
                    continue
                    ;;
                manual_cve)
                    run_linux_manual_cve_menu
                    continue
                    ;;
                lang)
                    select_linux_language
                    continue
                    ;;
                exit)
                    exit 0
                    ;;
                once)
                    if [[ "$OPT_DIRECT_INTERNET" -eq 0 && "$OPT_LOCAL_CVE_DB" -eq 0 && -z "$OPT_DMZ_SERVER" ]]; then
                        if ! prompt_linux_network_mode "once"; then
                            continue
                        fi
                    fi
                    if [[ "${SK_LANG:-tr}" == "en" ]]; then
                        if ! confirm_yes_no "Do you want to start the scan?" "Operation cancelled by user."; then
                            exit 0
                        fi
                    else
                        if ! confirm_yes_no "Taramayı başlatmak istiyor musunuz?" "İşlem kullanıcı tarafından iptal edildi."; then
                            exit 0
                        fi
                    fi
                    break
                    ;;
            esac
        done
    fi

    # CLI / kayıtlı DMZ veya Yerel Çevrimdışı CVE deposu yapılandırmasını aktif et
    if [[ "$OPT_DIRECT_INTERNET" -eq 1 ]]; then
        SK_NET_MODE="direct"
        SK_DMZ_URL=""
        SK_DMZ_TOKEN=""
    elif [[ "$OPT_LOCAL_CVE_DB" -eq 1 ]]; then
        SK_NET_MODE="local_manual"
        SK_DMZ_URL=""
        SK_DMZ_TOKEN=""
    elif [[ -n "$OPT_DMZ_SERVER" ]]; then
        load_dmz_client_config || true
        SK_NET_MODE="dmz"
        SK_DMZ_URL="$(normalize_dmz_url "$OPT_DMZ_SERVER")"
        [[ -n "$OPT_DMZ_TOKEN" ]] && SK_DMZ_TOKEN="$OPT_DMZ_TOKEN"
    elif [[ "$is_interactive" -eq 0 || "$OPT_YES" -eq 1 ]]; then
        load_dmz_client_config || true
    fi

    # Yerel / Manuel Çevrimdışı CVE Deposu seçildiyse tarama boyunca geçici loopback motorunu başlat
    if [[ "${SK_NET_MODE:-direct}" == "local_manual" ]]; then
        if ! start_linux_local_offline_dmz; then
            exit 1
        fi
    fi

    # Eşzamanlı çalışma / cron çakışmasını önle (çalışan örnek varsa temiz şekilde atla)
    if ! acquire_sk_instance_lock; then
        if [[ "$OPT_JSON" -eq 1 ]]; then
            printf '{"status":"skipped","reason":"already_running","holderPid":"%s"}\n' "${SK_LOCK_HOLDER_PID:-}"
        elif [[ "$is_interactive" -eq 1 ]]; then
            if is_en; then
                printf '  %b[WARN] Another Sk-Checker (Linux) instance is already running%s. Skipping this run to prevent overlap.%b\n\n' \
                    "$C_YELLOW" "${SK_LOCK_HOLDER_PID:+ (PID: $SK_LOCK_HOLDER_PID)}" "$C_RESET"
            else
                printf '  %b[UYARI] Başka bir Sk-Checker (Linux) işlemi halihazırda çalışıyor%s. Çakışmayı önlemek için bu çalıştırma atlandı.%b\n\n' \
                    "$C_YELLOW" "${SK_LOCK_HOLDER_PID:+ (PID: $SK_LOCK_HOLDER_PID)}" "$C_RESET"
            fi
        fi
        exit 0
    fi

    local start_ts end_ts elapsed_sec
    start_ts="$(date +%s)"

    # 1. Linux dağıtım, kernel ve paket yöneticisi tespiti
    [[ "$is_interactive" -eq 1 ]] && write_step 1 4 "System"
    collect_system_info
    if [[ "$is_interactive" -eq 1 ]]; then
        show_system_info
        if [[ -n "$OPT_MIN_KERNEL" ]]; then
            check_min_kernel "$OPT_MIN_KERNEL" || true
        fi
    fi

    # 2. Distro Repo Güncellemeleri, CVE ve Repo-Dışı Öğe Taraması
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
    UPDATE_FLOW_RAN=0
    SVC_RESTART_RAN=0
    SK_LAST_LOG_PATH=""

    if [[ "$OPT_SKIP_CVE" -eq 0 ]]; then
        [[ "$is_interactive" -eq 1 ]] && write_step 2 4 "OsCve"
        run_os_cve_scan || true
    fi

    # 3. Servis Envanteri, Maruziyet ve NVD v2.0 CVE Kontrolü
    SVC_SCAN_ERROR=""
    SVC_DISCOVERY_SOURCE=""
    SVC_TOTAL_COUNT=0
    SVC_ACTIVE_COUNT=0
    SVC_REPO_MANAGED_COUNT=0
    SVC_NON_REPO_COUNT=0
    SVC_TP_PRODUCT_COUNT=0
    SVC_MISSING_FINDINGS=0
    SVC_EXPOSURE_COUNT=0

    if [[ "$OPT_SKIP_SERVICES" -eq 0 ]]; then
        [[ "$is_interactive" -eq 1 ]] && write_step 3 4 "Services"
        run_service_cve_scan || true
    fi

    # 4. Konteyner (Docker / Podman / containerd) ve Kubernetes CVE Taraması
    CTR_SCAN_ERROR=""
    CTR_RUNTIMES_FOUND=""
    CTR_SCANNER_ENGINE=""
    CTR_TOTAL_COUNT=0
    CTR_UNIQUE_IMAGES=0
    CTR_CVE_COUNT=0
    CTR_CRIT_COUNT=0
    CTR_IMP_COUNT=0
    CTR_UPDATE_RAN=0

    if [[ "$OPT_SKIP_CONTAINERS" -eq 0 ]]; then
        [[ "$is_interactive" -eq 1 ]] && write_step 4 4 "Containers"
        run_container_cve_scan || true
    fi

    end_ts="$(date +%s)"
    elapsed_sec=$(( end_ts - start_ts ))

    # JSON modu
    if [[ "$OPT_JSON" -eq 1 ]]; then
        emit_json_report "$elapsed_sec"
        write_linux_execution_log "$elapsed_sec" || true
        if [[ -n "$OS_SCAN_ERROR" || -n "$SVC_SCAN_ERROR" ]]; then
            exit 2
        fi
        exit 0
    fi

    # Tarama hataları varsa bildir
    if [[ "$OPT_SKIP_CVE" -eq 0 && -n "$OS_SCAN_ERROR" ]]; then
        write_scan_error "OsCve" "$OS_SCAN_ERROR"
    fi
    if [[ "$OPT_SKIP_SERVICES" -eq 0 && -n "$SVC_SCAN_ERROR" ]]; then
        write_scan_error "Services" "$SVC_SCAN_ERROR"
    fi

    # Kompakt Tamamlanma Özeti (Distro Repo + Repodan Çekilemeyenler + Servisler)
    show_completion_summary "$elapsed_sec"

    # Otomatik güncelleme veya Etkileşimli Menü
    if [[ "$OPT_AUTO_INSTALL" -eq 1 && "$OPT_SKIP_UPDATE_PROMPT" -eq 0 ]]; then
        if [[ "$OPT_AUTO_UPDATE_CONTAINERS" -eq 1 && "$OPT_SKIP_CONTAINERS" -eq 0 ]]; then
            # Önce paket güncelleme + SSH dışı servis restart; sonra konteyner güncelleme; ardından tek seferde doğrulama taraması ve en son SSH
            invoke_auto_update_flow 1 1
            if (( CTR_CVE_COUNT > 0 )); then
                CTR_UPDATE_RAN=1
                cp -f "${SK_WORKDIR}/container_cves.tsv" "${SK_WORKDIR}/pre_update_container_cves.tsv" 2>/dev/null || true
                update_linux_vulnerable_containers || true
                show_linux_container_update_summary
            fi
            if [[ "$OPT_DOWNLOAD_ONLY" -eq 0 && "$OPT_WHAT_IF" -eq 0 ]] && (( ${INSTALL_OK_COUNT:-0} > 0 || ${CTR_UPD_OK_COUNT:-0} > 0 )); then
                run_post_update_rescan
            fi
            if [[ "$OPT_DOWNLOAD_ONLY" -eq 0 && "$OPT_NO_RESTART" -eq 0 && "$OPT_WHAT_IF" -eq 0 ]]; then
                restart_deferred_ssh_services || true
            fi
        else
            invoke_auto_update_flow 1 0
        fi
    elif [[ "$OPT_AUTO_UPDATE_CONTAINERS" -eq 1 && "$OPT_SKIP_CONTAINERS" -eq 0 && "$CTR_CVE_COUNT" -gt 0 ]]; then
        CTR_UPDATE_RAN=1
        cp -f "${SK_WORKDIR}/container_cves.tsv" "${SK_WORKDIR}/pre_update_container_cves.tsv" 2>/dev/null || true
        update_linux_vulnerable_containers || true
        show_linux_container_update_summary
        if [[ "$OPT_WHAT_IF" -eq 0 && "${CTR_UPD_OK_COUNT:-0}" -gt 0 ]]; then
            local prev_nc="$OPT_NO_CACHE"
            OPT_NO_CACHE=1
            run_container_cve_scan || true
            OPT_NO_CACHE="$prev_nc"
        fi
    fi
    if [[ "$OPT_AUTO_INSTALL" -eq 0 && "$OPT_AUTO_UPDATE_CONTAINERS" -eq 0 && "$OPT_SKIP_MENU" -eq 0 ]]; then
        while true; do
            MENU_CHOICE="0"
            show_interactive_menu
            case "$MENU_CHOICE" in
                1)
                    local os_tgt_cnt
                    os_tgt_cnt="$(count_lines "${SK_WORKDIR}/cve_targets.tsv")"
                    INSTALL_OK_COUNT=0
                    CTR_UPD_OK_COUNT=0
                    if (( os_tgt_cnt > 0 )); then
                        invoke_auto_update_flow 0 1
                    else
                        if is_en; then printf '\n  %b[OK] No CVE-tagged OS packages to update in distro repo (%s).%b\n\n' "$C_GREEN" "$SYS_PKG_MANAGER" "$C_RESET"
                        else printf '\n  %b[OK] Distro deposunda (%s) güncellenecek CVE kodlu OS paketi yok.%b\n\n' "$C_GREEN" "$SYS_PKG_MANAGER" "$C_RESET"; fi
                    fi

                    if [[ "$OPT_SKIP_CONTAINERS" -eq 0 && "${CTR_CVE_COUNT:-0}" -gt 0 ]]; then
                        if confirm_linux_container_updates; then
                            CTR_UPDATE_RAN=1
                            cp -f "${SK_WORKDIR}/container_cves.tsv" "${SK_WORKDIR}/pre_update_container_cves.tsv" 2>/dev/null || true
                            update_linux_vulnerable_containers || true
                            show_linux_container_update_summary
                        fi
                    fi

                    if [[ "$OPT_DOWNLOAD_ONLY" -eq 0 && "$OPT_WHAT_IF" -eq 0 ]] && (( ${INSTALL_OK_COUNT:-0} > 0 || ${CTR_UPD_OK_COUNT:-0} > 0 )); then
                        if is_en; then printf '  %b[i] Select [9] Rescan System from the menu to verify current CVE status.%b\n\n' "$C_CYAN" "$C_RESET"
                        else printf '  %b[i] Güncel CVE durumunu doğrulamak için menüden [9] Sistemi Tekrar Tara seçeneğini kullanabilirsiniz.%b\n\n' "$C_CYAN" "$C_RESET"; fi
                    fi

                    if [[ "$OPT_DOWNLOAD_ONLY" -eq 0 && "$OPT_NO_RESTART" -eq 0 && "$OPT_WHAT_IF" -eq 0 ]]; then
                        restart_deferred_ssh_services || true
                    fi

                    local ret_q ret_c
                    if is_en; then
                        ret_q="Do you want to return to the action menu? (Y = Menu / Rescan, N = Exit and Save Report)"
                        ret_c="Update completed; saving report..."
                    else
                        ret_q="İşlem menüsüne dönmek ister misiniz? (E = Menü / Tekrar Tara, H = Çıkış ve Raporu Kaydet)"
                        ret_c="Güncelleme işlemi tamamlandı; rapor kaydediliyor..."
                    fi
                    if ! confirm_yes_no "$ret_q" "$ret_c"; then
                        break
                    fi
                    ;;
                2)
                    if [[ "$OPT_SKIP_CVE" -eq 0 && -z "$OS_SCAN_ERROR" ]]; then
                        show_os_cve_report "$OPT_MAX_CVE_ROWS"
                    else
                        write_scan_error "OsCve" "${OS_SCAN_ERROR:-$( is_en && echo 'OS repo/CVE scan was skipped.' || echo 'OS repo/CVE taraması atlandı.' )}"
                    fi
                    ;;
                3)
                    show_non_repo_report 0
                    ;;
                4)
                    if [[ "$OPT_SKIP_SERVICES" -eq 0 && -z "$SVC_SCAN_ERROR" ]]; then
                        show_service_cve_report "$OPT_MAX_CVE_ROWS"
                    else
                        write_scan_error "Services" "${SVC_SCAN_ERROR:-$( is_en && echo 'Service scan was skipped.' || echo 'Servis taraması atlandı.' )}"
                    fi
                    ;;
                5)
                    if [[ "$OPT_SKIP_SERVICES" -eq 0 && -z "$SVC_SCAN_ERROR" ]]; then
                        show_third_party_inventory 0
                    else
                        write_scan_error "Services" "${SVC_SCAN_ERROR:-$( is_en && echo 'Service scan was skipped.' || echo 'Servis taraması atlandı.' )}"
                    fi
                    ;;
                6)
                    if [[ "$OPT_SKIP_CVE" -eq 0 && -z "$OS_SCAN_ERROR" ]]; then
                        show_upgradable_packages 0
                    else
                        write_scan_error "OsCve" "${OS_SCAN_ERROR:-$( is_en && echo 'OS repo/CVE scan was skipped.' || echo 'OS repo/CVE taraması atlandı.' )}"
                    fi
                    ;;
                7)
                    if [[ "$OPT_SKIP_CONTAINERS" -eq 0 ]]; then
                        show_container_cve_report "$OPT_MAX_CVE_ROWS"
                    else
                        if is_en; then printf '\n  %b[INFO] Container/Kubernetes scan was skipped via --skip-containers.%b\n\n' "$C_YELLOW" "$C_RESET"
                        else printf '\n  %b[BİLGİ] Konteyner/Kubernetes taraması --skip-containers ile atlandı.%b\n\n' "$C_YELLOW" "$C_RESET"; fi
                    fi
                    ;;
                8)
                    if [[ "$OPT_SKIP_CONTAINERS" -eq 0 ]]; then
                        if confirm_linux_container_updates; then
                            CTR_UPDATE_RAN=1
                            CTR_UPD_OK_COUNT=0
                            cp -f "${SK_WORKDIR}/container_cves.tsv" "${SK_WORKDIR}/pre_update_container_cves.tsv" 2>/dev/null || true
                            update_linux_vulnerable_containers || true
                            show_linux_container_update_summary
                            if [[ "$OPT_WHAT_IF" -eq 0 && "${CTR_UPD_OK_COUNT:-0}" -gt 0 ]]; then
                                if is_en; then printf '  %b[i] Select [9] Rescan System from the menu to check updated container CVE status.%b\n\n' "$C_CYAN" "$C_RESET"
                                else printf '  %b[i] Güncel konteyner CVE durumunu görmek için menüden [9] Sistemi Tekrar Tara seçeneğini kullanabilirsiniz.%b\n\n' "$C_CYAN" "$C_RESET"; fi
                            fi
                            local cret_q cret_c
                            if is_en; then
                                cret_q="Do you want to return to the action menu? (Y = Menu / Rescan, N = Exit and Save Report)"
                                cret_c="Container update completed; saving report..."
                            else
                                cret_q="İşlem menüsüne dönmek ister misiniz? (E = Menü / Tekrar Tara, H = Çıkış ve Raporu Kaydet)"
                                cret_c="Konteyner güncelleme işlemi tamamlandı; rapor kaydediliyor..."
                            fi
                            if ! confirm_yes_no "$cret_q" "$cret_c"; then
                                break
                            fi
                        fi
                    else
                        if is_en; then printf '\n  %b[INFO] Container/Kubernetes scan was skipped via --skip-containers.%b\n\n' "$C_YELLOW" "$C_RESET"
                        else printf '\n  %b[BİLGİ] Konteyner/Kubernetes taraması --skip-containers ile atlandı.%b\n\n' "$C_YELLOW" "$C_RESET"; fi
                    fi
                    ;;
                9)
                    run_post_update_rescan
                    ;;
                0)
                    break
                    ;;
            esac
        done
    fi

    write_linux_execution_log "$elapsed_sec" || true

    if [[ "$OPT_SEND_MAIL" -eq 1 || "$OPT_SCHEDULED_RUN" -eq 1 ]]; then
        send_linux_report_email_if_enabled "${SK_LAST_LOG_PATH:-}" || true
    fi

    if [[ -n "$OS_SCAN_ERROR" || -n "$SVC_SCAN_ERROR" ]]; then
        exit 2
    fi
    exit 0
}

main "$@"
