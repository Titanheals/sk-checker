#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Sistem ve Dağıtım Bilgisi (modules/system_info.sh)
# /etc/os-release, kernel, mimari, paket yöneticisi ve init sistemi tespiti
# ==============================================================================

parse_os_release_file() {
    local os_file="$1"
    OSR_ID=""
    OSR_ID_LIKE=""
    OSR_NAME=""
    OSR_PRETTY_NAME=""
    OSR_VERSION_ID=""
    OSR_VERSION_CODENAME=""
    OSR_UBUNTU_CODENAME=""

    if [[ ! -r "$os_file" ]]; then
        return 1
    fi

    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="$(trim_str "$line")"
        [[ -z "$line" || "$line" == \#* ]] && continue
        [[ "$line" != *=* ]] && continue

        key="${line%%=*}"
        val="${line#*=}"
        # Tek/çift tırnakları temizle
        if [[ "$val" == \"*\" && ${#val} -ge 2 ]]; then
            val="${val:1:${#val}-2}"
        elif [[ "$val" == \'*\' && ${#val} -ge 2 ]]; then
            val="${val:1:${#val}-2}"
        fi

        case "$key" in
            ID)               OSR_ID="$val" ;;
            ID_LIKE)          OSR_ID_LIKE="$val" ;;
            NAME)             OSR_NAME="$val" ;;
            PRETTY_NAME)      OSR_PRETTY_NAME="$val" ;;
            VERSION_ID)       OSR_VERSION_ID="$val" ;;
            VERSION_CODENAME) OSR_VERSION_CODENAME="$val" ;;
            UBUNTU_CODENAME)  OSR_UBUNTU_CODENAME="$val" ;;
        esac
    done < "$os_file"
    return 0
}

detect_package_manager() {
    # Atomic / Immutable sistemler (Fedora Silverblue, Kinoite, CoreOS, Bazzite)
    if [[ -f /run/ostree-booted ]] && has_cmd rpm-ostree; then
        printf 'rpm-ostree'
    elif has_cmd apt-get; then
        printf 'apt'
    elif has_cmd dnf; then
        printf 'dnf'
    elif has_cmd yum; then
        printf 'yum'
    elif has_cmd zypper; then
        printf 'zypper'
    elif has_cmd pacman; then
        printf 'pacman'
    elif has_cmd apk; then
        printf 'apk'
    elif has_cmd xbps-install; then
        printf 'xbps'
    elif has_cmd emerge; then
        printf 'portage'
    else
        printf 'unknown'
    fi
}

resolve_distro_family() {
    local id_combined
    id_combined="$(printf '%s %s' "$1" "$2" | tr '[:upper:]' '[:lower:]')"
    local pm="$3"

    if [[ "$pm" == "apt" ]] || printf '%s' "$id_combined" | grep -Eq '(^|[[:space:]])(ubuntu|debian|kali|linuxmint|mint|pop|raspbian|elementary|zorin|mx|deepin|parrot|devuan)([[:space:]]|$)'; then
        printf 'debian'
    elif [[ "$pm" == "dnf" || "$pm" == "yum" || "$pm" == "rpm-ostree" ]] || printf '%s' "$id_combined" | grep -Eq '(^|[[:space:]])(rhel|centos|fedora|rocky|almalinux|alma|ol|oracle|amzn|amazon|scientific|eurolinux|azurelinux|bazzite)([[:space:]]|$)'; then
        printf 'rhel'
    elif [[ "$pm" == "zypper" ]] || printf '%s' "$id_combined" | grep -Eq '(^|[[:space:]])(suse|opensuse|opensuse-leap|opensuse-tumbleweed|sles|sled)([[:space:]]|$)'; then
        printf 'suse'
    elif [[ "$pm" == "pacman" ]] || printf '%s' "$id_combined" | grep -Eq '(^|[[:space:]])(arch|manjaro|endeavouros|garuda|cachyos|artix)([[:space:]]|$)'; then
        printf 'arch'
    elif [[ "$pm" == "apk" ]] || printf '%s' "$id_combined" | grep -Eq '(^|[[:space:]])(alpine)([[:space:]]|$)'; then
        printf 'alpine'
    elif [[ "$pm" == "xbps" ]] || printf '%s' "$id_combined" | grep -Eq '(^|[[:space:]])(void)([[:space:]]|$)'; then
        printf 'void'
    elif [[ "$pm" == "portage" ]] || printf '%s' "$id_combined" | grep -Eq '(^|[[:space:]])(gentoo|funtoo|calculate)([[:space:]]|$)'; then
        printf 'gentoo'
    else
        printf 'unknown'
    fi
}

resolve_osv_ecosystem() {
    local distro_id="$1"
    local ver_id="$2"
    local family="$3"
    local major_ver="${ver_id%%.*}"

    case "$distro_id" in
        ubuntu)
            if [[ -n "$ver_id" && "$ver_id" != "Bilinmiyor" ]]; then
                printf 'Ubuntu:%s' "$ver_id"
            else
                printf 'Ubuntu'
            fi
            ;;
        debian)
            if [[ "$major_ver" =~ ^[0-9]+$ ]]; then
                printf 'Debian:%s' "$major_ver"
            else
                printf 'Debian'
            fi
            ;;
        alpine)
            if [[ "$ver_id" =~ ^([0-9]+\.[0-9]+) ]]; then
                printf 'Alpine:v%s' "${BASH_REMATCH[1]}"
            else
                printf 'Alpine'
            fi
            ;;
        rocky)
            if [[ "$major_ver" =~ ^[0-9]+$ ]]; then
                printf 'Rocky Linux:%s' "$major_ver"
            else
                printf 'Rocky Linux'
            fi
            ;;
        almalinux)
            if [[ "$major_ver" =~ ^[0-9]+$ ]]; then
                printf 'AlmaLinux:%s' "$major_ver"
            else
                printf 'AlmaLinux'
            fi
            ;;
        rhel|centos|ol)
            printf 'Red Hat'
            ;;
        opensuse-leap|opensuse-tumbleweed)
            printf 'openSUSE'
            ;;
        sles|sled)
            printf 'SUSE'
            ;;
        *)
            case "$family" in
                debian) printf 'Debian' ;;
                rhel)   printf 'Red Hat' ;;
                suse)   printf 'SUSE' ;;
                alpine) printf 'Alpine' ;;
                *)      printf '' ;;
            esac
            ;;
    esac
}

detect_init_system() {
    if [[ -d /run/systemd/system ]] && has_cmd systemctl; then
        printf 'systemd'
    elif has_cmd rc-status; then
        printf 'openrc'
    elif [[ -d /var/service ]] && has_cmd sv; then
        printf 'runit'
    elif [[ -d /etc/init.d ]]; then
        printf 'sysvinit'
    else
        printf 'unknown'
    fi
}

check_reboot_pending() {
    if [[ -f /var/run/reboot-required ]]; then
        return 0
    fi
    if has_cmd needs-restarting; then
        needs-restarting -r >/dev/null 2>&1
        if [[ $? -eq 1 ]]; then
            return 0
        fi
    fi
    if has_cmd zypper; then
        zypper --non-interactive needs-rebooting >/dev/null 2>&1
        if [[ $? -eq 102 ]]; then
            return 0
        fi
    fi
    # Evrensel çekirdek kontrolü (Arch/Void/Gentoo/Alpine):
    # /lib/modules mevcutsa ve içinde en az bir dizin varsa, ancak çalışan kernel'in modül dizini silinmişse reboot gereklidir
    local krel
    krel="$(uname -r 2>/dev/null || true)"
    if [[ -n "$krel" && -d /lib/modules && ! -d "/lib/modules/${krel}" ]]; then
        if [[ -n "$(ls -A /lib/modules 2>/dev/null || true)" ]]; then
            return 0
        fi
    fi
    return 1
}

collect_system_info() {
    local custom_os_release="${1:-}"
    local os_file=""

    if [[ -n "$custom_os_release" && -r "$custom_os_release" ]]; then
        os_file="$custom_os_release"
    elif [[ -r /etc/os-release ]]; then
        os_file="/etc/os-release"
    elif [[ -r /usr/lib/os-release ]]; then
        os_file="/usr/lib/os-release"
    fi

    if [[ -n "$os_file" ]]; then
        parse_os_release_file "$os_file"
    else
        OSR_ID="linux"
        OSR_ID_LIKE=""
        OSR_NAME="Linux"
        OSR_PRETTY_NAME="Linux"
        OSR_VERSION_ID="Bilinmiyor"
        OSR_VERSION_CODENAME=""
        OSR_UBUNTU_CODENAME=""
    fi

    SYS_DISTRO_ID="$(printf '%s' "${OSR_ID:-linux}" | tr '[:upper:]' '[:lower:]')"
    SYS_ID_LIKE="${OSR_ID_LIKE:-}"
    SYS_OS_NAME="${OSR_PRETTY_NAME:-${OSR_NAME:-Linux}}"
    SYS_VERSION_ID="${OSR_VERSION_ID:-Bilinmiyor}"
    SYS_CODENAME="${OSR_VERSION_CODENAME:-${OSR_UBUNTU_CODENAME:-}}"

    if [[ -n "$SYS_CODENAME" && "$SYS_VERSION_ID" != "Bilinmiyor" ]]; then
        SYS_DISPLAY_VERSION="${SYS_VERSION_ID} (${SYS_CODENAME})"
    elif [[ "$SYS_VERSION_ID" != "Bilinmiyor" ]]; then
        SYS_DISPLAY_VERSION="${SYS_VERSION_ID}"
    elif [[ -n "$SYS_CODENAME" ]]; then
        SYS_DISPLAY_VERSION="${SYS_CODENAME}"
    else
        SYS_DISPLAY_VERSION="Rolling / Bilinmiyor"
    fi

    SYS_KERNEL_VERSION="$(uname -r 2>/dev/null || echo 'Bilinmiyor')"
    SYS_ARCH="$(uname -m 2>/dev/null || echo 'Bilinmiyor')"
    SYS_HOSTNAME="$(hostname 2>/dev/null || echo 'Bilinmiyor')"
    SYS_PKG_MANAGER="$(detect_package_manager)"
    SYS_DISTRO_FAMILY="$(resolve_distro_family "$SYS_DISTRO_ID" "$SYS_ID_LIKE" "$SYS_PKG_MANAGER")"
    SYS_OSV_ECOSYSTEM="$(resolve_osv_ecosystem "$SYS_DISTRO_ID" "$SYS_VERSION_ID" "$SYS_DISTRO_FAMILY")"
    SYS_INIT_SYSTEM="$(detect_init_system)"
    SYS_BASH_VERSION="${BASH_VERSION:-Bilinmiyor}"

    if is_root; then SYS_IS_ROOT=1; else SYS_IS_ROOT=0; fi
    if has_sudo; then SYS_HAS_SUDO=1; else SYS_HAS_SUDO=0; fi
    if check_reboot_pending; then SYS_REBOOT_PENDING=1; else SYS_REBOOT_PENDING=0; fi
    if has_cmd jq; then SYS_HAS_JQ=1; else SYS_HAS_JQ=0; fi
    if has_cmd python3; then SYS_HAS_PYTHON3=1; else SYS_HAS_PYTHON3=0; fi
    if has_cmd curl || has_cmd wget; then SYS_HAS_HTTP=1; else SYS_HAS_HTTP=0; fi
}

show_system_info() {
    local priv_text priv_color reboot_text reboot_color tools_text
    local is_en_sys=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_sys=1

    if [[ "$SYS_IS_ROOT" -eq 1 ]]; then
        priv_text="Root (UID 0)"
        priv_color="$C_GREEN"
    elif [[ "$SYS_HAS_SUDO" -eq 1 ]]; then
        if (( is_en_sys == 1 )); then priv_text="Standard User (sudo available)"; else priv_text="Standart Kullanıcı (sudo mevcut)"; fi
        priv_color="$C_YELLOW"
    else
        if (( is_en_sys == 1 )); then priv_text="Standard User (no sudo)"; else priv_text="Standart Kullanıcı (sudo yok)"; fi
        priv_color="$C_RED"
    fi

    if [[ "$SYS_REBOOT_PENDING" -eq 1 ]]; then
        if (( is_en_sys == 1 )); then reboot_text="Yes (Pending reboot required)"; else reboot_text="Evet (Bekleyen yeniden başlatma var)"; fi
        reboot_color="$C_YELLOW"
    else
        if (( is_en_sys == 1 )); then reboot_text="No"; else reboot_text="Hayır"; fi
        reboot_color="$C_GREEN"
    fi

    tools_text="awk/sed"
    [[ "$SYS_HAS_HTTP" -eq 1 ]] && tools_text="${tools_text}, http"
    if [[ "$SYS_HAS_JQ" -eq 1 ]]; then
        tools_text="${tools_text}, jq"
    elif [[ "$SYS_HAS_PYTHON3" -eq 1 ]]; then
        if (( is_en_sys == 1 )); then tools_text="${tools_text}, python3 (jq fallback)"; else tools_text="${tools_text}, python3 (jq yedeği)"; fi
    else
        if (( is_en_sys == 1 )); then tools_text="${tools_text} (basic mode)"; else tools_text="${tools_text} (temel mod)"; fi
    fi

    printf '\n'
    printf '%b============================================================%b\n' "$C_CYAN" "$C_RESET"
    if (( is_en_sys == 1 )); then
        printf '%b              Sk Checker - System Information               %b\n' "$C_WHITE" "$C_RESET"
        printf '%b============================================================%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Distribution" "$C_RESET" "$C_GREEN" "$SYS_OS_NAME" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Version / Codename" "$C_RESET" "$C_WHITE" "$SYS_DISPLAY_VERSION" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Kernel" "$C_RESET" "$C_YELLOW" "$SYS_KERNEL_VERSION" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Architecture" "$C_RESET" "$C_WHITE" "$SYS_ARCH" "$C_RESET"
        printf '  %b%-18s%b: %b%s (Family: %s)%b\n' "$C_GRAY" "Package Manager" "$C_RESET" "$C_CYAN" "$SYS_PKG_MANAGER" "$SYS_DISTRO_FAMILY" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Init System" "$C_RESET" "$C_WHITE" "$SYS_INIT_SYSTEM" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Privileges" "$C_RESET" "$priv_color" "$priv_text" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Pending Reboot" "$C_RESET" "$reboot_color" "$reboot_text" "$C_RESET"
        printf '  %b%-18s%b: %bBash %s | %s%b\n' "$C_GRAY" "Runtime Env" "$C_RESET" "$C_DARKGRAY" "${SYS_BASH_VERSION%%(*}" "$tools_text" "$C_RESET"
    else
        printf '%b                 Sk Checker - Sistem Bilgisi                %b\n' "$C_WHITE" "$C_RESET"
        printf '%b============================================================%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Dağıtım (Distro)" "$C_RESET" "$C_GREEN" "$SYS_OS_NAME" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Sürüm / Kod Adı" "$C_RESET" "$C_WHITE" "$SYS_DISPLAY_VERSION" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Çekirdek (Kernel)" "$C_RESET" "$C_YELLOW" "$SYS_KERNEL_VERSION" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Mimari" "$C_RESET" "$C_WHITE" "$SYS_ARCH" "$C_RESET"
        printf '  %b%-18s%b: %b%s (Aile: %s)%b\n' "$C_GRAY" "Paket Yöneticisi" "$C_RESET" "$C_CYAN" "$SYS_PKG_MANAGER" "$SYS_DISTRO_FAMILY" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Init Sistemi" "$C_RESET" "$C_WHITE" "$SYS_INIT_SYSTEM" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Yetki Durumu" "$C_RESET" "$priv_color" "$priv_text" "$C_RESET"
        printf '  %b%-18s%b: %b%s%b\n' "$C_GRAY" "Bekleyen Restart" "$C_RESET" "$reboot_color" "$reboot_text" "$C_RESET"
        printf '  %b%-18s%b: %bBash %s | %s%b\n' "$C_GRAY" "Çalışma Ortamı" "$C_RESET" "$C_DARKGRAY" "${SYS_BASH_VERSION%%(*}" "$tools_text" "$C_RESET"
    fi
    printf '%b============================================================%b\n\n' "$C_CYAN" "$C_RESET"
}

check_min_kernel() {
    local min_ver="$1"
    local cur_ver
    cur_ver="$(normalize_upstream_version "$SYS_KERNEL_VERSION")"
    local cmp
    cmp="$(compare_versions "$cur_ver" "$min_ver")"
    if [[ "$cmp" -ge 0 ]]; then
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[OK] System meets minimum kernel requirement (%s). Current: %s%b\n' "$C_GREEN" "$min_ver" "$SYS_KERNEL_VERSION" "$C_RESET"
        else
            printf '  %b[OK] Sistem minimum kernel gereksinimini (%s) karşılıyor. Mevcut: %s%b\n' "$C_GREEN" "$min_ver" "$SYS_KERNEL_VERSION" "$C_RESET"
        fi
        return 0
    else
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[WARN] System does not meet minimum kernel requirement (%s). Current: %s%b\n' "$C_RED" "$min_ver" "$SYS_KERNEL_VERSION" "$C_RESET"
        else
            printf '  %b[UYARI] Sistem minimum kernel gereksinimini (%s) karşılamıyor. Mevcut: %s%b\n' "$C_RED" "$min_ver" "$SYS_KERNEL_VERSION" "$C_RESET"
        fi
        return 1
    fi
}
