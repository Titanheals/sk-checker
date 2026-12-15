#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Ortak Yardımcı Fonksiyonlar (modules/common.sh)
# Saf Bash + standart Linux CLI araçları (awk, sed, grep, sort, curl/wget, jq)
# ==============================================================================

# Renk tanımları (TTY değilse veya --json modundaysa devre dışı bırakılır)
init_colors() {
    if [[ "${OPT_JSON:-0}" -eq 1 ]] || [[ ! -t 1 ]] || [[ -n "${NO_COLOR:-}" ]]; then
        C_RESET=""
        C_BOLD=""
        C_CYAN=""
        C_DARKCYAN=""
        C_WHITE=""
        C_YELLOW=""
        C_GREEN=""
        C_RED=""
        C_GRAY=""
        C_DARKGRAY=""
    else
        C_RESET=$'\033[0m'
        C_BOLD=$'\033[1m'
        C_CYAN=$'\033[0;36m'
        C_DARKCYAN=$'\033[0;36m'
        C_WHITE=$'\033[1;37m'
        C_YELLOW=$'\033[1;33m'
        C_GREEN=$'\033[0;32m'
        C_RED=$'\033[0;31m'
        C_GRAY=$'\033[0;37m'
        C_DARKGRAY=$'\033[0;90m'
    fi
}

log_verbose() {
    if [[ "${OPT_VERBOSE:-0}" -eq 1 ]] && [[ "${OPT_JSON:-0}" -eq 0 ]]; then
        printf '%b  [VERBOSE] %s%b\n' "$C_DARKGRAY" "$*" "$C_RESET" >&2
    fi
}

has_cmd() {
    command -v "$1" >/dev/null 2>&1
}

is_root() {
    [[ "$(id -u 2>/dev/null || echo 1)" -eq 0 ]]
}

has_sudo() {
    has_cmd sudo
}

# Gerekirse sudo ile komut çalıştırır
run_privileged() {
    if is_root; then
        "$@"
    elif has_sudo; then
        sudo "$@"
    else
        return 126
    fi
}

# Yönlendirilmiş komutlardan önce sudo yetki oturumunu etkileşimli olarak tazeler
ensure_privileged_session() {
    if is_root; then
        return 0
    elif has_sudo; then
        sudo -v
        return $?
    else
        return 126
    fi
}

# Asla şifre bekleyip kilitlenmeyen yetkili komut çalıştırıcı (root veya sudo -n)
run_privileged_noninteractive() {
    if is_root; then
        "$@"
    elif has_sudo; then
        sudo -n "$@"
    else
        return 126
    fi
}

# Şifre istemeden sessiz modda yetkili komut çalıştırır (root veya şifresiz sudo)
run_privileged_silent() {
    if is_root; then
        "$@" >/dev/null 2>&1
    elif has_sudo && sudo -n true 2>/dev/null; then
        sudo -n "$@" >/dev/null 2>&1
    else
        return 126
    fi
}

# Şifre istemeden sessiz modda yetkili komut çalıştırır; hata çıktısını dosyaya kaydeder
run_privileged_quiet_err() {
    local err_file="$1"
    shift
    if is_root; then
        "$@" >/dev/null 2>"$err_file"
    elif has_sudo && sudo -n true 2>/dev/null; then
        sudo -n "$@" >/dev/null 2>"$err_file"
    else
        return 126
    fi
}

# Başındaki ve sonundaki boşlukları temizler
trim_str() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

# Metni belirli uzunluğa kısaltır
truncate_str() {
    local text="$1"
    local max_len="$2"
    if (( ${#text} > max_len )); then
        if (( max_len > 3 )); then
            printf '%s...' "${text:0:$((max_len - 3))}"
        else
            printf '%s' "${text:0:$max_len}"
        fi
    else
        printf '%s' "$text"
    fi
}

# Tab ve yeni satır karakterlerini TSV dosyaları için temizler
sanitize_tsv_field() {
    local val="${1:-}"
    val="${val//$'\t'/ }"
    val="${val//$'\r'/ }"
    val="${val//$'\n'/ }"
    printf '%s' "$val"
}

# JSON metin kaçışı (saf Bash/awk - jq gerektirmez)
json_escape() {
    local s="${1:-}"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\n'/\\n}"
    printf '%s' "$s"
}

# Dosya satır sayısı (dosya yoksa 0)
count_lines() {
    local file="$1"
    if [[ -f "$file" ]]; then
        wc -l < "$file" | tr -d '[:space:]'
    else
        printf '0'
    fi
}

# 24 saatlik önbellek tazelik kontrolü (0 = taze, 1 = eski/yok)
is_cache_fresh() {
    local file="$1"
    local max_age_sec="${2:-86400}"

    if [[ "${OPT_NO_CACHE:-0}" -eq 1 ]]; then
        return 1
    fi
    if [[ ! -s "$file" ]]; then
        return 1
    fi

    local now mtime age
    now="$(date +%s)"
    if stat -c %Y "$file" >/dev/null 2>&1; then
        mtime="$(stat -c %Y "$file")"
    elif stat -f %m "$file" >/dev/null 2>&1; then
        mtime="$(stat -f %m "$file")"
    else
        return 1
    fi

    age=$(( now - mtime ))
    (( age < max_age_sec ))
}

# HTTP GET (curl öncelikli, wget yedekli; DMZ hedeflerine X-Sk-Token otomatik eklenir)
http_get() {
    local url="$1"
    local out_file="$2"
    local extra_header="${3:-}"
    local timeout="${4:-25}"

    local dmz_hdr=""
    if [[ -n "${SK_DMZ_URL:-}" && -n "${SK_DMZ_TOKEN:-}" && "$url" == "${SK_DMZ_URL}"* ]]; then
        dmz_hdr="X-Sk-Token: ${SK_DMZ_TOKEN}"
    fi

    if has_cmd curl; then
        local args=( -fsSL --connect-timeout 10 --max-time "$timeout" -A "SkChecker/3.0" -H "Accept: application/json" )
        if [[ -n "$extra_header" ]]; then
            args+=( -H "$extra_header" )
        fi
        if [[ -n "$dmz_hdr" ]]; then
            args+=( -H "$dmz_hdr" )
        fi
        curl "${args[@]}" -o "$out_file" "$url" 2>/dev/null
        return $?
    elif has_cmd wget; then
        local wargs=( -q -T "$timeout" --user-agent="SkChecker/3.0" --header="Accept: application/json" )
        if [[ -n "$extra_header" ]]; then
            wargs+=( --header="$extra_header" )
        fi
        if [[ -n "$dmz_hdr" ]]; then
            wargs+=( --header="$dmz_hdr" )
        fi
        wget "${wargs[@]}" -O "$out_file" "$url" 2>/dev/null
        return $?
    fi

    return 127
}

# HTTP POST JSON (curl öncelikli, wget yedekli; DMZ hedeflerine X-Sk-Token otomatik eklenir)
http_post_json() {
    local url="$1"
    local payload_file="$2"
    local out_file="$3"
    local timeout="${4:-25}"
    local extra_header="${5:-}"

    local dmz_hdr=""
    if [[ -n "${SK_DMZ_URL:-}" && -n "${SK_DMZ_TOKEN:-}" && "$url" == "${SK_DMZ_URL}"* ]]; then
        dmz_hdr="X-Sk-Token: ${SK_DMZ_TOKEN}"
    fi

    if has_cmd curl; then
        local cargs=( -fsSL --connect-timeout 10 --max-time "$timeout" -A "SkChecker/3.0" -H "Content-Type: application/json" -H "Accept: application/json" )
        [[ -n "$extra_header" ]] && cargs+=( -H "$extra_header" )
        [[ -n "$dmz_hdr" ]] && cargs+=( -H "$dmz_hdr" )
        curl "${cargs[@]}" -X POST --data-binary "@${payload_file}" -o "$out_file" "$url" 2>/dev/null
        return $?
    elif has_cmd wget; then
        local wargs=( -q -T "$timeout" --user-agent="SkChecker/3.0" --header="Content-Type: application/json" --header="Accept: application/json" )
        [[ -n "$extra_header" ]] && wargs+=( --header="$extra_header" )
        [[ -n "$dmz_hdr" ]] && wargs+=( --header="$dmz_hdr" )
        wget "${wargs[@]}" --post-file="$payload_file" -O "$out_file" "$url" 2>/dev/null
        return $?
    fi

    return 127
}

# İki sürüm dizesini karşılaştırır (-1: A < B, 0: A == B, 1: A > B)
# Epoch (1:2.3.4), tilde (~) ve sayısal/alfanümerik segmentleri destekler
compare_versions() {
    local ver_a="${1:-}"
    local ver_b="${2:-}"

    if [[ -z "$ver_a" || -z "$ver_b" ]]; then
        printf '0'
        return 1
    fi
    if [[ "$ver_a" == "$ver_b" ]]; then
        printf '0'
        return 0
    fi

    # Debian/Ubuntu ortamında dpkg --compare-versions mevcutsa en doğru karşılaştırmayı yapar
    if has_cmd dpkg; then
        if dpkg --compare-versions "$ver_a" lt "$ver_b" 2>/dev/null; then
            printf '%s' '-1'
            return 0
        elif dpkg --compare-versions "$ver_a" gt "$ver_b" 2>/dev/null; then
            printf '1'
            return 0
        else
            printf '0'
            return 0
        fi
    fi

    # Saf awk sürüm karşılaştırıcı (epoch + tilde + sayısal bileşenler)
    awk -v a="$ver_a" -v b="$ver_b" '
    function get_epoch(v,    idx) {
        idx = index(v, ":")
        if (idx > 0 && substr(v, 1, idx - 1) ~ /^[0-9]+$/) {
            return substr(v, 1, idx - 1) + 0
        }
        return 0
    }
    function strip_epoch(v,    idx) {
        idx = index(v, ":")
        if (idx > 0 && substr(v, 1, idx - 1) ~ /^[0-9]+$/) {
            return substr(v, idx + 1)
        }
        return v
    }
    function tokenize(s, arr,    n, m, tok) {
        n = 0
        while (length(s) > 0) {
            if (match(s, /^[0-9]+/)) {
                tok = substr(s, 1, RLENGTH)
            } else if (substr(s, 1, 1) == "~") {
                tok = "~"
                RLENGTH = 1
            } else if (match(s, /^[a-zA-Z]+/)) {
                tok = substr(s, 1, RLENGTH)
            } else {
                tok = substr(s, 1, 1)
                RLENGTH = 1
            }
            arr[++n] = tok
            s = substr(s, RLENGTH + 1)
        }
        return n
    }
    function cmp_num(x, y) {
        sub(/^0+/, "", x); if (x == "") x = "0"
        sub(/^0+/, "", y); if (y == "") y = "0"
        if (length(x) < length(y)) return -1
        if (length(x) > length(y)) return 1
        if (x < y) return -1
        if (x > y) return 1
        return 0
    }
    BEGIN {
        ea = get_epoch(a); eb = get_epoch(b)
        if (ea < eb) { print -1; exit }
        if (ea > eb) { print 1; exit }

        ra = strip_epoch(a); rb = strip_epoch(b)
        na = tokenize(ra, ta); nb = tokenize(rb, tb)
        max_n = (na > nb) ? na : nb

        for (i = 1; i <= max_n; i++) {
            xa = (i <= na) ? ta[i] : ""
            xb = (i <= nb) ? tb[i] : ""
            if (xa == xb) continue
            if (xa == "~") { print -1; exit }
            if (xb == "~") { print 1; exit }
            if (xa == "")  { print -1; exit }
            if (xb == "")  { print 1; exit }

            if (xa ~ /^[0-9]+$/ && xb ~ /^[0-9]+$/) {
                c = cmp_num(xa, xb)
                if (c != 0) { print c; exit }
                continue
            }
            if (xa < xb) { print -1; exit }
            if (xa > xb) { print 1; exit }
        }
        print 0
    }'
}

# Ham sürüm dizesinden ana sayısal sürümü (NVD karşılaştırması için) çıkarır
# Örn: "1:1.24.0-2ubuntu7.1" -> "1.24.0", "OpenSSH_9.6p1" -> "9.6"
normalize_upstream_version() {
    local raw="${1:-}"
    # Epoch'u temizle (1:...)
    raw="${raw#[0-9]:}"
    raw="${raw#[0-9][0-9]:}"
    # Paket revizyonunu (-2ubuntu1, +dfsg, ~deb12) temizle
    raw="${raw%%-*}"
    raw="${raw%%+*}"
    raw="${raw%%~*}"
    printf '%s' "$raw" | awk '
    {
        if (match($0, /[0-9]+(\.[0-9]+){1,3}/)) {
            print substr($0, RSTART, RLENGTH)
        } else if (match($0, /[0-9]+/)) {
            print substr($0, RSTART, RLENGTH)
        }
    }'
}

# Bir Linux paketinin yeniden başlatma gerektirip gerektirmediğini belirler
# Çıktı: "Evet|1", "Muhtemel|1" veya "Hayır|0"
package_restart_requirement() {
    local pkg_lower
    pkg_lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"

    case "$pkg_lower" in
        linux-image*|linux-generic*|linux-virtual*|linux-aws*|linux-azure*|linux-gcp*|linux-lts*|linux-zen*|linux-hardened*|kernel|kernel-*|intel-microcode*|amd64-microcode*|microcode_ctl*|linux-firmware*)
            printf 'Evet|1'
            ;;
        systemd*|glibc*|libc6*|libc-bin*|dbus*|udev*|libudev*|openssl*|libssl*|openssh-server*|libpam*|pam*|docker*|containerd*|grub*|shim*)
            printf 'Muhtemel|1'
            ;;
        *)
            printf 'Hayır|0'
            ;;
    esac
}

# Geçici çalışma dizinini ve veri dosyalarını hazırlar
init_workdir() {
    SK_WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sk-checker.XXXXXX")"
    : > "${SK_WORKDIR}/upgradable.tsv"
    : > "${SK_WORKDIR}/cve_targets.tsv"
    : > "${SK_WORKDIR}/os_cves.tsv"
    : > "${SK_WORKDIR}/non_repo.tsv"
    : > "${SK_WORKDIR}/services.tsv"
    : > "${SK_WORKDIR}/svc_exposure.tsv"
    : > "${SK_WORKDIR}/tp_products.tsv"
    : > "${SK_WORKDIR}/tp_findings.tsv"
    : > "${SK_WORKDIR}/install_results.tsv"
    : > "${SK_WORKDIR}/install_failed_nonrepo.tsv"
    : > "${SK_WORKDIR}/installed_pkgs.txt"
    : > "${SK_WORKDIR}/service_restarts.tsv"
    : > "${SK_WORKDIR}/pending_ssh_restarts.tsv"
    : > "${SK_WORKDIR}/containers.tsv"
    : > "${SK_WORKDIR}/container_cves.tsv"
    : > "${SK_WORKDIR}/container_update_targets.tsv"
    : > "${SK_WORKDIR}/container_update_results.tsv"
    : > "${SK_WORKDIR}/warnings.txt"
    : > "${SK_WORKDIR}/nvd_checked.txt"
    : > "${SK_WORKDIR}/nvd_errors.txt"
}

# Çakışma önleyici tekil örnek kilidi (flock öncelikli, yoksa atomik mkdir + PID kontrolü)
SK_LOCK_HELD=0
SK_LOCK_METHOD=""
SK_LOCK_PATH=""
SK_LOCK_HOLDER_PID=""

acquire_sk_instance_lock() {
    local lock_file=""
    if is_root && [[ -d /run && -w /run ]]; then
        lock_file="/run/sk-checker.lock"
    elif [[ -n "${SK_ROOT_DIR:-}" && -d "${SK_ROOT_DIR}" && -w "${SK_ROOT_DIR}" ]]; then
        mkdir -p "${SK_ROOT_DIR}/cache" 2>/dev/null || true
        lock_file="${SK_ROOT_DIR}/cache/sk-checker.lock"
    else
        lock_file="${TMPDIR:-/tmp}/sk-checker-$(id -u 2>/dev/null || echo 0).lock"
    fi
    SK_LOCK_PATH="$lock_file"
    SK_LOCK_HOLDER_PID=""

    if has_cmd flock; then
        # Dosya açma hatası (ör. farklı sahip) durumunda /tmp yedeğine geç
        if ! exec 9>"$lock_file" 2>/dev/null; then
            lock_file="${TMPDIR:-/tmp}/sk-checker-$(id -u 2>/dev/null || echo 0).lock"
            SK_LOCK_PATH="$lock_file"
            exec 9>"$lock_file" 2>/dev/null || return 0
        fi
        if flock -n 9; then
            SK_LOCK_HELD=1
            SK_LOCK_METHOD="flock"
            printf '%s\n' "$$" >&9 2>/dev/null || true
            return 0
        else
            SK_LOCK_HOLDER_PID="$(head -n 1 "$lock_file" 2>/dev/null | tr -dc '0-9' || true)"
            exec 9>&- 2>/dev/null || true
            return 1
        fi
    fi

    # flock yoksa atomik mkdir + canlı PID kontrolü (stale-lock temizlemeli)
    local lock_dir="${lock_file}.d"
    SK_LOCK_PATH="$lock_dir"
    if mkdir "$lock_dir" 2>/dev/null; then
        SK_LOCK_HELD=1
        SK_LOCK_METHOD="mkdir"
        printf '%s\n' "$$" > "${lock_dir}/pid" 2>/dev/null || true
        return 0
    fi

    local old_pid=""
    old_pid="$(head -n 1 "${lock_dir}/pid" 2>/dev/null | tr -dc '0-9' || true)"
    if [[ -n "$old_pid" ]] && ! kill -0 "$old_pid" 2>/dev/null; then
        # Eski süreç ölmüş -> bayat kilidi temizle ve bir kez daha dene
        rm -rf -- "$lock_dir" 2>/dev/null || true
        if mkdir "$lock_dir" 2>/dev/null; then
            SK_LOCK_HELD=1
            SK_LOCK_METHOD="mkdir"
            printf '%s\n' "$$" > "${lock_dir}/pid" 2>/dev/null || true
            return 0
        fi
    fi

    SK_LOCK_HOLDER_PID="$old_pid"
    return 1
}

release_sk_instance_lock() {
    if [[ "${SK_LOCK_HELD:-0}" -eq 1 ]]; then
        if [[ "${SK_LOCK_METHOD:-}" == "flock" ]]; then
            exec 9>&- 2>/dev/null || true
        elif [[ "${SK_LOCK_METHOD:-}" == "mkdir" && -n "${SK_LOCK_PATH:-}" && -d "${SK_LOCK_PATH}" ]]; then
            rm -rf -- "${SK_LOCK_PATH}" 2>/dev/null || true
        fi
        SK_LOCK_HELD=0
    fi
}

cleanup_workdir() {
    if declare -F stop_linux_local_offline_dmz >/dev/null 2>&1; then
        stop_linux_local_offline_dmz || true
    fi
    release_sk_instance_lock
    if [[ -n "${SK_WORKDIR:-}" && -d "${SK_WORKDIR}" ]]; then
        rm -rf -- "${SK_WORKDIR}"
    fi
}
