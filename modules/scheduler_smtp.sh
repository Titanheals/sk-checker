#!/usr/bin/env bash
# ==============================================================================
# Sk Checker (Linux) - Crontab Zamanlayıcı ve SMTP E-Posta Modülü
# (modules/scheduler_smtp.sh)
# ==============================================================================

SK_CRON_MARKER="# SK-CHECKER-SCHEDULED-JOB"

# Ana makinenin birincil IPv4 adresini (loopback hariç) tespit eder
get_linux_host_ip() {
    local ip_addr=""
    if has_cmd ip; then
        ip_addr="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
        if [[ -z "$ip_addr" ]]; then
            ip_addr="$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); if(a[1]!=""){print a[1]; exit}}' || true)"
        fi
    fi
    if [[ -z "$ip_addr" ]] && has_cmd hostname; then
        ip_addr="$(hostname -I 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $i !~ /^127\./){print $i; exit}}' || true)"
    fi
    printf '%s' "${ip_addr:-Bilinmiyor}"
}

# Makinenin işletim sistemi adını döndürür (test ve rapor e-postaları için)
get_linux_os_label() {
    if [[ -n "${SYS_OS_NAME:-}" ]]; then
        printf '%s' "$SYS_OS_NAME"
        return 0
    fi
    if [[ -r /etc/os-release ]]; then
        local pn=""
        pn="$(awk -F= '/^PRETTY_NAME=/{gsub(/^"|"$/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || true)"
        if [[ -n "$pn" ]]; then
            printf '%s' "$pn"
            return 0
        fi
    fi
    printf '%s' "$(uname -sr 2>/dev/null || echo Linux)"
}

smtp_config_path() {
    printf '%s/config/smtp.conf' "${SK_ROOT_DIR:-.}"
}

# Kayıtlı SMTP / Microsoft Graph ayarlarını güvenli biçimde (kod çalıştırmadan) okur
load_smtp_config() {
    SMTP_ENABLED=0
    MAIL_PROVIDER="smtp"
    SMTP_HOST=""
    SMTP_PORT="587"
    SMTP_TLS=1
    SMTP_USER=""
    SMTP_PASS=""
    SMTP_FROM=""
    SMTP_TO=""
    GRAPH_TENANT_ID=""
    GRAPH_CLIENT_ID=""
    GRAPH_CLIENT_SECRET=""

    local conf
    conf="$(smtp_config_path)"
    [[ ! -r "$conf" ]] && return 1

    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        key="${line%%=*}"
        val="${line#*=}"
        case "$key" in
            SMTP_ENABLED)        SMTP_ENABLED="$val" ;;
            MAIL_PROVIDER)       MAIL_PROVIDER="${val:-smtp}" ;;
            SMTP_HOST)           SMTP_HOST="$val" ;;
            SMTP_PORT)           SMTP_PORT="$val" ;;
            SMTP_TLS)            SMTP_TLS="$val" ;;
            SMTP_USER)           SMTP_USER="$val" ;;
            SMTP_PASS)           SMTP_PASS="$val" ;;
            SMTP_FROM)           SMTP_FROM="$val" ;;
            SMTP_TO)             SMTP_TO="$val" ;;
            GRAPH_TENANT_ID)     GRAPH_TENANT_ID="$val" ;;
            GRAPH_CLIENT_ID)     GRAPH_CLIENT_ID="$val" ;;
            GRAPH_CLIENT_SECRET) GRAPH_CLIENT_SECRET="$val" ;;
        esac
    done < "$conf"
    [[ -z "$MAIL_PROVIDER" ]] && MAIL_PROVIDER="smtp"
    return 0
}

# Aktif ve doğrulanmış e-posta yapılandırması var mı kontrol eder (SMTP veya Microsoft Graph)
is_mail_config_active() {
    [[ "${SMTP_ENABLED:-0}" -eq 1 ]] || return 1
    if [[ "${MAIL_PROVIDER:-smtp}" == "graph" ]]; then
        [[ -n "${GRAPH_TENANT_ID:-}" && -n "${GRAPH_CLIENT_ID:-}" && -n "${GRAPH_CLIENT_SECRET:-}" && -n "${SMTP_FROM:-}" && -n "${SMTP_TO:-}" ]]
    else
        [[ -n "${SMTP_HOST:-}" && -n "${SMTP_TO:-}" ]]
    fi
}

# E-posta (SMTP / Microsoft Graph) ayarlarını yalnızca dosya sahibinin okuyabileceği izinlerle (chmod 600) kaydeder
save_smtp_config() {
    local cfg_dir="${SK_ROOT_DIR}/config"
    local conf
    conf="$(smtp_config_path)"

    mkdir -p "$cfg_dir" 2>/dev/null || return 1
    chmod 700 "$cfg_dir" 2>/dev/null || true

    (
        umask 077
        {
            printf '# Sk Checker E-Posta (SMTP / Microsoft Graph) Yapilandirmasi (otomatik olusturuldu)\n'
            printf 'SMTP_ENABLED=%s\n' "${SMTP_ENABLED:-0}"
            printf 'MAIL_PROVIDER=%s\n' "${MAIL_PROVIDER:-smtp}"
            printf 'SMTP_HOST=%s\n' "${SMTP_HOST:-}"
            printf 'SMTP_PORT=%s\n' "${SMTP_PORT:-587}"
            printf 'SMTP_TLS=%s\n' "${SMTP_TLS:-1}"
            printf 'SMTP_USER=%s\n' "${SMTP_USER:-}"
            printf 'SMTP_PASS=%s\n' "${SMTP_PASS:-}"
            printf 'SMTP_FROM=%s\n' "${SMTP_FROM:-}"
            printf 'SMTP_TO=%s\n' "${SMTP_TO:-}"
            printf 'GRAPH_TENANT_ID=%s\n' "${GRAPH_TENANT_ID:-}"
            printf 'GRAPH_CLIENT_ID=%s\n' "${GRAPH_CLIENT_ID:-}"
            printf 'GRAPH_CLIENT_SECRET=%s\n' "${GRAPH_CLIENT_SECRET:-}"
        } > "$conf"
    ) || return 1
    chmod 600 "$conf" 2>/dev/null || true
    return 0
}

# Microsoft Graph API (OAuth2 Client Credentials - Mail.Send) üzerinden UTF-8 e-posta ve ek gönderir
send_graph_email() {
    local subject="$1"
    local body_file="$2"
    local attach_file="${3:-}"
    local err_log="$4"
    : > "$err_log"

    local is_en_err=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_err=1

    if [[ -z "${GRAPH_TENANT_ID:-}" || -z "${GRAPH_CLIENT_ID:-}" || -z "${GRAPH_CLIENT_SECRET:-}" || -z "${SMTP_FROM:-}" || -z "${SMTP_TO:-}" ]]; then
        if (( is_en_err == 1 )); then
            printf 'Microsoft Graph settings (Tenant ID, Client ID, Client Secret, Sender, or Recipient) are missing.\n' > "$err_log"
        else
            printf 'Microsoft Graph ayarları (Tenant ID, Client ID, Client Secret, Gönderici veya Alıcı) eksik.\n' > "$err_log"
        fi
        return 1
    fi

    if has_cmd python3; then
        local subj_file="${SK_WORKDIR}/graph_subject.txt"
        printf '%s' "$subject" > "$subj_file"
        PYTHONUTF8=1 \
        PYTHONIOENCODING=utf-8 \
        SK_LANG="${SK_LANG:-tr}" \
        SK_GRAPH_TENANT="$GRAPH_TENANT_ID" \
        SK_GRAPH_CLIENT_ID="$GRAPH_CLIENT_ID" \
        SK_GRAPH_CLIENT_SECRET="$GRAPH_CLIENT_SECRET" \
        SK_GRAPH_FROM="$SMTP_FROM" \
        SK_GRAPH_TO="$SMTP_TO" \
        SK_MAIL_SUBJECT_FILE="$subj_file" \
        SK_MAIL_BODY_FILE="$body_file" \
        SK_MAIL_ATTACH="$attach_file" \
        python3 - <<'PYEOF' 2>"$err_log"
import base64, html, json, os, sys, urllib.error, urllib.parse, urllib.request

is_en = os.environ.get("SK_LANG", "tr") == "en"
tenant = os.environ["SK_GRAPH_TENANT"].strip()
client_id = os.environ["SK_GRAPH_CLIENT_ID"].strip()
client_secret = os.environ["SK_GRAPH_CLIENT_SECRET"]
mail_from = os.environ["SK_GRAPH_FROM"].strip()
mail_to_list = [x.strip() for x in os.environ["SK_GRAPH_TO"].replace(";", ",").split(",") if x.strip()]
with open(os.environ["SK_MAIL_SUBJECT_FILE"], "r", encoding="utf-8", errors="replace") as sf:
    subject = sf.read().strip()
body_file = os.environ["SK_MAIL_BODY_FILE"]
attach_path = os.environ.get("SK_MAIL_ATTACH", "")

if not mail_to_list:
    raise RuntimeError("At least one valid recipient email address is required." if is_en else "En az bir geçerli alıcı e-posta adresi gereklidir.")

with open(body_file, "r", encoding="utf-8", errors="replace") as f:
    body_text = f.read()

# 1. OAuth2 Access Token al
token_url = f"https://login.microsoftonline.com/{urllib.parse.quote(tenant, safe='')}/oauth2/v2.0/token"
token_data = urllib.parse.urlencode({
    "client_id": client_id,
    "client_secret": client_secret,
    "scope": "https://graph.microsoft.com/.default",
    "grant_type": "client_credentials",
}).encode("utf-8")

req_tok = urllib.request.Request(token_url, data=token_data, method="POST")
req_tok.add_header("Content-Type", "application/x-www-form-urlencoded")
try:
    with urllib.request.urlopen(req_tok, timeout=20) as resp:
        tok_json = json.loads(resp.read().decode("utf-8", errors="replace"))
except urllib.error.HTTPError as e:
    err_body = e.read().decode("utf-8", errors="replace")
    try:
        ej = json.loads(err_body)
        msg = ej.get("error_description") or ej.get("error") or err_body
    except Exception:
        msg = err_body or str(e)
    prefix = f"Graph Token Error (HTTP {e.code})" if is_en else f"Graph Token Hatası (HTTP {e.code})"
    sys.stderr.write(f"{prefix}: {msg.splitlines()[0]}\n")
    sys.exit(1)

access_token = tok_json.get("access_token", "")
if not access_token:
    sys.stderr.write("Failed to acquire Microsoft Graph access_token.\n" if is_en else "Microsoft Graph access_token alınamadı.\n")
    sys.exit(1)

# 2. sendMail JSON gövdesini hazırla (HTML <pre> ile Outlook/OWA satır sonu korunur)
html_body = (
    '<!DOCTYPE html><html><body style="margin:0;padding:12px;">'
    '<pre style="font-family:Consolas,\'Courier New\',monospace;font-size:13px;line-height:1.5;white-space:pre-wrap;margin:0;">'
    + html.escape(body_text)
    + '</pre></body></html>'
)
message = {
    "subject": subject,
    "body": {"contentType": "HTML", "content": html_body},
    "toRecipients": [{"emailAddress": {"address": r}} for r in mail_to_list],
}

if attach_path and os.path.isfile(attach_path):
    st_size = os.path.getsize(attach_path)
    if st_size <= 3 * 1024 * 1024:
        with open(attach_path, "rb") as af:
            b64_data = base64.b64encode(af.read()).decode("ascii")
        message["attachments"] = [{
            "@odata.type": "#microsoft.graph.fileAttachment",
            "name": os.path.basename(attach_path),
            "contentType": "text/plain",
            "contentBytes": b64_data,
        }]

payload = json.dumps({"message": message, "saveToSentItems": True}).encode("utf-8")
send_url = f"https://graph.microsoft.com/v1.0/users/{urllib.parse.quote(mail_from, safe='')}/sendMail"
req_mail = urllib.request.Request(send_url, data=payload, method="POST")
req_mail.add_header("Authorization", f"Bearer {access_token}")
req_mail.add_header("Content-Type", "application/json; charset=utf-8")

try:
    with urllib.request.urlopen(req_mail, timeout=25) as resp:
        if resp.status not in (200, 202, 204):
            if is_en:
                sys.stderr.write(f"Graph sendMail unexpected HTTP status: {resp.status}\n")
            else:
                sys.stderr.write(f"Graph sendMail beklenmeyen HTTP durumu: {resp.status}\n")
            sys.exit(1)
except urllib.error.HTTPError as e:
    err_body = e.read().decode("utf-8", errors="replace")
    try:
        ej = json.loads(err_body)
        err_obj = ej.get("error") or {}
        code = err_obj.get("code", "")
        msg = err_obj.get("message") or err_body
        detail = f"{code}: {msg}" if code else msg
    except Exception:
        detail = err_body or str(e)
    prefix = f"Graph sendMail Error (HTTP {e.code})" if is_en else f"Graph sendMail Hatası (HTTP {e.code})"
    sys.stderr.write(f"{prefix}: {detail.splitlines()[0]}\n")
    sys.exit(1)
PYEOF
        return $?
    elif has_cmd curl && has_cmd jq; then
        local tok_resp="${SK_WORKDIR}/graph_tok.json"
        local tok_cfg="${SK_WORKDIR}/graph_tok.cfg"
        local pay_file="${SK_WORKDIR}/graph_mail.json"
        local mail_resp="${SK_WORKDIR}/graph_send.json"
        local http_code=""
        (
            umask 077
            {
                printf 'data-urlencode = "client_id=%s"\n' "$GRAPH_CLIENT_ID"
                printf 'data-urlencode = "client_secret=%s"\n' "$GRAPH_CLIENT_SECRET"
                printf 'data-urlencode = "scope=https://graph.microsoft.com/.default"\n'
                printf 'data-urlencode = "grant_type=client_credentials"\n'
            } > "$tok_cfg"
        )
        chmod 600 "$tok_cfg" 2>/dev/null || true
        http_code="$(curl -sS --connect-timeout 15 --max-time 25 -w '%{http_code}' -o "$tok_resp" \
            -X POST "https://login.microsoftonline.com/${GRAPH_TENANT_ID}/oauth2/v2.0/token" \
            --config "$tok_cfg" 2>"$err_log" || echo "000")"
        rm -f -- "$tok_cfg" 2>/dev/null || true

        local access_token=""
        if [[ "$http_code" == "200" ]]; then
            access_token="$(jq -r '.access_token // empty' "$tok_resp" 2>/dev/null || true)"
        fi
        if [[ -z "$access_token" ]]; then
            local g_err
            g_err="$(jq -r '.error_description // .error // empty' "$tok_resp" 2>/dev/null | head -n 1 || true)"
            if (( is_en_err == 1 )); then
                printf 'Graph Token Error (HTTP %s): %s\n' "$http_code" "${g_err:-Failed to acquire token}" > "$err_log"
            else
                printf 'Graph Token Hatası (HTTP %s): %s\n' "$http_code" "${g_err:-Token alınamadı}" > "$err_log"
            fi
            rm -f -- "$tok_resp" 2>/dev/null || true
            return 1
        fi
        rm -f -- "$tok_resp" 2>/dev/null || true

        local att_b64="" att_name=""
        if [[ -n "$attach_file" && -f "$attach_file" ]] && has_cmd base64; then
            att_name="$(basename "$attach_file")"
            att_b64="$(base64 "$attach_file" 2>/dev/null | tr -d '\r\n' || true)"
        fi

        jq -n \
            --arg subj "$subject" \
            --rawfile body "$body_file" \
            --arg to "$SMTP_TO" \
            --arg att_name "$att_name" \
            --arg att_b64 "$att_b64" \
            '{
                message: (
                    {
                        subject: $subj,
                        body: {
                            contentType: "HTML",
                            content: ("<!DOCTYPE html><html><body style=\"margin:0;padding:12px;\"><pre style=\"font-family:Consolas,'Courier New',monospace;font-size:13px;line-height:1.5;white-space:pre-wrap;margin:0;\">" + ($body | gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub(">"; "&gt;")) + "</pre></body></html>")
                        },
                        toRecipients: ($to | gsub(";"; ",") | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0)) | map({emailAddress: {address: .}}))
                    }
                    + (if ($att_name != "" and $att_b64 != "") then {
                        attachments: [{
                            "@odata.type": "#microsoft.graph.fileAttachment",
                            name: $att_name,
                            contentType: "text/plain",
                            contentBytes: $att_b64
                        }]
                    } else {} end)
                ),
                saveToSentItems: true
            }' > "$pay_file" 2>"$err_log" || return 1

        local hdr_cfg="${SK_WORKDIR}/graph_hdr.cfg"
        ( umask 077; printf 'header = "Authorization: Bearer %s"\n' "$access_token" > "$hdr_cfg" )
        chmod 600 "$hdr_cfg" 2>/dev/null || true

        local enc_from
        enc_from="$(printf '%s' "$SMTP_FROM" | jq -sRr @uri)"
        http_code="$(curl -sS --connect-timeout 15 --max-time 30 -w '%{http_code}' -o "$mail_resp" \
            -X POST "https://graph.microsoft.com/v1.0/users/${enc_from}/sendMail" \
            --config "$hdr_cfg" \
            -H "Content-Type: application/json; charset=utf-8" \
            --data-binary "@${pay_file}" 2>"$err_log" || echo "000")"
        rm -f -- "$hdr_cfg" "$pay_file" 2>/dev/null || true

        if [[ "$http_code" == "202" || "$http_code" == "200" || "$http_code" == "204" ]]; then
            rm -f -- "$mail_resp" 2>/dev/null || true
            return 0
        fi
        local s_err
        s_err="$(jq -r '(.error.code // "") + ": " + (.error.message // "")' "$mail_resp" 2>/dev/null | head -n 1 || true)"
        if (( is_en_err == 1 )); then
            printf 'Graph sendMail Error (HTTP %s): %s\n' "$http_code" "${s_err:-Delivery failed}" > "$err_log"
        else
            printf 'Graph sendMail Hatası (HTTP %s): %s\n' "$http_code" "${s_err:-Gönderim başarısız}" > "$err_log"
        fi
        rm -f -- "$mail_resp" 2>/dev/null || true
        return 1
    else
        if (( is_en_err == 1 )); then
            printf 'python3 or (curl + jq) is required for Microsoft Graph email delivery.\n' > "$err_log"
        else
            printf 'Microsoft Graph gönderimi için python3 veya (curl + jq) gereklidir.\n' > "$err_log"
        fi
        return 127
    fi
}

# Aktif sağlayıcıya göre (SMTP veya Microsoft Graph) UTF-8 e-posta gönderir
# Şifreler ortam değişkeni veya chmod 600 geçici dosya ile geçirilir (ps çıktısında görünmez)
send_smtp_email() {
    local subject="$1"
    local body_file="$2"
    local attach_file="${3:-}"
    local err_log="$4"

    if [[ "${MAIL_PROVIDER:-smtp}" == "graph" ]]; then
        send_graph_email "$subject" "$body_file" "$attach_file" "$err_log"
        return $?
    fi

    : > "$err_log"

    if [[ -z "${SMTP_HOST:-}" || -z "${SMTP_TO:-}" ]]; then
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf 'SMTP server or recipient address is empty.\n' > "$err_log"
        else
            printf 'SMTP sunucusu veya alıcı adresi boş.\n' > "$err_log"
        fi
        return 1
    fi

    local from_addr="${SMTP_FROM:-$SMTP_USER}"
    [[ -z "$from_addr" ]] && from_addr="sk-checker@$(hostname 2>/dev/null || echo localhost)"

    if has_cmd python3; then
        local subj_file="${SK_WORKDIR}/smtp_subject.txt"
        printf '%s' "$subject" > "$subj_file"
        PYTHONUTF8=1 \
        PYTHONIOENCODING=utf-8 \
        SK_SMTP_HOST="$SMTP_HOST" \
        SK_SMTP_PORT="${SMTP_PORT:-587}" \
        SK_SMTP_TLS="${SMTP_TLS:-1}" \
        SK_SMTP_USER="${SMTP_USER:-}" \
        SK_SMTP_PASS="${SMTP_PASS:-}" \
        SK_SMTP_FROM="$from_addr" \
        SK_SMTP_TO="$SMTP_TO" \
        SK_MAIL_SUBJECT_FILE="$subj_file" \
        SK_MAIL_BODY_FILE="$body_file" \
        SK_MAIL_ATTACH="$attach_file" \
        python3 - <<'PYEOF' 2>"$err_log"
import html, os, smtplib, ssl
from email.message import EmailMessage

host = os.environ["SK_SMTP_HOST"]
port = int(os.environ.get("SK_SMTP_PORT", "587"))
use_tls = os.environ.get("SK_SMTP_TLS", "1") == "1"
user = os.environ.get("SK_SMTP_USER", "")
pwd = os.environ.get("SK_SMTP_PASS", "")
mail_from = os.environ["SK_SMTP_FROM"]
mail_to_list = [x.strip() for x in os.environ["SK_SMTP_TO"].split(",") if x.strip()]
with open(os.environ["SK_MAIL_SUBJECT_FILE"], "r", encoding="utf-8", errors="replace") as sf:
    subject = sf.read().strip()
body_file = os.environ["SK_MAIL_BODY_FILE"]
attach_path = os.environ.get("SK_MAIL_ATTACH", "")

with open(body_file, "r", encoding="utf-8", errors="replace") as f:
    body_text = f.read()

msg = EmailMessage()
msg["Subject"] = subject
msg["From"] = mail_from
msg["To"] = ", ".join(mail_to_list)
msg.set_content(body_text, charset="utf-8")
html_body = (
    '<!DOCTYPE html><html><body style="margin:0;padding:12px;">'
    '<pre style="font-family:Consolas,\'Courier New\',monospace;font-size:13px;line-height:1.5;white-space:pre-wrap;margin:0;">'
    + html.escape(body_text)
    + '</pre></body></html>'
)
msg.add_alternative(html_body, subtype="html", charset="utf-8")

if attach_path and os.path.isfile(attach_path):
    with open(attach_path, "rb") as af:
        data = af.read()
    msg.add_attachment(data, maintype="text", subtype="plain", filename=os.path.basename(attach_path))

ctx = ssl.create_default_context()
if port == 465 and use_tls:
    with smtplib.SMTP_SSL(host, port, timeout=20, context=ctx) as s:
        if user:
            s.login(user, pwd)
        s.send_message(msg, from_addr=mail_from, to_addrs=mail_to_list)
else:
    with smtplib.SMTP(host, port, timeout=20) as s:
        s.ehlo()
        if use_tls:
            s.starttls(context=ctx)
            s.ehlo()
        if user:
            s.login(user, pwd)
        s.send_message(msg, from_addr=mail_from, to_addrs=mail_to_list)
PYEOF
        return $?
    elif has_cmd curl; then
        local eml_file="${SK_WORKDIR}/sk_mail.eml"
        local curl_cfg="${SK_WORKDIR}/sk_curl_smtp.cfg"
        (
            umask 077
            {
                printf 'From: %s\n' "$from_addr"
                printf 'To: %s\n' "$SMTP_TO"
                printf 'Subject: %s\n' "$subject"
                printf 'Content-Type: text/plain; charset=UTF-8\n\n'
                cat "$body_file"
                if [[ -n "$attach_file" && -f "$attach_file" ]]; then
                    if [[ "${SK_LANG:-tr}" == "en" ]]; then
                        printf '\n\n================ ATTACHED LOG REPORT (%s) ================\n' "$(basename "$attach_file")"
                    else
                        printf '\n\n================ EKLİ LOG RAPORU (%s) ================\n' "$(basename "$attach_file")"
                    fi
                    cat "$attach_file"
                fi
            } > "$eml_file"

            local scheme="smtp"
            [[ "${SMTP_PORT:-587}" == "465" && "${SMTP_TLS:-1}" -eq 1 ]] && scheme="smtps"
            {
                printf 'url = "%s://%s:%s"\n' "$scheme" "$SMTP_HOST" "${SMTP_PORT:-587}"
                if [[ "$scheme" == "smtp" && "${SMTP_TLS:-1}" -eq 1 ]]; then
                    printf 'ssl-reqd\n'
                fi
                if [[ -n "${SMTP_USER:-}" ]]; then
                    local esc_u esc_p
                    esc_u="${SMTP_USER//\\/\\\\}"; esc_u="${esc_u//\"/\\\"}"
                    esc_p="${SMTP_PASS//\\/\\\\}"; esc_p="${esc_p//\"/\\\"}"
                    printf 'user = "%s:%s"\n' "$esc_u" "$esc_p"
                fi
                printf 'mail-from = "%s"\n' "$from_addr"
                local IFS=','
                local rcpt
                for rcpt in $SMTP_TO; do
                    rcpt="$(trim_str "$rcpt")"
                    [[ -n "$rcpt" ]] && printf 'mail-rcpt = "%s"\n' "$rcpt"
                done
            } > "$curl_cfg"
        )
        chmod 600 "$curl_cfg" 2>/dev/null || true
        curl -fsS --connect-timeout 15 --max-time 25 --config "$curl_cfg" --upload-file "$eml_file" >/dev/null 2>"$err_log"
        local rc=$?
        rm -f -- "$curl_cfg" "$eml_file" 2>/dev/null || true
        return "$rc"
    else
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf 'python3 or curl is required for SMTP email delivery.\n' > "$err_log"
        else
            printf 'SMTP gönderimi için python3 veya curl gereklidir.\n' > "$err_log"
        fi
        return 127
    fi
}

# Kullanıcıdan SMTP veya Microsoft Graph bilgilerini alır, canlı test e-postasıyla doğrular ve yalnızca doğrulandıysa kaydeder
# $1 = skip_ask (1 ise doğrudan giriş ekranına geçer, 0 ise önce "eklemek istiyor musunuz?" sorar)
prompt_and_verify_smtp() {
    local skip_ask="${1:-0}"

    local prev_provider="smtp" prev_host="" prev_port="587" prev_user="" prev_from="" prev_to=""
    local prev_tenant="" prev_client_id=""
    if load_smtp_config; then
        prev_provider="${MAIL_PROVIDER:-smtp}"
        prev_host="${SMTP_HOST:-}"
        prev_port="${SMTP_PORT:-587}"
        prev_user="${SMTP_USER:-}"
        prev_from="${SMTP_FROM:-}"
        prev_to="${SMTP_TO:-}"
        prev_tenant="${GRAPH_TENANT_ID:-}"
        prev_client_id="${GRAPH_CLIENT_ID:-}"
    fi

    SMTP_ENABLED=0
    MAIL_PROVIDER="smtp"
    SMTP_HOST=""
    SMTP_PORT="587"
    SMTP_TLS=1
    SMTP_USER=""
    SMTP_PASS=""
    SMTP_FROM=""
    SMTP_TO=""
    GRAPH_TENANT_ID=""
    GRAPH_CLIENT_ID=""
    GRAPH_CLIENT_SECRET=""

    local is_en_lang=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_lang=1

    if [[ "$skip_ask" -eq 0 ]]; then
        if (( is_en_lang == 1 )); then
            if ! confirm_yes_no "Do you want to send scan reports by email (SMTP / Microsoft Graph)?" "Email delivery was not configured; reports will continue to be written to .log files in the logs folder."; then
                save_smtp_config || true
                return 0
            fi
        else
            if ! confirm_yes_no "Tarama raporunu e-posta (SMTP / Microsoft Graph) ile göndermek istiyor musunuz?" "E-posta gönderimi eklenmedi; raporlar betik dizinindeki .log dosyasına yazılmaya devam edecek."; then
                save_smtp_config || true
                return 0
            fi
        fi
    fi

    # Gönderim yöntemi seçimi: Klasik SMTP veya Microsoft Graph API
    local prov_ch=""
    if (( is_en_lang == 1 )); then
        printf '  %bSELECT EMAIL DELIVERY METHOD:%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Classic SMTP         (Server / Port / TLS / Username-Password)%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[2] Microsoft Graph API  (Entra ID / M365 - Tenant ID, Client ID, Secret)%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b[0] Cancel%b\n\n' "$C_DARKGRAY" "$C_RESET"
    else
        printf '  %bE-POSTA GÖNDERİM YÖNTEMİ SEÇİN:%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Klasik SMTP          (Sunucu / Port / TLS / Kullanıcı-Şifre)%b\n' "$C_WHITE" "$C_RESET"
        printf '  %b[2] Microsoft Graph API  (Entra ID / M365 - Tenant ID, Client ID, Secret)%b\n' "$C_CYAN" "$C_RESET"
        printf '  %b[0] İptal%b\n\n' "$C_DARKGRAY" "$C_RESET"
    fi
    while true; do
        local def_p="1"
        [[ "$prev_provider" == "graph" ]] && def_p="2"
        if (( is_en_lang == 1 )); then
            printf '  %bMethod choice (0-2) [%s]: %b' "$C_YELLOW" "$def_p" "$C_RESET"
        else
            printf '  %bYöntem seçiminiz (0-2) [%s]: %b' "$C_YELLOW" "$def_p" "$C_RESET"
        fi
        IFS= read -r prov_ch || return 1
        prov_ch="$(trim_str "$prov_ch")"
        [[ -z "$prov_ch" ]] && prov_ch="$def_p"
        case "$prov_ch" in
            1) MAIL_PROVIDER="smtp"; printf '\n'; break ;;
            2) MAIL_PROVIDER="graph"; printf '\n'; break ;;
            0) printf '\n'; return 1 ;;
            *)
                if (( is_en_lang == 1 )); then
                    printf '  %bPlease enter 0, 1, or 2.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0, 1 veya 2 girin.%b\n' "$C_RED" "$C_RESET"
                fi
                ;;
        esac
    done

    if [[ "$MAIL_PROVIDER" == "graph" ]]; then
        while true; do
            if (( is_en_lang == 1 )); then
                printf '  %b--- Microsoft Graph API (Mail.Send) Settings ---%b\n' "$C_CYAN" "$C_RESET"
                printf '  %b[i] The Entra ID app requires "Mail.Send" (Application) permission with Admin Consent.%b\n\n' "$C_DARKGRAY" "$C_RESET"
                printf '  %bTenant ID (Directory ID) [%s] : %b' "$C_YELLOW" "${prev_tenant:-required}" "$C_RESET"
            else
                printf '  %b--- Microsoft Graph API (Mail.Send) Ayarları ---%b\n' "$C_CYAN" "$C_RESET"
                printf '  %b[i] Entra ID uygulamasında "Mail.Send" (Application) izni ve Admin Consent gereklidir.%b\n\n' "$C_DARKGRAY" "$C_RESET"
                printf '  %bTenant ID (Directory ID) [%s] : %b' "$C_YELLOW" "${prev_tenant:-gerekli}" "$C_RESET"
            fi
            local in_ten=""
            IFS= read -r in_ten || return 1
            in_ten="$(trim_str "$in_ten")"
            GRAPH_TENANT_ID="${in_ten:-$prev_tenant}"
            if [[ -z "$GRAPH_TENANT_ID" ]]; then
                if (( is_en_lang == 1 )); then
                    printf '  %b[ERROR] Tenant ID cannot be empty.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %b[HATA] Tenant ID boş bırakılamaz.%b\n' "$C_RED" "$C_RESET"
                fi
                continue
            fi

            if (( is_en_lang == 1 )); then
                printf '  %bClient ID (Application ID) [%s] : %b' "$C_YELLOW" "${prev_client_id:-required}" "$C_RESET"
            else
                printf '  %bClient ID (Application ID) [%s] : %b' "$C_YELLOW" "${prev_client_id:-gerekli}" "$C_RESET"
            fi
            local in_cid=""
            IFS= read -r in_cid || return 1
            in_cid="$(trim_str "$in_cid")"
            GRAPH_CLIENT_ID="${in_cid:-$prev_client_id}"
            if [[ -z "$GRAPH_CLIENT_ID" ]]; then
                if (( is_en_lang == 1 )); then
                    printf '  %b[ERROR] Client ID cannot be empty.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %b[HATA] Client ID boş bırakılamaz.%b\n' "$C_RED" "$C_RESET"
                fi
                continue
            fi

            if (( is_en_lang == 1 )); then
                printf '  %bClient Secret (hidden) : %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bClient Secret (görünmez) : %b' "$C_YELLOW" "$C_RESET"
            fi
            IFS= read -rs GRAPH_CLIENT_SECRET || return 1
            printf '\n'
            if [[ -z "$GRAPH_CLIENT_SECRET" ]]; then
                if (( is_en_lang == 1 )); then
                    printf '  %b[ERROR] Client Secret cannot be empty.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %b[HATA] Client Secret boş bırakılamaz.%b\n' "$C_RED" "$C_RESET"
                fi
                continue
            fi

            if (( is_en_lang == 1 )); then
                printf '  %bSender Mailbox (From / UPN) [%s] : %b' "$C_YELLOW" "${prev_from:-e.g. report@company.com}" "$C_RESET"
            else
                printf '  %bGönderici Posta Kutusu (From / UPN) [%s] : %b' "$C_YELLOW" "${prev_from:-ör. rapor@sirket.com}" "$C_RESET"
            fi
            local in_gfrom=""
            IFS= read -r in_gfrom || return 1
            in_gfrom="$(trim_str "$in_gfrom")"
            SMTP_FROM="${in_gfrom:-$prev_from}"
            if [[ -z "$SMTP_FROM" ]]; then
                if (( is_en_lang == 1 )); then
                    printf '  %b[ERROR] Sender mailbox (From) cannot be empty.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %b[HATA] Gönderici posta kutusu (From) boş bırakılamaz.%b\n' "$C_RED" "$C_RESET"
                fi
                continue
            fi

            if (( is_en_lang == 1 )); then
                printf '  %bRecipient Address (To, comma-separated for multiple) [%s] : %b' "$C_YELLOW" "${prev_to:-required}" "$C_RESET"
            else
                printf '  %bAlıcı Adresi (To, çoklu için virgül) [%s] : %b' "$C_YELLOW" "${prev_to:-gerekli}" "$C_RESET"
            fi
            local in_gto=""
            IFS= read -r in_gto || return 1
            in_gto="$(trim_str "$in_gto")"
            SMTP_TO="${in_gto:-$prev_to}"
            if [[ -z "$SMTP_TO" ]]; then
                if (( is_en_lang == 1 )); then
                    printf '  %b[ERROR] At least one recipient email address is required.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %b[HATA] En az bir alıcı e-posta adresi girilmelidir.%b\n' "$C_RED" "$C_RESET"
                fi
                continue
            fi

            if (( is_en_lang == 1 )); then
                printf '\n  %b[*] Verifying Microsoft Graph OAuth2 token and Mail.Send (%s)...%b\n' "$C_CYAN" "$SMTP_FROM" "$C_RESET"
            else
                printf '\n  %b[*] Microsoft Graph OAuth2 token ve Mail.Send bağlantısı doğrulanıyor (%s)...%b\n' "$C_CYAN" "$SMTP_FROM" "$C_RESET"
            fi
            local g_body="${SK_WORKDIR}/graph_test_body.txt"
            local g_err="${SK_WORKDIR}/graph_test.err"
            local g_subj=""
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                g_subj="[Sk-Checker] Microsoft Graph Verification Test ($(hostname 2>/dev/null || echo Linux))"
                {
                    printf 'Sk-Checker (Linux) Microsoft Graph API Verification Test\n\n'
                    printf 'Hostname : %s\n' "$(hostname 2>/dev/null || echo unknown)"
                    printf 'IP       : %s\n' "$(get_linux_host_ip)"
                    printf 'OS       : %s\n' "$(get_linux_os_label)"
                    printf 'Date     : %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')"
                    printf 'Status   : OAuth2 authentication and email delivery succeeded.\n'
                } > "$g_body"
            else
                g_subj="[Sk-Checker] Microsoft Graph Doğrulama Testi ($(hostname 2>/dev/null || echo Linux))"
                {
                    printf 'Sk-Checker (Linux) Microsoft Graph API Doğrulama Testi\n\n'
                    printf 'Ana Makine : %s\n' "$(hostname 2>/dev/null || echo unknown)"
                    printf 'IP         : %s\n' "$(get_linux_host_ip)"
                    printf 'OS         : %s\n' "$(get_linux_os_label)"
                    printf 'Tarih      : %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')"
                    printf 'Durum      : OAuth2 kimlik doğrulaması ve e-posta gönderimi başarıyla tamamlandı.\n'
                } > "$g_body"
            fi

            if send_graph_email "$g_subj" "$g_body" "" "$g_err"; then
                SMTP_ENABLED=1
                save_smtp_config || true
                if (( is_en_lang == 1 )); then
                    printf '  %b[OK] Microsoft Graph verification succeeded! Test email sent and settings saved.%b\n\n' "$C_GREEN" "$C_RESET"
                else
                    printf '  %b[OK] Microsoft Graph doğrulaması başarılı! Test e-postası gönderildi ve ayarlar kaydedildi.%b\n\n' "$C_GREEN" "$C_RESET"
                fi
                return 0
            else
                local err_msg
                if (( is_en_lang == 1 )); then
                    err_msg="$(tail -n 1 "$g_err" 2>/dev/null || echo 'Unknown Graph error')"
                    printf '  %b[ERROR] Microsoft Graph verification failed: %s%b\n\n' "$C_RED" "$err_msg" "$C_RESET"
                    if ! confirm_yes_no "Do you want to re-enter Microsoft Graph credentials?" "Changes were not saved; reports will continue to be written to .log files."; then
                        return 1
                    fi
                else
                    err_msg="$(tail -n 1 "$g_err" 2>/dev/null || echo 'Bilinmeyen Graph hatası')"
                    printf '  %b[HATA] Microsoft Graph doğrulaması başarısız oldu: %s%b\n\n' "$C_RED" "$err_msg" "$C_RESET"
                    if ! confirm_yes_no "Microsoft Graph bilgilerini tekrar girmek ister misiniz?" "Değişiklik kaydedilmedi; raporlar .log dosyasına yazılmaya devam edecek."; then
                        return 1
                    fi
                fi
            fi
        done
    fi

    while true; do
        if (( is_en_lang == 1 )); then
            printf '  %b--- Classic SMTP Email Settings ---%b\n' "$C_CYAN" "$C_RESET"
            printf '  %bSMTP Server [%s] : %b' "$C_YELLOW" "${prev_host:-e.g. smtp.gmail.com}" "$C_RESET"
        else
            printf '  %b--- Klasik SMTP E-Posta Ayarları ---%b\n' "$C_CYAN" "$C_RESET"
            printf '  %bSMTP Sunucusu [%s] : %b' "$C_YELLOW" "${prev_host:-ör. smtp.gmail.com}" "$C_RESET"
        fi
        local in_host=""
        IFS= read -r in_host || return 1
        in_host="$(trim_str "$in_host")"
        SMTP_HOST="${in_host:-$prev_host}"
        if [[ -z "$SMTP_HOST" ]]; then
            if (( is_en_lang == 1 )); then
                printf '  %b[ERROR] SMTP server cannot be empty.%b\n' "$C_RED" "$C_RESET"
            else
                printf '  %b[HATA] SMTP sunucusu boş bırakılamaz.%b\n' "$C_RED" "$C_RESET"
            fi
            continue
        fi

        if (( is_en_lang == 1 )); then
            printf '  %bSMTP Port [%s] : %b' "$C_YELLOW" "$prev_port" "$C_RESET"
        else
            printf '  %bSMTP Portu [%s] : %b' "$C_YELLOW" "$prev_port" "$C_RESET"
        fi
        local in_port=""
        IFS= read -r in_port || return 1
        in_port="$(trim_str "$in_port")"
        SMTP_PORT="${in_port:-$prev_port}"
        if [[ ! "$SMTP_PORT" =~ ^[0-9]+$ ]] || (( SMTP_PORT < 1 || SMTP_PORT > 65535 )); then
            if (( is_en_lang == 1 )); then
                printf '  %b[ERROR] Invalid port number.%b\n' "$C_RED" "$C_RESET"
            else
                printf '  %b[HATA] Geçersiz port numarası.%b\n' "$C_RED" "$C_RESET"
            fi
            continue
        fi

        if (( is_en_lang == 1 )); then
            if confirm_yes_no "Use SSL/TLS encryption? (Yes recommended for 587/465)" "SSL/TLS set to Off."; then
                SMTP_TLS=1
            else
                SMTP_TLS=0
            fi
            printf '  %bSMTP Username [%s] : %b' "$C_YELLOW" "${prev_user:-empty = no auth}" "$C_RESET"
        else
            if confirm_yes_no "SSL/TLS şifreleme kullanılsın mı? (587/465 için Evet önerilir)" "SSL/TLS kapalı olarak ayarlandı."; then
                SMTP_TLS=1
            else
                SMTP_TLS=0
            fi
            printf '  %bSMTP Kullanıcı Adı [%s] : %b' "$C_YELLOW" "${prev_user:-boş = kimliksiz}" "$C_RESET"
        fi
        local in_user=""
        IFS= read -r in_user || return 1
        in_user="$(trim_str "$in_user")"
        SMTP_USER="${in_user:-$prev_user}"

        SMTP_PASS=""
        if [[ -n "$SMTP_USER" ]]; then
            if (( is_en_lang == 1 )); then
                printf '  %bSMTP Password (hidden) : %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bSMTP Şifresi (görünmez) : %b' "$C_YELLOW" "$C_RESET"
            fi
            IFS= read -rs SMTP_PASS || return 1
            printf '\n'
        fi

        local def_from="${prev_from:-${SMTP_USER:-sk-checker}}"
        if (( is_en_lang == 1 )); then
            printf '  %bSender Address (From) [%s] : %b' "$C_YELLOW" "$def_from" "$C_RESET"
        else
            printf '  %bGönderici Adresi (From) [%s] : %b' "$C_YELLOW" "$def_from" "$C_RESET"
        fi
        local in_from=""
        IFS= read -r in_from || return 1
        in_from="$(trim_str "$in_from")"
        SMTP_FROM="${in_from:-$def_from}"

        if (( is_en_lang == 1 )); then
            printf '  %bRecipient Address (To, comma-separated for multiple) [%s] : %b' "$C_YELLOW" "${prev_to:-required}" "$C_RESET"
        else
            printf '  %bAlıcı Adresi (To, çoklu için virgül) [%s] : %b' "$C_YELLOW" "${prev_to:-gerekli}" "$C_RESET"
        fi
        local in_to=""
        IFS= read -r in_to || return 1
        in_to="$(trim_str "$in_to")"
        SMTP_TO="${in_to:-$prev_to}"
        if [[ -z "$SMTP_TO" ]]; then
            if (( is_en_lang == 1 )); then
                printf '  %b[ERROR] At least one recipient email address is required.%b\n' "$C_RED" "$C_RESET"
            else
                printf '  %b[HATA] En az bir alıcı e-posta adresi girilmelidir.%b\n' "$C_RED" "$C_RESET"
            fi
            continue
        fi

        if (( is_en_lang == 1 )); then
            printf '\n  %b[*] Verifying SMTP connection and credentials (%s:%s)...%b\n' "$C_CYAN" "$SMTP_HOST" "$SMTP_PORT" "$C_RESET"
        else
            printf '\n  %b[*] SMTP bağlantısı ve kimlik bilgileri doğrulanıyor (%s:%s)...%b\n' "$C_CYAN" "$SMTP_HOST" "$SMTP_PORT" "$C_RESET"
        fi
        local test_body="${SK_WORKDIR}/smtp_test_body.txt"
        local test_err="${SK_WORKDIR}/smtp_test.err"
        local s_subj=""
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            s_subj="[Sk-Checker] SMTP Verification Test ($(hostname 2>/dev/null || echo Linux))"
            {
                printf 'Sk-Checker (Linux) SMTP Verification Test\n\n'
                printf 'Hostname : %s\n' "$(hostname 2>/dev/null || echo unknown)"
                printf 'IP       : %s\n' "$(get_linux_host_ip)"
                printf 'OS       : %s\n' "$(get_linux_os_label)"
                printf 'Date     : %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')"
                printf 'Status   : SMTP connection and authentication succeeded.\n'
            } > "$test_body"
        else
            s_subj="[Sk-Checker] SMTP Doğrulama Testi ($(hostname 2>/dev/null || echo Linux))"
            {
                printf 'Sk-Checker (Linux) SMTP Doğrulama Testi\n\n'
                printf 'Ana Makine : %s\n' "$(hostname 2>/dev/null || echo unknown)"
                printf 'IP         : %s\n' "$(get_linux_host_ip)"
                printf 'OS         : %s\n' "$(get_linux_os_label)"
                printf 'Tarih      : %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')"
                printf 'Durum      : SMTP bağlantısı ve kimlik doğrulaması başarıyla tamamlandı.\n'
            } > "$test_body"
        fi

        if send_smtp_email "$s_subj" "$test_body" "" "$test_err"; then
            SMTP_ENABLED=1
            save_smtp_config || true
            if (( is_en_lang == 1 )); then
                printf '  %b[OK] SMTP verification succeeded! Test email sent and settings saved.%b\n\n' "$C_GREEN" "$C_RESET"
            else
                printf '  %b[OK] SMTP doğrulaması başarılı! Test e-postası gönderildi ve ayarlar kaydedildi.%b\n\n' "$C_GREEN" "$C_RESET"
            fi
            return 0
        else
            local err_msg
            if (( is_en_lang == 1 )); then
                err_msg="$(tail -n 1 "$test_err" 2>/dev/null || echo 'Unknown SMTP error')"
                printf '  %b[ERROR] SMTP verification failed: %s%b\n\n' "$C_RED" "$err_msg" "$C_RESET"
                if ! confirm_yes_no "Do you want to re-enter SMTP credentials?" "SMTP changes were not saved; reports will continue to be written to .log files."; then
                    return 1
                fi
            else
                err_msg="$(tail -n 1 "$test_err" 2>/dev/null || echo 'Bilinmeyen SMTP hatası')"
                printf '  %b[HATA] SMTP doğrulaması başarısız oldu: %s%b\n\n' "$C_RED" "$err_msg" "$C_RESET"
                if ! confirm_yes_no "SMTP bilgilerini tekrar girmek ister misiniz?" "SMTP değişikliği kaydedilmedi; raporlar .log dosyasına yazılmaya devam edecek."; then
                    return 1
                fi
            fi
        fi
    done
}

# Alıcı listesine e-posta ekler veya çıkarır ($1=add|remove, $2=girdi)
# Başarılıysa 0 ve SMTP_TO güncellenip kaydedilir; hata/uyarıda 1 döner
linux_modify_mail_recipients() {
    local action="$1"
    local raw_input="$2"

    load_smtp_config || return 1
    is_mail_config_active || return 1

    local cur_list=()
    local item
    local old_ifs="$IFS"
    IFS=','
    for item in ${SMTP_TO//;/,}; do
        item="$(trim_str "$item")"
        [[ -n "$item" ]] && cur_list+=( "$item" )
    done
    IFS="$old_ifs"

    if [[ "$action" == "add" ]]; then
        local added=() skipped=() invalid=()
        IFS=','
        for item in ${raw_input//;/,}; do
            item="$(trim_str "$item")"
            [[ -z "$item" ]] && continue
            if [[ ! "$item" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
                invalid+=( "$item" )
                continue
            fi
            local exists=0 ex
            for ex in "${cur_list[@]+"${cur_list[@]}"}"; do
                if [[ "${ex,,}" == "${item,,}" ]]; then
                    exists=1
                    break
                fi
            done
            if [[ "$exists" -eq 1 ]]; then
                skipped+=( "$item" )
            else
                cur_list+=( "$item" )
                added+=( "$item" )
            fi
        done
        IFS="$old_ifs"

        if (( ${#invalid[@]} > 0 )); then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %b[WARN] Invalid email address skipped: %s%b\n' "$C_YELLOW" "${invalid[*]}" "$C_RESET"
            else
                printf '  %b[UYARI] Geçersiz e-posta adresi atlandı: %s%b\n' "$C_YELLOW" "${invalid[*]}" "$C_RESET"
            fi
        fi
        if (( ${#skipped[@]} > 0 )); then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %b[INFO] Already in list: %s%b\n' "$C_DARKGRAY" "${skipped[*]}" "$C_RESET"
            else
                printf '  %b[BİLGİ] Zaten listede mevcut: %s%b\n' "$C_DARKGRAY" "${skipped[*]}" "$C_RESET"
            fi
        fi
        if (( ${#added[@]} == 0 )); then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %b[INFO] No new recipients added.%b\n' "$C_YELLOW" "$C_RESET"
            else
                printf '  %b[BİLGİ] Yeni alıcı eklenmedi.%b\n' "$C_YELLOW" "$C_RESET"
            fi
            return 1
        fi

        local IFS=','
        SMTP_TO="${cur_list[*]}"
        IFS="$old_ifs"
        save_smtp_config || return 1
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[OK] Recipient(s) added: %s%b\n' "$C_GREEN" "${added[*]}" "$C_RESET"
        else
            printf '  %b[OK] Alıcı(lar) eklendi: %s%b\n' "$C_GREEN" "${added[*]}" "$C_RESET"
        fi
        return 0
    elif [[ "$action" == "remove" ]]; then
        local target
        target="$(trim_str "$raw_input")"
        [[ -z "$target" ]] && return 1

        if (( ${#cur_list[@]} <= 1 )); then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %b[WARN] At least 1 recipient must remain. To disable email completely, use [4] Remove from the menu.%b\n' "$C_YELLOW" "$C_RESET"
            else
                printf '  %b[UYARI] En az 1 alıcı kalmalıdır. E-postayı tamamen kapatmak için menüden [4] Kaldır seçeneğini kullanın.%b\n' "$C_YELLOW" "$C_RESET"
            fi
            return 1
        fi

        local new_list=() removed="" idx=0
        if [[ "$target" =~ ^[0-9]+$ ]] && (( target >= 1 && target <= ${#cur_list[@]} )); then
            local i
            for (( i = 0; i < ${#cur_list[@]}; i++ )); do
                if (( i + 1 == target )); then
                    removed="${cur_list[$i]}"
                else
                    new_list+=( "${cur_list[$i]}" )
                fi
            done
        else
            local ex
            for ex in "${cur_list[@]}"; do
                if [[ "${ex,,}" == "${target,,}" ]]; then
                    removed="$ex"
                else
                    new_list+=( "$ex" )
                fi
            done
        fi

        if [[ -z "$removed" ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %b[WARN] Specified recipient was not found in the list: %s%b\n' "$C_YELLOW" "$target" "$C_RESET"
            else
                printf '  %b[UYARI] Belirtilen alıcı listede bulunamadı: %s%b\n' "$C_YELLOW" "$target" "$C_RESET"
            fi
            return 1
        fi

        local IFS=','
        SMTP_TO="${new_list[*]}"
        IFS="$old_ifs"
        save_smtp_config || return 1
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[OK] Recipient removed from list: %s%b\n' "$C_GREEN" "$removed" "$C_RESET"
        else
            printf '  %b[OK] Alıcı listeden çıkarıldı: %s%b\n' "$C_GREEN" "$removed" "$C_RESET"
        fi
        return 0
    fi
    return 1
}

# Alıcı ekleme / çıkarma alt menüsü
run_linux_recipients_menu() {
    local line="========================================================================"
    while true; do
        load_smtp_config || true
        if ! is_mail_config_active; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '\n  %b[WARN] No active SMTP / Microsoft Graph configuration found. Configure it first via [1].%b\n' "$C_YELLOW" "$C_RESET"
            else
                printf '\n  %b[UYARI] Kayıtlı aktif SMTP / Microsoft Graph ayarı bulunamadı. Önce [1] ile ekleyin.%b\n' "$C_YELLOW" "$C_RESET"
            fi
            return 0
        fi

        local cur_list=() item
        local old_ifs="$IFS"
        IFS=','
        for item in ${SMTP_TO//;/,}; do
            item="$(trim_str "$item")"
            [[ -n "$item" ]] && cur_list+=( "$item" )
        done
        IFS="$old_ifs"

        printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '%b                   EMAIL RECIPIENT LIST MANAGEMENT                      %b\n' "$C_WHITE" "$C_RESET"
            printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
            printf '  %bSaved Recipients (%d):%b\n' "$C_GRAY" "${#cur_list[@]}" "$C_RESET"
        else
            printf '%b                    E-POSTA ALICI LİSTESİ YÖNETİMİ                      %b\n' "$C_WHITE" "$C_RESET"
            printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
            printf '  %bKayıtlı Alıcılar (%d):%b\n' "$C_GRAY" "${#cur_list[@]}" "$C_RESET"
        fi
        local i
        for (( i = 0; i < ${#cur_list[@]}; i++ )); do
            printf '    %b%d.%b %s\n' "$C_GREEN" "$(( i + 1 ))" "$C_RESET" "${cur_list[$i]}"
        done
        printf '%b%s%b\n' "$C_DARKGRAY" "  --------------------------------------------------------------------" "$C_RESET"
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[1] Add Recipient (single or comma-separated)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[2] Remove Recipient (by number or email address)%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[0] Back to Email Menu%b\n\n' "$C_DARKGRAY" "$C_RESET"
        else
            printf '  %b[1] Alıcı Ekle (tekli veya virgülle çoklu)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[2] Alıcı Çıkar (numara veya e-posta adresiyle)%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[0] E-Posta Menüsüne Dön%b\n\n' "$C_DARKGRAY" "$C_RESET"
        fi

        local rc_ch=""
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %bYour choice (0-2): %b' "$C_YELLOW" "$C_RESET"
        else
            printf '  %bSeçiminiz (0-2): %b' "$C_YELLOW" "$C_RESET"
        fi
        IFS= read -r rc_ch || return 0
        rc_ch="$(trim_str "$rc_ch")"
        case "$rc_ch" in
            1)
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf '  %bEmail address to add (comma-separated for multiple, blank to cancel): %b' "$C_YELLOW" "$C_RESET"
                else
                    printf '  %bEklenecek e-posta adresi (çoklu için virgül, iptal için boş): %b' "$C_YELLOW" "$C_RESET"
                fi
                local in_add=""
                IFS= read -r in_add || return 0
                in_add="$(trim_str "$in_add")"
                [[ -n "$in_add" ]] && linux_modify_mail_recipients "add" "$in_add" || true
                ;;
            2)
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf '  %bRecipient number or email address to remove (blank to cancel): %b' "$C_YELLOW" "$C_RESET"
                else
                    printf '  %bÇıkarılacak alıcı numarası veya e-posta adresi (iptal için boş): %b' "$C_YELLOW" "$C_RESET"
                fi
                local in_rem=""
                IFS= read -r in_rem || return 0
                in_rem="$(trim_str "$in_rem")"
                [[ -n "$in_rem" ]] && linux_modify_mail_recipients "remove" "$in_rem" || true
                ;;
            0)
                return 0
                ;;
            *)
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf '  %bPlease enter 0, 1, or 2.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0, 1 veya 2 girin.%b\n' "$C_RED" "$C_RESET"
                fi
                ;;
        esac
    done
}

# Ayrı E-Posta (SMTP / Microsoft Graph) yönetim alt menüsü (Ekle / Değiştir / Alıcı Yönet / Test Et / Kaldır)
run_linux_smtp_menu() {
    local line="========================================================================"
    while true; do
        load_smtp_config || true
        printf '\n%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '%b               EMAIL SETTINGS MENU (SMTP / MS GRAPH)                    %b\n' "$C_WHITE" "$C_RESET"
        else
            printf '%b              E-POSTA AYARLARI MENÜSÜ (SMTP / MS GRAPH)                 %b\n' "$C_WHITE" "$C_RESET"
        fi
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if is_mail_config_active; then
            if [[ "${MAIL_PROVIDER:-smtp}" == "graph" ]]; then
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf '  %bStatus    : %bActive (Microsoft Graph API - Verified)%b\n' "$C_GRAY" "$C_GREEN" "$C_RESET"
                    printf '  %bTenant    : %s  |  Client ID: %s%b\n' "$C_WHITE" "$GRAPH_TENANT_ID" "$GRAPH_CLIENT_ID" "$C_RESET"
                    printf '  %bSender    : %s  |  To: %s%b\n' "$C_WHITE" "${SMTP_FROM:--}" "${SMTP_TO:--}" "$C_RESET"
                else
                    printf '  %bDurum     : %bAktif (Microsoft Graph API - Doğrulanmış)%b\n' "$C_GRAY" "$C_GREEN" "$C_RESET"
                    printf '  %bTenant    : %s  |  Client ID: %s%b\n' "$C_WHITE" "$GRAPH_TENANT_ID" "$GRAPH_CLIENT_ID" "$C_RESET"
                    printf '  %bGönderici : %s  |  Alıcı: %s%b\n' "$C_WHITE" "${SMTP_FROM:--}" "${SMTP_TO:--}" "$C_RESET"
                fi
            else
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf '  %bStatus    : %bActive (Classic SMTP - Verified)%b\n' "$C_GRAY" "$C_GREEN" "$C_RESET"
                    printf '  %bServer    : %s:%s (TLS/SSL: %s)%b\n' "$C_WHITE" "$SMTP_HOST" "${SMTP_PORT:-587}" "$( [[ "${SMTP_TLS:-1}" -eq 1 ]] && echo 'On' || echo 'Off' )" "$C_RESET"
                    printf '  %bSender    : %s  |  To: %s%b\n' "$C_WHITE" "${SMTP_FROM:--}" "${SMTP_TO:--}" "$C_RESET"
                else
                    printf '  %bDurum     : %bAktif (Klasik SMTP - Doğrulanmış)%b\n' "$C_GRAY" "$C_GREEN" "$C_RESET"
                    printf '  %bSunucu    : %s:%s (TLS/SSL: %s)%b\n' "$C_WHITE" "$SMTP_HOST" "${SMTP_PORT:-587}" "$( [[ "${SMTP_TLS:-1}" -eq 1 ]] && echo 'Açık' || echo 'Kapalı' )" "$C_RESET"
                    printf '  %bGönderici : %s  |  Alıcı: %s%b\n' "$C_WHITE" "${SMTP_FROM:--}" "${SMTP_TO:--}" "$C_RESET"
                fi
            fi
        else
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bStatus    : %bDisabled (Reports are written only to .log files)%b\n' "$C_GRAY" "$C_YELLOW" "$C_RESET"
            else
                printf '  %bDurum     : %bKapalı (Raporlar yalnızca .log dosyasına yazılır)%b\n' "$C_GRAY" "$C_YELLOW" "$C_RESET"
            fi
        fi
        printf '%b%s%b\n' "$C_DARKGRAY" "  --------------------------------------------------------------------" "$C_RESET"
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[1] Configure / Update Email Settings (SMTP or Microsoft Graph)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[2] Add / Remove Recipients (Manage Recipient List)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[3] Send Test Email with Current Settings%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[4] Remove / Disable Email Settings%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[0] Back to Scheduled Task Menu%b\n\n' "$C_DARKGRAY" "$C_RESET"
        else
            printf '  %b[1] E-Posta Ayarı Gir / Değiştir (SMTP veya Microsoft Graph)%b\n' "$C_WHITE" "$C_RESET"
            printf '  %b[2] Alıcı Ekle / Çıkar (Alıcı Listesini Yönet)%b\n' "$C_GREEN" "$C_RESET"
            printf '  %b[3] Mevcut Ayarlarla Test E-Postası Gönder%b\n' "$C_CYAN" "$C_RESET"
            printf '  %b[4] E-Posta Ayarlarını Kaldır / Devre Dışı Bırak%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b[0] Zamanlanmış Görev Menüsüne Dön%b\n\n' "$C_DARKGRAY" "$C_RESET"
        fi

        local sc=""
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %bYour choice (0-4): %b' "$C_YELLOW" "$C_RESET"
        else
            printf '  %bSeçiminiz (0-4): %b' "$C_YELLOW" "$C_RESET"
        fi
        IFS= read -r sc || return 0
        sc="$(trim_str "$sc")"
        case "$sc" in
            1)
                printf '\n'
                prompt_and_verify_smtp 1 || true
                ;;
            2)
                run_linux_recipients_menu
                ;;
            3)
                printf '\n'
                if ! load_smtp_config || ! is_mail_config_active; then
                    if [[ "${SK_LANG:-tr}" == "en" ]]; then
                        printf '  %b[WARN] No active SMTP / Microsoft Graph configuration found. Configure it first via [1].%b\n' "$C_YELLOW" "$C_RESET"
                    else
                        printf '  %b[UYARI] Kayıtlı aktif SMTP / Microsoft Graph ayarı bulunamadı. Önce [1] ile ekleyin.%b\n' "$C_YELLOW" "$C_RESET"
                    fi
                else
                    if [[ "${MAIL_PROVIDER:-smtp}" == "graph" ]]; then
                        if [[ "${SK_LANG:-tr}" == "en" ]]; then
                            printf '  %b[*] Sending test email (Microsoft Graph: %s -> %s)...%b\n' "$C_CYAN" "$SMTP_FROM" "$SMTP_TO" "$C_RESET"
                        else
                            printf '  %b[*] Test e-postası gönderiliyor (Microsoft Graph: %s -> %s)...%b\n' "$C_CYAN" "$SMTP_FROM" "$SMTP_TO" "$C_RESET"
                        fi
                    else
                        if [[ "${SK_LANG:-tr}" == "en" ]]; then
                            printf '  %b[*] Sending test email (SMTP: %s:%s -> %s)...%b\n' "$C_CYAN" "$SMTP_HOST" "$SMTP_PORT" "$SMTP_TO" "$C_RESET"
                        else
                            printf '  %b[*] Test e-postası gönderiliyor (SMTP: %s:%s -> %s)...%b\n' "$C_CYAN" "$SMTP_HOST" "$SMTP_PORT" "$SMTP_TO" "$C_RESET"
                        fi
                    fi
                    local tb="${SK_WORKDIR}/smtp_manual_test.txt"
                    local te="${SK_WORKDIR}/smtp_manual_test.err"
                    local m_subj=""
                    if [[ "${SK_LANG:-tr}" == "en" ]]; then
                        m_subj="[Sk-Checker] Manual Email Test ($(hostname 2>/dev/null || echo Linux))"
                        {
                            printf 'Sk-Checker (Linux) Manual Email Test\n\n'
                            printf 'Hostname : %s\n' "$(hostname 2>/dev/null || echo unknown)"
                            printf 'IP       : %s\n' "$(get_linux_host_ip)"
                            printf 'OS       : %s\n' "$(get_linux_os_label)"
                            printf 'Date     : %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')"
                            printf 'Status   : Current email configuration is working properly.\n'
                        } > "$tb"
                    else
                        m_subj="[Sk-Checker] Manuel E-Posta Testi ($(hostname 2>/dev/null || echo Linux))"
                        {
                            printf 'Sk-Checker (Linux) Manuel E-Posta Testi\n\n'
                            printf 'Ana Makine : %s\n' "$(hostname 2>/dev/null || echo unknown)"
                            printf 'IP         : %s\n' "$(get_linux_host_ip)"
                            printf 'OS         : %s\n' "$(get_linux_os_label)"
                            printf 'Tarih      : %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')"
                            printf 'Durum      : Mevcut e-posta yapılandırması sorunsuz çalışıyor.\n'
                        } > "$tb"
                    fi
                    if send_smtp_email "$m_subj" "$tb" "" "$te"; then
                        if [[ "${SK_LANG:-tr}" == "en" ]]; then
                            printf '  %b[OK] Test email sent successfully: %s%b\n' "$C_GREEN" "$SMTP_TO" "$C_RESET"
                        else
                            printf '  %b[OK] Test e-postası başarıyla gönderildi: %s%b\n' "$C_GREEN" "$SMTP_TO" "$C_RESET"
                        fi
                    else
                        local em
                        if [[ "${SK_LANG:-tr}" == "en" ]]; then
                            em="$(tail -n 1 "$te" 2>/dev/null || echo 'Unknown email error')"
                            printf '  %b[ERROR] Failed to send test email: %s%b\n' "$C_RED" "$em" "$C_RESET"
                        else
                            em="$(tail -n 1 "$te" 2>/dev/null || echo 'Bilinmeyen e-posta hatası')"
                            printf '  %b[HATA] Test e-postası gönderilemedi: %s%b\n' "$C_RED" "$em" "$C_RESET"
                        fi
                    fi
                fi
                ;;
            4)
                printf '\n'
                SMTP_ENABLED=0; MAIL_PROVIDER="smtp"; SMTP_HOST=""; SMTP_PORT="587"; SMTP_TLS=1; SMTP_USER=""; SMTP_PASS=""; SMTP_FROM=""; SMTP_TO=""
                GRAPH_TENANT_ID=""; GRAPH_CLIENT_ID=""; GRAPH_CLIENT_SECRET=""
                save_smtp_config || true
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf '  %b[OK] Email (SMTP / Graph) settings removed. Scheduled tasks will only write .log files.%b\n' "$C_GREEN" "$C_RESET"
                else
                    printf '  %b[OK] E-posta (SMTP / Graph) ayarları kaldırıldı. Düzenli görevler yalnızca .log dosyası yazacaktır.%b\n' "$C_GREEN" "$C_RESET"
                fi
                ;;
            0)
                printf '\n'
                return 0
                ;;
            *)
                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                    printf '  %bPlease enter a value between 0 and 4.%b\n' "$C_RED" "$C_RESET"
                else
                    printf '  %bLütfen 0 ile 4 arasında bir değer girin.%b\n' "$C_RED" "$C_RESET"
                fi
                ;;
        esac
    done
}

# 5 alanlı standart crontab ifadesi üretir
build_cron_expression() {
    local freq="$1"
    local hour="${2:-0}"
    local minute="${3:-0}"
    local dow="${4:-1}"
    local dom="${5:-1}"

    if [[ "$freq" == "every10m" ]]; then
        printf '*/10 * * * *'
        return 0
    fi

    # Başındaki sıfırları temizle (08 -> 8, 00 -> 0)
    hour="$(( 10#$hour ))"
    minute="$(( 10#$minute ))"

    case "$freq" in
        daily)
            printf '%d %d * * *' "$minute" "$hour"
            ;;
        weekly)
            [[ "$dow" == "7" ]] && dow="0"
            printf '%d %d * * %d' "$minute" "$hour" "$(( 10#$dow ))"
            ;;
        monthly)
            printf '%d %d %d * *' "$minute" "$hour" "$(( 10#$dom ))"
            ;;
        *)
            return 1
            ;;
    esac
}

# Crontab girdisini kurar veya günceller (diğer cron işlerini bozmaz)
install_linux_cron_job() {
    local cron_expr="$1"
    local with_mail="${2:-0}"
    local task_mode="${3:-scan_update}"
    local dmz_url="${4:-}"

    local bash_bin
    bash_bin="$(command -v bash 2>/dev/null || echo '/usr/bin/env bash')"
    local mail_flag=""
    [[ "$with_mail" -eq 1 ]] && mail_flag=" --send-mail"

    local mode_flags="--auto-install --auto-update-containers"
    if [[ "$task_mode" == "scan_only" ]]; then
        mode_flags="--skip-update-prompt"
    fi

    local net_flag=" --direct-internet"
    if [[ "$dmz_url" == "__LOCAL_MANUAL__" ]]; then
        net_flag=" --local-cve-db"
    elif [[ -n "$dmz_url" ]]; then
        net_flag=" --dmz-server \"${dmz_url}\""
    fi

    local cron_line="${cron_expr} ${bash_bin} \"${SK_ROOT_DIR}/modules/sk-checker.sh\" -y --skip-menu --scheduled-run ${mode_flags}${net_flag}${mail_flag} >/dev/null 2>&1 ${SK_CRON_MARKER}"

    if ! has_cmd crontab; then
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[WARN] crontab command not found on this system. Add the following line manually to your cron configuration:%b\n' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[UYARI] Sistemde crontab komutu bulunamadı. Aşağıdaki satırı cron yapınıza manuel ekleyin:%b\n' "$C_YELLOW" "$C_RESET"
        fi
        printf '  %b%s%b\n\n' "$C_WHITE" "$cron_line" "$C_RESET"
        return 1
    fi

    local cur_cron="${SK_WORKDIR}/current_crontab.txt"
    local new_cron="${SK_WORKDIR}/new_crontab.txt"
    crontab -l 2>/dev/null > "$cur_cron" || : > "$cur_cron"

    grep -Fv "$SK_CRON_MARKER" "$cur_cron" > "$new_cron" 2>/dev/null || : > "$new_cron"
    printf '%s\n' "$cron_line" >> "$new_cron"

    if crontab "$new_cron" 2>/dev/null; then
        SK_INSTALLED_CRON_LINE="$cron_line"
        return 0
    else
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[ERROR] Failed to update crontab (check permissions or cron service).%b\n' "$C_RED" "$C_RESET"
            printf '  %bLine to add manually: %s%b\n\n' "$C_DARKGRAY" "$cron_line" "$C_RESET"
        else
            printf '  %b[HATA] Crontab güncellenemedi (yetki veya cron servisini kontrol edin).%b\n' "$C_RED" "$C_RESET"
            printf '  %bManuel eklemek için satır: %s%b\n\n' "$C_DARKGRAY" "$cron_line" "$C_RESET"
        fi
        return 1
    fi
}

remove_linux_cron_job() {
    if ! has_cmd crontab; then
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[WARN] crontab command not found.%b\n\n' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[UYARI] crontab komutu bulunamadı.%b\n\n' "$C_YELLOW" "$C_RESET"
        fi
        return 1
    fi
    local cur_cron="${SK_WORKDIR}/current_crontab.txt"
    local new_cron="${SK_WORKDIR}/new_crontab.txt"
    crontab -l 2>/dev/null > "$cur_cron" || : > "$cur_cron"
    if ! grep -Fq "$SK_CRON_MARKER" "$cur_cron" 2>/dev/null; then
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[INFO] No registered Sk-Checker crontab task found.%b\n\n' "$C_YELLOW" "$C_RESET"
        else
            printf '  %b[BİLGİ] Kayıtlı Sk-Checker crontab görevi bulunamadı.%b\n\n' "$C_YELLOW" "$C_RESET"
        fi
        return 0
    fi
    grep -Fv "$SK_CRON_MARKER" "$cur_cron" > "$new_cron" 2>/dev/null || : > "$new_cron"
    if crontab "$new_cron" 2>/dev/null; then
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %b[OK] Sk-Checker crontab task removed.%b\n\n' "$C_GREEN" "$C_RESET"
        else
            printf '  %b[OK] Sk-Checker crontab görevi kaldırıldı.%b\n\n' "$C_GREEN" "$C_RESET"
        fi
        return 0
    fi
    return 1
}

# Sistemde aktif bir Sk-Checker crontab görevi olup olmadığını kontrol eder ve özetini çıkarır
get_linux_active_cron_job() {
    SK_ACTIVE_CRON_LINE=""
    SK_ACTIVE_CRON_SUMMARY=""
    has_cmd crontab || return 1

    local matched=""
    matched="$(crontab -l 2>/dev/null | grep -F "$SK_CRON_MARKER" | head -n 1 || true)"
    [[ -z "$matched" ]] && return 1

    local is_en_c=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_c=1
    SK_ACTIVE_CRON_LINE="$matched"
    local f1 f2 f3 f4 f5 _rest
    read -r f1 f2 f3 f4 f5 _rest <<< "$matched"
    if [[ "$f1" == "*/10" && "$f2" == "*" && "$f3" == "*" && "$f4" == "*" && "$f5" == "*" ]]; then
        if (( is_en_c == 1 )); then SK_ACTIVE_CRON_SUMMARY="Every 10 Minutes (Test) [*/10 * * * *]"; else SK_ACTIVE_CRON_SUMMARY="Her 10 Dakikada Bir (Test) [*/10 * * * *]"; fi
    elif [[ "$f3" == "*" && "$f4" == "*" && "$f5" == "*" ]]; then
        if (( is_en_c == 1 )); then
            SK_ACTIVE_CRON_SUMMARY="$(printf 'Daily - %02d:%02d [%s %s * * *]' "${f2:-0}" "${f1:-0}" "$f1" "$f2")"
        else
            SK_ACTIVE_CRON_SUMMARY="$(printf 'Günlük - %02d:%02d [%s %s * * *]' "${f2:-0}" "${f1:-0}" "$f1" "$f2")"
        fi
    elif [[ "$f3" == "*" && "$f4" == "*" && "$f5" != "*" ]]; then
        local d_name="$f5"
        if (( is_en_c == 1 )); then
            case "$f5" in
                0|7) d_name="Sunday" ;;
                1) d_name="Monday" ;;
                2) d_name="Tuesday" ;;
                3) d_name="Wednesday" ;;
                4) d_name="Thursday" ;;
                5) d_name="Friday" ;;
                6) d_name="Saturday" ;;
            esac
            SK_ACTIVE_CRON_SUMMARY="$(printf 'Weekly (%s) - %02d:%02d [%s %s * * %s]' "$d_name" "${f2:-0}" "${f1:-0}" "$f1" "$f2" "$f5")"
        else
            case "$f5" in
                0|7) d_name="Pazar" ;;
                1) d_name="Pazartesi" ;;
                2) d_name="Salı" ;;
                3) d_name="Çarşamba" ;;
                4) d_name="Perşembe" ;;
                5) d_name="Cuma" ;;
                6) d_name="Cumartesi" ;;
            esac
            SK_ACTIVE_CRON_SUMMARY="$(printf 'Haftalık (%s) - %02d:%02d [%s %s * * %s]' "$d_name" "${f2:-0}" "${f1:-0}" "$f1" "$f2" "$f5")"
        fi
    elif [[ "$f3" != "*" && "$f4" == "*" && "$f5" == "*" ]]; then
        if (( is_en_c == 1 )); then
            SK_ACTIVE_CRON_SUMMARY="$(printf 'Monthly (Day %s) - %02d:%02d [%s %s %s * *]' "$f3" "${f2:-0}" "${f1:-0}" "$f1" "$f2" "$f3")"
        else
            SK_ACTIVE_CRON_SUMMARY="$(printf 'Aylık (Ayın %s. günü) - %02d:%02d [%s %s %s * *]' "$f3" "${f2:-0}" "${f1:-0}" "$f1" "$f2" "$f3")"
        fi
    else
        SK_ACTIVE_CRON_SUMMARY="${f1} ${f2} ${f3} ${f4} ${f5}"
    fi
    local mode_tag="" net_tag=""
    if [[ "$matched" == *"--local-cve-db"* ]]; then
        net_tag=" | Local CVE DB"
    elif [[ "$matched" =~ --dmz-server[[:space:]]+\"?([^[:space:]\"]+)\"? ]]; then
        net_tag=" | DMZ: ${BASH_REMATCH[1]}"
    fi
    if (( is_en_c == 1 )); then
        mode_tag="Scan + Update"
        if [[ "$matched" == *"--skip-update-prompt"* || "$matched" == *"--scan-only"* ]]; then
            mode_tag="Scan Only"
        fi
        SK_ACTIVE_CRON_SUMMARY="${SK_ACTIVE_CRON_SUMMARY} | Mode: ${mode_tag}${net_tag}"
    else
        mode_tag="Tarama + Güncelleme"
        if [[ "$matched" == *"--skip-update-prompt"* || "$matched" == *"--scan-only"* ]]; then
            mode_tag="Sadece Tarama"
        fi
        SK_ACTIVE_CRON_SUMMARY="${SK_ACTIVE_CRON_SUMMARY} | Mod: ${mode_tag}${net_tag}"
    fi
    return 0
}

# Etkileşimli Linux Crontab + SMTP kurulum sihirbazı
run_linux_schedule_wizard() {
    local line="========================================================================"
    local freq="" freq_label="" dow="1" dom="1" ch="" is_modify=0

    while true; do
        load_smtp_config || true
        if declare -F load_dmz_client_config >/dev/null 2>&1; then
            load_dmz_client_config || true
        fi
        local has_active_job=0
        if get_linux_active_cron_job; then
            has_active_job=1
        fi

        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '%b              SCHEDULED TASK SETUP (LINUX CRONTAB)                      %b\n' "$C_WHITE" "$C_RESET"
        else
            printf '%b            ZAMANLANMIŞ GÖREV KURULUMU (LINUX CRONTAB)                  %b\n' "$C_WHITE" "$C_RESET"
        fi
        printf '%b%s%b\n' "$C_CYAN" "$line" "$C_RESET"
        if [[ "$has_active_job" -eq 1 ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bActive Task : %bActive -> %s%b\n' "$C_GRAY" "$C_GREEN" "$SK_ACTIVE_CRON_SUMMARY" "$C_RESET"
            else
                printf '  %bMevcut Görev: %bAktif -> %s%b\n' "$C_GRAY" "$C_GREEN" "$SK_ACTIVE_CRON_SUMMARY" "$C_RESET"
            fi
        else
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bActive Task : %bNo scheduled task installed%b\n' "$C_GRAY" "$C_DARKGRAY" "$C_RESET"
            else
                printf '  %bMevcut Görev: %bKurulu zamanlanmış görev yok%b\n' "$C_GRAY" "$C_DARKGRAY" "$C_RESET"
            fi
        fi
        if [[ "${SK_NET_MODE:-direct}" == "local_manual" ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bCVE Source  : %bLocal / Manual Offline Repo (dmz-data/)%b\n' "$C_GRAY" "$C_YELLOW" "$C_RESET"
            else
                printf '  %bCVE Kaynağı : %bYerel / Manuel Çevrimdışı Depo (dmz-data/)%b\n' "$C_GRAY" "$C_YELLOW" "$C_RESET"
            fi
        elif [[ "${SK_NET_MODE:-direct}" == "dmz" && -n "${SK_DMZ_URL:-}" ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bCVE Source  : %bIntranet / DMZ -> %s%b\n' "$C_GRAY" "$C_CYAN" "$SK_DMZ_URL" "$C_RESET"
            else
                printf '  %bCVE Kaynağı : %bİntranet / DMZ -> %s%b\n' "$C_GRAY" "$C_CYAN" "$SK_DMZ_URL" "$C_RESET"
            fi
        else
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bCVE Source  : %bDirect Internet%b\n' "$C_GRAY" "$C_GREEN" "$C_RESET"
            else
                printf '  %bCVE Kaynağı : %bDoğrudan İnternet%b\n' "$C_GRAY" "$C_GREEN" "$C_RESET"
            fi
        fi
        if is_mail_config_active; then
            if [[ "${MAIL_PROVIDER:-smtp}" == "graph" ]]; then
                printf '  %bEmail       : %bActive (Microsoft Graph) -> %s (%s)%b\n\n' "$C_GRAY" "$C_GREEN" "$SMTP_TO" "$SMTP_FROM" "$C_RESET"
            else
                printf '  %bEmail       : %bActive (SMTP) -> %s (%s:%s)%b\n\n' "$C_GRAY" "$C_GREEN" "$SMTP_TO" "$SMTP_HOST" "$SMTP_PORT" "$C_RESET"
            fi
        else
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bEmail       : %bDisabled (logs only)%b\n\n' "$C_GRAY" "$C_YELLOW" "$C_RESET"
            else
                printf '  %bMevcut Mail : %bKapalı (yalnızca .log dosyası yazılır)%b\n\n' "$C_GRAY" "$C_YELLOW" "$C_RESET"
            fi
        fi

        if [[ "$has_active_job" -eq 1 ]]; then
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bSELECT ACTION:%b\n' "$C_YELLOW" "$C_RESET"
                printf '  %b[1] Modify / Update Existing Scheduled Task%b\n' "$C_GREEN" "$C_RESET"
                printf '  %b[2] Manage Email / SMTP Settings (SMTP & Microsoft Graph)%b\n' "$C_CYAN" "$C_RESET"
                printf '  %b[3] Remove Existing Scheduled Task%b\n' "$C_YELLOW" "$C_RESET"
                printf '  %b[0] Cancel / Exit%b\n\n' "$C_DARKGRAY" "$C_RESET"
                printf '  %bYour choice (0-3): %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bİŞLEM SEÇİN:%b\n' "$C_YELLOW" "$C_RESET"
                printf '  %b[1] Mevcut Zamanlanmış Görevi Değiştir / Güncelle%b\n' "$C_GREEN" "$C_RESET"
                printf '  %b[2] E-Posta / SMTP Ayarlarını Yönet (SMTP & Microsoft Graph)%b\n' "$C_CYAN" "$C_RESET"
                printf '  %b[3] Mevcut Zamanlanmış Görevi Kaldır%b\n' "$C_YELLOW" "$C_RESET"
                printf '  %b[0] İptal / Çıkış%b\n\n' "$C_DARKGRAY" "$C_RESET"
                printf '  %bSeçiminiz (0-3): %b' "$C_YELLOW" "$C_RESET"
            fi
            IFS= read -r ch || return 0
            ch="$(trim_str "$ch")"
            case "$ch" in
                1)
                    is_modify=1
                    if [[ "${SK_LANG:-tr}" == "en" ]]; then
                        printf '\n  %bSELECT NEW SCHEDULE FREQUENCY:%b\n' "$C_YELLOW" "$C_RESET"
                        printf '  %b[1] Daily Task               (Every day at specified time)%b\n' "$C_WHITE" "$C_RESET"
                        printf '  %b[2] Weekly Task              (On selected weekday and time)%b\n' "$C_WHITE" "$C_RESET"
                        printf '  %b[3] Monthly Task             (On selected day of month and time)%b\n' "$C_WHITE" "$C_RESET"
                        printf '  %b[4] Every 10 Minutes (Test)  (Runs automatically every 10 minutes)%b\n' "$C_GREEN" "$C_RESET"
                        printf '  %b[0] Go Back%b\n\n' "$C_DARKGRAY" "$C_RESET"
                    else
                        printf '\n  %bYENİ ÇALIŞMA SIKLIĞINI SEÇİN:%b\n' "$C_YELLOW" "$C_RESET"
                        printf '  %b[1] Günlük Görev             (Her gün belirlenen saatte)%b\n' "$C_WHITE" "$C_RESET"
                        printf '  %b[2] Haftalık Görev           (Haftanın seçilen günü ve saatinde)%b\n' "$C_WHITE" "$C_RESET"
                        printf '  %b[3] Aylık Görev              (Ayın seçilen günü ve saatinde)%b\n' "$C_WHITE" "$C_RESET"
                        printf '  %b[4] 10 Dakikada Bir (Test)   (Her 10 dakikada bir otomatik çalışır)%b\n' "$C_GREEN" "$C_RESET"
                        printf '  %b[0] Geri Dön%b\n\n' "$C_DARKGRAY" "$C_RESET"
                    fi
                    local mch=""
                    while true; do
                        if [[ "${SK_LANG:-tr}" == "en" ]]; then
                            printf '  %bNew frequency choice (0-4): %b' "$C_YELLOW" "$C_RESET"
                        else
                            printf '  %bYeni sıklık seçiminiz (0-4): %b' "$C_YELLOW" "$C_RESET"
                        fi
                        IFS= read -r mch || return 0
                        mch="$(trim_str "$mch")"
                        case "$mch" in
                            1) freq="daily";    if [[ "${SK_LANG:-tr}" == "en" ]]; then freq_label="Daily"; else freq_label="Günlük"; fi; break ;;
                            2) freq="weekly";   if [[ "${SK_LANG:-tr}" == "en" ]]; then freq_label="Weekly"; else freq_label="Haftalık"; fi; break ;;
                            3) freq="monthly";  if [[ "${SK_LANG:-tr}" == "en" ]]; then freq_label="Monthly"; else freq_label="Aylık"; fi; break ;;
                            4) freq="every10m"; if [[ "${SK_LANG:-tr}" == "en" ]]; then freq_label="Every 10 Minutes (Test)"; else freq_label="Her 10 Dakikada Bir (Test)"; fi; break ;;
                            0) freq=""; break ;;
                            *)
                                if [[ "${SK_LANG:-tr}" == "en" ]]; then
                                    printf '  %bPlease enter a value between 0 and 4.%b\n' "$C_RED" "$C_RESET"
                                else
                                    printf '  %bLütfen 0 ile 4 arasında bir değer girin.%b\n' "$C_RED" "$C_RESET"
                                fi
                                ;;
                        esac
                    done
                    [[ -n "$freq" ]] && break
                    printf '\n'
                    continue
                    ;;
                2) run_linux_smtp_menu; continue ;;
                3) remove_linux_cron_job; continue ;;
                0) printf '\n  %b[INFO] Exited task setup.%b\n\n' "$C_YELLOW" "$C_RESET"; return 0 ;;
                *) printf '  %bLütfen 0-3 arasında bir değer girin / Please enter 0-3.%b\n\n' "$C_RED" "$C_RESET" ;;
            esac
        else
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '  %bSELECT ACTION:%b\n' "$C_YELLOW" "$C_RESET"
                printf '  %b[1] Setup Daily Task         (Every day at specified time)%b\n' "$C_WHITE" "$C_RESET"
                printf '  %b[2] Setup Weekly Task        (On selected weekday and time)%b\n' "$C_WHITE" "$C_RESET"
                printf '  %b[3] Setup Monthly Task       (On selected day of month and time)%b\n' "$C_WHITE" "$C_RESET"
                printf '  %b[4] Every 10 Minutes (Test)  (Runs automatically every 10 minutes)%b\n' "$C_GREEN" "$C_RESET"
                printf '  %b[5] Manage Email / SMTP Settings (SMTP & Microsoft Graph)%b\n' "$C_CYAN" "$C_RESET"
                printf '  %b[0] Cancel / Exit%b\n\n' "$C_DARKGRAY" "$C_RESET"
                printf '  %bYour choice (0-5): %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bİŞLEM SEÇİN:%b\n' "$C_YELLOW" "$C_RESET"
                printf '  %b[1] Günlük Görev Kur         (Her gün belirlenen saatte)%b\n' "$C_WHITE" "$C_RESET"
                printf '  %b[2] Haftalık Görev Kur       (Haftanın seçilen günü ve saatinde)%b\n' "$C_WHITE" "$C_RESET"
                printf '  %b[3] Aylık Görev Kur          (Ayın seçilen günü ve saatinde)%b\n' "$C_WHITE" "$C_RESET"
                printf '  %b[4] 10 Dakikada Bir (Test)   (Her 10 dakikada bir otomatik çalışır)%b\n' "$C_GREEN" "$C_RESET"
                printf '  %b[5] E-Posta / SMTP Ayarlarını Yönet (SMTP & Microsoft Graph)%b\n' "$C_CYAN" "$C_RESET"
                printf '  %b[0] İptal / Çıkış%b\n\n' "$C_DARKGRAY" "$C_RESET"
                printf '  %bSeçiminiz (0-5): %b' "$C_YELLOW" "$C_RESET"
            fi
            IFS= read -r ch || return 0
            ch="$(trim_str "$ch")"
            case "$ch" in
                1) freq="daily";    if [[ "${SK_LANG:-tr}" == "en" ]]; then freq_label="Daily"; else freq_label="Günlük"; fi; break ;;
                2) freq="weekly";   if [[ "${SK_LANG:-tr}" == "en" ]]; then freq_label="Weekly"; else freq_label="Haftalık"; fi; break ;;
                3) freq="monthly";  if [[ "${SK_LANG:-tr}" == "en" ]]; then freq_label="Monthly"; else freq_label="Aylık"; fi; break ;;
                4) freq="every10m"; if [[ "${SK_LANG:-tr}" == "en" ]]; then freq_label="Every 10 Minutes (Test)"; else freq_label="Her 10 Dakikada Bir (Test)"; fi; break ;;
                5) run_linux_smtp_menu; continue ;;
                0)
                    if [[ "${SK_LANG:-tr}" == "en" ]]; then
                        printf '\n  %b[INFO] Exited scheduled task setup.%b\n\n' "$C_YELLOW" "$C_RESET"
                    else
                        printf '\n  %b[BİLGİ] Görev kurulumundan çıkıldı.%b\n\n' "$C_YELLOW" "$C_RESET"
                    fi
                    return 0
                    ;;
                *)
                    if [[ "${SK_LANG:-tr}" == "en" ]]; then
                        printf '  %bPlease enter a value between 0 and 5.%b\n\n' "$C_RED" "$C_RESET"
                    else
                        printf '  %bLütfen 0 ile 5 arasında bir değer girin.%b\n\n' "$C_RED" "$C_RESET"
                    fi
                    ;;
            esac
        fi
    done

    local is_en_w=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_w=1

    if [[ "$freq" == "weekly" ]]; then
        if (( is_en_w == 1 )); then
            printf '\n  %bWhich day of the week should it run?%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b1=Monday  2=Tuesday  3=Wednesday  4=Thursday  5=Friday  6=Saturday  7=Sunday%b\n' "$C_GRAY" "$C_RESET"
        else
            printf '\n  %bHaftanın hangi günü çalışsın?%b\n' "$C_YELLOW" "$C_RESET"
            printf '  %b1=Pazartesi  2=Salı  3=Çarşamba  4=Perşembe  5=Cuma  6=Cumartesi  7=Pazar%b\n' "$C_GRAY" "$C_RESET"
        fi
        while true; do
            if (( is_en_w == 1 )); then
                printf '  %bDay choice [1]: %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bGün seçimi [1]: %b' "$C_YELLOW" "$C_RESET"
            fi
            local in_dow=""
            IFS= read -r in_dow || return 0
            in_dow="$(trim_str "$in_dow")"
            dow="${in_dow:-1}"
            if [[ "$dow" =~ ^[1-7]$ ]]; then
                break
            fi
            if (( is_en_w == 1 )); then
                printf '  %bPlease enter a day between 1 and 7.%b\n' "$C_RED" "$C_RESET"
            else
                printf '  %bLütfen 1 ile 7 arasında bir gün girin.%b\n' "$C_RED" "$C_RESET"
            fi
        done
    elif [[ "$freq" == "monthly" ]]; then
        printf '\n'
        while true; do
            if (( is_en_w == 1 )); then
                printf '  %bWhich day of the month should it run? (1-28) [1]: %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bAyın kaçıncı günü çalışsın? (1-28) [1]: %b' "$C_YELLOW" "$C_RESET"
            fi
            local in_dom=""
            IFS= read -r in_dom || return 0
            in_dom="$(trim_str "$in_dom")"
            dom="${in_dom:-1}"
            if [[ "$dom" =~ ^[0-9]+$ ]] && (( 10#$dom >= 1 && 10#$dom <= 28 )); then
                break
            fi
            if (( is_en_w == 1 )); then
                printf '  %bPlease enter a valid day between 1 and 28.%b\n' "$C_RED" "$C_RESET"
            else
                printf '  %bLütfen 1 ile 28 arasında geçerli bir gün girin.%b\n' "$C_RED" "$C_RESET"
            fi
        done
    fi

    local time_str="" hh="00" mm="00"
    printf '\n'
    if [[ "$freq" != "every10m" ]]; then
        while true; do
            if (( is_en_w == 1 )); then
                printf '  %bWhat time should it run? (HH:MM, e.g. 03:00 or 22:30): %b' "$C_YELLOW" "$C_RESET"
            else
                printf '  %bSaat kaçta çalışsın? (SS:DD, ör. 03:00 veya 22:30): %b' "$C_YELLOW" "$C_RESET"
            fi
            IFS= read -r time_str || return 0
            time_str="$(trim_str "$time_str")"
            if [[ "$time_str" =~ ^([0-1][0-9]|2[0-3]):([0-5][0-9])$ ]]; then
                hh="${BASH_REMATCH[1]}"
                mm="${BASH_REMATCH[2]}"
                break
            fi
            if (( is_en_w == 1 )); then
                printf '  %bPlease enter a valid time (HH:MM, 00:00 - 23:59).%b\n' "$C_RED" "$C_RESET"
            else
                printf '  %bLütfen geçerli bir saat girin (SS:DD, 00:00 - 23:59).%b\n' "$C_RED" "$C_RESET"
            fi
        done
        printf '\n'
    fi

    # Görev çalışma modu seçimi (Tarama + Güncelleme önerilen, veya Sadece Tarama)
    local task_mode="scan_update"
    local task_mode_label="Tarama ve Otomatik Güncelleme (Önerilen)"
    if [[ "${SK_LANG:-tr}" == "en" ]]; then
        task_mode_label="Scan & Automatic Update (Recommended)"
        printf '  %bSELECT TASK MODE:%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Scan & Automatic Update (Recommended)  (Scans CVEs, updates, verifies & reports)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Scan & Report Only                     (No updates applied, scans & reports only)%b\n\n' "$C_WHITE" "$C_RESET"
    else
        printf '  %bGÖREV ÇALIŞMA MODUNU SEÇİN:%b\n' "$C_YELLOW" "$C_RESET"
        printf '  %b[1] Tarama ve Otomatik Güncelleme (Önerilen)  (CVE tarar, günceller, doğrular ve raporlar)%b\n' "$C_GREEN" "$C_RESET"
        printf '  %b[2] Sadece Tarama ve Raporlama                (Güncelleme yapmaz, yalnızca tarar ve rapor/mail gönderir)%b\n\n' "$C_WHITE" "$C_RESET"
    fi
    while true; do
        local tm_ch=""
        if [[ "${SK_LANG:-tr}" == "en" ]]; then
            printf '  %bMode choice (1-2) [1]: %b' "$C_YELLOW" "$C_RESET"
        else
            printf '  %bMod seçiminiz (1-2) [1]: %b' "$C_YELLOW" "$C_RESET"
        fi
        IFS= read -r tm_ch || return 0
        tm_ch="$(trim_str "$tm_ch")"
        [[ -z "$tm_ch" ]] && tm_ch="1"
        case "$tm_ch" in
            1)
                task_mode="scan_update"
                if [[ "${SK_LANG:-tr}" == "en" ]]; then task_mode_label="Scan & Automatic Update (Recommended)"; else task_mode_label="Tarama ve Otomatik Güncelleme (Önerilen)"; fi
                break
                ;;
            2)
                task_mode="scan_only"
                if [[ "${SK_LANG:-tr}" == "en" ]]; then task_mode_label="Scan & Report Only"; else task_mode_label="Sadece Tarama ve Raporlama"; fi
                break
                ;;
            *) printf '  %bLütfen 1 veya 2 girin / Please enter 1 or 2.%b\n' "$C_RED" "$C_RESET" ;;
        esac
    done
    printf '\n'

    # Ağ erişimi / DMZ modu seçimi (doğrudan internet mi, DMZ sunucusu mu?)
    if declare -F prompt_linux_network_mode >/dev/null 2>&1; then
        if ! prompt_linux_network_mode "schedule"; then
            return 0
        fi
    fi

    # E-posta (SMTP / Graph) kurulum ve doğrulama sorusu (mevcut doğrulanmış ayar varsa doğrudan kullanım öner)
    load_smtp_config || true
    if is_mail_config_active; then
        if [[ "${MAIL_PROVIDER:-smtp}" == "graph" ]]; then
            if (( is_en_w == 1 )); then
                printf '  %b[i] Verified Microsoft Graph configuration found: %s -> %s%b\n' "$C_CYAN" "$SMTP_FROM" "$SMTP_TO" "$C_RESET"
            else
                printf '  %b[i] Kayıtlı doğrulanmış Microsoft Graph ayarı bulundu: %s -> %s%b\n' "$C_CYAN" "$SMTP_FROM" "$SMTP_TO" "$C_RESET"
            fi
        else
            if (( is_en_w == 1 )); then
                printf '  %b[i] Verified SMTP configuration found: %s (%s:%s)%b\n' "$C_CYAN" "$SMTP_TO" "$SMTP_HOST" "$SMTP_PORT" "$C_RESET"
            else
                printf '  %b[i] Kayıtlı doğrulanmış SMTP ayarı bulundu: %s (%s:%s)%b\n' "$C_CYAN" "$SMTP_TO" "$SMTP_HOST" "$SMTP_PORT" "$C_RESET"
            fi
        fi
        if (( is_en_w == 1 )); then
            if ! confirm_yes_no "Do you want to use this existing email configuration for the task?" "Opening email delivery method selection..."; then
                prompt_and_verify_smtp 0 || true
            fi
        else
            if ! confirm_yes_no "Bu mevcut e-posta ayarını görevde kullanmak istiyor musunuz?" "Yeni e-posta ayarı seçimi açılıyor..."; then
                prompt_and_verify_smtp 0 || true
            fi
        fi
    else
        prompt_and_verify_smtp 0 || true
    fi

    local cron_expr
    cron_expr="$(build_cron_expression "$freq" "$hh" "$mm" "$dow" "$dom")"
    SK_INSTALLED_CRON_LINE=""

    local mail_flag_on=0
    is_mail_config_active && mail_flag_on=1

    local dmz_cron_arg=""
    if [[ "${SK_NET_MODE:-direct}" == "local_manual" ]]; then
        dmz_cron_arg="__LOCAL_MANUAL__"
    elif [[ "${SK_NET_MODE:-direct}" == "dmz" && -n "${SK_DMZ_URL:-}" ]]; then
        dmz_cron_arg="$SK_DMZ_URL"
    fi

    if install_linux_cron_job "$cron_expr" "$mail_flag_on" "$task_mode" "$dmz_cron_arg"; then
        printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
        if (( is_en_w == 1 )); then
            if [[ "$is_modify" -eq 1 ]]; then
                printf '%b             SCHEDULED TASK UPDATED SUCCESSFULLY (CRONTAB)              %b\n' "$C_WHITE" "$C_RESET"
            else
                printf '%b            SCHEDULED TASK INSTALLED SUCCESSFULLY (CRONTAB)             %b\n' "$C_WHITE" "$C_RESET"
            fi
            printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
            if [[ "$freq" == "every10m" ]]; then
                printf '  %bSchedule / Time : %s (%s)%b\n' "$C_WHITE" "$freq_label" "$cron_expr" "$C_RESET"
            else
                printf '  %bSchedule / Time : %s - %s:%s (%s)%b\n' "$C_WHITE" "$freq_label" "$hh" "$mm" "$cron_expr" "$C_RESET"
            fi
            if [[ "$task_mode" == "scan_only" ]]; then
                printf '  %bTask Mode       : %s (No package/container updates applied)%b\n' "$C_CYAN" "$task_mode_label" "$C_RESET"
            else
                printf '  %bTask Mode       : %s (Scan + Package/Container Update + Verify + Rescan)%b\n' "$C_GREEN" "$task_mode_label" "$C_RESET"
            fi
            if [[ "$dmz_cron_arg" == "__LOCAL_MANUAL__" ]]; then
                printf '  %bCVE Source      : Local / Manual Offline Repo (dmz-data/)%b\n' "$C_YELLOW" "$C_RESET"
            elif [[ -n "$dmz_cron_arg" ]]; then
                printf '  %bCVE Source      : Intranet / DMZ -> %s%b\n' "$C_CYAN" "$dmz_cron_arg" "$C_RESET"
            else
                printf '  %bCVE Source      : Direct Internet%b\n' "$C_GREEN" "$C_RESET"
            fi
            printf '  %bLogs Directory  : %s%b\n' "$C_CYAN" "${SK_LOG_DIR:-${SK_ROOT_DIR}/logs}" "$C_RESET"
            if is_mail_config_active; then
                if [[ "${MAIL_PROVIDER:-smtp}" == "graph" ]]; then
                    printf '  %bEmail (Graph)   : Active -> %s (Sender: %s)%b\n' "$C_GREEN" "$SMTP_TO" "$SMTP_FROM" "$C_RESET"
                else
                    printf '  %bEmail (SMTP)    : Active -> %s (%s:%s)%b\n' "$C_GREEN" "$SMTP_TO" "$SMTP_HOST" "$SMTP_PORT" "$C_RESET"
                fi
            else
                printf '  %bEmail           : Disabled (only .log files will be created)%b\n' "$C_YELLOW" "$C_RESET"
            fi
            printf '  %bCrontab Entry   : %s%b\n' "$C_DARKGRAY" "$SK_INSTALLED_CRON_LINE" "$C_RESET"
        else
            if [[ "$is_modify" -eq 1 ]]; then
                printf '%b             ZAMANLANMIŞ GÖREV BAŞARIYLA GÜNCELLENDİ (CRONTAB)          %b\n' "$C_WHITE" "$C_RESET"
            else
                printf '%b              ZAMANLANMIŞ GÖREV BAŞARIYLA KURULDU (CRONTAB)             %b\n' "$C_WHITE" "$C_RESET"
            fi
            printf '%b%s%b\n' "$C_GREEN" "$line" "$C_RESET"
            if [[ "$freq" == "every10m" ]]; then
                printf '  %bSıklık / Saat   : %s (%s)%b\n' "$C_WHITE" "$freq_label" "$cron_expr" "$C_RESET"
            else
                printf '  %bSıklık / Saat   : %s - %s:%s (%s)%b\n' "$C_WHITE" "$freq_label" "$hh" "$mm" "$cron_expr" "$C_RESET"
            fi
            if [[ "$task_mode" == "scan_only" ]]; then
                printf '  %bGörev Modu      : %s (Paket/konteyner güncellemesi yapılmaz)%b\n' "$C_CYAN" "$task_mode_label" "$C_RESET"
            else
                printf '  %bGörev Modu      : %s (Tarama + Paket/Konteyner Güncelleme + Doğrulama + Yeniden Tarama)%b\n' "$C_GREEN" "$task_mode_label" "$C_RESET"
            fi
            if [[ "$dmz_cron_arg" == "__LOCAL_MANUAL__" ]]; then
                printf '  %bCVE Kaynağı     : Yerel / Manuel Çevrimdışı Depo (dmz-data/)%b\n' "$C_YELLOW" "$C_RESET"
            elif [[ -n "$dmz_cron_arg" ]]; then
                printf '  %bCVE Kaynağı     : İntranet / DMZ -> %s%b\n' "$C_CYAN" "$dmz_cron_arg" "$C_RESET"
            else
                printf '  %bCVE Kaynağı     : Doğrudan İnternet%b\n' "$C_GREEN" "$C_RESET"
            fi
            printf '  %bLog Klasörü     : %s%b\n' "$C_CYAN" "${SK_LOG_DIR:-${SK_ROOT_DIR}/logs}" "$C_RESET"
            if is_mail_config_active; then
                if [[ "${MAIL_PROVIDER:-smtp}" == "graph" ]]; then
                    printf '  %bE-Posta (Graph) : Aktif -> %s (Gönderici: %s)%b\n' "$C_GREEN" "$SMTP_TO" "$SMTP_FROM" "$C_RESET"
                else
                    printf '  %bE-Posta (SMTP)  : Aktif -> %s (%s:%s)%b\n' "$C_GREEN" "$SMTP_TO" "$SMTP_HOST" "$SMTP_PORT" "$C_RESET"
                fi
            else
                printf '  %bE-Posta         : Kapalı (yalnızca .log dosyası oluşturulur)%b\n' "$C_YELLOW" "$C_RESET"
            fi
            printf '  %bCrontab Kaydı   : %s%b\n' "$C_DARKGRAY" "$SK_INSTALLED_CRON_LINE" "$C_RESET"
        fi
        printf '%b%s%b\n\n' "$C_GREEN" "$line" "$C_RESET"
    fi
}

# Zamanlanmış görev veya --send-mail ile çalıştırıldığında doğrulanmış SMTP / Graph varsa raporu e-posta gönderir
# - Güncelleme yapılmadıysa: tarih-saat ile kısa "Sisteminiz güncel" bildirimi gönderir.
# - Güncelleme yapıldıysa: güncellenen paket/konteyner detayları, neden güncellendiği (CVE kodları) ve
#   yeniden başlatma gerekiyorsa MANUEL RESTART uyarısı ile birlikte .log ekini gönderir.
send_linux_report_email_if_enabled() {
    local log_path="${1:-}"
    [[ -z "$log_path" || ! -f "$log_path" ]] && return 0

    if ! load_smtp_config; then
        {
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '\n[EMAIL DELIVERY] Skipped: %s not found or unreadable.\n' "$(smtp_config_path)"
            else
                printf '\n[E-POSTA GÖNDERİMİ] Atlandı: %s dosyası bulunamadı veya okunamadı.\n' "$(smtp_config_path)"
            fi
        } >> "$log_path" 2>/dev/null || true
        return 0
    fi
    if ! is_mail_config_active; then
        {
            if [[ "${SK_LANG:-tr}" == "en" ]]; then
                printf '\n[EMAIL DELIVERY] Skipped: Email configuration disabled or incomplete (SMTP_ENABLED=%s, MAIL_PROVIDER=%s).\n' "${SMTP_ENABLED:-0}" "${MAIL_PROVIDER:-smtp}"
            else
                printf '\n[E-POSTA GÖNDERİMİ] Atlandı: E-posta yapılandırması kapalı veya eksik (SMTP_ENABLED=%s, MAIL_PROVIDER=%s).\n' "${SMTP_ENABLED:-0}" "${MAIL_PROVIDER:-smtp}"
            fi
        } >> "$log_path" 2>/dev/null || true
        return 0
    fi

    local host_name host_ip ts_now ts_full subject
    host_name="$(hostname 2>/dev/null || uname -n 2>/dev/null || echo 'Linux')"
    host_ip="$(get_linux_host_ip)"
    ts_now="$(date '+%Y-%m-%d %H:%M' 2>/dev/null || echo '-')"
    ts_full="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')"

    local pkg_ok="${INSTALL_OK_COUNT:-0}"
    local pkg_fail="${INSTALL_FAIL_COUNT:-0}"
    local ctr_ok="${CTR_UPD_OK_COUNT:-0}"
    local ctr_fail="${CTR_UPD_FAIL_COUNT:-0}"
    local total_updated=$(( pkg_ok + ctr_ok ))
    local total_failed=$(( pkg_fail + ctr_fail ))
    local rem_cves=$(( ${OS_CVE_COUNT:-0} + ${SVC_MISSING_FINDINGS:-0} + ${CTR_CVE_COUNT:-0} ))

    # Restart gerektiren paketleri ve bekleyen sistem/SSH restart durumunu tespit et
    local inst_file="${SK_WORKDIR}/install_results.tsv"
    local pre_tgt="${SK_WORKDIR}/pre_update_cve_targets.tsv"
    [[ ! -s "$pre_tgt" ]] && pre_tgt="${SK_WORKDIR}/cve_targets.tsv"
    local pre_ctr_cve="${SK_WORKDIR}/pre_update_container_cves.tsv"
    [[ ! -s "$pre_ctr_cve" ]] && pre_ctr_cve="${SK_WORKDIR}/container_cves.tsv"
    local rst_file="${SK_WORKDIR}/service_restarts.tsv"
    local ctr_res="${SK_WORKDIR}/container_update_results.tsv"

    local reboot_items=()
    local needs_manual_restart=0
    if [[ -s "$inst_file" ]]; then
        local r_pkg r_src r_st r_rc r_rst r_req r_msg
        while IFS=$'\t' read -r r_pkg r_src r_st r_rc r_rst r_req r_msg; do
            [[ -z "$r_pkg" ]] && continue
            if [[ "$r_st" == "Güncellendi" || "$r_st" == "Kuruldu" ]] && [[ "${r_req:-0}" -eq 1 || "${r_rst:-}" == "Evet" ]]; then
                needs_manual_restart=1
                reboot_items+=( "$r_pkg" )
            fi
        done < "$inst_file"
    fi
    if [[ "${SYS_REBOOT_PENDING:-0}" -eq 1 ]]; then
        needs_manual_restart=1
    fi

    local manual_ssh_svcs=()
    if [[ -s "$rst_file" ]]; then
        local s_svc s_st s_rsn s_det s_hlt
        while IFS=$'\t' read -r s_svc s_st s_rsn s_det s_hlt; do
            [[ -z "$s_svc" ]] && continue
            if [[ "$s_st" == "Atlandı (SSH"* ]]; then
                needs_manual_restart=1
                manual_ssh_svcs+=( "$s_svc" )
            fi
        done < "$rst_file"
    fi

    local body_file="${SK_WORKDIR}/mail_report_body.txt"
    local err_file="${SK_WORKDIR}/mail_report.err"
    local attach_to_send=""
    local is_en_mail=0
    [[ "${SK_LANG:-tr}" == "en" ]] && is_en_mail=1
    local rst_tag=""
    if [[ "$needs_manual_restart" -eq 1 ]]; then
        if [[ "$is_en_mail" -eq 1 ]]; then rst_tag="[RESTART REQUIRED] "; else rst_tag="[RESTART GEREKLİ] "; fi
    fi

    if (( total_updated == 0 )); then
        if (( total_failed == 0 && rem_cves == 0 && needs_manual_restart == 0 )); then
            if [[ "$is_en_mail" -eq 1 ]]; then
                subject="[Sk-Checker Linux] ${host_name} - System Up to Date (${ts_now})"
            else
                subject="[Sk-Checker Linux] ${host_name} - Sisteminiz Güncel (${ts_now})"
            fi
        elif [[ "${OPT_SKIP_UPDATE_PROMPT:-0}" -eq 1 ]]; then
            if [[ "$is_en_mail" -eq 1 ]]; then
                subject="[Sk-Checker Linux] ${rst_tag}${host_name} - Scan Report (${rem_cves} CVEs) | ${ts_now}"
            else
                subject="[Sk-Checker Linux] ${rst_tag}${host_name} - Tarama Raporu (${rem_cves} CVE) | ${ts_now}"
            fi
        else
            if [[ "$is_en_mail" -eq 1 ]]; then
                subject="[Sk-Checker Linux] ${rst_tag}${host_name} - No Updates Applied (${ts_now})"
            else
                subject="[Sk-Checker Linux] ${rst_tag}${host_name} - Güncelleme Yapılmadı (${ts_now})"
            fi
        fi
    else
        if [[ "$is_en_mail" -eq 1 ]]; then
            subject="[Sk-Checker Linux] ${rst_tag}${host_name} - Updates Applied (${pkg_ok} Packages, ${ctr_ok} Containers) | ${ts_now}"
        else
            subject="[Sk-Checker Linux] ${rst_tag}${host_name} - Güncelleme Yapıldı (${pkg_ok} Paket, ${ctr_ok} Konteyner) | ${ts_now}"
        fi
    fi

    # E-posta gövdesi doğrudan .log dosyasının içeriğidir ([E-POSTA GÖNDERİMİ] satırı hariç, dosya eki eklenmez)
    {
        if [[ "$needs_manual_restart" -eq 1 ]]; then
            if [[ "$is_en_mail" -eq 1 ]]; then
                printf '*** [WARNING] SYSTEM RESTART REQUIRED - MANUAL ACTION NEEDED ***\n'
                printf 'For safety, automatic system reboot was not performed.\n'
                if (( ${#reboot_items[@]} > 0 )); then
                    local IFS=', '
                    printf 'Updates requiring restart    : %s\n' "${reboot_items[*]}"
                    unset IFS
                fi
                if [[ "${SYS_REBOOT_PENDING:-0}" -eq 1 ]]; then
                    printf 'System status                : Pending reboot due to kernel/library update.\n'
                fi
                if (( ${#manual_ssh_svcs[@]} > 0 )); then
                    local IFS=', '
                    printf 'SSH service requiring restart: %s\n' "${manual_ssh_svcs[*]}"
                    unset IFS
                fi
                printf 'Please restart the system manually during an appropriate maintenance window.\n\n'
            else
                printf '*** [UYARI] YENİDEN BAŞLATMA (RESTART) GEREKLİ - MANUEL YAPILMALIDIR ***\n'
                printf 'Güvenlik gereği otomatik sistem yeniden başlatması yapılmamıştır.\n'
                if (( ${#reboot_items[@]} > 0 )); then
                    local IFS=', '
                    printf 'Restart gerektiren güncellemeler : %s\n' "${reboot_items[*]}"
                    unset IFS
                fi
                if [[ "${SYS_REBOOT_PENDING:-0}" -eq 1 ]]; then
                    printf 'Sistem durumu                    : Linux çekirdek/kütüphane güncellemesi nedeniyle reboot bekliyor.\n'
                fi
                if (( ${#manual_ssh_svcs[@]} > 0 )); then
                    local IFS=', '
                    printf 'Manuel restart gereken SSH servisi: %s\n' "${manual_ssh_svcs[*]}"
                    unset IFS
                fi
                printf 'Lütfen uygun bakım penceresinde yeniden başlatmayı manuel olarak gerçekleştirin.\n\n'
            fi
        fi
        awk '!/^[[:space:]]*\[(E-POSTA GÖNDERİMİ|EMAIL DELIVERY)\]/' "$log_path" 2>/dev/null
    } > "$body_file"

    if send_smtp_email "$subject" "$body_file" "$attach_to_send" "$err_file"; then
        if [[ "$is_en_mail" -eq 1 ]]; then
            {
                printf '\n[EMAIL DELIVERY] Succeeded -> %s (Subject: %s)\n' "$SMTP_TO" "$subject"
            } >> "$log_path" 2>/dev/null || true
            if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
                printf '  %b[MAIL] Report sent by email: %s%b\n\n' "$C_GREEN" "$SMTP_TO" "$C_RESET"
            fi
        else
            {
                printf '\n[E-POSTA GÖNDERİMİ] Başarılı -> %s (Konu: %s)\n' "$SMTP_TO" "$subject"
            } >> "$log_path" 2>/dev/null || true
            if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
                printf '  %b[MAIL] Rapor e-posta ile gönderildi: %s%b\n\n' "$C_GREEN" "$SMTP_TO" "$C_RESET"
            fi
        fi
    else
        local err_msg
        if [[ "$is_en_mail" -eq 1 ]]; then
            err_msg="$(tail -n 1 "$err_file" 2>/dev/null || echo 'Unknown error')"
            {
                printf '\n[EMAIL DELIVERY] ERROR -> %s (To: %s)\n' "$err_msg" "$SMTP_TO"
            } >> "$log_path" 2>/dev/null || true
            if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
                printf '  %b[WARN] Failed to send email (%s); report saved in .log file.%b\n\n' "$C_YELLOW" "$err_msg" "$C_RESET"
            fi
        else
            err_msg="$(tail -n 1 "$err_file" 2>/dev/null || echo 'Bilinmeyen hata')"
            {
                printf '\n[E-POSTA GÖNDERİMİ] HATA -> %s (Alıcı: %s)\n' "$err_msg" "$SMTP_TO"
            } >> "$log_path" 2>/dev/null || true
            if [[ "${OPT_JSON:-0}" -eq 0 ]]; then
                printf '  %b[UYARI] E-posta gönderilemedi (%s); rapor .log dosyasında saklandı.%b\n\n' "$C_YELLOW" "$err_msg" "$C_RESET"
            fi
        fi
    fi
}
