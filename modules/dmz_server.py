#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sk-Checker v3.0 - Cross-Platform DMZ CVE Mirror Server Engine (Linux/Python 3)
Zero third-party dependencies (Python 3 standard library only).

Subcommands:
  sync   --data-dir <dir> [--msrc-months 12] [--osv-ecosystems "Ubuntu,Debian,..."]
         [--skip-msrc] [--skip-osv] [--skip-nvd] [--nvd-api-key <key>] [--lang tr|en]
  serve  --data-dir <dir> [--host 0.0.0.0] [--port 8787] [--token <secret>]
         [--nvd-api-key <key>] [--offline] [--pid-file <path>] [--log-file <path>]
  status --data-dir <dir> [--json]
"""

import argparse
import datetime
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import sqlite3
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

VERSION = "3.0"
USER_AGENT = "SkChecker-DMZ/3.0"

DEFAULT_OSV_ECOSYSTEMS = [
    "Ubuntu",
    "Debian",
    "Alpine",
    "AlmaLinux",
    "Rocky Linux",
    "Red Hat",
    "SUSE",
    "openSUSE",
]

# Combined Linux + Windows known 3rd-party service CPE catalog (vendor, product)
KNOWN_NVD_CPES = [
    # Linux + Cross-Platform
    ("openbsd", "openssh"),
    ("f5", "nginx"),
    ("apache", "http_server"),
    ("postgresql", "postgresql"),
    ("mariadb", "mariadb"),
    ("oracle", "mysql"),
    ("mongodb", "mongodb"),
    ("redis", "redis"),
    ("docker", "docker"),
    ("linuxfoundation", "containerd"),
    ("haproxy", "haproxy"),
    ("caddyserver", "caddy"),
    ("grafana", "grafana"),
    ("prometheus", "prometheus"),
    ("jenkins", "jenkins"),
    ("apache", "tomcat"),
    ("zabbix", "zabbix"),
    ("isc", "bind"),
    ("postfix", "postfix"),
    ("dovecot", "dovecot"),
    ("samba", "samba"),
    ("squid-cache", "squid"),
    ("fail2ban", "fail2ban"),
    ("openvpn", "openvpn"),
    ("wireguard", "wireguard"),
    ("tailscale", "tailscale"),
    ("cloudflare", "warp"),
    ("ollama", "ollama"),
    ("elastic", "elasticsearch"),
    ("vmware", "rabbitmq"),
    ("hashicorp", "vault"),
    ("traefik", "traefik"),
    ("zerotier", "zerotier"),
    # Windows-specific 3rd-party services
    ("brave", "brave"),
    ("google", "chrome"),
    ("adobe", "acrobat_reader"),
    ("citrix", "workspace"),
    ("asus", "armoury_crate"),
    ("samsung", "magician"),
    ("docker", "docker_desktop"),
    ("vmware", "workstation"),
    ("oracle", "vm_virtualbox"),
    ("anydesk", "anydesk"),
    ("teamviewer", "teamviewer"),
    ("filezilla-project", "filezilla_server"),
    ("nvidia", "gpu_display_driver"),
    ("intel", "active_management_technology"),
    ("mozilla", "firefox"),
    ("nordsecurity", "nordvpn"),
    ("proton", "vpn"),
    ("riotgames", "vanguard"),
    ("valvesoftware", "steam"),
]

NVD_CORE_KEYS = {
    ("openbsd", "openssh"),
    ("f5", "nginx"),
    ("apache", "http_server"),
    ("postgresql", "postgresql"),
    ("mariadb", "mariadb"),
    ("oracle", "mysql"),
    ("redis", "redis"),
    ("docker", "docker"),
    ("apache", "tomcat"),
    ("google", "chrome"),
}

NVD_LINUX_CPES = KNOWN_NVD_CPES[:33]
NVD_WINDOWS_SPECIFIC_CPES = KNOWN_NVD_CPES[33:]
NVD_WINDOWS_SHARED_KEYS = {
    ("openbsd", "openssh"),
    ("f5", "nginx"),
    ("apache", "http_server"),
    ("postgresql", "postgresql"),
    ("mariadb", "mariadb"),
    ("oracle", "mysql"),
    ("apache", "tomcat"),
}


def get_nvd_cpes_for_scope(scope="all"):
    sc = (scope or "all").strip().lower()
    if sc == "core":
        return [p for p in KNOWN_NVD_CPES if p in NVD_CORE_KEYS]
    if sc == "linux":
        return list(NVD_LINUX_CPES)
    if sc == "windows":
        shared = [p for p in NVD_LINUX_CPES if p in NVD_WINDOWS_SHARED_KEYS]
        return shared + list(NVD_WINDOWS_SPECIFIC_CPES)
    return list(KNOWN_NVD_CPES)

ALLOWED_CATALOG_HOST_SUFFIXES = (
    ".windowsupdate.com",
    ".microsoft.com",
    ".msedge.net",
)

RELEASE_ID_RE = re.compile(r"^[0-9]{4}-[A-Za-z]{3}$")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SAFE_KEY_RE = re.compile(r"[^a-zA-Z0-9._-]+")
KB_RE = re.compile(r"^KB[0-9]{4,10}$", re.IGNORECASE)


def utc_now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_filename(text, max_len=120):
    cleaned = SAFE_KEY_RE.sub("_", (text or "").strip())
    cleaned = cleaned.strip("._-") or "item"
    if len(cleaned) > max_len:
        digest = hashlib.sha256(cleaned.encode("utf-8", errors="ignore")).hexdigest()[:12]
        cleaned = f"{cleaned[:max_len - 13]}_{digest}"
    return cleaned


def atomic_write_bytes(path, data):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".sktmp_", dir=parent or ".")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def atomic_write_json(path, obj):
    raw = json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
    atomic_write_bytes(path, raw)


def http_fetch(url, headers=None, data=None, timeout=60, method=None):
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return resp.status, resp_headers, body


def http_download_to_file(url, dest_path, headers=None, timeout=180):
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    parent = os.path.dirname(dest_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".skdl_", dir=parent or ".")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            with os.fdopen(fd, "wb") as fh:
                while True:
                    chunk = resp.read(262144)
                    if not chunk:
                        break
                    fh.write(chunk)
        os.replace(tmp_path, dest_path)
        return 200, resp_headers
    except urllib.error.HTTPError as e:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        if e.code == 304:
            return 304, {}
        raise
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def is_allowed_catalog_url(url):
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    # Block literal IPs (SSRF protection)
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    for suffix in ALLOWED_CATALOG_HOST_SUFFIXES:
        if host.endswith(suffix):
            return True
    return False


# ==============================================================================
# Version Comparison (Debian/Ubuntu/RPM/Alpine/SemVer compatible)
# ==============================================================================
_VER_SEG_RE = re.compile(r"([0-9]+|[^0-9]+)")


def _split_epoch(v):
    s = (v or "").strip()
    if ":" in s:
        ep, rest = s.split(":", 1)
        if ep.isdigit():
            return int(ep), rest
    return 0, s


def _cmp_non_digit(a, b):
    # dpkg-compatible ordering: '~' < end-of-string < letters < other chars
    def _rank(ch):
        if ch == "~":
            return -1
        if ch.isalpha():
            return ord(ch)
        return ord(ch) + 256

    la, lb = len(a), len(b)
    for i in range(max(la, lb)):
        ca = a[i] if i < la else None
        cb = b[i] if i < lb else None
        if ca == cb:
            continue
        if ca is None:
            return 1 if cb == "~" else -1
        if cb is None:
            return -1 if ca == "~" else 1
        ra, rb = _rank(ca), _rank(cb)
        if ra != rb:
            return -1 if ra < rb else 1
    return 0


def _cmp_part(a, b):
    if a == b:
        return 0
    ta = _VER_SEG_RE.findall(a)
    tb = _VER_SEG_RE.findall(b)
    la, lb = len(ta), len(tb)
    for i in range(max(la, lb)):
        sa = ta[i] if i < la else ""
        sb = tb[i] if i < lb else ""
        if sa == sb:
            continue
        if sa.isdigit() and sb.isdigit():
            ia, ib = int(sa), int(sb)
            if ia != ib:
                return -1 if ia < ib else 1
        elif sa == "" or sb == "":
            # Handle tilde suffix like 1.0~rc1 < 1.0
            if sa.startswith("~"):
                return -1
            if sb.startswith("~"):
                return 1
            if sa == "":
                return -1
            return 1
        else:
            if sa.isdigit():
                return 1 if sb.startswith("~") else -1
            if sb.isdigit():
                return -1 if sa.startswith("~") else 1
            c = _cmp_non_digit(sa, sb)
            if c != 0:
                return c
    return 0


def compare_versions(ver_a, ver_b):
    if not ver_a and not ver_b:
        return 0
    if not ver_a:
        return -1
    if not ver_b:
        return 1
    if ver_a == ver_b:
        return 0

    ep_a, rest_a = _split_epoch(ver_a)
    ep_b, rest_b = _split_epoch(ver_b)
    if ep_a != ep_b:
        return -1 if ep_a < ep_b else 1

    if "-" in rest_a:
        up_a, rev_a = rest_a.rsplit("-", 1)
    else:
        up_a, rev_a = rest_a, ""
    if "-" in rest_b:
        up_b, rev_b = rest_b.rsplit("-", 1)
    else:
        up_b, rev_b = rest_b, ""

    c = _cmp_part(up_a, up_b)
    if c != 0:
        return c
    return _cmp_part(rev_a, rev_b)


def version_matches_affected(version, affected_entry):
    if not version:
        return False
    versions_list = affected_entry.get("versions")
    if isinstance(versions_list, list) and version in versions_list:
        return True

    ranges = affected_entry.get("ranges")
    if not isinstance(ranges, list):
        return False

    for rng in ranges:
        if not isinstance(rng, dict):
            continue
        rtype = (rng.get("type") or "").upper()
        if rtype not in ("ECOSYSTEM", "SEMVER", ""):
            continue
        events = rng.get("events")
        if not isinstance(events, list) or not events:
            continue

        # Pair up introduced with following fixed/last_affected/limit events
        segments = []
        current_intro = None
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if "introduced" in ev:
                if current_intro is not None:
                    segments.append((current_intro, None, None))
                current_intro = str(ev["introduced"])
            elif "fixed" in ev:
                segments.append((current_intro if current_intro is not None else "0", str(ev["fixed"]), None))
                current_intro = None
            elif "last_affected" in ev:
                segments.append((current_intro if current_intro is not None else "0", None, str(ev["last_affected"])))
                current_intro = None
            elif "limit" in ev:
                segments.append((current_intro if current_intro is not None else "0", str(ev["limit"]), None))
                current_intro = None
        if current_intro is not None:
            segments.append((current_intro, None, None))

        for intro, fixed, last_aff in segments:
            if intro and intro != "0":
                if compare_versions(version, intro) < 0:
                    continue
            if fixed:
                if compare_versions(version, fixed) >= 0:
                    continue
            if last_aff:
                if compare_versions(version, last_aff) > 0:
                    continue
            return True

    return False


def ecosystem_matches(requested_eco, affected_eco):
    req = (requested_eco or "").strip().lower()
    aff = (affected_eco or "").strip().lower()
    if not req or not aff:
        return False
    if req == aff:
        return True
    # e.g. req="ubuntu:22.04" matches aff="ubuntu:22.04:lts"
    if aff.startswith(req + ":"):
        return True
    # e.g. req="ubuntu:22.04:lts" matches aff="ubuntu:22.04"
    if req.startswith(aff + ":"):
        return True
    # e.g. req="red hat" matches aff="red hat:enterprise_linux:9::appstream"
    if ":" not in req and aff.startswith(req + ":"):
        return True
    return False


def base_ecosystem_name(eco):
    s = (eco or "").strip()
    if ":" in s:
        return s.split(":", 1)[0].strip().lower()
    return s.lower()


# ==============================================================================
# OSV SQLite Index (Build & Query)
# ==============================================================================
def init_osv_db(db_path):
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=60)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ecosystems (
            base_eco TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            vuln_count INTEGER NOT NULL DEFAULT 0,
            etag TEXT,
            synced_utc TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vulns (
            vuln_id TEXT PRIMARY KEY,
            base_eco TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pkg_index (
            base_eco TEXT NOT NULL,
            pkg_name TEXT NOT NULL,
            eco_full TEXT NOT NULL,
            vuln_id TEXT NOT NULL,
            affected_json TEXT NOT NULL
        );
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pkg_lookup ON pkg_index (base_eco, pkg_name);")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vulns_eco ON vulns (base_eco);")
    conn.commit()
    return conn


def _slim_vuln_payload(doc):
    out = {
        "id": doc.get("id", ""),
        "aliases": doc.get("aliases") or [],
        "summary": (doc.get("summary") or "")[:300],
    }
    if doc.get("severity"):
        out["severity"] = doc["severity"]
    db_spec = doc.get("database_specific")
    if isinstance(db_spec, dict) and db_spec.get("severity"):
        out["database_specific"] = {"severity": db_spec["severity"]}
    # Keep compact affected ranges so clients can extract fixed version hints
    compact_aff = []
    for aff in doc.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        compact_entry = {
            "package": {
                "ecosystem": pkg.get("ecosystem", ""),
                "name": pkg.get("name", ""),
            }
        }
        if aff.get("ranges"):
            compact_entry["ranges"] = aff["ranges"]
        compact_aff.append(compact_entry)
    if compact_aff:
        out["affected"] = compact_aff
    return out


def index_osv_zip(conn, ecosystem_name, zip_path, etag=""):
    base_eco = ecosystem_name.strip().lower()
    cur = conn.cursor()
    cur.execute("DELETE FROM pkg_index WHERE base_eco = ?", (base_eco,))
    cur.execute("DELETE FROM vulns WHERE base_eco = ?", (base_eco,))

    vuln_batch = []
    pkg_batch = []
    vuln_count = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            try:
                raw = zf.read(info)
                doc = json.loads(raw.decode("utf-8", errors="ignore"))
            except Exception:
                continue
            if not isinstance(doc, dict):
                continue
            if doc.get("withdrawn"):
                continue
            vid = doc.get("id")
            if not vid:
                continue

            affected_list = doc.get("affected") or []
            matched_any = False
            for aff in affected_list:
                if not isinstance(aff, dict):
                    continue
                pkg = aff.get("package")
                if not isinstance(pkg, dict):
                    continue
                pname = (pkg.get("name") or "").strip().lower()
                peco = (pkg.get("ecosystem") or "").strip()
                if not pname or not peco:
                    continue
                compact_aff = {}
                if aff.get("ranges"):
                    compact_aff["ranges"] = aff["ranges"]
                if aff.get("versions"):
                    compact_aff["versions"] = aff["versions"]
                pkg_batch.append((
                    base_eco,
                    pname,
                    peco,
                    vid,
                    json.dumps(compact_aff, separators=(",", ":")),
                ))
                matched_any = True

            if matched_any:
                slim = _slim_vuln_payload(doc)
                vuln_batch.append((
                    vid,
                    base_eco,
                    json.dumps(slim, ensure_ascii=False, separators=(",", ":")),
                ))
                vuln_count += 1

            if len(vuln_batch) >= 2000:
                cur.executemany(
                    "INSERT OR REPLACE INTO vulns (vuln_id, base_eco, payload_json) VALUES (?, ?, ?)",
                    vuln_batch,
                )
                vuln_batch.clear()
            if len(pkg_batch) >= 5000:
                cur.executemany(
                    "INSERT INTO pkg_index (base_eco, pkg_name, eco_full, vuln_id, affected_json) VALUES (?, ?, ?, ?, ?)",
                    pkg_batch,
                )
                pkg_batch.clear()

    if vuln_batch:
        cur.executemany(
            "INSERT OR REPLACE INTO vulns (vuln_id, base_eco, payload_json) VALUES (?, ?, ?)",
            vuln_batch,
        )
    if pkg_batch:
        cur.executemany(
            "INSERT INTO pkg_index (base_eco, pkg_name, eco_full, vuln_id, affected_json) VALUES (?, ?, ?, ?, ?)",
            pkg_batch,
        )

    cur.execute(
        """
        INSERT OR REPLACE INTO ecosystems (base_eco, display_name, vuln_count, etag, synced_utc)
        VALUES (?, ?, ?, ?, ?)
        """,
        (base_eco, ecosystem_name, vuln_count, etag or "", utc_now_iso()),
    )
    conn.commit()
    return vuln_count


def query_osv_sqlite(db_path, queries, allow_online_fallback=True):
    results = [{"vulns": []} for _ in queries]
    if not queries:
        return {"results": results}

    indexed_ecos = set()
    conn = None
    if os.path.isfile(db_path):
        conn = sqlite3.connect(db_path, timeout=30)
        try:
            for row in conn.execute("SELECT base_eco FROM ecosystems"):
                indexed_ecos.add(row[0].lower())
        except sqlite3.Error:
            indexed_ecos = set()

    fallback_indices = []
    fallback_queries = []

    try:
        for idx, q in enumerate(queries):
            if not isinstance(q, dict):
                continue
            pkg = q.get("package") or {}
            pname = (pkg.get("name") or "").strip().lower()
            req_eco = (pkg.get("ecosystem") or "").strip()
            ver = (q.get("version") or "").strip()
            if not pname or not req_eco:
                continue

            b_eco = base_ecosystem_name(req_eco)
            if conn is None or b_eco not in indexed_ecos:
                if allow_online_fallback:
                    fallback_indices.append(idx)
                    fallback_queries.append(q)
                continue

            matched_vids = []
            seen_vids = set()
            rows = conn.execute(
                "SELECT eco_full, vuln_id, affected_json FROM pkg_index WHERE base_eco = ? AND pkg_name = ?",
                (b_eco, pname),
            ).fetchall()
            for eco_full, vid, aff_json in rows:
                if vid in seen_vids:
                    continue
                if not ecosystem_matches(req_eco, eco_full):
                    continue
                try:
                    aff_obj = json.loads(aff_json)
                except Exception:
                    continue
                if version_matches_affected(ver, aff_obj):
                    seen_vids.add(vid)
                    matched_vids.append(vid)

            if matched_vids:
                placeholders = ",".join("?" for _ in matched_vids)
                vrows = conn.execute(
                    f"SELECT payload_json FROM vulns WHERE vuln_id IN ({placeholders})",
                    matched_vids,
                ).fetchall()
                vulns_out = []
                for (pjson,) in vrows:
                    try:
                        vulns_out.append(json.loads(pjson))
                    except Exception:
                        pass
                results[idx] = {"vulns": vulns_out}
    finally:
        if conn is not None:
            conn.close()

    # Optional live fallback for unindexed ecosystems (e.g. PyPI / npm / Go in containers)
    if fallback_queries and allow_online_fallback:
        try:
            payload = json.dumps({"queries": fallback_queries}).encode("utf-8")
            _, _, body = http_fetch(
                "https://api.osv.dev/v1/querybatch",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                data=payload,
                timeout=30,
                method="POST",
            )
            remote_res = json.loads(body.decode("utf-8", errors="ignore")).get("results") or []
            for pos, orig_idx in enumerate(fallback_indices):
                if pos < len(remote_res) and isinstance(remote_res[pos], dict):
                    results[orig_idx] = remote_res[pos]
        except Exception:
            pass

    return {"results": results}


# ==============================================================================
# Sync Engine (MSRC + OSV + NVD)
# ==============================================================================
def sync_msrc(data_dir, months=12, lang="tr"):
    msrc_dir = os.path.join(data_dir, "msrc")
    cvrf_dir = os.path.join(msrc_dir, "cvrf")
    os.makedirs(cvrf_dir, exist_ok=True)

    is_en = (lang == "en")
    print(f"  [*] {'Syncing Windows MSRC CVRF v3.0 catalog' if is_en else 'Windows MSRC CVRF v3.0 kataloğu indiriliyor'} (last {months} {'months' if is_en else 'ay'})...", flush=True)

    updates_url = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
    try:
        _, _, raw_updates = http_fetch(updates_url, headers={"Accept": "application/json"}, timeout=45)
        updates_doc = json.loads(raw_updates.decode("utf-8"))
        atomic_write_bytes(os.path.join(msrc_dir, "updates.json"), raw_updates)
    except Exception as exc:
        print(f"  [{'WARN' if is_en else 'UYARI'}] MSRC updates.json {'failed' if is_en else 'indirilemedi'}: {exc}", flush=True)
        return {"releases": 0, "downloaded": 0, "error": str(exc)}

    items = updates_doc.get("value") or []
    # Sort newest first by InitialReleaseDate / CurrentReleaseDate
    items.sort(key=lambda x: str(x.get("CurrentReleaseDate") or x.get("InitialReleaseDate") or ""), reverse=True)
    target_items = items[: max(1, int(months))]

    downloaded = 0
    cached = 0
    failed = 0
    for idx, item in enumerate(target_items, 1):
        rid = str(item.get("ID") or "").strip()
        if not RELEASE_ID_RE.match(rid):
            continue
        dest = os.path.join(cvrf_dir, f"{rid}.json")
        # Re-download current/newest 2 months always; reuse older months if already on disk
        if os.path.isfile(dest) and os.path.getsize(dest) > 100 and idx > 2:
            cached += 1
            continue
        cvrf_url = f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{rid}"
        try:
            _, _, body = http_fetch(cvrf_url, headers={"Accept": "application/json"}, timeout=60)
            # Validate JSON before persisting
            json.loads(body.decode("utf-8"))
            atomic_write_bytes(dest, body)
            downloaded += 1
        except Exception as exc:
            failed += 1
            print(f"      [{'WARN' if is_en else 'UYARI'}] MSRC {rid}: {exc}", flush=True)

    total_files = len([f for f in os.listdir(cvrf_dir) if f.endswith(".json")])
    print(
        f"  [OK] MSRC: {total_files} {'releases ready' if is_en else 'bülten hazır'} "
        f"({'new/updated' if is_en else 'yeni/güncel'}: {downloaded}, {'cached' if is_en else 'önbellek'}: {cached}, {'failed' if is_en else 'hata'}: {failed})",
        flush=True,
    )
    return {"releases": total_files, "downloaded": downloaded, "cached": cached, "failed": failed}


def sync_osv(data_dir, ecosystems, lang="tr"):
    osv_dir = os.path.join(data_dir, "osv")
    zips_dir = os.path.join(osv_dir, "zips")
    os.makedirs(zips_dir, exist_ok=True)
    db_path = os.path.join(osv_dir, "osv_index.sqlite")
    conn = init_osv_db(db_path)

    is_en = (lang == "en")
    print(f"  [*] {'Syncing Linux & Container OSV.dev bulk feeds' if is_en else 'Linux ve Konteyner OSV.dev toplu CVE veritabanları indiriliyor'} ({len(ecosystems)} {'ecosystems' if is_en else 'ekosistem'})...", flush=True)

    existing_etags = {}
    for row in conn.execute("SELECT base_eco, etag, vuln_count FROM ecosystems"):
        existing_etags[row[0].lower()] = (row[1] or "", int(row[2] or 0))

    total_vulns = 0
    synced_ecos = []
    failed_ecos = []

    try:
        for eco in ecosystems:
            eco_clean = eco.strip()
            if not eco_clean:
                continue
            b_eco = eco_clean.lower()
            encoded_eco = urllib.parse.quote(eco_clean, safe="")
            url = f"https://osv-vulnerabilities.storage.googleapis.com/{encoded_eco}/all.zip"
            zip_path = os.path.join(zips_dir, f"{safe_filename(eco_clean)}.zip")

            prev_etag, prev_count = existing_etags.get(b_eco, ("", 0))
            hdrs = {}
            if prev_etag and os.path.isfile(zip_path) and prev_count > 0:
                hdrs["If-None-Match"] = prev_etag

            print(f"      -> OSV [{eco_clean}]...", end=" ", flush=True)
            try:
                status, resp_hdrs = http_download_to_file(url, zip_path, headers=hdrs, timeout=300)
                if status == 304:
                    print(f"{'up-to-date' if is_en else 'güncel'} ({prev_count} CVE)", flush=True)
                    total_vulns += prev_count
                    synced_ecos.append(eco_clean)
                    continue
                new_etag = resp_hdrs.get("etag", "")
                cnt = index_osv_zip(conn, eco_clean, zip_path, etag=new_etag)
                print(f"OK ({cnt} {'records indexed' if is_en else 'kayıt indekslendi'})", flush=True)
                total_vulns += cnt
                synced_ecos.append(eco_clean)
            except urllib.error.HTTPError as he:
                print(f"HTTP {he.code}", flush=True)
                failed_ecos.append(f"{eco_clean} (HTTP {he.code})")
            except Exception as exc:
                print(f"{'ERR' if is_en else 'HATA'}: {exc}", flush=True)
                failed_ecos.append(f"{eco_clean} ({exc})")
        # Preserve any manually imported / custom OSV CVEs
        reindex_osv_manual_dir(conn, data_dir)
    finally:
        conn.close()

    print(
        f"  [OK] OSV: {len(synced_ecos)} {'ecosystems' if is_en else 'ekosistem'}, {total_vulns} {'CVE records indexed' if is_en else 'CVE kaydı indekslendi'}.",
        flush=True,
    )
    return {"ecosystems": synced_ecos, "vulns": total_vulns, "failed": failed_ecos}


def sync_nvd(data_dir, nvd_api_key="", lang="tr", nvd_scope="all"):
    nvd_dir = os.path.join(data_dir, "nvd")
    os.makedirs(nvd_dir, exist_ok=True)
    is_en = (lang == "en")
    delay = 0.8 if nvd_api_key else 6.2  # Respect NVD public API v2.0 rate limits (5 req / 30s without key)
    cpes = get_nvd_cpes_for_scope(nvd_scope)
    total_cpes = len(cpes)
    scope_lbl = (nvd_scope or "all").strip().lower()

    print(
        f"  [*] {'Syncing 3rd-party service NVD API v2.0 CVE catalog' if is_en else '3. parti servisler için NVD API v2.0 CVE kataloğu indiriliyor'} "
        f"({total_cpes} {'products' if is_en else 'ürün'}, {'scope' if is_en else 'kapsam'}: {scope_lbl})...",
        flush=True,
    )

    downloaded = 0
    cached = 0
    failed = 0
    now = time.time()

    for idx, (vendor, product) in enumerate(cpes, 1):
        fname = f"cpe_{safe_filename(vendor)}_{safe_filename(product)}.json"
        dest = os.path.join(nvd_dir, fname)

        # Skip if already synced within last 24 hours
        if os.path.isfile(dest) and os.path.getsize(dest) > 20:
            age = now - os.path.getmtime(dest)
            if age < 86400:
                cached += 1
                continue

        cpe = urllib.parse.quote(f"cpe:2.3:a:{vendor}:{product}", safe="")
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString={cpe}&resultsPerPage=40"
        hdrs = {"Accept": "application/json"}
        if nvd_api_key:
            hdrs["apiKey"] = nvd_api_key

        try:
            _, _, body = http_fetch(url, headers=hdrs, timeout=30)
            json.loads(body.decode("utf-8"))
            atomic_write_bytes(dest, body)
            downloaded += 1
            if idx % 5 == 0 or idx == total_cpes:
                print(f"      -> NVD {idx}/{total_cpes} ({vendor}:{product}) OK", flush=True)
        except urllib.error.HTTPError as he:
            failed += 1
            if he.code in (403, 429):
                time.sleep(10)
        except Exception:
            failed += 1

        if idx < total_cpes:
            time.sleep(delay)

    total_files = len([f for f in os.listdir(nvd_dir) if f.endswith(".json")])
    print(
        f"  [OK] NVD: {total_files} {'product catalogs ready' if is_en else 'ürün kataloğu hazır'} "
        f"({'new/updated' if is_en else 'yeni/güncel'}: {downloaded}, {'cached' if is_en else 'önbellek'}: {cached}, {'failed' if is_en else 'hata'}: {failed})",
        flush=True,
    )
    return {"products": total_files, "downloaded": downloaded, "cached": cached, "failed": failed}


def compute_catalog_stats(data_dir):
    msrc_cvrf_dir = os.path.join(data_dir, "msrc", "cvrf")
    msrc_releases = len([f for f in os.listdir(msrc_cvrf_dir) if f.endswith(".json")]) if os.path.isdir(msrc_cvrf_dir) else 0

    nvd_dir = os.path.join(data_dir, "nvd")
    nvd_products = len([f for f in os.listdir(nvd_dir) if f.endswith(".json")]) if os.path.isdir(nvd_dir) else 0

    cat_files_dir = os.path.join(data_dir, "catalog", "files")
    catalog_files = 0
    if os.path.isdir(cat_files_dir):
        for _, _, files in os.walk(cat_files_dir):
            catalog_files += len([f for f in files if not f.startswith(".")])

    osv_ecos = []
    osv_vulns = 0
    osv_db = os.path.join(data_dir, "osv", "osv_index.sqlite")
    if os.path.isfile(osv_db):
        try:
            conn = sqlite3.connect(osv_db, timeout=10)
            for name, cnt in conn.execute("SELECT display_name, vuln_count FROM ecosystems ORDER BY display_name"):
                osv_ecos.append(name)
                osv_vulns += int(cnt or 0)
            conn.close()
        except sqlite3.Error:
            pass

    manifest_path = os.path.join(data_dir, "manifest.json")
    last_sync = ""
    if os.path.isfile(manifest_path):
        try:
            with open(manifest_path, "r", encoding="utf-8") as fh:
                m = json.load(fh)
                last_sync = m.get("lastSyncUtc") or ""
        except Exception:
            pass

    return {
        "lastSyncUtc": last_sync,
        "msrcReleases": msrc_releases,
        "osvEcosystems": osv_ecos,
        "osvVulns": osv_vulns,
        "nvdProducts": nvd_products,
        "catalogFiles": catalog_files,
    }


def run_sync(args):
    os.makedirs(args.data_dir, exist_ok=True)
    summary = {"lastSyncUtc": utc_now_iso(), "version": VERSION, "platform": "linux"}

    if not args.skip_msrc:
        summary["msrc"] = sync_msrc(args.data_dir, months=args.msrc_months, lang=args.lang)
    if not args.skip_osv:
        ecos = [e.strip() for e in (args.osv_ecosystems or "").split(",") if e.strip()] or list(DEFAULT_OSV_ECOSYSTEMS)
        summary["osv"] = sync_osv(args.data_dir, ecos, lang=args.lang)
    if not args.skip_nvd:
        summary["nvd"] = sync_nvd(
            args.data_dir,
            nvd_api_key=args.nvd_api_key or "",
            lang=args.lang,
            nvd_scope=getattr(args, "nvd_scope", "all") or "all",
        )

    stats = compute_catalog_stats(args.data_dir)
    summary["stats"] = stats
    summary["lastSyncUtc"] = utc_now_iso()
    atomic_write_json(os.path.join(args.data_dir, "manifest.json"), summary)
    return 0


# ==============================================================================
# Threaded HTTP Server (/api/v1/*)
# ==============================================================================
class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class DmzRequestHandler(http.server.BaseHTTPRequestHandler):
    server_version = f"SkCheckerDMZ/{VERSION}"

    def log_message(self, fmt, *args):
        log_fp = getattr(self.server, "log_file_path", None)
        msg = f"[{utc_now_iso()}] {self.address_string()} - {fmt % args}\n"
        if log_fp:
            try:
                with open(log_fp, "a", encoding="utf-8") as fh:
                    fh.write(msg)
            except OSError:
                pass
        else:
            sys.stdout.write(msg)
            sys.stdout.flush()

    def _send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, code, data, content_type="application/octet-stream"):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, file_path, content_type="application/octet-stream"):
        size = os.path.getsize(file_path)
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(262144)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _check_token(self):
        expected = getattr(self.server, "api_token", "") or ""
        if not expected:
            return True
        provided = (self.headers.get("X-Sk-Token") or "").strip()
        if not provided:
            return False
        return hmac.compare_digest(provided, expected)

    def _require_auth(self):
        if not self._check_token():
            self._send_json(401, {"error": "Unauthorized", "message": "Valid X-Sk-Token header required"})
            return False
        return True

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        if path == "/api/v1/health" or path == "/":
            self._handle_health()
            return

        if not self._require_auth():
            return

        if path == "/api/v1/msrc/updates":
            self._handle_msrc_updates()
        elif path.startswith("/api/v1/msrc/cvrf/"):
            rid = path[len("/api/v1/msrc/cvrf/"):]
            self._handle_msrc_cvrf(rid)
        elif path == "/api/v1/nvd/cves":
            self._handle_nvd_cves(qs)
        elif path == "/api/v1/catalog/search":
            self._handle_catalog_search(qs)
        elif path == "/api/v1/catalog/file":
            self._handle_catalog_file(qs)
        else:
            self._send_json(404, {"error": "Not Found", "path": path})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if not self._require_auth():
            return

        length = int(self.headers.get("Content-Length") or 0)
        if length > 20 * 1024 * 1024:
            self._send_json(413, {"error": "Payload Too Large"})
            return
        raw_body = self.rfile.read(length) if length > 0 else b""

        if path == "/api/v1/osv/querybatch":
            self._handle_osv_querybatch(raw_body)
        elif path == "/api/v1/catalog/download-urls":
            self._handle_catalog_download_urls(raw_body)
        else:
            self._send_json(404, {"error": "Not Found", "path": path})

    def _handle_health(self):
        expected = getattr(self.server, "api_token", "") or ""
        stats = compute_catalog_stats(self.server.data_dir)
        payload = {
            "status": "ok",
            "service": "sk-checker-dmz",
            "version": VERSION,
            "platform": "linux",
            "hostname": socket.gethostname(),
            "lastSyncUtc": stats["lastSyncUtc"],
            "authRequired": bool(expected),
            "authValid": self._check_token(),
            "offline": bool(self.server.offline),
            "stats": {
                "msrcReleases": stats["msrcReleases"],
                "osvEcosystems": stats["osvEcosystems"],
                "osvVulns": stats["osvVulns"],
                "nvdProducts": stats["nvdProducts"],
                "catalogFiles": stats["catalogFiles"],
            },
        }
        self._send_json(200, payload)

    def _handle_msrc_updates(self):
        dest = os.path.join(self.server.data_dir, "msrc", "updates.json")
        if os.path.isfile(dest) and os.path.getsize(dest) > 10:
            self._send_file(dest, "application/json; charset=utf-8")
            return
        if self.server.offline:
            self._send_json(404, {"error": "MSRC updates.json not synced on DMZ server"})
            return
        try:
            _, _, body = http_fetch("https://api.msrc.microsoft.com/cvrf/v3.0/updates", headers={"Accept": "application/json"}, timeout=45)
            atomic_write_bytes(dest, body)
            self._send_bytes(200, body, "application/json; charset=utf-8")
        except Exception as exc:
            self._send_json(502, {"error": f"MSRC upstream failed: {exc}"})

    def _handle_msrc_cvrf(self, rid):
        if not RELEASE_ID_RE.match(rid):
            self._send_json(400, {"error": "Invalid ReleaseId format"})
            return
        dest = os.path.join(self.server.data_dir, "msrc", "cvrf", f"{rid}.json")
        if os.path.isfile(dest) and os.path.getsize(dest) > 10:
            self._send_file(dest, "application/json; charset=utf-8")
            return
        if self.server.offline:
            self._send_json(404, {"error": f"MSRC CVRF {rid} not synced on DMZ server"})
            return
        try:
            _, _, body = http_fetch(f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{rid}", headers={"Accept": "application/json"}, timeout=60)
            atomic_write_bytes(dest, body)
            self._send_bytes(200, body, "application/json; charset=utf-8")
        except Exception as exc:
            self._send_json(502, {"error": f"MSRC CVRF {rid} upstream failed: {exc}"})

    def _handle_osv_querybatch(self, raw_body):
        try:
            req_doc = json.loads(raw_body.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "Invalid JSON body"})
            return
        queries = req_doc.get("queries")
        if not isinstance(queries, list):
            self._send_json(400, {"error": "Missing queries array"})
            return
        db_path = os.path.join(self.server.data_dir, "osv", "osv_index.sqlite")
        result = query_osv_sqlite(db_path, queries, allow_online_fallback=(not self.server.offline))
        self._send_json(200, result)

    def _handle_nvd_cves(self, qs):
        vms = (qs.get("virtualMatchString") or [""])[0].strip()
        kw = (qs.get("keywordSearch") or [""])[0].strip()
        rpp = (qs.get("resultsPerPage") or ["40"])[0].strip()
        if not rpp.isdigit():
            rpp = "40"

        nvd_dir = os.path.join(self.server.data_dir, "nvd")
        os.makedirs(nvd_dir, exist_ok=True)

        cache_file = None
        upstream_url = None
        if vms:
            # cpe:2.3:a:vendor:product...
            parts = vms.split(":")
            if len(parts) >= 5:
                cache_file = os.path.join(nvd_dir, f"cpe_{safe_filename(parts[3])}_{safe_filename(parts[4])}.json")
            else:
                cache_file = os.path.join(nvd_dir, f"vms_{safe_filename(vms)}.json")
            upstream_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString={urllib.parse.quote(vms, safe='')}&resultsPerPage={rpp}"
        elif kw:
            cache_file = os.path.join(nvd_dir, f"kw_{safe_filename(kw.lower())}.json")
            upstream_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={urllib.parse.quote(kw, safe='')}&resultsPerPage={rpp}"
        else:
            self._send_json(400, {"error": "Missing virtualMatchString or keywordSearch"})
            return

        if os.path.isfile(cache_file) and os.path.getsize(cache_file) > 10:
            self._send_file(cache_file, "application/json; charset=utf-8")
            return

        if self.server.offline:
            self._send_json(200, {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []})
            return

        hdrs = {"Accept": "application/json"}
        if self.server.nvd_api_key:
            hdrs["apiKey"] = self.server.nvd_api_key
        try:
            _, _, body = http_fetch(upstream_url, headers=hdrs, timeout=30)
            json.loads(body.decode("utf-8"))
            atomic_write_bytes(cache_file, body)
            self._send_bytes(200, body, "application/json; charset=utf-8")
        except Exception:
            self._send_json(200, {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []})

    def _handle_catalog_search(self, qs):
        q = (qs.get("q") or [""])[0].strip()
        if not q or len(q) > 100:
            self._send_json(400, {"error": "Invalid q parameter"})
            return
        cat_dir = os.path.join(self.server.data_dir, "catalog", "search")
        os.makedirs(cat_dir, exist_ok=True)
        cache_file = os.path.join(cat_dir, f"{safe_filename(q.upper())}.html")
        if os.path.isfile(cache_file) and (time.time() - os.path.getmtime(cache_file) < 86400 or self.server.offline):
            self._send_file(cache_file, "text/html; charset=utf-8")
            return
        if self.server.offline:
            self._send_json(404, {"error": "Catalog search entry not cached on DMZ server"})
            return
        try:
            url = f"https://www.catalog.update.microsoft.com/Search.aspx?q={urllib.parse.quote(q, safe='')}"
            _, _, body = http_fetch(url, timeout=45)
            atomic_write_bytes(cache_file, body)
            self._send_bytes(200, body, "text/html; charset=utf-8")
        except Exception as exc:
            self._send_json(502, {"error": f"Catalog search failed: {exc}"})

    def _handle_catalog_download_urls(self, raw_body):
        try:
            doc = json.loads(raw_body.decode("utf-8"))
            uid = str(doc.get("updateId") or "").strip()
        except Exception:
            uid = ""
        if not GUID_RE.match(uid):
            self._send_json(400, {"error": "Invalid updateId GUID"})
            return

        urls_dir = os.path.join(self.server.data_dir, "catalog", "urls")
        os.makedirs(urls_dir, exist_ok=True)
        cache_file = os.path.join(urls_dir, f"{uid.lower()}.json")
        if os.path.isfile(cache_file) and (time.time() - os.path.getmtime(cache_file) < 86400 or self.server.offline):
            self._send_file(cache_file, "application/json; charset=utf-8")
            return
        if self.server.offline:
            self._send_json(404, {"error": "Download URLs not cached on DMZ server"})
            return

        try:
            uid_json = json.dumps([{"size": 0, "languages": "", "uidInfo": uid, "updateID": uid}])
            form_data = urllib.parse.urlencode({"updateIDs": uid_json}).encode("utf-8")
            _, _, body = http_fetch(
                "https://www.catalog.update.microsoft.com/DownloadDialog.aspx",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                data=form_data,
                timeout=45,
                method="POST",
            )
            text = body.decode("utf-8", errors="ignore")
            found = re.findall(r"downloadInformation\[0\]\.files\[\d+\]\.url\s*=\s*'([^']+)'", text)
            if not found:
                found = re.findall(r"https?://[^\s'\"]+\.(?:msu|cab|exe)", text, re.IGNORECASE)
            # Deduplicate preserving order
            uniq = []
            for u in found:
                u = u.replace("\\'", "'").strip()
                if u and u not in uniq and is_allowed_catalog_url(u):
                    uniq.append(u)
            result = {"updateId": uid, "urls": uniq}
            atomic_write_json(cache_file, result)
            self._send_json(200, result)
        except Exception as exc:
            self._send_json(502, {"error": f"Catalog DownloadDialog failed: {exc}"})

    def _handle_catalog_file(self, qs):
        url = (qs.get("url") or [""])[0].strip()
        kb = (qs.get("kb") or [""])[0].strip().upper()
        if not is_allowed_catalog_url(url):
            self._send_json(403, {"error": "URL host is not in Microsoft Update CDN allowlist"})
            return

        kb_folder = kb if KB_RE.match(kb) else "misc"
        parsed_url = urllib.parse.urlparse(url)
        raw_name = os.path.basename(parsed_url.path) or "update.msu"
        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()[:10]
        fname = f"{url_hash}_{safe_filename(raw_name, max_len=90)}"
        dest = os.path.join(self.server.data_dir, "catalog", "files", kb_folder, fname)

        if not (os.path.isfile(dest) and os.path.getsize(dest) > 0):
            if self.server.offline:
                self._send_json(404, {"error": "Update binary not cached on DMZ server"})
                return
            try:
                http_download_to_file(url, dest, timeout=600)
            except Exception as exc:
                self._send_json(502, {"error": f"Failed to relay Microsoft Update file: {exc}"})
                return

        self._send_file(dest, "application/octet-stream")


# ==============================================================================
# Manual CVE Import, Custom CVE Creation & Offline Bundle Export
# ==============================================================================
def ensure_msrc_updates_entry(data_dir, release_id, title="Sk-Checker Manual Advisory", release_date_iso=None):
    msrc_dir = os.path.join(data_dir, "msrc")
    os.makedirs(msrc_dir, exist_ok=True)
    upd_path = os.path.join(msrc_dir, "updates.json")
    now_iso = release_date_iso or utc_now_iso()

    doc = {"value": []}
    if os.path.isfile(upd_path):
        try:
            with open(upd_path, "r", encoding="utf-8-sig") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict) and isinstance(loaded.get("value"), list):
                doc = loaded
        except Exception:
            doc = {"value": []}

    found = False
    for item in doc["value"]:
        if isinstance(item, dict) and str(item.get("ID") or "").strip() == release_id:
            item["CurrentReleaseDate"] = now_iso
            if title:
                item["DocumentTitle"] = title
            found = True
            break
    if not found:
        doc["value"].insert(0, {
            "ID": release_id,
            "Alias": release_id,
            "DocumentTitle": title,
            "Severity": None,
            "InitialReleaseDate": now_iso,
            "CurrentReleaseDate": now_iso,
            "CvrfUrl": f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{release_id}",
        })
    atomic_write_json(upd_path, doc)


def index_osv_single_doc(conn, doc, ecosystem_hint=""):
    if not isinstance(doc, dict) or doc.get("withdrawn"):
        return 0
    vid = str(doc.get("id") or "").strip()
    if not vid:
        return 0
    affected_list = doc.get("affected") or []
    if not isinstance(affected_list, list) or not affected_list:
        return 0

    cur = conn.cursor()
    cur.execute("DELETE FROM pkg_index WHERE vuln_id = ?", (vid,))
    ecos_touched = {}
    matched_any = False

    for aff in affected_list:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package")
        if not isinstance(pkg, dict):
            continue
        pname = str(pkg.get("name") or "").strip().lower()
        peco = str(pkg.get("ecosystem") or ecosystem_hint or "").strip()
        if not pname or not peco:
            continue
        b_eco = base_ecosystem_name(peco)
        disp = peco.split(":", 1)[0].strip() if ":" in peco else peco
        ecos_touched[b_eco] = disp
        compact_aff = {}
        if aff.get("ranges"):
            compact_aff["ranges"] = aff["ranges"]
        if aff.get("versions"):
            compact_aff["versions"] = aff["versions"]
        cur.execute(
            "INSERT INTO pkg_index (base_eco, pkg_name, eco_full, vuln_id, affected_json) VALUES (?, ?, ?, ?, ?)",
            (b_eco, pname, peco, vid, json.dumps(compact_aff, separators=(",", ":"))),
        )
        matched_any = True

    if not matched_any:
        return 0

    first_eco = next(iter(ecos_touched.keys()))
    slim = _slim_vuln_payload(doc)
    cur.execute(
        "INSERT OR REPLACE INTO vulns (vuln_id, base_eco, payload_json) VALUES (?, ?, ?)",
        (vid, first_eco, json.dumps(slim, ensure_ascii=False, separators=(",", ":"))),
    )
    for b_eco, disp in ecos_touched.items():
        cnt_row = cur.execute("SELECT COUNT(DISTINCT vuln_id) FROM pkg_index WHERE base_eco = ?", (b_eco,)).fetchone()
        new_cnt = int(cnt_row[0]) if cnt_row else 1
        cur.execute(
            """
            INSERT INTO ecosystems (base_eco, display_name, vuln_count, etag, synced_utc)
            VALUES (?, ?, ?, '', ?)
            ON CONFLICT(base_eco) DO UPDATE SET vuln_count = excluded.vuln_count, synced_utc = excluded.synced_utc
            """,
            (b_eco, disp, new_cnt, utc_now_iso()),
        )
    conn.commit()
    return 1


def reindex_osv_manual_dir(conn, data_dir):
    man_dir = os.path.join(data_dir, "osv", "manual")
    if not os.path.isdir(man_dir):
        return 0
    total = 0
    for fn in sorted(os.listdir(man_dir)):
        if not fn.endswith(".json"):
            continue
        fp = os.path.join(man_dir, fn)
        try:
            with open(fp, "r", encoding="utf-8-sig") as fh:
                doc = json.load(fh)
            total += index_osv_single_doc(conn, doc)
        except Exception:
            continue
    return total


def _guess_osv_eco_from_zip(zip_path, eco_hint=""):
    if eco_hint:
        return eco_hint.strip()
    base = os.path.splitext(os.path.basename(zip_path))[0]
    norm_map = {
        "ubuntu": "Ubuntu",
        "debian": "Debian",
        "alpine": "Alpine",
        "almalinux": "AlmaLinux",
        "rocky_linux": "Rocky Linux",
        "rocky linux": "Rocky Linux",
        "rocky": "Rocky Linux",
        "red_hat": "Red Hat",
        "red hat": "Red Hat",
        "rhel": "Red Hat",
        "suse": "SUSE",
        "opensuse": "openSUSE",
    }
    low = base.lower().replace("-", "_")
    if low in norm_map:
        return norm_map[low]
    # Inspect first JSON inside zip
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir() or not info.filename.endswith(".json"):
                    continue
                doc = json.loads(zf.read(info).decode("utf-8-sig", errors="ignore"))
                for aff in doc.get("affected") or []:
                    eco = str((aff.get("package") or {}).get("ecosystem") or "").strip()
                    if eco:
                        return eco.split(":", 1)[0].strip()
                break
    except Exception:
        pass
    return base or "Custom"


def _guess_nvd_cpe_from_doc(doc, file_path, vendor_hint="", product_hint=""):
    if vendor_hint and product_hint:
        return vendor_hint.strip().lower(), product_hint.strip().lower()
    fname = os.path.splitext(os.path.basename(file_path))[0]
    m = re.match(r"^cpe_([a-zA-Z0-9._-]+)_([a-zA-Z0-9._-]+)$", fname)
    if m:
        return m.group(1).lower(), m.group(2).lower()
    for vwrap in (doc.get("vulnerabilities") or [])[:5]:
        cve = (vwrap or {}).get("cve") or {}
        for cfg in cve.get("configurations") or []:
            for node in (cfg or {}).get("nodes") or []:
                for cm in (node or {}).get("cpeMatch") or []:
                    crit = str((cm or {}).get("criteria") or "")
                    parts = crit.split(":")
                    if len(parts) >= 5 and parts[0] == "cpe" and parts[3] not in ("", "*") and parts[4] not in ("", "*"):
                        return parts[3].lower(), parts[4].lower()
    return None, None


def _import_single_file(data_dir, file_path, counts, eco_hint="", vendor_hint="", product_hint="", lang="tr"):
    is_en = (lang == "en")
    fname = os.path.basename(file_path)
    low = fname.lower()

    # Skip internal metadata / sqlite / temp files
    if low in ("manifest.json", "ecosystems.json") or low.endswith((".sqlite", ".sqlite-wal", ".sqlite-shm", ".tmp")):
        return

    # 1. Windows KB binaries (.msu / .cab)
    if low.endswith((".msu", ".cab")):
        m = re.search(r"(KB[0-9]{4,10})", fname, re.IGNORECASE)
        kb = m.group(1).upper() if m else "misc"
        dest_dir = os.path.join(data_dir, "catalog", "files", kb)
        os.makedirs(dest_dir, exist_ok=True)
        dest = os.path.join(dest_dir, safe_filename(fname, max_len=110))
        shutil.copy2(file_path, dest)
        counts["kb"] += 1
        print(f"      [KB]   {fname} -> catalog/files/{kb}/", flush=True)
        return

    # 2. Portable .tar.gz / .tgz offline bundle
    if low.endswith((".tar.gz", ".tgz")):
        with tempfile.TemporaryDirectory(prefix="sk_imp_tar_") as tmpd:
            with tarfile.open(file_path, "r:gz") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    norm_m = os.path.normpath(member.name)
                    if norm_m.startswith("..") or os.path.isabs(norm_m):
                        continue
                    out_p = os.path.join(tmpd, norm_m)
                    os.makedirs(os.path.dirname(out_p), exist_ok=True)
                    src_f = tf.extractfile(member)
                    if src_f is not None:
                        with src_f, open(out_p, "wb") as dst_f:
                            shutil.copyfileobj(src_f, dst_f)
            _import_directory(data_dir, tmpd, counts, eco_hint, vendor_hint, product_hint, lang)
        return

    # 3. .zip archive (either portable dmz-data bundle OR OSV all.zip)
    if low.endswith(".zip"):
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                is_bundle = any(
                    n.startswith(("msrc/", "nvd/", "osv/", "catalog/", "dmz-data/"))
                    for n in names
                )
        except Exception as exc:
            print(f"      [{'WARN' if is_en else 'UYARI'}] {fname}: {exc}", flush=True)
            counts["skipped"] += 1
            return

        if is_bundle:
            with tempfile.TemporaryDirectory(prefix="sk_imp_zip_") as tmpd:
                with zipfile.ZipFile(file_path, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        norm_m = os.path.normpath(info.filename)
                        if norm_m.startswith("..") or os.path.isabs(norm_m):
                            continue
                        out_p = os.path.join(tmpd, norm_m)
                        os.makedirs(os.path.dirname(out_p), exist_ok=True)
                        with zf.open(info) as src_f, open(out_p, "wb") as dst_f:
                            shutil.copyfileobj(src_f, dst_f)
                _import_directory(data_dir, tmpd, counts, eco_hint, vendor_hint, product_hint, lang)
            return

        # OSV all.zip archive
        eco_name = _guess_osv_eco_from_zip(file_path, eco_hint)
        zips_dir = os.path.join(data_dir, "osv", "zips")
        os.makedirs(zips_dir, exist_ok=True)
        dest_zip = os.path.join(zips_dir, f"{safe_filename(eco_name)}.zip")
        if os.path.abspath(file_path) != os.path.abspath(dest_zip):
            shutil.copy2(file_path, dest_zip)
        conn = init_osv_db(os.path.join(data_dir, "osv", "osv_index.sqlite"))
        try:
            cnt = index_osv_zip(conn, eco_name, dest_zip, etag="manual-import")
            reindex_osv_manual_dir(conn, data_dir)
        finally:
            conn.close()
        counts["osv_zips"] += 1
        counts["osv_vulns"] += cnt
        print(f"      [OSV]  {fname} -> [{eco_name}] ({cnt} {'CVE records indexed' if is_en else 'CVE kaydı indekslendi'})", flush=True)
        return

    # 4. JSON files (auto-detect MSRC updates / MSRC CVRF / NVD v2.0 / OSV single vuln)
    if low.endswith(".json"):
        try:
            with open(file_path, "r", encoding="utf-8-sig") as fh:
                doc = json.load(fh)
        except Exception as exc:
            print(f"      [{'WARN' if is_en else 'UYARI'}] {fname}: JSON {'parse error' if is_en else 'okuma hatası'} ({exc})", flush=True)
            counts["skipped"] += 1
            return

        if not isinstance(doc, dict):
            counts["skipped"] += 1
            return

        # 4a. MSRC updates.json
        if isinstance(doc.get("value"), list) and (
            low == "updates.json"
            or (doc["value"] and isinstance(doc["value"][0], dict) and "CvrfUrl" in doc["value"][0])
        ):
            msrc_dir = os.path.join(data_dir, "msrc")
            os.makedirs(msrc_dir, exist_ok=True)
            upd_path = os.path.join(msrc_dir, "updates.json")
            existing = []
            if os.path.isfile(upd_path):
                try:
                    with open(upd_path, "r", encoding="utf-8-sig") as fh:
                        existing = (json.load(fh) or {}).get("value") or []
                except Exception:
                    existing = []
            by_id = {str(x.get("ID")): x for x in existing if isinstance(x, dict) and x.get("ID")}
            for item in doc["value"]:
                if isinstance(item, dict) and item.get("ID"):
                    by_id[str(item["ID"])] = item
            merged = list(by_id.values())
            merged.sort(key=lambda x: str(x.get("CurrentReleaseDate") or x.get("InitialReleaseDate") or ""), reverse=True)
            atomic_write_json(upd_path, {"value": merged})
            counts["msrc"] += 1
            print(f"      [MSRC] {fname} -> msrc/updates.json ({len(merged)} {'entries' if is_en else 'kayıt'})", flush=True)
            return

        # 4b. MSRC CVRF document
        if "ProductTree" in doc or "Vulnerability" in doc or "DocumentTracking" in doc:
            stem = os.path.splitext(fname)[0]
            rid = ""
            if RELEASE_ID_RE.match(stem):
                rid = stem
            else:
                tr_id = str((((doc.get("DocumentTracking") or {}).get("Identification") or {}).get("ID") or {}).get("Value") or "").strip()
                if RELEASE_ID_RE.match(tr_id):
                    rid = tr_id
            if not rid:
                rid = f"{datetime.datetime.now(datetime.timezone.utc).year}-Man"
            cvrf_dir = os.path.join(data_dir, "msrc", "cvrf")
            os.makedirs(cvrf_dir, exist_ok=True)
            dest = os.path.join(cvrf_dir, f"{rid}.json")
            atomic_write_json(dest, doc)
            doc_title = str((doc.get("DocumentTitle") or {}).get("Value") or f"Manual MSRC {rid}")
            ensure_msrc_updates_entry(data_dir, rid, title=doc_title)
            counts["msrc"] += 1
            print(f"      [MSRC] {fname} -> msrc/cvrf/{rid}.json", flush=True)
            return

        # 4c. NVD API v2.0 JSON
        if isinstance(doc.get("vulnerabilities"), list):
            v, p = _guess_nvd_cpe_from_doc(doc, file_path, vendor_hint, product_hint)
            nvd_dir = os.path.join(data_dir, "nvd")
            os.makedirs(nvd_dir, exist_ok=True)
            if v and p:
                out_name = f"cpe_{safe_filename(v)}_{safe_filename(p)}.json"
            else:
                out_name = f"kw_{safe_filename(os.path.splitext(fname)[0].lower())}.json"
            dest = os.path.join(nvd_dir, out_name)
            # Merge with existing NVD file if present
            if os.path.isfile(dest):
                try:
                    with open(dest, "r", encoding="utf-8-sig") as fh:
                        old_doc = json.load(fh)
                    old_v = old_doc.get("vulnerabilities") or []
                    seen_ids = {str(((x or {}).get("cve") or {}).get("id") or "") for x in old_v}
                    for nw in doc["vulnerabilities"]:
                        cid = str(((nw or {}).get("cve") or {}).get("id") or "")
                        if cid and cid not in seen_ids:
                            old_v.append(nw)
                            seen_ids.add(cid)
                    doc = {
                        "resultsPerPage": len(old_v),
                        "startIndex": 0,
                        "totalResults": len(old_v),
                        "vulnerabilities": old_v,
                    }
                except Exception:
                    pass
            atomic_write_json(dest, doc)
            counts["nvd"] += 1
            print(f"      [NVD]  {fname} -> nvd/{out_name} ({len(doc.get('vulnerabilities') or [])} CVE)", flush=True)
            return

        # 4d. Single OSV vulnerability JSON
        if doc.get("id") and isinstance(doc.get("affected"), list):
            man_dir = os.path.join(data_dir, "osv", "manual")
            os.makedirs(man_dir, exist_ok=True)
            dest = os.path.join(man_dir, f"{safe_filename(str(doc['id']))}.json")
            atomic_write_json(dest, doc)
            conn = init_osv_db(os.path.join(data_dir, "osv", "osv_index.sqlite"))
            try:
                cnt = index_osv_single_doc(conn, doc, ecosystem_hint=eco_hint)
            finally:
                conn.close()
            counts["osv_vulns"] += cnt
            print(f"      [OSV]  {fname} -> {doc['id']} ({'indexed' if is_en else 'indekslendi'})", flush=True)
            return

        counts["skipped"] += 1
        return

    counts["skipped"] += 1


def _import_directory(data_dir, dir_path, counts, eco_hint="", vendor_hint="", product_hint="", lang="tr"):
    for root, _, files in os.walk(dir_path):
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            _import_single_file(data_dir, fp, counts, eco_hint, vendor_hint, product_hint, lang)


def _refresh_manifest(data_dir):
    stats = compute_catalog_stats(data_dir)
    manifest = {
        "version": VERSION,
        "platform": "linux",
        "lastSyncUtc": utc_now_iso(),
        "stats": stats,
    }
    atomic_write_json(os.path.join(data_dir, "manifest.json"), manifest)
    return stats


def run_import(args):
    is_en = (args.lang == "en")
    src = os.path.abspath(args.source)
    if not os.path.exists(src):
        print(f"  [{'ERROR' if is_en else 'HATA'}] {'Path not found' if is_en else 'Dosya veya klasör bulunamadı'}: {src}", file=sys.stderr)
        return 1

    os.makedirs(args.data_dir, exist_ok=True)
    counts = {"msrc": 0, "osv_zips": 0, "osv_vulns": 0, "nvd": 0, "kb": 0, "skipped": 0}
    print(f"  [*] {'Importing manual CVE source' if is_en else 'Manuel CVE kaynağı içe aktarılıyor'}: {src}", flush=True)

    if os.path.isdir(src):
        _import_directory(args.data_dir, src, counts, args.ecosystem, args.vendor, args.product, args.lang)
    else:
        _import_single_file(args.data_dir, src, counts, args.ecosystem, args.vendor, args.product, args.lang)

    _refresh_manifest(args.data_dir)
    if is_en:
        print(
            f"  [OK] Import completed -> MSRC: {counts['msrc']} | OSV: {counts['osv_vulns']} CVE ({counts['osv_zips']} zip) "
            f"| NVD: {counts['nvd']} | KB: {counts['kb']} | Skipped: {counts['skipped']}",
            flush=True,
        )
    else:
        print(
            f"  [OK] İçe aktarma tamamlandı -> MSRC: {counts['msrc']} | OSV: {counts['osv_vulns']} CVE ({counts['osv_zips']} zip) "
            f"| NVD: {counts['nvd']} | KB: {counts['kb']} | Atlanan: {counts['skipped']}",
            flush=True,
        )
    return 0


def run_add_custom(args):
    is_en = (args.lang == "en")
    os.makedirs(args.data_dir, exist_ok=True)
    cve_id = args.cve.strip().upper()
    if not cve_id:
        print("CVE ID required", file=sys.stderr)
        return 1

    if args.kind == "osv":
        eco = (args.ecosystem or "").strip()
        pkg = (args.package or "").strip()
        fixed = (args.fixed or "").strip()
        intro = (args.introduced or "0").strip() or "0"
        if not eco or not pkg:
            print("ecosystem and package required for osv", file=sys.stderr)
            return 1
        events = [{"introduced": intro}]
        if fixed:
            events.append({"fixed": fixed})
        doc = {
            "id": cve_id,
            "aliases": [],
            "summary": args.summary or f"Manual advisory for {pkg} ({cve_id})",
            "database_specific": {"severity": (args.severity or "Important").upper()},
            "affected": [{
                "package": {"ecosystem": eco, "name": pkg},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }],
        }
        man_dir = os.path.join(args.data_dir, "osv", "manual")
        os.makedirs(man_dir, exist_ok=True)
        dest = os.path.join(man_dir, f"{safe_filename(cve_id)}_{safe_filename(pkg)}.json")
        atomic_write_json(dest, doc)
        conn = init_osv_db(os.path.join(args.data_dir, "osv", "osv_index.sqlite"))
        try:
            index_osv_single_doc(conn, doc)
        finally:
            conn.close()
        _refresh_manifest(args.data_dir)
        print(
            f"  [OK] {'Added custom Linux/Container OSV CVE' if is_en else 'Özel Linux/Konteyner OSV CVE eklendi'}: "
            f"{cve_id} ({eco} / {pkg} < {fixed or 'unfixed'})",
            flush=True,
        )
        return 0

    if args.kind == "msrc":
        kb_raw = (args.kb or "").strip().upper()
        kb_digits = re.sub(r"^KB", "", kb_raw, flags=re.IGNORECASE)
        kb_label = f"KB{kb_digits}" if kb_digits else ""
        fixed_build = (args.fixed_build or "").strip()
        prod_name = (args.product_name or "Windows Server 2025").strip()
        rid = (args.release_id or f"{datetime.datetime.now(datetime.timezone.utc).year}-Man").strip()
        if not RELEASE_ID_RE.match(rid):
            rid = f"{datetime.datetime.now(datetime.timezone.utc).year}-Man"

        cvrf_dir = os.path.join(args.data_dir, "msrc", "cvrf")
        os.makedirs(cvrf_dir, exist_ok=True)
        dest = os.path.join(cvrf_dir, f"{rid}.json")

        doc = {
            "DocumentTitle": {"Value": "Sk-Checker Manual Security Advisories"},
            "DocumentTracking": {"Identification": {"ID": {"Value": rid}}},
            "ProductTree": {"FullProductName": []},
            "Vulnerability": [],
        }
        if os.path.isfile(dest):
            try:
                with open(dest, "r", encoding="utf-8-sig") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    doc = loaded
            except Exception:
                pass

        fpn = doc.setdefault("ProductTree", {}).setdefault("FullProductName", [])
        pid = None
        for entry in fpn:
            if isinstance(entry, dict) and str(entry.get("Value") or "").lower() == prod_name.lower():
                pid = str(entry.get("ProductID"))
                break
        if not pid:
            pid = f"MAN-{len(fpn) + 1}"
            fpn.append({"ProductID": pid, "Value": prod_name})

        vulns = doc.setdefault("Vulnerability", [])
        vulns = [v for v in vulns if not (isinstance(v, dict) and str(v.get("CVE") or "").upper() == cve_id)]
        rem = {
            "Type": 2,
            "ProductID": [pid],
            "Description": {"Value": kb_digits or "0000000"},
            "URL": f"https://catalog.update.microsoft.com/v7/site/Search.aspx?q={kb_label}" if kb_label else "",
            "RestartRequired": {"Value": "Yes"},
        }
        if fixed_build:
            rem["FixedBuild"] = fixed_build
        vulns.append({
            "CVE": cve_id,
            "Title": {"Value": args.summary or f"Manual Windows Advisory ({cve_id})"},
            "ProductStatuses": [{"ProductID": [pid], "Type": 3}],
            "Threats": [{"Type": 3, "ProductID": [pid], "Description": {"Value": args.severity or "Critical"}}],
            "CVSSScoreSets": [{"BaseScore": float(args.cvss or 8.0), "ProductID": [pid]}],
            "Remediations": [rem],
        })
        doc["Vulnerability"] = vulns
        atomic_write_json(dest, doc)
        ensure_msrc_updates_entry(data_dir=args.data_dir, release_id=rid, title="Sk-Checker Manual Security Advisories")
        _refresh_manifest(args.data_dir)
        print(
            f"  [OK] {'Added custom Windows MSRC CVE' if is_en else 'Özel Windows MSRC CVE eklendi'}: "
            f"{cve_id} -> {kb_label or '-'} ({prod_name}, Build: {fixed_build or '-'}) [{rid}]",
            flush=True,
        )
        return 0

    if args.kind == "nvd":
        vendor = (args.vendor or "").strip().lower()
        product = (args.product or "").strip().lower()
        if not vendor or not product:
            print("vendor and product required for nvd", file=sys.stderr)
            return 1
        nvd_dir = os.path.join(args.data_dir, "nvd")
        os.makedirs(nvd_dir, exist_ok=True)
        dest = os.path.join(nvd_dir, f"cpe_{safe_filename(vendor)}_{safe_filename(product)}.json")

        existing_v = []
        if os.path.isfile(dest):
            try:
                with open(dest, "r", encoding="utf-8-sig") as fh:
                    existing_v = (json.load(fh) or {}).get("vulnerabilities") or []
            except Exception:
                existing_v = []
        existing_v = [x for x in existing_v if str(((x or {}).get("cve") or {}).get("id") or "").upper() != cve_id]

        sev_map = {"CRITICAL": "CRITICAL", "IMPORTANT": "HIGH", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}
        nvd_sev = sev_map.get((args.severity or "HIGH").upper(), "HIGH")
        cpe_match = {
            "vulnerable": True,
            "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
        }
        if args.fixed:
            cpe_match["versionEndExcluding"] = args.fixed.strip()
        existing_v.insert(0, {
            "cve": {
                "id": cve_id,
                "published": utc_now_iso(),
                "descriptions": [{"lang": "en", "value": args.summary or f"Manual 3rd-party advisory for {vendor}:{product}"}],
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {"baseScore": float(args.cvss or 7.5), "baseSeverity": nvd_sev}
                    }]
                },
                "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [cpe_match]}]}],
            }
        })
        out_doc = {
            "resultsPerPage": len(existing_v),
            "startIndex": 0,
            "totalResults": len(existing_v),
            "vulnerabilities": existing_v,
        }
        atomic_write_json(dest, out_doc)
        _refresh_manifest(args.data_dir)
        print(
            f"  [OK] {'Added custom 3rd-party NVD CVE' if is_en else 'Özel 3. parti NVD CVE eklendi'}: "
            f"{cve_id} ({vendor}:{product} < {args.fixed or '*'})",
            flush=True,
        )
        return 0

    return 1


def run_export(args):
    is_en = (args.lang == "en")
    data_dir = os.path.abspath(args.data_dir)
    out_path = os.path.abspath(args.output)
    if not os.path.isdir(data_dir):
        print(f"  [{'ERROR' if is_en else 'HATA'}] {'No dmz-data directory found to export' if is_en else 'Dışa aktarılacak dmz-data klasörü bulunamadı'}.", file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    added = 0
    if out_path.lower().endswith(".zip"):
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(data_dir):
                for fn in files:
                    if fn.endswith((".sqlite", ".sqlite-wal", ".sqlite-shm", ".tmp")):
                        continue
                    fp = os.path.join(root, fn)
                    rel = os.path.relpath(fp, data_dir).replace("\\", "/")
                    zf.write(fp, rel)
                    added += 1
    else:
        with tarfile.open(out_path, "w:gz") as tf:
            for root, _, files in os.walk(data_dir):
                for fn in files:
                    if fn.endswith((".sqlite", ".sqlite-wal", ".sqlite-shm", ".tmp")):
                        continue
                    fp = os.path.join(root, fn)
                    rel = os.path.relpath(fp, data_dir).replace("\\", "/")
                    tf.add(fp, arcname=rel)
                    added += 1

    size_mb = round(os.path.getsize(out_path) / (1024 * 1024), 2)
    if is_en:
        print(f"  [OK] Exported portable offline CVE bundle ({added} files, {size_mb} MB): {out_path}", flush=True)
    else:
        print(f"  [OK] Taşınabilir çevrimdışı CVE paketi oluşturuldu ({added} dosya, {size_mb} MB): {out_path}", flush=True)
    return 0


def run_serve(args):
    os.makedirs(args.data_dir, exist_ok=True)
    server = ThreadingHTTPServer((args.host, int(args.port)), DmzRequestHandler)
    actual_port = server.server_address[1]
    server.data_dir = os.path.abspath(args.data_dir)
    server.api_token = args.token or ""
    server.nvd_api_key = args.nvd_api_key or ""
    server.offline = bool(args.offline)
    server.log_file_path = args.log_file or None

    if args.pid_file:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(args.pid_file)), exist_ok=True)
            with open(args.pid_file, "w", encoding="utf-8") as fh:
                fh.write(f"{os.getpid()}\n")
        except OSError:
            pass
    if args.port_file:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(args.port_file)), exist_ok=True)
            with open(args.port_file, "w", encoding="utf-8") as fh:
                fh.write(f"{actual_port}\n")
        except OSError:
            pass

    def _shutdown_handler(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    msg = f"[{utc_now_iso()}] Sk-Checker DMZ Mirror Server v{VERSION} listening on http://{args.host}:{actual_port} (data={server.data_dir}, auth={'on' if server.api_token else 'off'})\n"
    if server.log_file_path:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(server.log_file_path)), exist_ok=True)
            with open(server.log_file_path, "a", encoding="utf-8") as fh:
                fh.write(msg)
        except OSError:
            pass
    else:
        sys.stdout.write(msg)
        sys.stdout.flush()

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        if args.pid_file:
            try:
                os.unlink(args.pid_file)
            except OSError:
                pass
        if args.port_file:
            try:
                os.unlink(args.port_file)
            except OSError:
                pass
    return 0


def run_status(args):
    stats = compute_catalog_stats(args.data_dir)
    if args.json:
        print(json.dumps(stats, ensure_ascii=False, indent=2))
    else:
        print(f"Last Sync (UTC) : {stats['lastSyncUtc'] or '-'}")
        print(f"MSRC Releases   : {stats['msrcReleases']}")
        print(f"OSV Ecosystems  : {', '.join(stats['osvEcosystems']) or '-'}")
        print(f"OSV CVE Records : {stats['osvVulns']}")
        print(f"NVD Products    : {stats['nvdProducts']}")
        print(f"Catalog KBs     : {stats['catalogFiles']}")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Sk-Checker DMZ CVE Mirror Server Engine")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sync = sub.add_parser("sync", help="Download and index all CVE databases")
    p_sync.add_argument("--data-dir", required=True)
    p_sync.add_argument("--msrc-months", type=int, default=12)
    p_sync.add_argument("--osv-ecosystems", default=",".join(DEFAULT_OSV_ECOSYSTEMS))
    p_sync.add_argument("--nvd-scope", choices=["all", "core", "windows", "linux"], default="all")
    p_sync.add_argument("--nvd-api-key", default="")
    p_sync.add_argument("--skip-msrc", action="store_true")
    p_sync.add_argument("--skip-osv", action="store_true")
    p_sync.add_argument("--skip-nvd", action="store_true")
    p_sync.add_argument("--lang", default="tr")
    p_sync.set_defaults(func=run_sync)

    p_serve = sub.add_parser("serve", help="Run DMZ HTTP mirror server")
    p_serve.add_argument("--data-dir", required=True)
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.add_argument("--token", default="")
    p_serve.add_argument("--nvd-api-key", default="")
    p_serve.add_argument("--offline", action="store_true")
    p_serve.add_argument("--pid-file", default="")
    p_serve.add_argument("--port-file", default="")
    p_serve.add_argument("--log-file", default="")
    p_serve.set_defaults(func=run_serve)

    p_imp = sub.add_parser("import", help="Import manually downloaded CVE files, zips, folders, or bundles")
    p_imp.add_argument("--data-dir", required=True)
    p_imp.add_argument("--source", required=True)
    p_imp.add_argument("--ecosystem", default="")
    p_imp.add_argument("--vendor", default="")
    p_imp.add_argument("--product", default="")
    p_imp.add_argument("--lang", default="tr")
    p_imp.set_defaults(func=run_import)

    p_add = sub.add_parser("add-custom", help="Manually add a single custom CVE entry (osv, msrc, or nvd)")
    p_add.add_argument("--data-dir", required=True)
    p_add.add_argument("--kind", choices=["osv", "msrc", "nvd"], required=True)
    p_add.add_argument("--cve", required=True)
    p_add.add_argument("--ecosystem", default="")
    p_add.add_argument("--package", default="")
    p_add.add_argument("--introduced", default="0")
    p_add.add_argument("--fixed", default="")
    p_add.add_argument("--kb", default="")
    p_add.add_argument("--fixed-build", default="")
    p_add.add_argument("--product-name", default="")
    p_add.add_argument("--release-id", default="")
    p_add.add_argument("--vendor", default="")
    p_add.add_argument("--product", default="")
    p_add.add_argument("--severity", default="Critical")
    p_add.add_argument("--cvss", type=float, default=8.0)
    p_add.add_argument("--summary", default="")
    p_add.add_argument("--lang", default="tr")
    p_add.set_defaults(func=run_add_custom)

    p_exp = sub.add_parser("export", help="Export dmz-data as a portable offline bundle (.tar.gz or .zip)")
    p_exp.add_argument("--data-dir", required=True)
    p_exp.add_argument("--output", required=True)
    p_exp.add_argument("--lang", default="tr")
    p_exp.set_defaults(func=run_export)

    p_status = sub.add_parser("status", help="Show local DMZ CVE catalog status")
    p_status.add_argument("--data-dir", required=True)
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=run_status)

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
