**Language / Dil:** [Türkçe](README.md) | **English**

# Sk Checker v3.0 (Linux & Windows)

**Sk Checker** is a **single-repository (monorepo), cross-platform** CLI tool for both **Linux** and **Windows** that audits CVEs, applies targeted OS and 3rd-party service security updates, scans and safely updates containers/Kubernetes workloads, manages automated scheduled tasks, and sends SMTP / Microsoft Graph API email reports.

---

## Single Repository, Two Independent Editions (`v3.0`)

Both OS editions live in the same Git repository while running **completely independently** at runtime:

| Platform | Entry Command | Modules | Runtime |
| :--- | :--- | :--- | :--- |
| **Unified Launcher (Recommended)** | `./start.cmd` (Linux) / `.\start.cmd` (Windows) | `start.cmd` → `modules/sk-checker.sh` or `modules/sk-checker.ps1` | Auto-detects OS (no platform menu) |
| **Linux (`v3.0`)** | `./start.cmd` (or `./modules/sk-checker.sh`) | `modules/*.sh` | Pure Bash 4+ and standard Linux CLI tools |
| **Windows (`v3.0`)** | `.\start.cmd` (or `.\modules\sk-checker.ps1`) | `modules/*.psm1` | Windows PowerShell 5.1+ / PowerShell 7+ |

- On Linux, only `modules/sk-checker.sh` and `modules/*.sh` are used; PowerShell is not required.
- On Windows, only `modules/sk-checker.ps1` and `modules/*.psm1` are used; Bash/WSL is not required.
- Every run saves a timestamped execution report into **`logs/`**:
  - Linux: `logs/sk-checker-linux-YYYY-MM-DD_HH-MM-SS.log`
  - Windows: `logs/sk-checker-windows-YYYY-MM-DD_HH-MM-SS.log`
- `cache/`, `downloads/`, `config/`, `dmz-data/`, and `*.log` files are excluded from Git via `.gitignore` (`logs/.gitkeep` preserves the directory).

### Project Structure

```text
skchecker/
├── start.cmd                       # Cross-platform auto-launcher (auto-detects Linux/Windows)
├── logs/                           # Timestamped execution reports (.log) and error logs
│   └── .gitkeep
├── config/                         # Local email (SMTP/Graph), language, and DMZ settings (Git-ignored)
├── dmz-data/                       # Central MSRC/OSV/NVD/KB mirror repository in DMZ mode (Git-ignored)
├── modules/
│   ├── sk-checker.sh               # Linux main entry script (Bash - v3.0)
│   ├── sk-checker.ps1              # Windows main entry script (PowerShell - v3.0)
│   ├── start_launcher.sh           # Linux launcher helper (called by start.cmd)
│   ├── StartLauncher.ps1           # Windows launcher helper
│   ├── common.sh                   # Linux shared helpers, HTTP/version utilities & flock lock
│   ├── system_info.sh              # Linux distro, kernel, arch, init & pending reboot detection
│   ├── cve_checker.sh              # Linux distro repo & OSV.dev / DMZ CVE scanner
│   ├── service_checker.sh          # Linux service inventory, exposure & NVD / DMZ analysis
│   ├── container_checker.sh        # Linux Docker/Podman/containerd/K8s CVE scan & auto-update
│   ├── repo_updater.sh             # Linux targeted CVE updater, safe service restart & verify
│   ├── dmz.sh                      # Linux DMZ client config & DMZ mirror server management menu
│   ├── dmz_server.py               # Linux zero-dependency DMZ CVE sync & HTTP mirror server (Python 3 stdlib)
│   ├── scheduler_smtp.sh           # Linux Crontab scheduler, SMTP & Microsoft Graph email module
│   ├── console_ui.sh               # Linux green banner, bilingual menus, JSON & logs/ reporter
│   ├── SystemInfo.psm1             # Windows version, Build & UBR detection
│   ├── CveChecker.psm1             # Windows MSRC CVRF v3.0 / DMZ CVE/KB analysis
│   ├── ServiceCveChecker.psm1      # Windows Win32 service inventory & NVD / DMZ analysis
│   ├── ContainerChecker.psm1       # Windows Docker/Podman/K8s CVE scan & auto-update
│   ├── CatalogUpdater.psm1         # Windows WUA COM, Update Catalog (DMZ relay supported) & 3rd-party updater
│   ├── RemoteScanner.psm1          # Windows multi-IP parallel WinRM remote scanner
│   ├── DmzServer.psm1              # Windows pure .NET DMZ CVE sync & HTTP mirror server
│   ├── SchedulerSmtp.psm1          # Windows SYSTEM Task Scheduler, LMDPAPI SMTP & MS Graph
│   └── ConsoleUI.psm1              # Windows green banner, bilingual menus & logs/ reporter
├── .gitattributes                  # Enforces LF for .sh/.py/start.cmd and CRLF for .ps1/.psm1
├── .gitignore                      # Ignores cache/, downloads/, config/, dmz-data/, and *.log
├── README.md                       # Turkish documentation
└── README.en.md                    # English documentation
```

---

## Shared Features (Linux & Windows)

### 0. Multi-Language Support (Turkish & English)
- On first launch, prompts for language (`[1] Türkçe`, `[2] English`) and persists the choice in **`config/lang.conf`**.
- Subsequent launches display the active language and offer **`[5] Change Language / Dil Değiştir`** directly in the start menu.
- The selected language applies automatically to all interactive menus, `.log` reports, and scheduled email notifications (subject, manual restart warning, and report body).
- Can be overridden per session via CLI: `--lang en` / `--lang tr` (Linux) or `-Language en` / `-Language tr` (Windows).

### 0.5 Intranet / DMZ Mode & Manual CVE Import / Offline Download Guide
For internal/intranet servers without direct Internet access, Sk Checker provides a built-in **DMZ Mirror Server Mode**, **Manual CVE Import & Custom CVE Mode**, and **Local Offline Repository Mode** on **both Linux and Windows**:

- **Cross-Platform Interoperability**: The Linux DMZ server (`modules/dmz_server.py`, Python 3 standard library only — zero pip dependencies) and Windows DMZ server (`modules/DmzServer.psm1`, pure `.NET TcpListener` — no `http.sys` URLACL required) implement the **exact same REST API contract** (`/api/v1/*`, default port `8787`, optional `X-Sk-Token` auth). A Linux DMZ server can serve Windows clients and a Windows DMZ server can serve Linux clients seamlessly.
- **Complete CVE Catalog Synced on DMZ (`dmz-data/`)**:
  - **Windows MSRC CVRF v3.0**: `updates.json` + monthly CVRF bulletins (default last 12 months, configurable).
  - **Linux & Container OSV.dev**: Complete `all.zip` archives for `Ubuntu`, `Debian`, `Alpine`, `AlmaLinux`, `Rocky Linux`, `Red Hat`, `SUSE`, `openSUSE` with ETag incremental sync and local package/version-range evaluation.
  - **3rd-Party Service NVD API v2.0**: Full combined Linux + Windows known 3rd-party CPE catalog (plus optional NVD API Key).
  - **Windows KB (`.msu`/`.cab`) Relay & Cache**: Proxies and caches Microsoft Update Catalog searches and `.msu`/`.cab` binaries (enforcing an SSRF-hardened Microsoft CDN host allowlist) for intranet Windows clients.
- **Manual CVE Import & Download Guide (Start Menu `[4]`)**:
  - **Step-by-Step Download Guide**: Displays official URLs and copy-paste `curl` / `Invoke-WebRequest` commands for MSRC, OSV (`all.zip`), NVD API v2.0, and Microsoft Update Catalog KBs.
  - **Auto-Detect Importer (`--import-cve` / `-ImportCve`)**: Automatically classifies and indexes `.json`, `.zip`, `.tar.gz`, `.msu`/`.cab` files, folders, or exported offline bundles into `dmz-data/`.
  - **Custom Single CVE Entry**: Interactive form to manually add custom/internal CVEs for Windows (MSRC+KB), Linux/Containers (OSV), or 3rd-party services (NVD).
  - **Portable Offline Bundle Export (`--export-cve-bundle` / `-ExportCveBundle`)**: Packs `dmz-data/` into a single `.tar.gz` or `.zip` file on an online machine for sneakernet/USB transfer to air-gapped hosts.
  - **Fast / Selective Offline Download (DMZ Menu `[2]` & Manual CVE Menu `[6]`)**: Download only what you need instead of waiting for every database — choose **Windows Only (Fast 3m / Full 12m)**, **Linux/Containers Only (numbered distro picker)**, **Windows + Selected Linux**, **3rd-Party NVD Only (`core` / `windows` / `linux` / `all`)**, or **Custom Selection**, with an optional one-step bundle export right after download.
- **Client Flow (One-Time Run & Scheduled Tasks)**:
  - Before scanning and during Scheduled Task setup, Sk Checker asks for the network/CVE source:
    - `[1] Yes — Direct Internet Access`
    - `[2] No — Intranet / DMZ Server`: Enter DMZ IP/URL (`10.10.20.5` → `http://10.10.20.5:8787`) and optional API token; verified live via `/api/v1/health` (`config/dmz.conf` / `config/dmz.json`).
    - `[3] No — Local Manual CVE Repo` (`--local-cve-db` / `-LocalCveDb`): Scans completely offline from local `dmz-data/` via an ephemeral loopback responder without needing a separate DMZ server!
- **Automated Server Operations**: Start menu option **`[3] DMZ Server Mode`** provides one-click full CVE sync, background HTTP server start/stop, Linux `systemd` service / Windows Firewall configuration, and periodic auto-sync scheduling (`crontab` / `Task Scheduler`).

### 1. Email Reporting (Classic SMTP & Microsoft Graph API)
- **Dual Provider Support**:
  - **Classic SMTP**: Host, port (587 STARTTLS / 465 SSL / 25), optional credentials.
  - **Microsoft Graph API (Entra ID / M365)**: `Tenant ID`, `Client ID`, `Client Secret`, and sender mailbox (`From / UPN`) using OAuth2 `client_credentials` + `Mail.Send` (Application permission + Admin Consent).
- **Dedicated Email Management Menu**: Configure/update settings, **add/remove recipients (`To`)**, send a test email, or disable email notifications.
- **Live Verification & Secure Storage**: Settings are saved only after a live test email succeeds.
  - Linux: `config/smtp.conf` (`chmod 600`), UTF-8 safe under `cron` (`PYTHONUTF8=1`).
  - Windows: Secrets in `config\smtp.json` are encrypted using **`DataProtectionScope.LocalMachine` (`LMDPAPI:`)** with NTFS ACL restricted to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`.
- **Log-Formatted HTML `<pre>` Body**:
  - Emails send the full `.log` report content directly in the body (excluding `[E-POSTA GÖNDERİMİ]` / `[EMAIL DELIVERY]` lines, with **no `.log` file attachment**) formatted inside HTML `<pre>` so Outlook/OWA never collapses separators or alignment.
  - Header block cleanly separates `Hostname`, `IP`, and `OS`; on Linux, `7. NON-REPO / HELD ITEMS` is placed at the bottom of the report.

### 2. Automated Scheduled Tasks, Overlap Locking & Manual Restart Policy
- **Frequencies**: Daily, Weekly, Monthly, and **Every 10 Minutes (Test)**.
- **Task Modes**: Choose during setup:
  - **`[1] Scan & Automatic Update (Recommended)`**: Unattended scan → OS/service/container updates → health verification → automatic post-update rescan → `logs/` + email report.
  - **`[2] Scan & Report Only`** (`--skip-update-prompt` / `-SkipUpdatePrompt`): Scans and reports only without applying any updates.
- **Active Task Management**: Detects existing scheduled tasks and presents `[1] Modify / Update`, `[2] Manage Email Settings`, and `[3] Remove Task`.
- **Overlap Protection**:
  - **Linux**: Kernel `flock -n` lock (with atomic `mkdir` + live PID stale-lock fallback) cleanly skips overlapping runs (`exit 0`).
  - **Windows**: Two-layer protection — Task Scheduler `MultipleInstances = Queue` (`1`) plus a machine-wide **`Global\Sk-Checker-Instance-Lock`** kernel `Mutex` (shared across `SYSTEM`, `Administrators`, and users).
- **Restart Is Always Manual**: Updates requiring a reboot are installed with `/NoRestart` (Windows) or without `reboot` (Linux). The machine is **never** automatically rebooted; if a reboot is required (including Windows `CBS\RebootPending` / `WindowsUpdate\RebootRequired` or Linux `/var/run/reboot-required`), the email subject includes **`[RESTART REQUIRED]`** and a manual restart notice is placed at the top of the message.

### 3. Container & Kubernetes CVE Auditing & Zero-Data-Loss Updates
- Discovers running **Docker**, **Podman**, **containerd (`crictl` - Linux)**, and **Kubernetes (`kubectl`)** workloads.
- Uses `trivy` (or `grype` on Linux) when installed; otherwise reads container packages read-only and queries **OSV.dev** batch API (24h cache).
- **Safe Automatic Updates**:
  - **Docker Compose**: `pull` + `up -d --no-deps`, runtime `chmod 600` `--env-file` recovery for missing `.env` variables, zero-file in-place OS patching when upstream images lack fixes, automatic rollback on failure, and post-update health verification.
  - **Kubernetes**: `kubectl rollout restart` + `rollout status` verification.
  - **Podman**: `auto-update` labeled workloads.
  - **Standalone (`docker run`) containers**: Never deleted; checks and pulls newer images safely.

---

## Linux Usage (`./start.cmd` / `modules/sk-checker.sh`)

### Key Features (Linux)
- **9 Package Manager Families**: `apt`, `dnf`/`yum`, `zypper`, `pacman`, `apk`, `xbps`, `portage`, `rpm-ostree`.
- **Targeted CVE-Only Updates**: Updates only packages with confirmed **`CVE-YYYY-NNNNN`** IDs (no blind full-system upgrades). Lists held/local/Snap/Flatpak/AUR/non-repo items separately.
- **Safe Service Restart & Verification**: Restarts only affected services after updates without rebooting, verifies service health, and protects **SSH (`ssh`/`sshd`)** from being restarted automatically.
- **Interactive Menu**: `[1]`–`[8]` update & reporting actions plus **`[9] Rescan System`**.

### Example Commands (Linux)

```bash
chmod +x start.cmd modules/*.sh

# Interactive launch (auto-detects OS; language selection on first run)
sudo ./start.cmd

# Launch directly in English
sudo ./start.cmd --lang en

# Open Crontab + Email (SMTP / Microsoft Graph) setup wizard
sudo ./start.cmd --schedule

# Open DMZ Mirror Server management menu
sudo ./start.cmd --dmz-server-menu

# Headless DMZ CVE catalog sync (full or fast profile/filters)
./start.cmd --dmz-sync
./start.cmd --dmz-sync --dmz-profile windows-fast
./start.cmd --dmz-sync --skip-msrc --skip-nvd --osv-ecosystems "Ubuntu,Alpine"

# Run intranet Linux client against a DMZ server
sudo ./start.cmd -y --dmz-server 10.10.20.5:8787 --dmz-token "SecretToken"

# Open Manual CVE Import & Offline Download Guide menu
./start.cmd --manual-cve

# Import manually downloaded CVEs/bundle and scan completely offline from local dmz-data/
./start.cmd --import-cve /tmp/downloaded-cves
sudo ./start.cmd -y --local-cve-db

# Simulate targeted CVE updates without making changes
sudo ./start.cmd -y --auto-install --what-if

# Automatic CVE + container updates without restarting services
sudo ./start.cmd -y --auto-install --auto-update-containers --no-restart

# Structured JSON output for CI/automation
sudo ./start.cmd -y --skip-menu --json
```

---

## Windows Usage (`.\start.cmd` / `modules\sk-checker.ps1`)

### Key Features (Windows)
- **MSRC CVRF v3.0 & NIST NVD API v2.0**: Pinpoints missing OS CVEs/KBs (by exact Build & UBR) and 3rd-party Win32 service CVEs.
- **Windows Server 2025 / 24H2-Ready Update Engine**:
  - **Primary — Windows Update Agent (`Microsoft.Update.Session` COM)**: Resolves 24H2 Checkpoint Cumulative Update prerequisites natively under `NT AUTHORITY\SYSTEM` without auto-rebooting.
  - **Fallback — Microsoft Update Catalog + DISM**: Downloads KBs (filtering out `Hotpatch` on standard servers), installs multi-file 24H2 Checkpoint packages via folder-mode `dism.exe /Online /Add-Package /PackagePath:"<folder>" /Quiet /NoRestart`, and retries automatically on exit code `1618` (`ERROR_INSTALL_ALREADY_RUNNING`).
- **Multi-IP Parallel Remote Scanning (WinRM)**: Scans multiple remote Windows servers concurrently in-memory without copying files (`-Remote -Targets '192.168.1.10,192.168.1.11'`).
- **Headless `NT AUTHORITY\SYSTEM` Task Scheduler**: Registers under `NT AUTHORITY\SYSTEM` (`HighestAvailable`, runs whether logged on or not, `0x800710e0`-hardened, `MultipleInstances = Queue`) with automatic UAC (`RunAs`) elevation when launched from a non-elevated console. Unhandled background errors are captured in `logs\sk-checker-windows-error-*.log`.

### Example Commands (Windows)

```powershell
# Interactive launch (auto-detects OS; language selection on first run)
.\start.cmd

# Launch directly in English
.\start.cmd -Language en

# Open Task Scheduler + Email (SMTP / Microsoft Graph) setup wizard
.\start.cmd -Schedule

# Open DMZ Mirror Server management menu
.\start.cmd -DmzServerMenu

# Headless DMZ CVE catalog sync (full or fast profile/filters)
.\start.cmd -DmzSync
.\start.cmd -DmzSync -DmzProfile WindowsFast
.\start.cmd -DmzSync -SkipMsrc -SkipNvd -OsvEcosystems 'Ubuntu,Alpine'

# Run intranet Windows client against a DMZ server
.\start.cmd -Yes -DmzServer '10.10.20.5:8787' -DmzToken 'SecretToken'

# Open Manual CVE Import & Offline Download Guide menu
.\start.cmd -ManualCveMenu

# Import manually downloaded CVEs/.zip bundle and scan completely offline from local dmz-data\
.\start.cmd -ImportCve 'C:\Temp\CVEs'
.\start.cmd -Yes -LocalCveDb

# Remote multi-IP parallel scan (WinRM)
.\start.cmd -Remote -Targets '192.168.1.10,192.168.1.11,192.168.1.12'

# Local scan: missing CVEs only
.\start.cmd -Yes -OnlyMissing

# Dry-run update simulation
.\start.cmd -Yes -AutoInstall -AutoUpdateContainers -WhatIfInstall -NoRestart

# Structured JSON output for CI/automation
.\start.cmd -Yes -SkipMenu -Json
```

> **PowerShell Tip:** Run **`.\start.cmd`** directly (do not pass `.cmd` to `powershell -File`). To invoke the PowerShell script directly:
> `powershell.exe -ExecutionPolicy Bypass -File .\modules\sk-checker.ps1`

### Requirements
- **Linux**: Bash 4+ and standard POSIX utilities (`awk`, `sed`, `grep`, `sort`, `cut`, `tr`); optional `curl`/`wget`, `python3`/`jq`, `trivy`/`grype`.
- **Windows**: Windows PowerShell 5.1 or PowerShell 7+; Administrator privileges recommended for KB installation and `NT AUTHORITY\SYSTEM` scheduled task registration.
