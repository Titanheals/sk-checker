# Sk Checker (Windows & Linux)

**Sk Checker**, hem **Linux** hem de **Windows** sistemler için güvenlik açığı (CVE), işletim sistemi güncellemesi ve servis envanteri/maruziyet denetimi yapan **tek depolu (monorepo), çapraz platform** bir CLI aracıdır.

## Tek Depo, İki Bağımsız Sürüm

Her iki işletim sistemi sürümü tek bir Git deposu altında yer alır ancak çalışma zamanında birbirinden **tamamen bağımsız** olarak çalışır:

| Platform | Çalıştırılacak Dosya | Modüller | Çalışma Zamanı |
| :--- | :--- | :--- | :--- |
| **Tek Başlatıcı (Önerilen)** | `./start.cmd` (Linux) / `.\start.cmd` (Windows) | `start.cmd` -> `modules/sk-checker.sh` / `modules/sk-checker.ps1` | Çapraz platform (Bash/sh + PowerShell) |
| **Linux** | `./start.cmd` (veya `./modules/sk-checker.sh`) | `modules/*.sh` | Saf Bash 4+ ve standart Linux CLI araçları |
| **Windows** | `.\start.cmd` (veya `.\modules\sk-checker.ps1`) | `modules/*.psm1` | Windows PowerShell 5.1+ / PowerShell 7+ |

- Linux ortamında yalnızca `modules/sk-checker.sh` ve `modules/*.sh` dosyaları kullanılır; PowerShell gerektirmez.
- Windows ortamında yalnızca `modules/sk-checker.ps1` ve `modules/*.psm1` dosyaları kullanılır; Bash/WSL gerektirmez.
- İki sürüm aynı dizinde çakışma olmadan birlikte barınır; çalışma zamanı önbellekleri (`cache/`), indirilen paketler (`downloads/`) ve her işlem sonunda `logs/` klasörüne tarih-saatli olarak kaydedilen rapor dosyaları (`logs/sk-checker-linux-YYYY-MM-DD_HH-MM-SS.log` / `logs/sk-checker-windows-YYYY-MM-DD_HH-MM-SS.log`) `.gitignore` ile Git takibi dışında tutulur.

### Proje Dizin Yapısı

```text
skchecker/
├── start.cmd                   # Çapraz platform otomatik başlatıcı (OS'u otomatik tespit eder)
├── logs/                       # Tarih-saatli işlem raporları (.log)
├── modules/
│   ├── sk-checker.sh           # Linux ana giriş betiği (Bash)
│   ├── sk-checker.ps1          # Windows ana giriş betiği (PowerShell)
│   ├── start_launcher.sh       # Linux başlatıcı yardımcısı (start.cmd tarafından çağrılır)
│   ├── StartLauncher.ps1       # Windows başlatıcı yardımcısı (start.cmd tarafından çağrılır)
│   ├── common.sh               # Linux ortak yardımcılar
│   ├── system_info.sh          # Linux dağıtım/çekirdek/init tespiti
│   ├── cve_checker.sh          # Linux distro repo & OSV.dev CVE taraması
│   ├── service_checker.sh      # Linux servis envanteri ve NVD v2.0 analizi
│   ├── container_checker.sh    # Linux Docker/Podman/containerd/Kubernetes CVE taraması
│   ├── repo_updater.sh         # Linux hedefli CVE güncelleyici ve servis restart
│   ├── scheduler_smtp.sh       # Linux Crontab zamanlayıcı ve SMTP e-posta modülü
│   ├── console_ui.sh           # Linux konsol arayüzü, JSON ve .log raporu
│   ├── SystemInfo.psm1         # Windows sürüm, Build ve UBR tespiti
│   ├── CveChecker.psm1         # Windows MSRC CVRF v3.0 CVE/KB analizi
│   ├── ServiceCveChecker.psm1  # Windows servis envanteri ve NVD v2.0 analizi
│   ├── ContainerChecker.psm1   # Windows Docker/Podman/Kubernetes CVE taraması
│   ├── CatalogUpdater.psm1     # Windows KB / Microsoft Update Catalog & 3. parti güncelleyici
│   ├── RemoteScanner.psm1      # Windows uzak çoklu IP paralel WinRM tarama modülü
│   ├── SchedulerSmtp.psm1      # Windows Task Scheduler ve DPAPI şifreli SMTP modülü
│   └── ConsoleUI.psm1          # Windows konsol arayüzü, etkileşimli menü ve .log raporu
├── .gitattributes              # .sh için LF, .ps1/.psm1 için CRLF satır sonu koruması
├── .gitignore                  # cache/ ve downloads/ dizinlerini hariç tutar
└── README.md
```

---

## Linux Kullanımı (`./start.cmd` / `modules/sk-checker.sh`)

### Temel Özellikler (Linux)

1. **Otomatik Dağıtım ve Ortam Tespiti** (`modules/system_info.sh`):
   - `/etc/os-release`, çekirdek (`uname -r`), mimari (`uname -m`), init sistemi (`systemd` / `OpenRC` / `runit` / `SysVinit`) ve yetki durumunu tespit eder.
   - Desteklenen paket yöneticileri (9 dağıtım ailesi):
     - **`apt`** (Ubuntu, Debian, Linux Mint, Kali, Pop!_OS, Raspbian, Devuan)
     - **`dnf` / `yum`** (RHEL 7/8/9, Rocky Linux, AlmaLinux, Fedora 38-41+/DNF5, CentOS, Oracle Linux, Amazon Linux)
     - **`zypper`** (openSUSE Leap, openSUSE Tumbleweed, SLES)
     - **`pacman`** (Arch Linux, Manjaro, EndeavourOS, Garuda, Artix)
     - **`apk`** (Alpine Linux)
     - **`xbps`** (Void Linux)
     - **`portage`** (Gentoo Linux)
     - **`rpm-ostree`** (Fedora Silverblue / Kinoite / CoreOS / Bazzite)

2. **Yalnızca CVE Kodlu Paket & Servis Güncellemesi** (`modules/cve_checker.sh`, `modules/repo_updater.sh`):
   - **Genel sistem güncellemesi yapmaz.** Yalnızca gerçek **`CVE-YYYY-NNNNN`** kodu tespit edilen paket ve servisleri hedefler.
   - Tarama öncesi distro repo metaverisini sessiz modda günceller ve güncellemenin başarılı/başarısız durumunu anlık olarak ve özet ekranda bildirir (`--no-refresh-repo` ile kapatılabilir).
   - Paket yöneticisi güvenlik metaverisi ve 24 saat önbellekli **OSV.dev** toplu API'sini kullanır.

3. **Repodan Çekilemeyen Öğelerin Ayrı Listelenmesi**:
   - Bekletilen (`kept-back`), kilitli (`hold`/`versionlock`/`locks`/`IgnorePkg`), yerel/repo dışı paketler, Snap/Flatpak/AUR uygulamaları, repo dışı servisler ve kurulumda çekilemeyen paketleri kategori ve önerisiyle ayrı listeler.

4. **Servis Envanteri, Maruziyet ve NVD v2.0 Taraması** (`modules/service_checker.sh`):
   - `systemd` / `OpenRC` / `runit` / `SysVinit` servislerini ve paket sahipliğini tespit eder; 30+ bilinen daemon/servis için NIST NVD API v2.0 CPE 2.3 analizi uygular.

5. **Reboot Olmadan Güvenli Servis Yeniden Başlatma** (`modules/repo_updater.sh`):
   - Güncellemeleri dağıtımın kendi paket yöneticisi üzerinden etkileşimsiz kurar (`--what-if` ve `--download-only` destekli).
   - Kurulum sonrası sistemi yeniden başlatmaz (`reboot` yapmaz); güncellenen paketlerden ve paylaşımlı kütüphanelerden (`needrestart`, `needs-restarting`, `zypper ps` veya `/proc/<pid>/maps`) etkilenen aktif servisleri güvenli biçimde yeniden başlatır (`dbus`, `systemd-*`, oturum ve ağ servisleri korunur; `--no-restart` ile atlanabilir).
   - Tek seferlik çalıştırmada mevcut bağlantının kopmaması için **SSH (`ssh`/`sshd`)** servisi yeniden başlatılmaz (`Atlandı (SSH)` olarak raporlanır).

6. **Konteyner ve Kubernetes CVE Denetimi & Otomatik Güncelleme** (`modules/container_checker.sh`):
   - Çalışan **Docker**, **Podman**, **containerd (`crictl`)** ve **Kubernetes (`kubectl`)** konteyner/podlarını keşfeder.
   - Sistemde `trivy` veya `grype` varsa tam imaj taraması (distroless + uygulama kütüphaneleri dahil), yoksa saf Bash ile konteyner içinden salt-okunur paket okuyup **OSV.dev** toplu API'si ile CVE analizi yapar (24 saat önbellekli; `--skip-containers` ile atlanabilir).
   - **Güvenli Otomatik Güncelleme** (Menü `[8]` veya `--auto-update-containers`): **Docker Compose** servislerini (`pull` + `up -d --no-deps`), **Kubernetes** `Deployment`/`StatefulSet`/`DaemonSet` iş yüklerini (`kubectl rollout restart` + `rollout status`) ve **Podman** `auto-update` etiketli konteynerleri sıfır veri kaybıyla günceller (`--what-if` destekli); tekil `docker run` konteynerleri silmeden güvenli `pull` kontrolü yapar.

7. **Zamanlanmış Görev (Crontab) ve Doğrulanmış SMTP Raporlama** (`modules/scheduler_smtp.sh`):
   - İlk açılışta **Tek Seferlik Çalıştır** veya **Zamanlanmış Görev Olarak Kur** seçeneği sunar (`--schedule` ile doğrudan açılabilir).
   - Günlük / Haftalık / Aylık sıklık ve çalışma saatini (`SS:DD`) sorarak mevcut crontab girdilerini bozmadan görevi kurar.
   - İsteğe bağlı SMTP sorar; girilen SMTP bilgilerini canlı test e-postasıyla doğrular ve yalnızca doğrulandıysa `config/smtp.conf` (`chmod 600`) dosyasına kaydederek her tarama sonunda raporu e-posta gönderir. SMTP girilmezse raporlar betik dizinindeki tarih-saatli `.log` dosyalarına yazılmaya devam eder.

### Örnek Komutlar (Linux)

```bash
chmod +x start.cmd modules/*.sh

# Etkileşimli başlangıç (OS otomatik seçilir; Tek Seferlik veya Crontab Zamanlanmış Görev)
sudo ./start.cmd

# Doğrudan Crontab + SMTP kurulum sihirbazı
sudo ./start.cmd --schedule

# Repo yenilemeden (çevrimdışı / mevcut önbellekle) çalıştırma
./start.cmd --no-refresh-repo

# Yalnızca CVE kodlu paketleri test modunda simüle etme
sudo ./start.cmd -y --auto-install --what-if

# Otomatik CVE kurulumu (servisleri yeniden başlatmadan)
sudo ./start.cmd -y --auto-install --no-restart

# Otomasyon / CI için yapılandırılmış JSON çıktısı
sudo ./start.cmd -y --skip-menu --json

# Yalnızca CVE kodlu paketleri indirme (kurulum yapmadan)
sudo ./start.cmd -y --auto-install --download-only
```

### Gereksinimler (Linux)

- **Zorunlu**: Bash 4+ (minimal Alpine'da `apk add bash`), standart GNU/POSIX/BusyBox araçları (`awk`, `sed`, `grep`, `sort`, `cut`, `tr`, `uname`, `id`)
- **Önerilen (isteğe bağlı)**: `curl` veya `wget` (OSV.dev ve NVD API sorguları için), `jq` veya `python3` (repo dışı 3. parti servislerin NVD API v2.0 CPE 2.3 analizi için)

---

## Windows Kullanımı (`.\start.cmd` / `modules\sk-checker.ps1`)

### Temel Özellikler (Windows)

1. **Windows Sürüm, Build ve UBR Tespiti** (`modules/SystemInfo.psm1`):
   - Windows işletim sistemi sürümünü, Build ve UBR (Update Build Revision) değerlerini okur; isteğe bağlı `-MinBuild` / `-MinUbr` uyumluluk kontrolü yapar.

2. **Microsoft MSRC CVRF v3.0 CVE ve KB Analizi** (`modules/CveChecker.psm1`):
   - Microsoft Security Response Center (MSRC) CVRF v3.0 API'si üzerinden mevcut Windows sürümünü etkileyen CVE kayıtlarını ve bunları kapatan KB güncellemelerini tespit eder.
   - 24 saatlik yerel önbellek ve çevrimdışı MSRC JSON dosyası (`-OfflineFile`) desteği sunar.

3. **Win32 Servis Envanteri ve NIST NVD v2.0 Analizi** (`modules/ServiceCveChecker.psm1`):
   - Sistemdeki Microsoft ve 3. parti Windows servislerini tarar; Microsoft servislerini MSRC kayıtlarıyla, 3. parti servisleri ise NIST NVD API v2.0 sürüm aralığı karşılaştırmasıyla denetler.

4. **Otomatik KB ve 3. Parti Güncelleme** (`modules/CatalogUpdater.psm1`):
   - Eksik KB paketlerini Microsoft Update Catalog üzerinden indirip kurabilir ve desteklenen 3. parti servisleri güncelleyebilir.
   - `-WhatIfInstall` (simülasyon), `-DownloadOnly` (yalnızca indirme) ve `-NoRestart` parametrelerini destekler.

5. **Konteyner ve Kubernetes CVE Denetimi & Otomatik Güncelleme** (`modules/ContainerChecker.psm1`):
   - Çalışan **Docker**, **Podman** ve **Kubernetes (`kubectl`)** konteyner/podlarını hem lokal hem uzak taramada keşfeder.
   - Sistemde `trivy` kuruluysa tam imaj taraması, yoksa konteyner içinden salt-okunur paket okuyup **OSV.dev** API'si ile 24 saat önbellekli CVE analizi yapar (`-SkipContainers` ile atlanabilir).
   - **Güvenli Otomatik Güncelleme** (Menü `[7]` veya `-AutoUpdateContainers`): Docker Compose (`pull` + `up -d`), Kubernetes (`rollout restart` + `rollout status`) ve Podman `auto-update` iş yüklerini güvenli biçimde günceller (`-WhatIfInstall` destekli); tekil konteynerleri silmeden yeni imaj kontrolü yapar.

6. **Uzak Bilgisayar / Çoklu IP Paralel Tarama Modu** (`modules/RemoteScanner.psm1`):
   - Etkileşimli açılışta `[2] Uzak Bilgisayarları Tara` seçilerek veya doğrudan `-Remote` / `-Targets` ile başlatılır.
   - Virgülle ayrılmış birden fazla IP adresine (`192.168.1.10,192.168.1.11,...`) aynı anda paralel olarak WinRM üzerinden bağlanır (`-ThrottleLimit` ile eşzamanlı bağlantı sınırı ayarlanabilir, varsayılan: 16).
   - IP adresleri girildikten sonra kullanıcı adı ve şifreyi elle (şifre maskeli olarak) ister; uzak makinelere dosya kopyalamadan `SystemInfo`, `CveChecker` ve `ServiceCveChecker` modüllerini bellekte yükleyerek taramayı gerçekleştirir.
   - Tarama sonunda tüm makineleri tek özet tabloda gösterir ve seçilen makinenin CVE/KB/Servis detaylarına girilebilen etkileşimli menü sunar.

7. **Zamanlanmış Görev (Task Scheduler) ve DPAPI Şifreli SMTP Raporlama** (`modules/SchedulerSmtp.psm1`):
   - İlk açılışta **Tek Seferlik Çalıştır** veya **Zamanlanmış Görev Olarak Kur** seçeneği sunar (`-Schedule` ile doğrudan açılabilir).
   - Günlük / Haftalık / Aylık sıklık ve çalışma saatini (`SS:DD`) sorarak Windows Görev Zamanlayıcısı'nda (`Sk-Checker-Scheduled-Scan`) görevi oluşturur.
   - İsteğe bağlı SMTP sorar; canlı test e-postasıyla doğrulama başarılı olursa şifreyi Windows DPAPI ile şifreleyerek `config\smtp.json` dosyasına kaydeder ve raporları e-posta ile gönderir. SMTP eklenmezse betik dizinindeki tarih-saatli `.log` dosyalarına yazmaya devam eder.

### Örnek Komutlar (Windows)

```powershell
# Etkileşimli başlangıç (OS otomatik seçilir; Tek Seferlik veya Task Scheduler Zamanlanmış Görev)
.\start.cmd

# Doğrudan Task Scheduler + SMTP kurulum sihirbazı
.\start.cmd -Schedule

# Uzak mod: IP adreslerini virgülle girme + kullanıcı adı/şifreyi elle girme
.\start.cmd -Remote

# Uzak mod: IP adreslerini doğrudan verip kullanıcı adı/şifreyi elle girme (paralel tarama)
.\start.cmd -Remote -Targets '192.168.1.10,192.168.1.11,192.168.1.12'

# Uzak mod: HTTPS (WinRM 5986) ve özel eşzamanlılık limiti ile tarama
.\start.cmd -Remote -Targets '192.168.1.10,192.168.1.11' -UseSSL -ThrottleLimit 20

# Yerel makine: Onay ekranını atlayarak yalnızca eksik CVE kayıtlarını listeleme
.\start.cmd -Yes -OnlyMissing

# Yerel makine: Yalnızca çalışan servisleri ve eksik CVE'leri tarama
.\start.cmd -OnlyMissing -OnlyActiveServices

# Yerel makine: NVD sorgusunu atlayarak hızlı MSRC taraması
.\start.cmd -SkipNvd -OnlyMissing -Yes

# Otomasyon / CI için JSON çıktısı
.\start.cmd -Yes -SkipMenu -Json

# Test/simülasyon modunda güncelleme denemesi
.\start.cmd -Yes -AutoInstall -WhatIfInstall -NoRestart
```

> **Uzak Tarama (WinRM) Ön Koşulları:**
> - Hedef Windows makinelerde WinRM etkin olmalıdır (`Enable-PSRemoting -Force`).
> - Domain dışı ortamlarda HTTP (5985) üzerinden IP ile bağlanırken yerel makinede `TrustedHosts` ayarı gerekir (`modules\sk-checker.ps1` Yönetici oturumunda eksik IP'leri onayınızla otomatik ekleyebilir) veya `-UseSSL` (5986) kullanılabilir.

> **Not:** Windows ortamında PowerShell betik çalıştırma ilkesi kısıtlıysa `.\start.cmd` otomatik olarak `-ExecutionPolicy Bypass` uygular (veya doğrudan `powershell -ExecutionPolicy Bypass -File .\modules\sk-checker.ps1` ile çalıştırılabilir).

### Gereksinimler (Windows)

- **Zorunlu**: Windows PowerShell 5.1 veya PowerShell 7+
- **Önerilen**: KB kurulumu ve servis güncellemesi için **Yönetici (Administrator)** haklarıyla çalıştırma, MSRC ve NVD API sorguları için internet erişimi (veya `-OfflineFile` / `-OfflineNvdFile` ile çevrimdışı kullanım)
