# Sk Checker v2.2 (Linux & Windows)

**Sk Checker**, hem **Linux** hem de **Windows** sistemler için güvenlik açığı (CVE), işletim sistemi ve 3. parti servis güncellemesi, konteyner/Kubernetes denetimi, otomatik zamanlanmış görev ve SMTP / Microsoft Graph API e-posta raporlaması sunan **tek depolu (monorepo), çapraz platform** bir CLI aracıdır.

---

## Tek Depo, İki Bağımsız Sürüm (`v2.2`)

Her iki işletim sistemi sürümü tek bir Git deposu altında yer alır ancak çalışma zamanında birbirinden **tamamen bağımsız** olarak çalışır:

| Platform | Çalıştırılacak Dosya | Modüller | Çalışma Zamanı |
| :--- | :--- | :--- | :--- |
| **Tek Başlatıcı (Önerilen)** | `./start.cmd` (Linux) / `.\start.cmd` (Windows) | `start.cmd` → `modules/sk-checker.sh` veya `modules/sk-checker.ps1` | İşletim sistemini otomatik tespit eder (seçim sormaz) |
| **Linux (`v2.2`)** | `./start.cmd` (veya `./modules/sk-checker.sh`) | `modules/*.sh` | Saf Bash 4+ ve standart Linux CLI araçları |
| **Windows (`v2.2`)** | `.\start.cmd` (veya `.\modules\sk-checker.ps1`) | `modules/*.psm1` | Windows PowerShell 5.1+ / PowerShell 7+ |

- Linux ortamında yalnızca `modules/sk-checker.sh` ve `modules/*.sh` dosyaları kullanılır; PowerShell gerektirmez.
- Windows ortamında yalnızca `modules/sk-checker.ps1` ve `modules/*.psm1` dosyaları kullanılır; Bash/WSL gerektirmez.
- Her işlem sonunda tarih-saatli işlem raporları **`logs/`** klasörüne kaydedilir:
  - Linux: `logs/sk-checker-linux-YYYY-MM-DD_HH-MM-SS.log`
  - Windows: `logs/sk-checker-windows-YYYY-MM-DD_HH-MM-SS.log`
- `cache/`, `downloads/`, `config/` ve `*.log` dosyaları `.gitignore` ile Git takibi dışında tutulur (`logs/.gitkeep` dizini korur).

### Proje Dizin Yapısı

```text
skchecker/
├── start.cmd                       # Çapraz platform otomatik başlatıcı (Linux/Windows oto-tespit)
├── logs/                           # Tarih-saatli işlem raporları (.log) ve hata kayıtları
│   └── .gitkeep
├── config/                         # Yerel SMTP / Microsoft Graph ayarları (Git dışı)
├── modules/
│   ├── sk-checker.sh               # Linux ana giriş betiği (Bash - v2.2)
│   ├── sk-checker.ps1              # Windows ana giriş betiği (PowerShell - v2.2)
│   ├── start_launcher.sh           # Linux başlatıcı yardımcısı (start.cmd tarafından çağrılır)
│   ├── StartLauncher.ps1           # Windows başlatıcı yardımcısı
│   ├── common.sh                   # Linux ortak yardımcılar ve HTTP/sürüm fonksiyonları
│   ├── system_info.sh              # Linux dağıtım, çekirdek, mimari, init ve reboot tespiti
│   ├── cve_checker.sh              # Linux distro repo & OSV.dev CVE taraması
│   ├── service_checker.sh          # Linux servis envanteri, maruziyet ve NVD API v2.0 analizi
│   ├── container_checker.sh        # Linux Docker/Podman/containerd/K8s CVE tarama & oto-güncelleme
│   ├── repo_updater.sh             # Linux hedefli CVE güncelleyici, servis restart ve sağlık doğrulama
│   ├── scheduler_smtp.sh           # Linux Crontab zamanlayıcı, SMTP & Microsoft Graph e-posta modülü
│   ├── console_ui.sh               # Linux yeşil banner, etkileşimli menü, JSON ve logs/ raporu
│   ├── SystemInfo.psm1             # Windows sürüm, Build ve UBR tespiti
│   ├── CveChecker.psm1             # Windows MSRC CVRF v3.0 CVE/KB analizi
│   ├── ServiceCveChecker.psm1      # Windows Win32 servis envanteri ve NVD API v2.0 analizi
│   ├── ContainerChecker.psm1       # Windows Docker/Podman/K8s CVE tarama & oto-güncelleme
│   ├── CatalogUpdater.psm1         # Windows KB / Microsoft Update Catalog & 3. parti güncelleyici
│   ├── RemoteScanner.psm1          # Windows çoklu IP paralel WinRM uzak tarama modülü
│   ├── SchedulerSmtp.psm1          # Windows SYSTEM Task Scheduler, LMDPAPI SMTP & Microsoft Graph modülü
│   └── ConsoleUI.psm1              # Windows yeşil banner, etkileşimli menü ve logs/ raporu
├── .gitattributes                  # .sh ve start.cmd için LF, .ps1/.psm1 için CRLF koruması
├── .gitignore                      # cache/, downloads/, config/ ve *.log hariç tutar
└── README.md
```

---

## Ortak Özellikler (Linux & Windows)

### 1. Akıllı E-Posta Raporlama (Klasik SMTP & Microsoft Graph API)
- **Çift Sağlayıcı Desteği**:
  - **Klasik SMTP**: Sunucu, port (587 STARTTLS / 465 SSL / 25), isteğe bağlı kullanıcı adı/şifre.
  - **Microsoft Graph API (Entra ID / M365)**: `Tenant ID`, `Client ID`, `Client Secret` ve gönderici posta kutusu (`From / UPN`) ile OAuth2 `client_credentials` + `Mail.Send` (Application izni + Admin Consent).
- **Ayrı E-Posta Yönetim Menüsü**: Zamanlanmış görev kurulumu içinden E-posta ekleme/değiştirme, **alıcı (`To`) ekleme/çıkarma**, manuel test e-postası gönderme ve ayarları kaldırma işlemleri yapılabilir.
- **Canlı Doğrulama & Güvenli Saklama**: Bilgiler canlı test e-postası gönderilerek doğrulanmadan kaydedilmez.
  - Linux: `config/smtp.conf` (`chmod 600`), `cron` ortamında UTF-8 Türkçe karakter koruması (`PYTHONUTF8=1`).
  - Windows: `config\smtp.json` gizli anahtarları **`DataProtectionScope.LocalMachine` (`LMDPAPI:`)** ile şifrelenir ve dosya NTFS ACL'si yalnızca `NT AUTHORITY\SYSTEM` ve `BUILTIN\Administrators` okuyacak şekilde sıkılaştırılır.
- **Akıllı İçerik ve Outlook/OWA Uyumlu Format**:
  - Güncelleme yapılmadıysa yalnızca tarih/saat ile kısa **"Sisteminiz güncel. Herhangi bir güncelleme yapılmadı."** bilgisi gönderilir.
  - Güncelleme yapıldıysa güncellenen paket/KB/servis/konteyner listesi, neden güncellendiği (CVE kodları ve önem derecesi), servis/konteyner sağlık doğrulaması ve gerekiyorsa **`[RESTART GEREKLİ]`** manuel uyarısı gönderilir.
  - Başlık bloğunda `Ana Makine`, `IP`, `OS` ve `Tarih / Saat` ayrı satırlarda yer alır; `.log` dosyası ek olarak gönderilmez (yalnızca yerel `logs/` yolu belirtilir).
  - Outlook / OWA'nın düz metin satır sonlarını birleştirmemesi için e-postalar HTML `<pre>` gövdesiyle gönderilir. Gönderim durumu ayrıca `.log` dosyasına `[E-POSTA GÖNDERİMİ]` satırı olarak kaydedilir.

### 2. Tam Otomatik Zamanlanmış Görev & Manuel Restart Politikası
- **Sıklık Seçenekleri**: Günlük, Haftalık, Aylık ve **10 Dakikada Bir (Test)**.
- **Aktif Görev Yönetimi**: Kurulu görev varsa menüde doğrudan **`[1] Mevcut Zamanlanmış Görevi Değiştir / Güncelle`**, `[2] E-Posta / SMTP Ayarlarını Yönet` ve `[3] Mevcut Zamanlanmış Görevi Kaldır` seçenekleri çıkar.
- **Tam Otomatik Akış (`--scheduled-run` / `-ScheduledRun`)**: Onay beklemeden tarama → OS/servis/konteyner güncelleme → servis/konteyner sağlık doğrulaması → güncelleme yapıldıysa otomatik yeniden tarama → `logs/` kaydı → e-posta gönderimi adımlarını yürütür.
- **Restart Her Koşulda Manueldir**: Zamanlanmış görevlerde makine yeniden başlatması (`reboot` / `Restart-Computer`) **asla** otomatik yapılmaz; güncelleme restart gerektiriyorsa e-posta konusuna `[RESTART GEREKLİ]` eklenir ve gövdede manuel yeniden başlatma uyarısı gösterilir.

### 3. Konteyner & Kubernetes CVE Denetimi ve Sıfır Veri Kayıplı Güncelleme
- Çalışan **Docker**, **Podman**, **containerd (`crictl` - Linux)** ve **Kubernetes (`kubectl`)** konteyner/podlarını tespit eder.
- `trivy` (veya Linux'ta `grype`) kuruluysa tam imaj taraması; yoksa konteyner içinden salt-okunur paket envanteri okuyarak 24 saat önbellekli **OSV.dev** toplu API'si ile CVE analizi yapar.
- **Güvenli Otomatik Güncelleme**:
  - **Docker Compose**: `pull` + `up -d --no-deps`; eksik `.env` / ortam değişkeni (ör. `RELAY_SECRET`) kaynaklı interpolasyon hatalarında çalışan konteyner ortamından geçici `chmod 600` runtime `--env-file` üretip işlem bitiminde temizler. Upstream imajda yama yoksa proje dizinine hiç dosya bırakmadan yerinde (in-place) taban OS paket yaması uygular; hata veya sağlık doğrulama başarısızlığında orijinal imaja otomatik **rollback** yapar ve `docker-compose.yml` dosyasını orijinal halinde bırakır.
  - **Kubernetes**: `Deployment` / `StatefulSet` / `DaemonSet` iş yüklerinde `kubectl rollout restart` + `rollout status` doğrulaması.
  - **Podman**: `auto-update` etiketli iş yüklerini güvenli günceller.
  - **Tekil (`docker run`) konteynerler**: Silinmez; yalnızca yeni imaj kontrol edilip indirilir.
- Güncelleme sonrası her konteynerin çalışır durumda olduğu doğrulanır ve `.log` ile e-posta raporuna yazılır.

---

## Linux Kullanımı (`./start.cmd` / `modules/sk-checker.sh`)

### Temel Özellikler (Linux)

1. **Otomatik Dağıtım ve Ortam Tespiti** (`modules/system_info.sh`):
   - `/etc/os-release`, çekirdek (`uname -r`), mimari (`uname -m`), init sistemi (`systemd` / `OpenRC` / `runit` / `SysVinit`), yetki ve bekleyen reboot durumunu tespit eder.
   - Desteklenen 9 paket yöneticisi ailesi:
     - **`apt`** (Ubuntu, Debian, Linux Mint, Kali, Pop!_OS, Raspbian, Devuan)
     - **`dnf` / `yum`** (RHEL 7/8/9, Rocky Linux, AlmaLinux, Fedora 38-41+/DNF5, CentOS, Oracle Linux, Amazon Linux)
     - **`zypper`** (openSUSE Leap, openSUSE Tumbleweed, SLES)
     - **`pacman`** (Arch Linux, Manjaro, EndeavourOS, Garuda, Artix)
     - **`apk`** (Alpine Linux)
     - **`xbps`** (Void Linux)
     - **`portage`** (Gentoo Linux)
     - **`rpm-ostree`** (Fedora Silverblue / Kinoite / CoreOS / Bazzite)

2. **Yalnızca CVE Kodlu Paket & Servis Güncellemesi** (`modules/cve_checker.sh`, `modules/repo_updater.sh`):
   - Genel sistem yükseltmesi yapmaz; yalnızca gerçek **`CVE-YYYY-NNNNN`** kodu tespit edilen paketleri hedefler.
   - Tarama öncesi distro repo metaverisini sessizce günceller ve başarılı/başarısız durumunu özet ekranda bildirir (`--no-refresh-repo` ile atlanabilir).
   - Repodan çekilemeyen öğeleri (bekletilen, kilitli/`hold`, yerel/repo dışı paketler, Snap/Flatpak/AUR ve repo dışı servisler) ayrı kategoride listeler.

3. **Servis Envanteri, Maruziyet ve NVD v2.0 Analizi** (`modules/service_checker.sh`):
   - `systemd` / `OpenRC` / `runit` / `SysVinit` servislerini ve paket sahipliğini inceler; 30+ bilinen 3. parti daemon/servis için NIST NVD API v2.0 CPE 2.3 analizi uygular.

4. **Reboot Olmadan Güvenli Servis Yeniden Başlatma ve Doğrulama** (`modules/repo_updater.sh`):
   - Kurulum sonrası makineyi yeniden başlatmaz (`reboot` yapmaz); güncellenen paketlerden ve paylaşımlı kütüphanelerden (`needrestart`, `needs-restarting`, `zypper ps`, `/proc/<pid>/maps`) etkilenen aktif servisleri güvenli biçimde yeniden başlatır (`dbus`, `systemd-*`, oturum ve ağ servisleri korunur).
   - Yeniden başlatılan her servisin aktif/çalışır durumda olduğunu doğrular ve `.log` raporuna yazar.
   - **SSH (`ssh`/`sshd`) Koruması**: Tek seferlik ve zamanlanmış çalıştırmalarda mevcut oturumun kopmaması için SSH servisi otomatik yeniden başlatılmaz (`Atlandı (SSH)`).

5. **Etkileşimli Menü ve Manuel Yeniden Tarama**:
   - Tek seferlik çalıştırmada `[1]`–`[8]` arası güncelleme ve detay rapor seçeneklerine ek olarak **`[9] Sistemi Tekrar Tara`** seçeneği bulunur (zamanlanmış görevde güncelleme sonrası yeniden tarama otomatik yapılır).

### Örnek Komutlar (Linux)

```bash
chmod +x start.cmd modules/*.sh

# Etkileşimli başlangıç (OS otomatik seçilir; Tek Seferlik veya Crontab Zamanlanmış Görev)
sudo ./start.cmd

# Doğrudan Crontab + E-Posta (SMTP / Microsoft Graph) kurulum sihirbazı
sudo ./start.cmd --schedule

# Repo yenilemeden (çevrimdışı / mevcut önbellekle) çalıştırma
./start.cmd --no-refresh-repo

# Yalnızca CVE kodlu paketleri test modunda simüle etme
sudo ./start.cmd -y --auto-install --what-if

# Otomatik CVE kurulumu + konteyner güncellemesi (servisleri yeniden başlatmadan)
sudo ./start.cmd -y --auto-install --auto-update-containers --no-restart

# Yalnızca CVE kodlu paketleri indirme (kurulum yapmadan)
sudo ./start.cmd -y --auto-install --download-only

# Otomasyon / CI için yapılandırılmış JSON çıktısı
sudo ./start.cmd -y --skip-menu --json
```

### Gereksinimler (Linux)

- **Zorunlu**: Bash 4+ (minimal Alpine'da `apk add bash`), standart GNU/POSIX/BusyBox araçları (`awk`, `sed`, `grep`, `sort`, `cut`, `tr`, `uname`, `id`)
- **Önerilen (isteğe bağlı)**: `curl` veya `wget` (OSV.dev ve NVD API sorguları için), `python3` veya `jq` (NVD API v2.0 analizi, SMTP ve Microsoft Graph e-posta gönderimi için), `trivy` veya `grype` (gelişmiş konteyner imaj taraması için)

---

## Windows Kullanımı (`.\start.cmd` / `modules\sk-checker.ps1`)

### Temel Özellikler (Windows)

1. **Windows Sürüm, Build ve UBR Tespiti** (`modules/SystemInfo.psm1`):
   - İşletim sistemi sürümünü, Build ve UBR (Update Build Revision) değerlerini okur; isteğe bağlı `-MinBuild` / `-MinUbr` uyumluluk kontrolü yapar.

2. **Microsoft MSRC CVRF v3.0 CVE ve KB Analizi** (`modules/CveChecker.psm1`):
   - Microsoft Security Response Center (MSRC) CVRF v3.0 API'si üzerinden eksik CVE kayıtlarını ve kapatan KB güncellemelerini tespit eder (24 saatlik yerel önbellek ve `-OfflineFile` çevrimdışı JSON destekli).

3. **Win32 Servis Envanteri ve NIST NVD v2.0 Analizi** (`modules/ServiceCveChecker.psm1`):
   - Microsoft ve 3. parti Windows servislerini tarar; Microsoft servislerini MSRC ile, 3. parti servisleri NIST NVD API v2.0 sürüm aralığı karşılaştırmasıyla denetler.

4. **Otomatik KB ve 3. Parti Servis Güncelleme** (`modules/CatalogUpdater.psm1`):
   - Eksik KB paketlerini Microsoft Update Catalog üzerinden indirip kurabilir, desteklenen 3. parti servisleri güncelleyebilir ve etkilenen servislerin çalışma durumunu doğrulayabilir (`-WhatIfInstall`, `-DownloadOnly`, `-NoRestart` destekli).

5. **Etkileşimli Menü ve Manuel Yeniden Tarama**:
   - Tek seferlik çalıştırmada `[1]`–`[7]` arası güncelleme ve rapor seçeneklerine ek olarak **`[8] Sistemi Tekrar Tara`** seçeneği yer alır (zamanlanmış görevde güncelleme sonrası otomatik yeniden tarama yapılır).

6. **Uzak Bilgisayar / Çoklu IP Paralel Tarama Modu** (`modules/RemoteScanner.psm1`):
   - Etkileşimli açılışta `[2] Uzak Bilgisayarları Tara` seçilerek veya `-Remote` / `-Targets` ile başlatılır.
   - Virgülle ayrılmış birden fazla IP adresine (`192.168.1.10,192.168.1.11,...`) paralel olarak WinRM üzerinden bağlanır (`-ThrottleLimit` varsayılan: 16).
   - Kullanıcı adı ve şifreyi maskeli olarak ister; uzak makinelere dosya kopyalamadan modülleri bellekte yükleyerek OS, CVE, servis ve konteyner taramasını gerçekleştirir.

7. **Windows Task Scheduler (`NT AUTHORITY\SYSTEM`) & Otomatik UAC Yükseltme** (`modules/SchedulerSmtp.psm1`):
   - Görevi (`Sk-Checker-Scheduled-Scan`) doğrudan **`NT AUTHORITY\SYSTEM`** hesabı ve **En Yüksek Yetki (`HighestAvailable`)** ile kaydeder; böylece **oturum kapalıyken de** sorunsuz tetiklenir.
   - Kurulum veya kaldırma standart (yönetici olmayan) bir konsoldan başlatılırsa otomatik olarak Yönetici (**UAC / `RunAs`**) onayı ister.
   - Görev arka planda çalışırken beklenmeyen bir hata oluşursa `logs\sk-checker-windows-error-*.log` dosyasına ayrıntılı hata kaydı yazar.

### Örnek Komutlar (Windows)

```powershell
# Etkileşimli başlangıç (OS otomatik seçilir; Tek Seferlik veya Task Scheduler Zamanlanmış Görev)
.\start.cmd

# Doğrudan Task Scheduler + E-Posta (SMTP / Microsoft Graph) kurulum sihirbazı
.\start.cmd -Schedule

# Uzak mod: IP adreslerini virgülle girme + kullanıcı adı/şifreyi elle girme
.\start.cmd -Remote

# Uzak mod: IP adreslerini doğrudan verip paralel tarama
.\start.cmd -Remote -Targets '192.168.1.10,192.168.1.11,192.168.1.12'

# Uzak mod: HTTPS (WinRM 5986) ve özel eşzamanlılık limiti
.\start.cmd -Remote -Targets '192.168.1.10,192.168.1.11' -UseSSL -ThrottleLimit 20

# Yerel makine: Onay ekranını atlayarak yalnızca eksik CVE kayıtlarını listeleme
.\start.cmd -Yes -OnlyMissing

# Yerel makine: Yalnızca çalışan servisleri ve eksik CVE'leri tarama
.\start.cmd -OnlyMissing -OnlyActiveServices

# Yerel makine: NVD sorgusunu atlayarak hızlı MSRC taraması
.\start.cmd -SkipNvd -OnlyMissing -Yes

# Test/simülasyon modunda güncelleme denemesi
.\start.cmd -Yes -AutoInstall -AutoUpdateContainers -WhatIfInstall -NoRestart

# Otomasyon / CI için JSON çıktısı
.\start.cmd -Yes -SkipMenu -Json
```

> **Çalıştırma Notu (PowerShell):** `start.cmd` bir `.cmd` başlatıcısı olduğundan PowerShell içinde `powershell -File .\start.cmd` yerine doğrudan **`.\start.cmd`** yazarak çalıştırın (`start.cmd` zaten `-ExecutionPolicy Bypass` ile `modules\sk-checker.ps1` dosyasını başlatır). Doğrudan PowerShell betiğini çağırmak isterseniz:
> `powershell.exe -ExecutionPolicy Bypass -File .\modules\sk-checker.ps1`

> **Uzak Tarama (WinRM) Ön Koşulları:**
> - Hedef Windows makinelerde WinRM etkin olmalıdır (`Enable-PSRemoting -Force`).
> - Domain dışı ortamlarda HTTP (5985) üzerinden IP ile bağlanırken yerel makinede `TrustedHosts` ayarı gerekir (`modules\sk-checker.ps1` Yönetici oturumunda eksik IP'leri onayınızla otomatik ekleyebilir) veya `-UseSSL` (5986) kullanılabilir.

### Gereksinimler (Windows)

- **Zorunlu**: Windows PowerShell 5.1 veya PowerShell 7+
- **Önerilen**: KB/servis kurulumu ve `NT AUTHORITY\SYSTEM` zamanlanmış görev kaydı için **Yönetici (Administrator)** hakları, MSRC/NVD/OSV API sorguları için internet erişimi (veya `-OfflineFile` / `-OfflineNvdFile` ile çevrimdışı kullanım)
