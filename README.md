# Sk Checker (Linux) v2.0

**Sk Updater** projesinin Linux dağıtımları için **saf Bash** ile yeniden yazılmış sürümüdür. Harici çalışma zamanı (PowerShell/Python) gerektirmez; standart Linux CLI araçlarıyla (`bash`, `awk`, `sed`, `grep`, `sort`, `curl`/`wget`, isteğe bağlı `jq`) çalışır.

## Temel Özellikler

1. **Otomatik Dağıtım ve Ortam Tespiti** (`modules/system_info.sh`):
   - `/etc/os-release`, çekirdek (`uname -r`), mimari (`uname -m`), init sistemi (`systemd` / `OpenRC` / `runit` / `SysVinit`), root/sudo durumu ve bekleyen yeniden başlatma durumunu tespit eder.
   - Desteklenen paket yöneticileri (9 dağıtım ailesi):
     - **`apt`** (Ubuntu, Debian, Linux Mint, Kali, Pop!_OS, Raspbian, Devuan)
     - **`dnf` / `yum`** (RHEL 7/8/9, Rocky Linux, AlmaLinux, Fedora 38-41+/DNF5, CentOS, Oracle Linux, Amazon Linux)
     - **`zypper`** (openSUSE Leap, openSUSE Tumbleweed `dup`, SLES)
     - **`pacman`** (Arch Linux, Manjaro, EndeavourOS, Garuda, Artix)
     - **`apk`** (Alpine Linux)
     - **`xbps`** (Void Linux)
     - **`portage`** (Gentoo Linux)
     - **`rpm-ostree`** (Fedora Silverblue / Kinoite / CoreOS / Bazzite)

2. **Yalnızca CVE Kodlu Paket & Servis Güncellemesi** (`modules/cve_checker.sh`, `modules/repo_updater.sh`):
   - **Genel sistem güncellemesi yapmaz.** Yalnızca gerçek **`CVE-YYYY-NNNNN`** kodu tespit edilen paket ve servisleri hedefler; CVE kodu taşımayan genel paket güncellemelerini otomatik kapsam dışı bırakır.
   - Güncellenebilir paketleri ve CVE kayıtlarını ilgili dağıtımın kendi depolarından (`apt-get`, `dnf updateinfo`/`advisory`, `yum updateinfo`, `zypper list-patches --cve`, `checkupdates`/`arch-audit`, `apk version`, `xbps-install`, `emerge`, `rpm-ostree`) ve 24 saat önbellekli **OSV.dev** toplu API'sinden çeker (`DEBIAN-CVE-*` / `UBUNTU-CVE-*` kimliklerini saf `CVE-YYYY-NNNNN` koduna normalize eder).

3. **Repodan Çekilemeyen Öğelerin Ayrı Listelenmesi**:
   - Distro deposundan otomatik güncellenemeyen tüm öğeleri kategori bazında neden ve önerisiyle birlikte listeler:
     - Bekletilen (**Kept Back**) paketler (`apt`)
     - Kilitli paketler (`apt-mark hold`, `dnf versionlock`, `zypper locks`, `pacman.conf IgnorePkg`, `xbps-query -H`)
     - Repo dışı / yerel paketler (`[installed,local]` + `apt-cache policy` doğrulaması, `dnf list --extras`, `zypper --orphaned`, `pacman -Qm` AUR, `apk version -l '?'`, `rpm-ostree` yerel RPM'ler)
     - Alternatif paket kaynakları (**Snap** / **Flatpak**)
     - Hiçbir distro paketine ait olmayan **Repo Dışı Servisler** (`/opt/...`, `/usr/local/bin/...`, `/snap/...`)
     - Distro reposunda henüz yaması bulunmayan CVE'ler
     - Kurulum sırasında repodan çekilemeyen / hata veren paketler

4. **Servis Envanteri, Maruziyet ve NIST NVD v2.0 Taraması** (`modules/service_checker.sh`):
   - `systemd` / `OpenRC` / `SysVinit` servislerini tarar, çalıştırılabilir dosyaların hangi distro paketine ait olduğunu (`dpkg-query -S`, `rpm -qf`, `pacman -Qo`, `apk info --who-owns`) belirler.
   - Aktif/pasif servis maruziyet analizi yapar ve 30+ bilinen daemon/servis için NIST NVD API v2.0 CPE 2.3 sürüm aralığı kontrolü uygular.

5. **Distro Repo Otomatik Güncelleyici** (`modules/repo_updater.sh`):
   - Güncellemeleri dağıtımın kendi paket yöneticisi üzerinden etkileşimsiz ve güvenli şekilde çeker/kurar.
   - Toplu kurulumda sorun çıkarsa paket bazlı ilerleyerek sağlam paketleri kurar, repodan çekilemeyenleri ayrı raporlar.
   - `--what-if` (simülasyon) ve `--download-only` (yalnızca indirme) modlarını destekler; siz onaylamadan sistemi yeniden başlatmaz.

## Kullanım

```bash
chmod +x sk-checker.sh modules/*.sh

# Etkileşimli tarama ve menü (işleme başlamadan önce repoyu sessiz modda otomatik günceller)
sudo ./sk-checker.sh

# Repo yenilemeden (çevrimdışı / mevcut önbellekle) çalıştırma
./sk-checker.sh --no-refresh-repo

# Yalnızca CVE kodlu paketleri test modunda simüle etme
sudo ./sk-checker.sh -y --auto-install --what-if --no-restart

# Otomasyon / CI için yapılandırılmış JSON çıktısı
sudo ./sk-checker.sh -y --skip-menu --json

# Yalnızca CVE kodlu paketleri distro reposundan indirme (kurulum yapmadan)
sudo ./sk-checker.sh -y --auto-install --download-only
```

## Gereksinimler

- **Zorunlu**: Bash 4+ (minimal Alpine'da `apk add bash`), standart GNU/POSIX/BusyBox araçları (`awk`, `sed`, `grep`, `sort`, `cut`, `tr`, `uname`, `id`)
- **Önerilen (isteğe bağlı)**: `curl` veya `wget` (OSV.dev ve NVD API sorguları için), `jq` veya `python3` (repo dışı 3. parti servislerin NVD API v2.0 CPE 2.3 analizi için; OSV.dev taraması `jq`/`python3` olmadan da saf `awk` ile çalışır)
