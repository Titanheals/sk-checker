#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-SkLangConfig {
    <#
    .SYNOPSIS
        config\lang.conf dosyasından kayıtlı dil tercihini ('tr' veya 'en') okur; dosya yoksa $null döner.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $cfgPath = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'config') -ChildPath 'lang.conf'
    if (-not (Test-Path -Path $cfgPath -PathType Leaf)) {
        return $null
    }
    try {
        $val = ([System.IO.File]::ReadAllText($cfgPath, [System.Text.Encoding]::UTF8)).Trim().ToLowerInvariant()
        if ($val -in @('tr', 'en')) { return $val }
    }
    catch { }
    return $null
}

function Save-SkLangConfig {
    <#
    .SYNOPSIS
        Seçilen menü/e-posta dil tercihini ('tr' veya 'en') config\lang.conf dosyasına kaydeder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][ValidateSet('tr', 'en')][string]$Language
    )

    try {
        $cfgDir = Join-Path -Path $RootDir -ChildPath 'config'
        if (-not (Test-Path -Path $cfgDir -PathType Container)) {
            [void](New-Item -Path $cfgDir -ItemType Directory -Force)
        }
        $cfgPath = Join-Path -Path $cfgDir -ChildPath 'lang.conf'
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($cfgPath, "$Language`n", $utf8NoBom)
    }
    catch { }
}

function Select-SkUpdaterLanguage {
    <#
    .SYNOPSIS
        Menü ve e-posta dilini seçtirir (1: Türkçe, 2: English) ve RootDir verilmişse config\lang.conf dosyasına kaydeder.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter()][string]$RootDir = '')

    $curLang = if ($env:SK_LANG -eq 'en') { 'en' } else { 'tr' }
    $curLabel = if ($curLang -eq 'en') { 'English (EN)' } else { 'Türkçe (TR)' }
    $defNum = if ($curLang -eq 'en') { '2' } else { '1' }

    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Green
    Write-Host '                     SK-CHECKER  |  DİL / LANGUAGE                      ' -ForegroundColor White
    Write-Host $line -ForegroundColor Green
    Write-Host '  Mevcut Dil / Current Language : ' -NoNewline -ForegroundColor Gray
    Write-Host $curLabel -ForegroundColor Cyan
    Write-Host '  [1] Türkçe' -ForegroundColor White
    Write-Host '  [2] English' -ForegroundColor Cyan
    Write-Host $line -ForegroundColor Green

    while ($true) {
        Write-Host ("  Seçiminiz / Choice (1-2) [{0}]: " -f $defNum) -NoNewline -ForegroundColor Yellow
        $lch = Read-Host
        if ($null -eq $lch) { return $curLang }
        $t = $lch.Trim().ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($t)) { $t = $defNum }
        $picked = $null
        if ($t -in @('1', 'tr', 'turkish', 'türkçe')) { $picked = 'tr' }
        elseif ($t -in @('2', 'en', 'english')) { $picked = 'en' }
        if ($picked) {
            if (-not [string]::IsNullOrWhiteSpace($RootDir)) {
                Save-SkLangConfig -RootDir $RootDir -Language $picked
            }
            return $picked
        }
        Write-Host '  Lütfen 1 veya 2 girin / Please enter 1 or 2.' -ForegroundColor Red
    }
}

function Show-SkUpdaterBanner {
    <#
    .SYNOPSIS
        Sk Updater giriş ekranı banner'ını ve aracın özet açıklamasını konsolda gösterir.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Version = '3.0'
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $banner = @(
        '   ____  _  __           ____ _   _ _____ ____ _  _______ ____  '
        '  / ___|| |/ /          / ___| | | | ____/ ___| |/ / ____|  _ \ '
        '  \___ \| '' /   _____  | |   | |_| |  _|| |   | '' /|  _| | |_) |'
        '   ___) | . \  |_____| | |___|  _  | |__| |___| . \| |___|  _ < '
        '  |____/|_|\_\          \____|_| |_|_____\____|_|\_\_____|_| \_\'
    )

    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Green
    foreach ($bLine in $banner) {
        Write-Host $bLine -ForegroundColor Green
    }
    if ($isEn) {
        Write-Host ("  Windows Security, CVE/KB & Service Audit Tool  |  v{0}" -f $Version) -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ''
        Write-Host '  WHAT DOES THIS TOOL DO?' -ForegroundColor Yellow
        Write-Host '  - Accurately detects Windows version, Build, and UBR.' -ForegroundColor Gray
        Write-Host '  - Checks OS CVEs against Microsoft MSRC CVRF v3.0 and finds' -ForegroundColor Gray
        Write-Host '    the exact KB updates required to remediate them.' -ForegroundColor Gray
        Write-Host '  - Audits Microsoft & 3rd-party services (MSRC + NIST NVD API v2.0)' -ForegroundColor Gray
        Write-Host '    and running Docker / Podman / Kubernetes containers (OSV.dev).' -ForegroundColor Gray
    }
    else {
        Write-Host ("  Windows Güvenlik, CVE/KB ve Servis Denetim Aracı  |  v{0}" -f $Version) -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ''
        Write-Host '  BU ARAÇ NE İŞE YARAR?' -ForegroundColor Yellow
        Write-Host '  - Windows sürümünü, Build ve UBR numarasına kadar hassas şekilde tespit eder.' -ForegroundColor Gray
        Write-Host '  - Microsoft MSRC CVRF v3.0 verileriyle mevcut işletim sistemine ait CVE' -ForegroundColor Gray
        Write-Host '    açıklarını kontrol eder ve her açığı çözen KB güncellemesini bulur.' -ForegroundColor Gray
        Write-Host '  - Makinedeki Microsoft ve 3. parti servisleri tarayarak servis bazlı' -ForegroundColor Gray
        Write-Host '    CVE açıklarını (MSRC + NIST NVD API v2.0) ve maruziyet riskini raporlar.' -ForegroundColor Gray
    }
    Write-Host ''
    Write-Host $line -ForegroundColor DarkGreen
    Write-Host ''
}

function Confirm-SkUpdaterStart {
    <#
    .SYNOPSIS
        Lokal veya Uzak sunucu hedef listesini göstererek işleme başlamadan önce kullanıcıdan E/H onayı alır.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()]
        [ValidateSet('Local', 'Remote')]
        [string]$Mode = 'Local',

        [Parameter()]
        [string[]]$Targets,

        [Parameter()]
        [string]$Username
    )

    $isEn = ($env:SK_LANG -eq 'en')
    Write-Host '  ====================================================================' -ForegroundColor Cyan
    if ($Mode -eq 'Remote') {
        $targetList = @($Targets | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($isEn) {
            Write-Host ("  [TARGET SUMMARY - REMOTE SERVERS ({0} Target(s))]" -f $targetList.Count) -ForegroundColor White
        }
        else {
            Write-Host ("  [HEDEF ÖZETİ - UZAK SUNUCU ({0} Hedef)]" -f $targetList.Count) -ForegroundColor White
        }
        for ($i = 0; $i -lt $targetList.Count; $i++) {
            Write-Host ("    {0}. {1}" -f ($i + 1), $targetList[$i]) -ForegroundColor Cyan
        }
        if (-not [string]::IsNullOrWhiteSpace($Username)) {
            $uLbl = if ($isEn) { 'Username' } else { 'Kullanıcı' }
            Write-Host ("    {0} : {1}" -f $uLbl, $Username) -ForegroundColor Gray
        }
        $promptText = if ($isEn) {
            '  Do you want to start scanning the remote server(s) above? (Y/N): '
        }
        else {
            '  Yukarıdaki uzak sunucu(lar) için işleme başlamak istiyor musunuz? (E/H): '
        }
    }
    else {
        if ($isEn) {
            Write-Host '  [TARGET SUMMARY - LOCAL SERVER]' -ForegroundColor White
            Write-Host ("    1. {0} (Local Server / localhost)" -f $env:COMPUTERNAME) -ForegroundColor Cyan
            $promptText = '  Do you want to start scanning the local server? (Y/N): '
        }
        else {
            Write-Host '  [HEDEF ÖZETİ - LOKAL SUNUCU]' -ForegroundColor White
            Write-Host ("    1. {0} (Lokal Sunucu / localhost)" -f $env:COMPUTERNAME) -ForegroundColor Cyan
            $promptText = '  Lokal sunucu için işleme başlamak istiyor musunuz? (E/H): '
        }
    }
    Write-Host '  ====================================================================' -ForegroundColor Cyan
    Write-Host ''

    while ($true) {
        Write-Host $promptText -NoNewline -ForegroundColor Yellow
        $answer = Read-Host

        if ($null -eq $answer) {
            return $false
        }

        $trimmed = $answer.Trim().ToUpperInvariant()
        if ($trimmed -in @('E', 'EVET', 'Y', 'YES')) {
            Write-Host ''
            return $true
        }
        if ($trimmed -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
            Write-Host ''
            if ($isEn) {
                Write-Host '  [INFO] Operation cancelled by user.' -ForegroundColor Yellow
            }
            else {
                Write-Host '  [BİLGİ] İşlem kullanıcı tarafından iptal edildi.' -ForegroundColor Yellow
            }
            Write-Host ''
            return $false
        }

        if ($isEn) {
            Write-Host '  Please enter Y (Yes) or N (No).' -ForegroundColor Red
        }
        else {
            Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red
        }
    }
}

function Show-StartPlatformMenu {
    <#
    .SYNOPSIS
        start.cmd başlatıcısı için Platform Seçim Menüsünü (Linux / Windows) gösterir.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $line = '=' * 72
    $banner = @(
        '   ____  _  __           ____ _   _ _____ ____ _  _______ ____  '
        '  / ___|| |/ /          / ___| | | | ____/ ___| |/ / ____|  _ \ '
        '  \___ \| '' /   _____  | |   | |_| |  _|| |   | '' /|  _| | |_) |'
        '   ___) | . \  |_____| | |___|  _  | |__| |___| . \| |___|  _ < '
        '  |____/|_|\_\          \____|_| |_|_____\____|_|\_\_____|_| \_\'
    )

    $isEn = ($env:SK_LANG -eq 'en')
    Write-Host ''
    Write-Host $line -ForegroundColor Green
    foreach ($bLine in $banner) {
        Write-Host $bLine -ForegroundColor Green
    }
    if ($isEn) {
        Write-Host '  Cross-Platform Launcher (Linux & Windows)  |  start.cmd' -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ''
        Write-Host '  SELECT TARGET PLATFORM:' -ForegroundColor Yellow
        Write-Host '  [1] Linux   (sk-checker.sh)' -ForegroundColor Cyan
        Write-Host '  [2] Windows (sk-checker.ps1)' -ForegroundColor Green
        Write-Host '  [0] Exit' -ForegroundColor DarkGray
    }
    else {
        Write-Host '  Çapraz Platform Başlatıcı (Linux & Windows)  |  start.cmd' -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ''
        Write-Host '  HEDEF PLATFORM SEÇİN:' -ForegroundColor Yellow
        Write-Host '  [1] Linux   (sk-checker.sh)' -ForegroundColor Cyan
        Write-Host '  [2] Windows (sk-checker.ps1)' -ForegroundColor Green
        Write-Host '  [0] Çıkış' -ForegroundColor DarkGray
    }
    Write-Host ''

    while ($true) {
        if ($isEn) { Write-Host '  Your choice (0-2): ' -NoNewline -ForegroundColor Yellow }
        else { Write-Host '  Seçiminiz (0-2): ' -NoNewline -ForegroundColor Yellow }
        $choice = Read-Host
        if ($null -eq $choice) { return 'Exit' }
        switch ($choice.Trim()) {
            '1' { Write-Host ''; return 'Linux' }
            '2' { Write-Host ''; return 'Windows' }
            '0' {
                Write-Host ''
                if ($isEn) { Write-Host '  [INFO] Operation cancelled by user.' -ForegroundColor Yellow }
                else { Write-Host '  [BİLGİ] İşlem kullanıcı tarafından iptal edildi.' -ForegroundColor Yellow }
                Write-Host ''
                return 'Exit'
            }
            default {
                if ($isEn) { Write-Host '  Please enter 0, 1, or 2.' -ForegroundColor Red }
                else { Write-Host '  Lütfen 0, 1 veya 2 girin.' -ForegroundColor Red }
            }
        }
    }
}

function Write-StartLauncherMessage {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('WslLaunch', 'NoLinuxRuntime')][string]$Kind,
        [Parameter()][string]$Detail = ''
    )

    $isEn = ($env:SK_LANG -eq 'en')
    if ($Kind -eq 'WslLaunch') {
        if ($isEn) { Write-Host ("  [*] Launching Linux edition via WSL: {0}" -f $Detail) -ForegroundColor Cyan }
        else { Write-Host ("  [*] WSL üzerinden Linux sürümü başlatılıyor: {0}" -f $Detail) -ForegroundColor Cyan }
    }
    else {
        if ($isEn) {
            Write-Host '  [WARN] WSL (wsl.exe) is required to run sk-checker.sh on Windows.' -ForegroundColor Yellow
            Write-Host '         You can run this script directly on a Linux host via "./start.cmd" or "bash start.cmd".' -ForegroundColor DarkGray
        }
        else {
            Write-Host '  [UYARI] Windows ortamında sk-checker.sh çalıştırmak için WSL (wsl.exe) gereklidir.' -ForegroundColor Yellow
            Write-Host '          Bu betiği doğrudan bir Linux makinesinde "./start.cmd" veya "bash start.cmd" ile çalıştırabilirsiniz.' -ForegroundColor DarkGray
        }
        Write-Host ''
    }
}

function Select-SkUpdaterExecutionType {
    <#
    .SYNOPSIS
        İlk açılışta Tek Seferlik çalışma veya Zamanlanmış Görev (Task Scheduler) kurulumunu seçtirir.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $isEn = ($env:SK_LANG -eq 'en')
    if ($isEn) {
        Write-Host '  Active Language : ' -NoNewline -ForegroundColor Gray
        Write-Host 'English (EN)' -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  SELECT RUN MODE:' -ForegroundColor Yellow
        Write-Host '  [1] One-Time Run' -ForegroundColor White
        Write-Host '  [2] Setup Scheduled Task (Task Scheduler + Optional Email/Graph)' -ForegroundColor Cyan
        Write-Host '  [3] DMZ Server Mode (Central CVE Download & Intranet Mirror)' -ForegroundColor Cyan
        Write-Host '  [4] Manual CVE Import & Offline Download Guide (Offline / Custom CVE)' -ForegroundColor Yellow
        Write-Host '  [5] Change Language / Dil Değiştir (Türkçe <-> English)' -ForegroundColor Green
        Write-Host '  [0] Exit' -ForegroundColor DarkGray
    }
    else {
        Write-Host '  Aktif Dil       : ' -NoNewline -ForegroundColor Gray
        Write-Host 'Türkçe (TR)' -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  ÇALIŞMA TÜRÜ SEÇİN:' -ForegroundColor Yellow
        Write-Host '  [1] Tek Seferlik Çalıştır' -ForegroundColor White
        Write-Host '  [2] Zamanlanmış Görev Olarak Kur (Task Scheduler + İsteğe Bağlı E-Posta)' -ForegroundColor Cyan
        Write-Host '  [3] DMZ Sunucu Modu (Merkezi CVE İndirme & İntranet Sunucusu)' -ForegroundColor Cyan
        Write-Host '  [4] Manuel CVE Ekleme & İndirme Rehberi (Çevrimdışı / Özel CVE)' -ForegroundColor Yellow
        Write-Host '  [5] Dil Değiştir / Change Language (Türkçe <-> English)' -ForegroundColor Green
        Write-Host '  [0] Çıkış' -ForegroundColor DarkGray
    }
    Write-Host ''

    while ($true) {
        Write-Host $(if ($isEn) { '  Your choice (0-5): ' } else { '  Seçiminiz (0-5): ' }) -NoNewline -ForegroundColor Yellow
        $choice = Read-Host
        if ($null -eq $choice) {
            return 'Exit'
        }
        switch ($choice.Trim()) {
            '1' { Write-Host ''; return 'Once' }
            '2' { Write-Host ''; return 'Schedule' }
            '3' { Write-Host ''; return 'DmzServer' }
            '4' { Write-Host ''; return 'ManualCve' }
            '5' { Write-Host ''; return 'ChangeLang' }
            '0' {
                Write-Host ''
                Write-Host $(if ($isEn) { '  [INFO] Operation cancelled by user.' } else { '  [BİLGİ] İşlem kullanıcı tarafından iptal edildi.' }) -ForegroundColor Yellow
                Write-Host ''
                return 'Exit'
            }
            default {
                Write-Host $(if ($isEn) { '  Please enter a number between 0 and 5.' } else { '  Lütfen 0 ile 5 arasında bir sayı girin.' }) -ForegroundColor Red
            }
        }
    }
}

function Select-SkUpdaterMode {
    <#
    .SYNOPSIS
        Giriş ekranında Lokal Sunucu veya Uzak Sunucu (Çoklu IP) tarama modunu seçtirir.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $isEn = ($env:SK_LANG -eq 'en')
    if ($isEn) {
        Write-Host '  SELECT SERVER MODE:' -ForegroundColor Yellow
        Write-Host '  [1] Local Server' -ForegroundColor White
        Write-Host '  [2] Remote Servers (Multi-IP - WinRM)' -ForegroundColor Cyan
        Write-Host '  [0] Exit' -ForegroundColor DarkGray
    }
    else {
        Write-Host '  SUNUCU MODU SEÇİN:' -ForegroundColor Yellow
        Write-Host '  [1] Lokal Sunucu' -ForegroundColor White
        Write-Host '  [2] Uzak Sunucu (Çoklu IP - WinRM)' -ForegroundColor Cyan
        Write-Host '  [0] Çıkış' -ForegroundColor DarkGray
    }
    Write-Host ''

    while ($true) {
        Write-Host $(if ($isEn) { '  Your choice (0-2): ' } else { '  Seçiminiz (0-2): ' }) -NoNewline -ForegroundColor Yellow
        $choice = Read-Host
        if ($null -eq $choice) {
            return 'Exit'
        }
        switch ($choice.Trim()) {
            '1' { Write-Host ''; return 'Local' }
            '2' { Write-Host ''; return 'Remote' }
            '0' {
                Write-Host ''
                Write-Host $(if ($isEn) { '  [INFO] Operation cancelled by user.' } else { '  [BİLGİ] İşlem kullanıcı tarafından iptal edildi.' }) -ForegroundColor Yellow
                Write-Host ''
                return 'Exit'
            }
            default {
                Write-Host $(if ($isEn) { '  Please enter 0, 1, or 2.' } else { '  Lütfen 0, 1 veya 2 girin.' }) -ForegroundColor Red
            }
        }
    }
}

function Show-SkUpdaterCompletionSummary {
    <#
    .SYNOPSIS
        Tarama tamamlandığında ilgili CVE kodlarını çözen KB güncellemelerini özet tablo halinde gösterir.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [PSCustomObject]$VersionInfo,

        [Parameter()]
        [PSCustomObject]$CveReport,

        [Parameter()]
        [PSCustomObject]$ServiceReport,

        [Parameter()]
        [PSCustomObject]$ContainerReport,

        [Parameter()]
        [TimeSpan]$Elapsed
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    $elapsedText = if ($Elapsed) {
        if ($isEn) { '{0:N1} sec' -f $Elapsed.TotalSeconds } else { '{0:N1} sn' -f $Elapsed.TotalSeconds }
    }
    else {
        '-'
    }

    Write-Host ''
    Write-Host $line -ForegroundColor Green
    if ($isEn) {
        Write-Host '            SCAN COMPLETED - CVE -> KB REMEDIATION SUMMARY              ' -ForegroundColor White
    }
    else {
        Write-Host '             İŞLEM TAMAMLANDI - CVE -> KB ÇÖZÜM ÖZETİ                  ' -ForegroundColor White
    }
    Write-Host $line -ForegroundColor Green
    if ($VersionInfo) {
        $sysLbl = if ($isEn) { 'System' } else { 'Sistem' }
        Write-Host ("  {0,-18}: {1} {2} ({3})" -f $sysLbl, $VersionInfo.OSName, $VersionInfo.DisplayVersion, $VersionInfo.FullVersion) -ForegroundColor White
    }
    if ($env:SK_NET_MODE -eq 'local_manual') {
        if ($isEn) {
            Write-Host '  CVE Source        : ' -NoNewline -ForegroundColor White
            Write-Host 'Local / Manual Offline Repo (dmz-data\)' -ForegroundColor Yellow
        }
        else {
            Write-Host '  CVE Kaynağı       : ' -NoNewline -ForegroundColor White
            Write-Host 'Yerel / Manuel Çevrimdışı Depo (dmz-data\)' -ForegroundColor Yellow
        }
    }
    elseif ($env:SK_NET_MODE -eq 'dmz' -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL)) {
        if ($isEn) {
            Write-Host '  CVE Source        : ' -NoNewline -ForegroundColor White
            Write-Host ("Intranet / DMZ -> {0}" -f $env:SK_DMZ_URL) -ForegroundColor Cyan
        }
        else {
            Write-Host '  CVE Kaynağı       : ' -NoNewline -ForegroundColor White
            Write-Host ("İntranet / DMZ -> {0}" -f $env:SK_DMZ_URL) -ForegroundColor Cyan
        }
    }
    else {
        if ($isEn) {
            Write-Host '  CVE Source        : ' -NoNewline -ForegroundColor White
            Write-Host 'Direct Internet' -ForegroundColor Green
        }
        else {
            Write-Host '  CVE Kaynağı       : ' -NoNewline -ForegroundColor White
            Write-Host 'Doğrudan İnternet' -ForegroundColor Green
        }
    }
    if ($isEn) {
        Write-Host ("  Elapsed Time      : {0}" -f $elapsedText) -ForegroundColor DarkGray
    }
    else {
        Write-Host ("  Tamamlanma Süresi : {0}" -f $elapsedText) -ForegroundColor DarkGray
    }

    # 1. İşletim Sistemi CVE -> KB Eşleştirme Özeti
    if ($CveReport) {
        $missingCves = @($CveReport.Cves | Where-Object { $_.Status -eq 'Eksik' })
        $patchedCves = @($CveReport.Cves | Where-Object { $_.Status -eq 'Yamalı' })

        if ($missingCves.Count -gt 0) {
            if ($isEn) {
                Write-Host ("  Windows Status    : {0} missing CVE(s) found - remediation KB updates below:" -f $missingCves.Count) -ForegroundColor Red
                Write-Host ''
                Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
                Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-12} {4}" -f 'CVE ID', 'SEVERITY', 'CVSS', 'FIX KB', 'TARGET BUILD (FixedBuild)') -ForegroundColor Gray
            }
            else {
                Write-Host ("  Windows Durumu    : {0} adet eksik CVE bulundu - ilgili KB güncellemeleri aşağıdadır:" -f $missingCves.Count) -ForegroundColor Red
                Write-Host ''
                Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
                Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-12} {4}" -f 'CVE KODU', 'ÖNEM', 'CVSS', 'ÇÖZÜM KB', 'HEDEF BUILD (FixedBuild)') -ForegroundColor Gray
            }
            Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

            foreach ($cve in $missingCves) {
                $cvssStr = if ($null -ne $cve.CvssBaseScore) { '{0:N1}' -f $cve.CvssBaseScore } else { '-' }
                $sevColor = switch ($cve.Severity) {
                    'Critical'  { 'Red' }
                    'Important' { 'Yellow' }
                    default     { 'Gray' }
                }
                Write-Host ("  {0,-16} " -f $cve.CVE) -NoNewline -ForegroundColor White
                Write-Host ("{0,-10} " -f $cve.Severity) -NoNewline -ForegroundColor $sevColor
                Write-Host ("{0,-5} " -f $cvssStr) -NoNewline -ForegroundColor Gray
                Write-Host ("{0,-12} " -f $cve.KB) -NoNewline -ForegroundColor Cyan
                Write-Host $cve.FixedBuild -ForegroundColor Yellow
            }

            if ($CveReport.RequiredKbs -and @($CveReport.RequiredKbs).Count -gt 0) {
                Write-Host ''
                if ($isEn) {
                    Write-Host '  Required KB Updates and Restart Requirement:' -ForegroundColor Yellow
                }
                else {
                    Write-Host '  Yüklenecek KB Güncellemeleri ve Restart Gereksinimi:' -ForegroundColor Yellow
                }
                foreach ($kb in @($CveReport.RequiredKbs)) {
                    $restartRaw = if ($kb.PSObject.Properties['RestartRequired'] -and $kb.RestartRequired) { $kb.RestartRequired } else { 'Bilinmiyor' }
                    $restartTxt = if ($isEn) {
                        switch ($restartRaw) {
                            'Evet'     { 'Yes' }
                            'Muhtemel' { 'Likely' }
                            'Hayır'    { 'No' }
                            default    { 'Unknown' }
                        }
                    }
                    else { $restartRaw }
                    $restartColor = if ($restartRaw -eq 'Evet') { 'Red' } elseif ($restartRaw -eq 'Muhtemel') { 'Yellow' } else { 'Green' }
                    if ($isEn) {
                        Write-Host ("  * {0,-11} (fixes {1} CVE) | Restart: " -f $kb.KB, $kb.CveCount) -NoNewline -ForegroundColor Cyan
                    }
                    else {
                        Write-Host ("  * {0,-11} ({1} CVE çözer) | Restart: " -f $kb.KB, $kb.CveCount) -NoNewline -ForegroundColor Cyan
                    }
                    Write-Host ("{0,-10}" -f $restartTxt) -NoNewline -ForegroundColor $restartColor
                    Write-Host (" -> {0}" -f $kb.DownloadUrl) -ForegroundColor DarkGray
                }
            }
        }
        else {
            if ($isEn) {
                Write-Host ("  Windows Status    : No missing vulnerabilities found ({0} CVEs up-to-date/patched)." -f $patchedCves.Count) -ForegroundColor Green
            }
            else {
                Write-Host ("  Windows Durumu    : Eksik güvenlik açığı bulunmadı ({0} CVE güncel/yamalı)." -f $patchedCves.Count) -ForegroundColor Green
            }
            if ($CveReport.AllRelatedKbs -and @($CveReport.AllRelatedKbs).Count -gt 0) {
                $kbList = (@($CveReport.AllRelatedKbs | Select-Object -First 5 | ForEach-Object { $_.KB }) -join ', ')
                if ($isEn) {
                    Write-Host ("  Covered KBs       : {0}" -f $kbList) -ForegroundColor DarkGray
                }
                else {
                    Write-Host ("  Kapsayan KB'ler   : {0}" -f $kbList) -ForegroundColor DarkGray
                }
            }
        }
    }
    else {
        if ($isEn) {
            Write-Host '  Windows Status    : OS CVE scan was skipped or could not be completed.' -ForegroundColor Yellow
        }
        else {
            Write-Host '  Windows Durumu    : OS CVE kontrolü atlandı veya tamamlanamadı.' -ForegroundColor Yellow
        }
    }

    # 2. Servis Bazlı Eksik CVE Özeti (varsa)
    if ($ServiceReport) {
        $tpFindings = @($ServiceReport.ThirdPartyFindings | Where-Object { $_.Status -eq 'Eksik' })
        if ($tpFindings.Count -gt 0) {
            Write-Host ''
            if ($isEn) {
                Write-Host ("  3rd-Party Services: {0} missing CVE(s) found:" -f $tpFindings.Count) -ForegroundColor Red
                Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
                Write-Host ("  {0,-16} {1,-10} {2,-20} {3}" -f 'CVE ID', 'SEVERITY', 'SERVICE / PRODUCT', 'RECOMMENDED ACTION') -ForegroundColor Gray
            }
            else {
                Write-Host ("  3. Parti Servisler: {0} adet eksik CVE bulundu:" -f $tpFindings.Count) -ForegroundColor Red
                Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
                Write-Host ("  {0,-16} {1,-10} {2,-20} {3}" -f 'CVE KODU', 'ÖNEM', 'SERVİS / ÜRÜN', 'ÖNERİLEN ÇÖZÜM') -ForegroundColor Gray
            }
            foreach ($tf in $tpFindings) {
                $prodShort = if ($tf.Component.Length -gt 19) { $tf.Component.Substring(0, 16) + '...' } else { $tf.Component }
                Write-Host ("  {0,-16} {1,-10} {2,-20} {3}" -f $tf.CVE, $tf.Severity, $prodShort, $tf.Remediation) -ForegroundColor Yellow
            }
        }
        else {
            if ($isEn) {
                Write-Host ("  Service Status    : No additional vulnerabilities detected in scanned services ({0} Win32 services checked)." -f $ServiceReport.TotalServices) -ForegroundColor Green
            }
            else {
                Write-Host ("  Servis Durumu     : Taranan servislerde ek açık tespit edilmedi ({0} Win32 servis incelendi)." -f $ServiceReport.TotalServices) -ForegroundColor Green
            }
        }
    }

    # 3. Konteyner / Kubernetes CVE Özeti
    if ($ContainerReport) {
        if ($ContainerReport.TotalContainers -eq 0) {
            if ($isEn) {
                Write-Host '  Containers / K8s  : No running containers or pods detected.' -ForegroundColor DarkGray
            }
            else {
                Write-Host '  Konteyner / K8s   : Çalışan konteyner/pod tespit edilmedi.' -ForegroundColor DarkGray
            }
        }
        elseif ($ContainerReport.TotalCves -gt 0) {
            $rtTxt = if ($ContainerReport.Runtimes -and @($ContainerReport.Runtimes).Count -gt 0) { $ContainerReport.Runtimes -join ', ' } else { '-' }
            if ($isEn) {
                Write-Host ("  Containers / K8s  : {0} CVE(s) detected ({1} containers, {2} images | {3} - {4})" -f `
                        $ContainerReport.TotalCves, $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $rtTxt, $ContainerReport.Scanner) -ForegroundColor Red
                Write-Host '                      (Select [6] from the menu for details and image update recommendations.)' -ForegroundColor DarkGray
            }
            else {
                Write-Host ("  Konteyner / K8s   : {0} CVE tespit edildi ({1} konteyner, {2} imaj | {3} - {4})" -f `
                        $ContainerReport.TotalCves, $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $rtTxt, $ContainerReport.Scanner) -ForegroundColor Red
                Write-Host '                      (Detay ve imaj güncelleme önerileri için menüden [6] seçin.)' -ForegroundColor DarkGray
            }
        }
        else {
            $rtTxt = if ($ContainerReport.Runtimes -and @($ContainerReport.Runtimes).Count -gt 0) { $ContainerReport.Runtimes -join ', ' } else { '-' }
            if ($isEn) {
                Write-Host ("  Containers / K8s  : {0} running container(s) ({1} image(s) | {2}) scanned, no missing CVEs found." -f `
                        $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $rtTxt) -ForegroundColor Green
            }
            else {
                Write-Host ("  Konteyner / K8s   : {0} çalışan konteyner ({1} imaj | {2}) tarandı, eksik CVE bulunmadı." -f `
                        $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $rtTxt) -ForegroundColor Green
            }
        }
    }

    Write-Host $line -ForegroundColor Green
    Write-Host ''
}

function Write-PostUpdateRescanHeader {
    $isEn = ($env:SK_LANG -eq 'en')
    Write-Host '  ====================================================================' -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '  [*] Starting post-update verification scan...' -ForegroundColor White
    }
    else {
        Write-Host '  [*] Güncelleme sonrası doğrulama taraması başlatılıyor...' -ForegroundColor White
    }
    Write-Host '  ====================================================================' -ForegroundColor Cyan
}

function Write-SkUpdaterStep {
    param(
        [Parameter(Mandatory = $true)][int]$StepNumber,
        [Parameter(Mandatory = $true)][int]$TotalSteps,
        [Parameter(Mandatory = $true)][ValidateSet('System', 'OsCve', 'Services', 'Containers')][string]$Phase
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $msg = if ($isEn) {
        switch ($Phase) {
            'System'     { 'Detecting Windows operating system and build version...' }
            'OsCve'      { 'Scanning Windows CVE advisories and remediation KB updates...' }
            'Services'   { 'Auditing local services and service CVE exposure...' }
            'Containers' { 'Scanning running Docker/Podman and Kubernetes containers...' }
        }
    }
    else {
        switch ($Phase) {
            'System'     { 'İşletim sistemi ve build sürümü kontrol ediliyor...' }
            'OsCve'      { 'İşletim sistemi CVE kayıtları ve çözüm KB güncellemeleri taranıyor...' }
            'Services'   { 'Makine üzerindeki servisler ve servis CVE durumları inceleniyor...' }
            'Containers' { 'Çalışan Docker/Podman ve Kubernetes konteynerleri taranıyor...' }
        }
    }
    Write-Host ("  [{0}/{1}] {2}" -f $StepNumber, $TotalSteps, $msg) -ForegroundColor Cyan
}

function Write-SkUpdaterMinBuildStatus {
    param(
        [Parameter(Mandatory = $true)][bool]$MeetsRequirement,
        [Parameter(Mandatory = $true)][int]$MinBuild,
        [Parameter(Mandatory = $true)][int]$MinUbr,
        [Parameter(Mandatory = $true)][string]$CurrentFullBuild
    )

    $isEn = ($env:SK_LANG -eq 'en')
    if ($MeetsRequirement) {
        if ($isEn) { Write-Host "  [OK] System meets minimum build requirement ($MinBuild.$MinUbr)." -ForegroundColor Green }
        else { Write-Host "  [OK] Sistem minimum build gereksinimini ($MinBuild.$MinUbr) karşılıyor." -ForegroundColor Green }
    }
    else {
        if ($isEn) { Write-Host "  [WARN] System does not meet minimum build requirement ($MinBuild.$MinUbr). Current: $CurrentFullBuild" -ForegroundColor Red }
        else { Write-Host "  [UYARI] Sistem minimum build gereksinimini ($MinBuild.$MinUbr) karşılamıyor. Mevcut: $CurrentFullBuild" -ForegroundColor Red }
    }
}

function Write-SkUpdaterError {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('OsCve', 'Services', 'Containers')][string]$Scope,
        [Parameter(Mandatory = $true)][string]$Message
    )

    $isEn = ($env:SK_LANG -eq 'en')
    Write-Host ''
    if ($Scope -eq 'OsCve') {
        if ($isEn) {
            Write-Host "  [ERROR] Operating system CVE/KB check failed: $Message" -ForegroundColor Red
            Write-Host '          Check your internet connection or pass a local CVRF JSON via -OfflineFile.' -ForegroundColor DarkGray
        }
        else {
            Write-Host "  [HATA] İşletim sistemi CVE/KB kontrolü tamamlanamadı: $Message" -ForegroundColor Red
            Write-Host '         İnternet bağlantınızı kontrol edin veya -OfflineFile ile yerel CVRF JSON kullanın.' -ForegroundColor DarkGray
        }
    }
    elseif ($Scope -eq 'Containers') {
        if ($isEn) { Write-Host "  [ERROR] Container / Kubernetes CVE check failed: $Message" -ForegroundColor Red }
        else { Write-Host "  [HATA] Konteyner / Kubernetes CVE kontrolü tamamlanamadı: $Message" -ForegroundColor Red }
    }
    else {
        if ($isEn) { Write-Host "  [ERROR] Service CVE check failed: $Message" -ForegroundColor Red }
        else { Write-Host "  [HATA] Servis CVE kontrolü tamamlanamadı: $Message" -ForegroundColor Red }
    }
    Write-Host ''
}

function Confirm-SkUpdaterCatalogInstall {
    <#
    .SYNOPSIS
        Bulunan eksik Windows KB ve uygun 3. parti servis güncellemelerinin otomatik indirilip kurulması için onay alır.
        Her güncellemenin yanında yeniden başlatma (Restart) gereksinimini belirtir.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()]
        [PSCustomObject[]]$RequiredKbs,

        [Parameter()]
        [PSCustomObject[]]$ServiceTargets,

        [Parameter()]
        [bool]$IsAdmin = $true
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $kbs = @($RequiredKbs | Where-Object { $null -ne $_ })
    $svcs = @($ServiceTargets | Where-Object { $null -ne $_ })
    if ($kbs.Count -eq 0 -and $svcs.Count -eq 0) {
        Write-Host ''
        if ($isEn) { Write-Host '  [OK] No missing updates found to install.' -ForegroundColor Green }
        else { Write-Host '  [OK] Kurulması gereken eksik güncelleme bulunamadı.' -ForegroundColor Green }
        Write-Host ''
        return $false
    }

    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Yellow
    if ($isEn) { Write-Host '               AUTOMATIC UPDATE CONFIRMATION (CATALOG / SERVICE)        ' -ForegroundColor White }
    else { Write-Host '               OTOMATİK GÜNCELLEME ONAYI (CATALOG / SERVİS)            ' -ForegroundColor White }
    Write-Host $line -ForegroundColor Yellow

    if ($kbs.Count -gt 0) {
        if ($isEn) {
            Write-Host '  [Windows KB Updates - Microsoft Update Catalog]' -ForegroundColor Cyan
            Write-Host ("  {0,-12} {1,-18} {2,-10} {3}" -f 'KB ID', 'TARGET BUILD', 'CVE COUNT', 'RESTART REQUIRED?') -ForegroundColor Gray
        }
        else {
            Write-Host '  [Windows KB Güncellemeleri - Microsoft Update Catalog]' -ForegroundColor Cyan
            Write-Host ("  {0,-12} {1,-18} {2,-10} {3}" -f 'KB KODU', 'HEDEF BUILD', 'CVE SAYISI', 'RESTART GEREKLİ Mİ?') -ForegroundColor Gray
        }
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

        foreach ($kb in $kbs) {
            $restartVal = if ($kb.PSObject.Properties['RestartRequired'] -and $kb.RestartRequired) { $kb.RestartRequired } else { 'Bilinmiyor' }
            $restartDesc = if ($isEn) {
                switch ($restartVal) {
                    'Evet'     { 'Yes (Restart required)' }
                    'Muhtemel' { 'Likely (Restart may be required)' }
                    'Hayır'    { 'No (No restart required)' }
                    default    { 'Unknown (Checked after install)' }
                }
            }
            else {
                switch ($restartVal) {
                    'Evet'     { 'Evet (Yeniden başlatma gerektirir)' }
                    'Muhtemel' { 'Muhtemel (Yeniden başlatma gerekebilir)' }
                    'Hayır'    { 'Hayır (Yeniden başlatma gerekmez)' }
                    default    { 'Bilinmiyor (Kurulum sonrası kontrol edilir)' }
                }
            }
            $restartColor = switch ($restartVal) {
                'Evet'     { 'Red' }
                'Muhtemel' { 'Yellow' }
                'Hayır'    { 'Green' }
                default    { 'Gray' }
            }

            Write-Host ("  {0,-12} {1,-18} {2,-10} " -f $kb.KB, $kb.FixedBuild, "$($kb.CveCount) CVE") -NoNewline -ForegroundColor White
            Write-Host $restartDesc -ForegroundColor $restartColor
        }
        Write-Host ''
    }

    if ($svcs.Count -gt 0) {
        if ($isEn) {
            Write-Host '  [3rd-Party Service Updates - Available Method (winget)]' -ForegroundColor Cyan
            Write-Host ("  {0,-20} {1,-22} {2,-8} {3}" -f 'PRODUCT / SERVICE', 'METHOD', 'CVE', 'RESTART REQUIRED?') -ForegroundColor Gray
        }
        else {
            Write-Host '  [3. Parti Servis Güncellemeleri - Uygun Yöntem (winget)]' -ForegroundColor Cyan
            Write-Host ("  {0,-20} {1,-22} {2,-8} {3}" -f 'ÜRÜN / SERVİS', 'YÖNTEM', 'CVE', 'RESTART GEREKLİ Mİ?') -ForegroundColor Gray
        }
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

        foreach ($s in $svcs) {
            $compShort = if ($s.Component.Length -gt 19) { $s.Component.Substring(0, 16) + '...' } else { $s.Component }
            $methodShort = if ($s.UpdateMethod.Length -gt 21) { $s.UpdateMethod.Substring(0, 18) + '...' } else { $s.UpdateMethod }
            $restartVal = if ($s.PSObject.Properties['RestartRequired'] -and $s.RestartRequired) { $s.RestartRequired } else { 'Bilinmiyor' }
            $restartShow = if ($isEn) { switch ($restartVal) { 'Evet' { 'Yes' } 'Muhtemel' { 'Likely' } 'Hayır' { 'No' } default { 'Unknown' } } } else { $restartVal }
            $restartColor = switch ($restartVal) {
                'Evet'     { 'Red' }
                'Muhtemel' { 'Yellow' }
                'Hayır'    { 'Green' }
                default    { 'Gray' }
            }
            Write-Host ("  {0,-20} {1,-22} {2,-8} " -f $compShort, $methodShort, "$($s.CveCount) CVE") -NoNewline -ForegroundColor White
            Write-Host $restartShow -ForegroundColor $restartColor
        }
        Write-Host ''
    }

    if ($kbs.Count -gt 0 -and -not $IsAdmin) {
        if ($isEn) {
            Write-Host '  [WARN] Session is not running as Administrator!' -ForegroundColor Red
            Write-Host '         UAC elevation may be prompted or wusa.exe/DISM may fail with access denied.' -ForegroundColor DarkGray
        }
        else {
            Write-Host '  [UYARI] Oturum Yönetici (Administrator) yetkisinde değil!' -ForegroundColor Red
            Write-Host '          KB kurulumu sırasında UAC onayı istenebilir veya wusa.exe yetki hatası verebilir.' -ForegroundColor DarkGray
        }
        Write-Host ''
    }

    if ($isEn) { Write-Host '  [i] Updates are installed with /norestart; the computer will not reboot without your confirmation.' -ForegroundColor DarkGray }
    else { Write-Host '  [i] Kurulumlar /norestart ile yapılır; bilgisayar siz onaylamadan yeniden başlatılmaz.' -ForegroundColor DarkGray }
    Write-Host ''

    while ($true) {
        if ($isEn) { Write-Host '  Do you want to download and install the updates automatically? (Y/N): ' -NoNewline -ForegroundColor Yellow }
        else { Write-Host '  Güncellemeleri otomatik çekip kurmak istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow }
        $answer = Read-Host

        if ($null -eq $answer) {
            return $false
        }

        $trimmed = $answer.Trim().ToUpperInvariant()
        if ($trimmed -in @('E', 'EVET', 'Y', 'YES')) {
            Write-Host ''
            return $true
        }
        if ($trimmed -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
            Write-Host ''
            if ($isEn) { Write-Host '  [INFO] Automatic update cancelled.' -ForegroundColor Yellow }
            else { Write-Host '  [BİLGİ] Otomatik güncelleme iptal edildi.' -ForegroundColor Yellow }
            Write-Host ''
            return $false
        }

        if ($isEn) { Write-Host '  Please enter Y (Yes) or N (No).' -ForegroundColor Red }
        else { Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red }
    }
}

function ConvertTo-SkDisplayStatus {
    param([string]$Status, [bool]$IsEn = $false)
    if (-not $IsEn -or [string]::IsNullOrWhiteSpace($Status)) { return $Status }
    switch ($Status) {
        'Kuruldu'                   { return 'Installed' }
        'Kuruldu (Restart Gerekli)' { return 'Installed (Restart Req.)' }
        'Zaten Kurulu'              { return 'Already Installed' }
        'Zaten Güncel'              { return 'Already Up-to-Date' }
        'Simüle Edildi'             { return 'Simulated' }
        'İndirildi'                 { return 'Downloaded' }
        'Uygulanamaz'               { return 'Not Applicable' }
        'Bulunamadı'                { return 'Not Found' }
        'Link Yok'                  { return 'No Link' }
        'İndirme Hatası'            { return 'Download Error' }
        'Winget Yok'                { return 'No Winget' }
        'Manuel Gerekli'            { return 'Manual Required' }
        'Güncellendi'               { return 'Updated' }
        'Aynı İmaj (Sabit Tag)'     { return 'Same Image (Pinned Tag)' }
        'Hata (Geri Alındı)'        { return 'Error (Rolled Back)' }
        'Hata (Çalışmıyor)'         { return 'Error (Not Running)' }
        'Hata'                      { return 'Error' }
        'Evet'                          { return 'Yes' }
        'Hayır'                         { return 'No' }
        'Muhtemel'                      { return 'Likely' }
        'Bilinmiyor'                    { return 'Unknown' }
        'Eksik'                         { return 'Missing' }
        'Yamalı'                        { return 'Patched' }
        'Aktif'                         { return 'Active' }
        'Pasif/Durdurulmuş'             { return 'Inactive/Stopped' }
        'Auto (Durum Bilinmiyor)'       { return 'Auto (Unknown)' }
        'Kurulu değil'                  { return 'Not installed' }
        'Yüksek (Servis Aktif)'         { return 'High (Service Active)' }
        'Orta (Servis Kurulu / Pasif)'  { return 'Medium (Service Installed / Stopped)' }
        'Düşük (Servis Kurulu Değil)'   { return 'Low (Service Not Installed)' }
        'Çalışıyor (Doğrulandı)'        { return 'Running (Verified)' }
        'SAĞLIKSIZ (Unhealthy)'         { return 'UNHEALTHY' }
        'ÇALIŞMIYOR (Restarting)'       { return 'NOT RUNNING (Restarting)' }
        'ÇALIŞMIYOR (Pod durumu alınamadı)' { return 'NOT RUNNING (Pod status unavailable)' }
        'ÇALIŞMIYOR'                    { return 'NOT RUNNING' }
        'Doğrulanamadı'                 { return 'Unverified' }
        default {
            if ($Status.StartsWith('Çalışıyor (')) { return ('Running (' + $Status.Substring('Çalışıyor ('.Length)) }
            if ($Status.StartsWith('ÇALIŞMIYOR (')) { return ('NOT RUNNING (' + $Status.Substring('ÇALIŞMIYOR ('.Length)) }
            return $Status
        }
    }
}

function Show-CatalogInstallSummary {
    <#
    .SYNOPSIS
        Catalog güncelleme kurulum sonuçlarını özet tablo halinde gösterir.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$InstallReport
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '              AUTOMATIC UPDATE INSTALLATION SUMMARY                     ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  Installed: {0}  |  Already Installed: {1}  |  Failed: {2}" -f $InstallReport.InstalledCount, $InstallReport.AlreadyInstalledCount, $InstallReport.FailedCount) -ForegroundColor White
        Write-Host ''
        Write-Host ("  {0,-12} {1,-26} {2,-12} {3}" -f 'KB ID', 'STATUS', 'RESTART', 'NOTE') -ForegroundColor Gray
    }
    else {
        Write-Host '             OTOMATİK GÜNCELLEME KURULUM ÖZETİ                         ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  Kurulan: {0}  |  Zaten Kurulu: {1}  |  Başarısız: {2}" -f $InstallReport.InstalledCount, $InstallReport.AlreadyInstalledCount, $InstallReport.FailedCount) -ForegroundColor White
        Write-Host ''
        Write-Host ("  {0,-12} {1,-26} {2,-12} {3}" -f 'KB KODU', 'DURUM', 'RESTART', 'NOT') -ForegroundColor Gray
    }
    Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

    foreach ($r in @($InstallReport.Results)) {
        $stColor = switch -Wildcard ($r.Status) {
            'Kuruldu*'      { 'Green' }
            'Simüle Edildi' { 'Cyan' }
            'İndirildi'     { 'Cyan' }
            'Zaten Kurulu'  { 'Cyan' }
            default         { 'Red' }
        }
        $rstStr = if ($isEn) { if ($r.RestartRequired) { 'Required' } else { 'No' } } else { if ($r.RestartRequired) { 'Gerekli' } else { 'Hayır' } }
        $rstColor = if ($r.RestartRequired) { 'Yellow' } else { 'Green' }
        $msgShort = if ($r.Message.Length -gt 28) { $r.Message.Substring(0, 25) + '...' } else { $r.Message }

        $stDisp = ConvertTo-SkDisplayStatus -Status $r.Status -IsEn $isEn
        Write-Host ("  {0,-12} " -f $r.KB) -NoNewline -ForegroundColor White
        Write-Host ("{0,-26} " -f $stDisp) -NoNewline -ForegroundColor $stColor
        Write-Host ("{0,-12} " -f $rstStr) -NoNewline -ForegroundColor $rstColor
        Write-Host $msgShort -ForegroundColor DarkGray
    }

    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
}

function Confirm-SkUpdaterRestart {
    <#
    .SYNOPSIS
        Kurulum tamamlandıktan sonra yeniden başlatma gerektiren güncellemeler için son restart onayını alır.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()]
        [string[]]$RebootKbs
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $kbList = @($RebootKbs)
    Write-Host '  ====================================================================' -ForegroundColor Yellow
    if ($isEn) {
        Write-Host '  [!] RESTART REQUIRED' -ForegroundColor Yellow
        if ($kbList.Count -gt 0) {
            Write-Host ("      Updates requiring restart: {0}" -f ($kbList -join ', ')) -ForegroundColor White
        }
    }
    else {
        Write-Host '  [!] YENİDEN BAŞLATMA GEREKLİ' -ForegroundColor Yellow
        if ($kbList.Count -gt 0) {
            Write-Host ("      Yeniden başlatma gerektiren güncellemeler: {0}" -f ($kbList -join ', ')) -ForegroundColor White
        }
    }
    Write-Host '  ====================================================================' -ForegroundColor Yellow
    Write-Host ''

    while ($true) {
        if ($isEn) { Write-Host '  Do you want to restart the computer now? (Y/N): ' -NoNewline -ForegroundColor Yellow }
        else { Write-Host '  Bilgisayarı şimdi yeniden başlatmak istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow }
        $answer = Read-Host

        if ($null -eq $answer) {
            return $false
        }

        $trimmed = $answer.Trim().ToUpperInvariant()
        if ($trimmed -in @('E', 'EVET', 'Y', 'YES')) {
            Write-Host ''
            if ($isEn) { Write-Host '  [INFO] Restarting system...' -ForegroundColor Red }
            else { Write-Host '  [BİLGİ] Sistem yeniden başlatılıyor...' -ForegroundColor Red }
            return $true
        }
        if ($trimmed -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
            Write-Host ''
            if ($isEn) { Write-Host '  [INFO] Restart postponed. Please restart the system during an appropriate maintenance window.' -ForegroundColor Green }
            else { Write-Host '  [BİLGİ] Yeniden başlatma ertelendi. Güncellemelerin etkinleşmesi için uygun bir zamanda sistemi yeniden başlatın.' -ForegroundColor Green }
            Write-Host ''
            return $false
        }

        if ($isEn) { Write-Host '  Please enter Y (Yes) or N (No).' -ForegroundColor Red }
        else { Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red }
    }
}

function Show-SkUpdaterMenu {
    <#
    .SYNOPSIS
        Tarama sonrası etkileşimli işlem menüsünü gösterir; 1. seçenek otomatik güncelleme, diğerleri başlık bazlı detay listelemedir.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [PSCustomObject]$CveReport,

        [Parameter()]
        [PSCustomObject]$ServiceReport,

        [Parameter()]
        [PSCustomObject]$ContainerReport
    )

    $kbCount      = if ($CveReport -and $CveReport.RequiredKbs) { @($CveReport.RequiredKbs).Count } else { 0 }
    $missingCves  = if ($CveReport) { $CveReport.MissingCveCount } else { 0 }
    $patchedCves  = if ($CveReport) { $CveReport.PatchedCveCount } else { 0 }
    $svcMissing   = if ($ServiceReport) { $ServiceReport.TotalMissingFindings } else { 0 }
    $tpUpdatable  = if ($ServiceReport -and $ServiceReport.PSObject.Properties['UpdatableThirdParty']) { @($ServiceReport.UpdatableThirdParty).Count } else { 0 }
    $tpTotalCount = if ($ServiceReport -and $ServiceReport.ThirdPartyProducts) { @($ServiceReport.ThirdPartyProducts).Count } else { 0 }
    $ctrCves      = if ($ContainerReport) { $ContainerReport.TotalCves } else { 0 }
    $ctrCount     = if ($ContainerReport) { $ContainerReport.TotalContainers } else { 0 }

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    Write-Host $line -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '                        SK CHECKER - ACTION MENU                        ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  [1] Apply Updates Automatically ({0} Windows KB, {1} Services)" -f $kbCount, $tpUpdatable) -ForegroundColor Yellow
        Write-Host ("  [2] Show Windows CVE & KB Details ({0} Missing / {1} Patched)" -f $missingCves, $patchedCves) -ForegroundColor White
        Write-Host ("  [3] Show Service CVE & Exposure Report ({0} Missing)" -f $svcMissing) -ForegroundColor White
        Write-Host ("  [4] List 3rd-Party Service Inventory ({0} Products)" -f $tpTotalCount) -ForegroundColor White
        Write-Host ("  [5] Show Patched (Up-to-Date) Windows CVEs ({0} CVEs)" -f $patchedCves) -ForegroundColor White
        Write-Host ("  [6] Show Container / Kubernetes CVE Report ({0} CVEs / {1} Containers)" -f $ctrCves, $ctrCount) -ForegroundColor Cyan
        Write-Host '  [7] Update Vulnerable Containers (Compose / K8s Rollout / Podman)' -ForegroundColor Yellow
        Write-Host '  [8] Rescan System (Latest CVEs / Services / Containers)' -ForegroundColor Green
        Write-Host '  [0] Exit' -ForegroundColor DarkGray
    }
    else {
        Write-Host '                         SK CHECKER - İŞLEM MENÜSÜ                      ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  [1] Güncellemeleri Otomatik Yap ({0} Windows KB, {1} Servis)" -f $kbCount, $tpUpdatable) -ForegroundColor Yellow
        Write-Host ("  [2] Windows CVE ve KB Detaylarını Göster ({0} Eksik / {1} Yamalı)" -f $missingCves, $patchedCves) -ForegroundColor White
        Write-Host ("  [3] Eksik Servis CVE ve Maruziyet Raporunu Göster ({0} Eksik)" -f $svcMissing) -ForegroundColor White
        Write-Host ("  [4] 3. Parti Servis Envanterini Listele ({0} Ürün)" -f $tpTotalCount) -ForegroundColor White
        Write-Host ("  [5] Yamalı (Güncel) Windows CVE Listesini Göster ({0} CVE)" -f $patchedCves) -ForegroundColor White
        Write-Host ("  [6] Konteyner / Kubernetes CVE Raporunu Göster ({0} CVE / {1} Konteyner)" -f $ctrCves, $ctrCount) -ForegroundColor Cyan
        Write-Host '  [7] CVE Bulunan Konteynerleri Güncelle (Compose / K8s Rollout / Podman)' -ForegroundColor Yellow
        Write-Host '  [8] Sistemi Tekrar Tara (Güncel CVE / Servis / Konteyner)' -ForegroundColor Green
        Write-Host '  [0] Çıkış' -ForegroundColor DarkGray
    }
    Write-Host $line -ForegroundColor Cyan

    while ($true) {
        Write-Host $(if ($isEn) { '  Your choice (0-8): ' } else { '  Seçiminiz (0-8): ' }) -NoNewline -ForegroundColor Cyan
        $choice = Read-Host
        if ($null -eq $choice) { return '0' }
        $trimmed = $choice.Trim()
        if ($trimmed -in @('0', '1', '2', '3', '4', '5', '6', '7', '8')) {
            return $trimmed
        }
        Write-Host $(if ($isEn) { '  Please enter a valid option between 0 and 8.' } else { '  Lütfen 0 ile 8 arasında geçerli bir seçenek girin.' }) -ForegroundColor Red
    }
}

function Write-SkCheckerLogReport {
    <#
    .SYNOPSIS
        İşlem tamamlandığında yapılan tüm tarama, güncelleme ve uzak sunucu işlemlerini tarih-saatli .log dosyasına raporlar.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputDir,

        [Parameter()]
        [ValidateSet('Local', 'Remote')]
        [string]$Mode = 'Local',

        [Parameter()]
        [string]$Version = '3.0',

        [Parameter()]
        [PSCustomObject]$VersionInfo,

        [Parameter()]
        [PSCustomObject]$CveReport,

        [Parameter()]
        [string]$CveError,

        [Parameter()]
        [PSCustomObject]$ServiceReport,

        [Parameter()]
        [string]$ServiceError,

        [Parameter()]
        [PSCustomObject]$ContainerReport,

        [Parameter()]
        [string]$ContainerError,

        [Parameter()]
        [PSCustomObject[]]$ContainerUpdateReports,

        [Parameter()]
        [PSCustomObject[]]$UpdateReports,

        [Parameter()]
        [PSCustomObject]$RemoteBundle,

        [Parameter()]
        [string]$RemoteUsername,

        [Parameter()]
        [double]$ElapsedSeconds = 0,

        [Parameter()]
        [string]$ModeFlags = 'Normal',

        [Parameter()]
        [bool]$Silent = $false
    )

    $now = Get-Date
    $tsFile = $now.ToString('yyyy-MM-dd_HH-mm-ss')
    $tsHuman = $now.ToString('yyyy-MM-dd HH:mm:ss')
    $fileName = "sk-checker-windows-$tsFile.log"

    $targetDir = $OutputDir
    if (-not [string]::IsNullOrWhiteSpace($targetDir) -and -not (Test-Path -Path $targetDir -PathType Container)) {
        try {
            [void](New-Item -Path $targetDir -ItemType Directory -Force)
        }
        catch { }
    }
    if ([string]::IsNullOrWhiteSpace($targetDir) -or -not (Test-Path -Path $targetDir -PathType Container)) {
        $targetDir = (Get-Location).Path
    }
    $logPath = Join-Path -Path $targetDir -ChildPath $fileName

    $isEn = ($env:SK_LANG -eq 'en')
    $sb = New-Object System.Text.StringBuilder
    $line = '=' * 76
    $dash = '-' * 76

    $hostIp = if ($isEn) { 'Unknown' } else { 'Bilinmiyor' }
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($env:COMPUTERNAME) |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
            ForEach-Object { $_.IPAddressToString } |
            Where-Object { $_ -and $_ -notlike '127.*' -and $_ -notlike '169.254.*' }
        $firstIp = @($addrs | Select-Object -Unique | Select-Object -First 1)
        if ($firstIp.Count -gt 0 -and $firstIp[0]) { $hostIp = [string]$firstIp[0] }
    }
    catch { }

    [void]$sb.AppendLine($line)
    if ($isEn) {
        [void]$sb.AppendLine(("SK-CHECKER (WINDOWS) v{0} - EXECUTION REPORT" -f $Version))
        [void]$sb.AppendLine($line)
        [void]$sb.AppendLine(("Date / Time        : {0}" -f $tsHuman))
        [void]$sb.AppendLine(("Run Mode           : {0} ({1})" -f $(if ($Mode -eq 'Remote') { 'Remote Server (WinRM / Multi-IP)' } else { 'Local Server' }), $ModeFlags))
        [void]$sb.AppendLine(("CVE Source         : {0}" -f $(if ($env:SK_NET_MODE -eq 'local_manual') { 'Local / Manual Offline Repo (dmz-data\)' } elseif ($env:SK_NET_MODE -eq 'dmz' -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL)) { "Intranet / DMZ ($($env:SK_DMZ_URL))" } else { 'Direct Internet' })))
        [void]$sb.AppendLine(("Hostname           : {0}" -f $env:COMPUTERNAME))
        [void]$sb.AppendLine(("IP                 : {0}" -f $hostIp))
        if ($Mode -ne 'Remote' -and $VersionInfo) {
            [void]$sb.AppendLine(("OS                 : {0} {1} (Full Version: {2}, Arch: {3})" -f $VersionInfo.OSName, $VersionInfo.DisplayVersion, $VersionInfo.FullVersion, $VersionInfo.Architecture))
            [void]$sb.AppendLine(("PowerShell Version : {0}" -f $VersionInfo.PowerShellVersion))
        }
        [void]$sb.AppendLine(("Total Duration     : {0:N2} s" -f $ElapsedSeconds))
    }
    else {
        [void]$sb.AppendLine(("SK-CHECKER (WINDOWS) v{0} - İŞLEM RAPORU" -f $Version))
        [void]$sb.AppendLine($line)
        [void]$sb.AppendLine(("Tarih / Saat       : {0}" -f $tsHuman))
        [void]$sb.AppendLine(("Çalışma Modu       : {0} ({1})" -f $(if ($Mode -eq 'Remote') { 'Uzak Sunucu (WinRM / Çoklu IP)' } else { 'Lokal Sunucu' }), $ModeFlags))
        [void]$sb.AppendLine(("CVE Kaynağı        : {0}" -f $(if ($env:SK_NET_MODE -eq 'local_manual') { 'Yerel / Manuel Çevrimdışı Depo (dmz-data\)' } elseif ($env:SK_NET_MODE -eq 'dmz' -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL)) { "İntranet / DMZ ($($env:SK_DMZ_URL))" } else { 'Doğrudan İnternet' })))
        [void]$sb.AppendLine(("Ana Makine         : {0}" -f $env:COMPUTERNAME))
        [void]$sb.AppendLine(("IP                 : {0}" -f $hostIp))
        if ($Mode -ne 'Remote' -and $VersionInfo) {
            [void]$sb.AppendLine(("OS                 : {0} {1} (Tam Versiyon: {2}, Mimari: {3})" -f $VersionInfo.OSName, $VersionInfo.DisplayVersion, $VersionInfo.FullVersion, $VersionInfo.Architecture))
            [void]$sb.AppendLine(("PowerShell Sürümü  : {0}" -f $VersionInfo.PowerShellVersion))
        }
        [void]$sb.AppendLine(("Toplam Süre        : {0:N2} sn" -f $ElapsedSeconds))
    }

    if ($Mode -eq 'Remote' -and $RemoteBundle) {
        if (-not [string]::IsNullOrWhiteSpace($RemoteUsername)) {
            [void]$sb.AppendLine($(if ($isEn) { "Connection User    : {0}" -f $RemoteUsername } else { "Bağlantı Kullanıcısı: {0}" -f $RemoteUsername }))
        }
        [void]$sb.AppendLine($(if ($isEn) { "Target Summary     : Total {0} | Connected: {1} | Failed: {2}" -f $RemoteBundle.TotalTargets, $RemoteBundle.ConnectedCount, $RemoteBundle.FailedCount } else { "Hedef Özeti        : Toplam {0} | Bağlanan: {1} | Hata: {2}" -f $RemoteBundle.TotalTargets, $RemoteBundle.ConnectedCount, $RemoteBundle.FailedCount }))
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine($dash)
        [void]$sb.AppendLine($(if ($isEn) { '1. REMOTE SERVER SUMMARY TABLE' } else { '1. UZAK SUNUCU ÖZET TABLOSU' }))
        [void]$sb.AppendLine($dash)
        if ($isEn) {
            [void]$sb.AppendLine(("{0,-16} {1,-16} {2,-12} {3,-28} {4,-7} {5,-5} {6}" -f 'TARGET IP', 'HOSTNAME', 'STATUS', 'OS / BUILD', 'OS CVE', 'KB', 'SVC CVE'))
        }
        else {
            [void]$sb.AppendLine(("{0,-16} {1,-16} {2,-12} {3,-28} {4,-7} {5,-5} {6}" -f 'HEDEF IP', 'MAKİNE ADI', 'DURUM', 'OS / BUILD', 'OS CVE', 'KB', 'SVC CVE'))
        }

        foreach ($r in @($RemoteBundle.Results)) {
            if (-not $r.Connected) {
                [void]$sb.AppendLine(("{0,-16} {1,-16} {2,-12} {3,-28} {4,-7} {5,-5} {6}" -f $r.Target, $r.ComputerName, $(if ($isEn) { 'Error' } else { 'Hata' }), $(if ($isEn) { 'Unreachable' } else { 'Bağlanılamadı' }), '-', '-', '-'))
                continue
            }
            $osStr = if ($r.SystemInfo) { "{0} ({1})" -f ($r.SystemInfo.OSName -replace '^Microsoft\s+', ''), $r.SystemInfo.FullBuild } else { if ($isEn) { 'Unknown' } else { 'Bilinmiyor' } }
            if ($osStr.Length -gt 27) { $osStr = $osStr.Substring(0, 24) + '...' }
            $osCve = if ($r.CveReport) { $r.CveReport.MissingCveCount } else { '-' }
            $kbCnt = if ($r.CveReport -and $r.CveReport.RequiredKbs) { @($r.CveReport.RequiredKbs).Count } else { 0 }
            $svcCve = if ($r.ServiceCveReport) { $r.ServiceCveReport.TotalMissingFindings } else { '-' }
            $stStr = if (($r.CveReport -and $r.CveReport.MissingCveCount -gt 0) -or ($r.ServiceCveReport -and $r.ServiceCveReport.TotalMissingFindings -gt 0)) {
                if ($isEn) { 'At Risk' } else { 'Riskli' }
            }
            else {
                if ($isEn) { 'Up-to-Date' } else { 'Güncel' }
            }
            [void]$sb.AppendLine(("{0,-16} {1,-16} {2,-12} {3,-28} {4,-7} {5,-5} {6}" -f $r.Target, $r.ComputerName, $stStr, $osStr, $osCve, $kbCnt, $svcCve))
        }

        [void]$sb.AppendLine('')
        [void]$sb.AppendLine($dash)
        [void]$sb.AppendLine($(if ($isEn) { '2. PER-SERVER DETAILS' } else { '2. SUNUCU BAZLI DETAYLAR' }))
        [void]$sb.AppendLine($dash)

        foreach ($r in @($RemoteBundle.Results)) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine($(if ($isEn) { ">>> TARGET: {0} ({1})" -f $r.Target, $r.ComputerName } else { ">>> HEDEF: {0} ({1})" -f $r.Target, $r.ComputerName }))
            if (-not $r.Connected) {
                [void]$sb.AppendLine($(if ($isEn) { "    Connection Error: {0}" -f ([string]$r.ConnectionError -replace '[\r\n]+', ' ').Trim() } else { "    Bağlantı Hatası : {0}" -f ([string]$r.ConnectionError -replace '[\r\n]+', ' ').Trim() }))
                continue
            }
            if ($r.SystemInfo) {
                [void]$sb.AppendLine($(if ($isEn) { "    System          : {0} {1} (Build: {2}, Arch: {3})" -f $r.SystemInfo.OSName, $r.SystemInfo.DisplayVersion, $r.SystemInfo.FullBuild, $r.SystemInfo.Architecture } else { "    Sistem          : {0} {1} (Build: {2}, Mimari: {3})" -f $r.SystemInfo.OSName, $r.SystemInfo.DisplayVersion, $r.SystemInfo.FullBuild, $r.SystemInfo.Architecture }))
            }
            if ($r.CveError) {
                [void]$sb.AppendLine($(if ($isEn) { "    OS CVE Error    : {0}" -f $r.CveError } else { "    OS CVE Hatası   : {0}" -f $r.CveError }))
            }
            elseif ($r.CveReport) {
                [void]$sb.AppendLine($(if ($isEn) { "    OS CVE Status   : Missing={0}, Patched={1}" -f $r.CveReport.MissingCveCount, $r.CveReport.PatchedCveCount } else { "    OS CVE Durumu   : Eksik={0}, Yamalı={1}" -f $r.CveReport.MissingCveCount, $r.CveReport.PatchedCveCount }))
                foreach ($kb in @($r.CveReport.RequiredKbs)) {
                    [void]$sb.AppendLine($(if ($isEn) { "      - Required KB : {0} ({1} CVE, FixedBuild: {2})" -f $kb.KB, $kb.CveCount, $kb.FixedBuild } else { "      - Gerekli KB  : {0} ({1} CVE, FixedBuild: {2})" -f $kb.KB, $kb.CveCount, $kb.FixedBuild }))
                }
                foreach ($c in @($r.CveReport.Cves | Where-Object { $_.Status -eq 'Eksik' })) {
                    [void]$sb.AppendLine(("      * {0} | {1} | KB: {2} | FixedBuild: {3}" -f $c.CVE, $c.Severity, $c.KB, $c.FixedBuild))
                }
            }
            if ($r.ServiceCveError) {
                [void]$sb.AppendLine($(if ($isEn) { "    Service Error   : {0}" -f $r.ServiceCveError } else { "    Servis Hatası   : {0}" -f $r.ServiceCveError }))
            }
            elseif ($r.ServiceCveReport) {
                [void]$sb.AppendLine($(if ($isEn) { "    Service Status  : Total={0}, Missing Findings={1}" -f $r.ServiceCveReport.TotalServices, $r.ServiceCveReport.TotalMissingFindings } else { "    Servis Durumu   : Toplam={0}, Eksik Bulgu={1}" -f $r.ServiceCveReport.TotalServices, $r.ServiceCveReport.TotalMissingFindings }))
                foreach ($tf in @($r.ServiceCveReport.ThirdPartyFindings | Where-Object { $_.Status -eq 'Eksik' })) {
                    [void]$sb.AppendLine(("      * {0} ({1}) | {2} | {3}: {4}" -f $tf.CVE, $tf.Severity, $tf.Component, $(if ($isEn) { 'Fix' } else { 'Çözüm' }), $tf.Remediation))
                }
            }
            if ($r.PSObject.Properties['ContainerCveReport'] -and $r.ContainerCveReport -and $r.ContainerCveReport.TotalContainers -gt 0) {
                [void]$sb.AppendLine($(if ($isEn) { "    Container / K8s : Containers={0}, Images={1}, CVEs={2}" -f $r.ContainerCveReport.TotalContainers, $r.ContainerCveReport.UniqueImages, $r.ContainerCveReport.TotalCves } else { "    Konteyner / K8s : Konteyner={0}, İmaj={1}, CVE={2}" -f $r.ContainerCveReport.TotalContainers, $r.ContainerCveReport.UniqueImages, $r.ContainerCveReport.TotalCves }))
                foreach ($cf in @($r.ContainerCveReport.Findings)) {
                    [void]$sb.AppendLine(("      * {0} ({1}) | [{2}] {3} | {4}: {5} {6} -> {7}" -f $cf.CVE, $cf.Severity, $cf.Runtime, $cf.Image, $(if ($isEn) { 'Package' } else { 'Paket' }), $cf.Package, $cf.InstalledVersion, $cf.FixedVersion))
                }
            }
        }
    }
    else {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine($dash)
        [void]$sb.AppendLine($(if ($isEn) { '1. WINDOWS OS CVE & KB SCAN SUMMARY' } else { '1. WINDOWS OS CVE VE KB TARAMA ÖZETİ' }))
        [void]$sb.AppendLine($dash)
        if ($CveError) {
            [void]$sb.AppendLine(("{0,-18} : {1}" -f $(if ($isEn) { 'Error' } else { 'Hata' }), $CveError))
        }
        elseif ($CveReport) {
            [void]$sb.AppendLine($(if ($isEn) { "Missing CVEs       : {0} | Patched CVEs: {1}" -f $CveReport.MissingCveCount, $CveReport.PatchedCveCount } else { "Eksik CVE          : {0} | Yamalı CVE: {1}" -f $CveReport.MissingCveCount, $CveReport.PatchedCveCount }))
            $reqKbs = @($CveReport.RequiredKbs)
            if ($reqKbs.Count -gt 0) {
                [void]$sb.AppendLine('')
                [void]$sb.AppendLine($(if ($isEn) { '[Required KB Updates]' } else { '[Yüklenecek KB Güncellemeleri]' }))
                foreach ($kb in $reqKbs) {
                    $rstTxt = if ($kb.PSObject.Properties['RestartRequired'] -and $kb.RestartRequired) { ConvertTo-SkDisplayStatus -Status $kb.RestartRequired -IsEn $isEn } else { if ($isEn) { 'Unknown' } else { 'Bilinmiyor' } }
                    [void]$sb.AppendLine(("* {0} ({1} CVE, FixedBuild: {2}, Restart: {3}) -> {4}" -f $kb.KB, $kb.CveCount, $kb.FixedBuild, $rstTxt, $kb.DownloadUrl))
                }
            }
            $missingCves = @($CveReport.Cves | Where-Object { $_.Status -eq 'Eksik' })
            if ($missingCves.Count -gt 0) {
                [void]$sb.AppendLine('')
                if ($isEn) {
                    [void]$sb.AppendLine(("{0,-16} {1,-10} {2,-6} {3,-12} {4}" -f 'CVE ID', 'SEVERITY', 'CVSS', 'FIX KB', 'TARGET BUILD'))
                }
                else {
                    [void]$sb.AppendLine(("{0,-16} {1,-10} {2,-6} {3,-12} {4}" -f 'CVE KODU', 'ÖNEM', 'CVSS', 'ÇÖZÜM KB', 'HEDEF BUILD'))
                }
                foreach ($c in $missingCves) {
                    $cvss = if ($null -ne $c.CvssBaseScore) { '{0:N1}' -f $c.CvssBaseScore } else { '-' }
                    [void]$sb.AppendLine(("{0,-16} {1,-10} {2,-6} {3,-12} {4}" -f $c.CVE, $c.Severity, $cvss, $c.KB, $c.FixedBuild))
                }
            }
        }
        else {
            [void]$sb.AppendLine($(if ($isEn) { 'OS CVE scan skipped.' } else { 'OS CVE taraması atlandı.' }))
        }

        [void]$sb.AppendLine('')
        [void]$sb.AppendLine($dash)
        [void]$sb.AppendLine($(if ($isEn) { '2. SERVICE INVENTORY & CVE ANALYSIS' } else { '2. SERVİS ENVANTERİ VE CVE ANALİZİ' }))
        [void]$sb.AppendLine($dash)
        if ($ServiceError) {
            [void]$sb.AppendLine(("{0,-18} : {1}" -f $(if ($isEn) { 'Error' } else { 'Hata' }), $ServiceError))
        }
        elseif ($ServiceReport) {
            [void]$sb.AppendLine($(if ($isEn) { "Total Services     : {0} | Missing Findings: {1}" -f $ServiceReport.TotalServices, $ServiceReport.TotalMissingFindings } else { "Toplam Servis      : {0} | Eksik Bulgu: {1}" -f $ServiceReport.TotalServices, $ServiceReport.TotalMissingFindings }))
            $tpMiss = @($ServiceReport.ThirdPartyFindings | Where-Object { $_.Status -eq 'Eksik' })
            if ($tpMiss.Count -gt 0) {
                [void]$sb.AppendLine('')
                [void]$sb.AppendLine($(if ($isEn) { '[3rd-Party Service Missing CVE Findings]' } else { '[3. Parti Servis Eksik CVE Bulguları]' }))
                foreach ($tf in $tpMiss) {
                    [void]$sb.AppendLine(("* {0} ({1}) | {2} | {3}: {4}" -f $tf.CVE, $tf.Severity, $tf.Component, $(if ($isEn) { 'Fix' } else { 'Çözüm' }), $tf.Remediation))
                }
            }
            if ($ServiceReport.PSObject.Properties['MissingOsCveExposure'] -and @($ServiceReport.MissingOsCveExposure).Count -gt 0) {
                [void]$sb.AppendLine('')
                [void]$sb.AppendLine($(if ($isEn) { '[Windows Service Exposure Analysis]' } else { '[Windows Servis Maruziyet Analizi]' }))
                foreach ($ex in @($ServiceReport.MissingOsCveExposure)) {
                    $exSvcs = if ($isEn) { ConvertTo-SkDisplayStatus -Status $ex.ServicesFound -IsEn $true } else { $ex.ServicesFound }
                    $exLvl = if ($isEn) { ConvertTo-SkDisplayStatus -Status $ex.ExposureLevel -IsEn $true } else { $ex.ExposureLevel }
                    [void]$sb.AppendLine(("* {0} ({1}) | {2} | {3}: {4} | {5}: {6}" -f $ex.CVE, $ex.Severity, $ex.Component, $(if ($isEn) { 'Services' } else { 'Servisler' }), $exSvcs, $(if ($isEn) { 'Exposure' } else { 'Maruziyet' }), $exLvl))
                }
            }
        }
        else {
            [void]$sb.AppendLine($(if ($isEn) { 'Service scan skipped.' } else { 'Servis taraması atlandı.' }))
        }

        [void]$sb.AppendLine('')
        [void]$sb.AppendLine($dash)
        [void]$sb.AppendLine($(if ($isEn) { '3. CONTAINER & KUBERNETES CVE SCAN' } else { '3. KONTEYNER VE KUBERNETES CVE TARAMASI' }))
        [void]$sb.AppendLine($dash)
        if ($ContainerError) {
            [void]$sb.AppendLine(("{0,-18} : {1}" -f $(if ($isEn) { 'Error' } else { 'Hata' }), $ContainerError))
        }
        elseif ($ContainerReport) {
            if ($ContainerReport.TotalContainers -eq 0) {
                [void]$sb.AppendLine($(if ($isEn) { 'No running containers or Kubernetes pods detected.' } else { 'Çalışan konteyner veya Kubernetes podu tespit edilmedi.' }))
            }
            else {
                $rtLog = if ($ContainerReport.Runtimes -and @($ContainerReport.Runtimes).Count -gt 0) { $ContainerReport.Runtimes -join ', ' } else { '-' }
                [void]$sb.AppendLine($(if ($isEn) { "Runtimes           : {0} | Scanner: {1}" -f $rtLog, $ContainerReport.Scanner } else { "Ortamlar           : {0} | Tarayıcı: {1}" -f $rtLog, $ContainerReport.Scanner }))
                [void]$sb.AppendLine($(if ($isEn) { "Containers / Images: {0} containers ({1} images) | CVEs: {2} (Critical: {3}, Important: {4})" -f $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $ContainerReport.TotalCves, $ContainerReport.CriticalCount, $ContainerReport.ImportantCount } else { "Konteyner / İmaj   : {0} konteyner ({1} imaj) | CVE: {2} (Critical: {3}, Important: {4})" -f $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $ContainerReport.TotalCves, $ContainerReport.CriticalCount, $ContainerReport.ImportantCount }))
                foreach ($c in @($ContainerReport.Containers)) {
                    [void]$sb.AppendLine(("* [{0}] {1} | {2}: {3} | {4}" -f $c.Runtime, $c.Name, $(if ($isEn) { 'Image' } else { 'İmaj' }), $c.Image, $c.ScanNote))
                }
                foreach ($cf in @($ContainerReport.Findings)) {
                    [void]$sb.AppendLine(("  - {0} ({1}) | [{2}] {3} | {4}: {5} {6} -> {7} | {8}" -f `
                            $cf.CVE, $cf.Severity, $cf.Runtime, $cf.Image, $(if ($isEn) { 'Package' } else { 'Paket' }), $cf.Package, $cf.InstalledVersion, $cf.FixedVersion, $cf.Remediation))
                }
            }
            $cuList = @($ContainerUpdateReports | Where-Object { $null -ne $_ })
            if ($cuList.Count -gt 0) {
                [void]$sb.AppendLine('')
                [void]$sb.AppendLine($(if ($isEn) { '[Applied Container Updates]' } else { '[Uygulanan Konteyner Güncellemeleri]' }))
                foreach ($cur in $cuList) {
                    [void]$sb.AppendLine($(if ($isEn) { "Updated: {0} | Manual/Pinned Tag: {1} | Failed: {2}" -f $cur.UpdatedCount, $cur.ManualCount, $cur.FailedCount } else { "Güncellenen: {0} | Manuel/Sabit Tag: {1} | Hata: {2}" -f $cur.UpdatedCount, $cur.ManualCount, $cur.FailedCount }))
                    foreach ($ci in @($cur.Results)) {
                        $hTxtRaw = if ($ci.PSObject.Properties['Health'] -and $ci.Health) { [string]$ci.Health } else { '-' }
                        $hTxt = if ($isEn -and $hTxtRaw -ne '-') { ConvertTo-SkDisplayStatus -Status $hTxtRaw -IsEn $true } else { $hTxtRaw }
                        $ciSt = ConvertTo-SkDisplayStatus -Status $ci.Status -IsEn $isEn
                        [void]$sb.AppendLine(("* [{0}] {1} | {2} | {3} | {4}: {5} ({6})" -f $ci.Runtime, $ci.Target, $ci.Method, $ciSt, $(if ($isEn) { 'Verify' } else { 'Doğrulama' }), $hTxt, $ci.Detail))
                    }
                }
            }
        }
        else {
            [void]$sb.AppendLine($(if ($isEn) { 'Container scan skipped.' } else { 'Konteyner taraması atlandı.' }))
        }

        [void]$sb.AppendLine('')
        [void]$sb.AppendLine($dash)
        [void]$sb.AppendLine($(if ($isEn) { '4. APPLIED UPDATES' } else { '4. UYGULANAN GÜNCELLEMELER' }))
        [void]$sb.AppendLine($dash)
        $uList = @($UpdateReports | Where-Object { $null -ne $_ })
        if ($uList.Count -gt 0) {
            $runIdx = 0
            foreach ($ur in $uList) {
                $runIdx++
                if ($isEn) {
                    [void]$sb.AppendLine(("[Update Run #{0}] Installed: {1} | Already Installed: {2} | Failed: {3} | Restart Required: {4}" -f `
                            $runIdx, $ur.InstalledCount, $ur.AlreadyInstalledCount, $ur.FailedCount, $(if ($ur.RebootRequired) { 'Yes' } else { 'No' })))
                }
                else {
                    [void]$sb.AppendLine(("[Güncelleme İşlemi #{0}] Kurulan: {1} | Zaten Kurulu: {2} | Başarısız: {3} | Restart Gerekli: {4}" -f `
                            $runIdx, $ur.InstalledCount, $ur.AlreadyInstalledCount, $ur.FailedCount, $(if ($ur.RebootRequired) { 'Evet' } else { 'Hayır' })))
                }
                foreach ($item in @($ur.Results)) {
                    $itemSt = ConvertTo-SkDisplayStatus -Status $item.Status -IsEn $isEn
                    [void]$sb.AppendLine(("  * {0,-14} | {1,-24} | {2}" -f $item.KB, $itemSt, $item.Message))
                }
            }
        }
        else {
            [void]$sb.AppendLine($(if ($isEn) { 'No automatic updates were applied in this session.' } else { 'Bu oturumda otomatik güncelleme uygulanmadı.' }))
        }
    }

    [void]$sb.AppendLine($line)

    try {
        [System.IO.File]::WriteAllText($logPath, $sb.ToString(), [System.Text.Encoding]::UTF8)
        if (-not $Silent) {
            if ($isEn) { Write-Host ("  [LOG] Execution report saved: {0}" -f $logPath) -ForegroundColor Green }
            else { Write-Host ("  [LOG] İşlem raporu kaydedildi: {0}" -f $logPath) -ForegroundColor Green }
            Write-Host ''
        }
        return $logPath
    }
    catch {
        # Script dizini salt okunursa TEMP dizinine düş
        try {
            $fallbackPath = Join-Path -Path $env:TEMP -ChildPath $fileName
            [System.IO.File]::WriteAllText($fallbackPath, $sb.ToString(), [System.Text.Encoding]::UTF8)
            if (-not $Silent) {
                if ($isEn) { Write-Host ("  [LOG] Script directory is not writable; report saved to: {0}" -f $fallbackPath) -ForegroundColor Yellow }
                else { Write-Host ("  [LOG] Script dizini yazılamadı; işlem raporu kaydedildi: {0}" -f $fallbackPath) -ForegroundColor Yellow }
                Write-Host ''
            }
            return $fallbackPath
        }
        catch {
            if (-not $Silent) {
                if ($isEn) { Write-Host ("  [WARN] Failed to create log file: {0}" -f $_.Exception.Message) -ForegroundColor Yellow }
                else { Write-Host ("  [UYARI] Log dosyası oluşturulamadı: {0}" -f $_.Exception.Message) -ForegroundColor Yellow }
                Write-Host ''
            }
            return $null
        }
    }
}

Export-ModuleMember -Function Get-SkLangConfig, Save-SkLangConfig, Select-SkUpdaterLanguage, ConvertTo-SkDisplayStatus, Show-SkUpdaterBanner, Show-StartPlatformMenu, Write-StartLauncherMessage, Write-PostUpdateRescanHeader, Confirm-SkUpdaterStart, Select-SkUpdaterExecutionType, Select-SkUpdaterMode, Show-SkUpdaterCompletionSummary, Write-SkUpdaterStep, Write-SkUpdaterMinBuildStatus, Write-SkUpdaterError, Confirm-SkUpdaterCatalogInstall, Show-CatalogInstallSummary, Confirm-SkUpdaterRestart, Show-SkUpdaterMenu, Write-SkCheckerLogReport
