#Requires -Version 5.1
Set-StrictMode -Version Latest

function Enable-CatalogTls12 {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    catch { }
}

function Test-IsAdministrator {
    <#
    .SYNOPSIS
        Mevcut PowerShell oturumunun Yönetici (Administrator) yetkisiyle çalışıp çalışmadığını döndürür.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Find-CatalogUpdateEntry {
    <#
    .SYNOPSIS
        Microsoft Update Catalog üzerinde belirtilen KB numarasını arar ve mevcut işletim sistemine en uygun UpdateID'yi seçer.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$KbNumber,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$VersionInfo
    )

    Enable-CatalogTls12
    $normalizedKb = if ($KbNumber -match '^KB') { $KbNumber.ToUpperInvariant() } else { "KB$KbNumber" }
    $searchUrl = "https://www.catalog.update.microsoft.com/Search.aspx?q=$normalizedKb"
    $headers = @{
        'User-Agent'      = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SkUpdater/2.2'
        'Accept-Language' = 'en-US,en;q=0.9'
    }

    Write-Verbose "Microsoft Update Catalog aranıyor: $searchUrl"
    $response = Invoke-WebRequest -Uri $searchUrl -Headers $headers -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    $html = $response.Content

    # <a ... onclick='goToDetails("GUID")' ...>Başlık</a> kalıplarını yakala
    $pattern = 'goToDetails\(["'']([0-9a-fA-F-]{36})["'']\)[^>]*>([\s\S]*?)</a>'
    $regexMatches = [regex]::Matches($html, $pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

    if ($regexMatches.Count -eq 0) {
        return $null
    }

    # Mimari ve OS kriterlerini hazırla
    $archStr = [string]$VersionInfo.Architecture
    $archPattern = if ($archStr -match 'ARM64') {
        'ARM64'
    }
    elseif ($archStr -match 'x86|32-bit') {
        'x86|32-bit'
    }
    else {
        'x64'
    }

    $displayVer = [string]$VersionInfo.DisplayVersion
    $osPattern = if ($VersionInfo.IsServer) {
        if ($VersionInfo.OSName -match 'Windows Server\s+(\d{4})') {
            "Windows Server\s+$($Matches[1])|Microsoft server operating system"
        }
        else {
            'Windows Server|Microsoft server operating system'
        }
    }
    elseif ($VersionInfo.IsWindows11) {
        'Windows 11'
    }
    else {
        'Windows 10'
    }

    $candidates = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $seenGuids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($m in $regexMatches) {
        $guid = $m.Groups[1].Value
        if (-not $seenGuids.Add($guid)) { continue }

        $rawTitle = $m.Groups[2].Value
        $cleanTitle = [System.Net.WebUtility]::HtmlDecode(($rawTitle -replace '<[^>]+>', '')).Trim()
        $cleanTitle = $cleanTitle -replace '\s+', ' '

        $score = 0
        if ($cleanTitle -match [regex]::Escape($normalizedKb)) { $score += 50 }
        if ($cleanTitle -match $osPattern) { $score += 40 }
        if ($displayVer -and $displayVer -ne 'Bilinmiyor' -and $cleanTitle -match [regex]::Escape($displayVer)) { $score += 35 }
        if ($cleanTitle -match $archPattern) { $score += 30 }

        # Yanlış mimari veya Dynamic Update / Safe OS paketlerini cezalandır
        if ($archPattern -eq 'x64' -and $cleanTitle -match '\bARM64\b|\bx86\b') { $score -= 80 }
        if ($archPattern -eq 'ARM64' -and $cleanTitle -match '\bx64\b|\bx86\b') { $score -= 80 }
        if (-not $VersionInfo.IsServer -and $cleanTitle -match 'Windows Server') { $score -= 60 }
        if ($VersionInfo.IsWindows11 -and $cleanTitle -match 'Windows 10') { $score -= 60 }
        if ($cleanTitle -match 'Dynamic Update|Safe OS') { $score -= 25 }
        if ($cleanTitle -match '\bHotpatch\b') { $score -= 40 }
        if ($cleanTitle -match 'Cumulative Update|Security Update') { $score += 15 }

        $candidates.Add([PSCustomObject]@{
            UpdateId = $guid
            Title    = $cleanTitle
            Score    = $score
        })
    }

    $best = @($candidates | Sort-Object -Property Score -Descending | Select-Object -First 1)
    if ($best.Count -eq 0 -or $best[0].Score -lt 50) {
        return $null
    }

    return [PSCustomObject]@{
        KB             = $normalizedKb
        UpdateId       = $best[0].UpdateId
        Title          = $best[0].Title
        Score          = $best[0].Score
        CandidateCount = $candidates.Count
        SearchUrl      = $searchUrl
    }
}

function Get-CatalogDownloadUrls {
    <#
    .SYNOPSIS
        Microsoft Update Catalog DownloadDialog.aspx POST isteğiyle doğrudan .msu / .cab CDN indirme linklerini alır.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$UpdateId
    )

    Enable-CatalogTls12
    $dialogUrl = 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx'
    $payloadJson = '[{"size":0,"languages":"","uidInfo":"' + $UpdateId + '","updateID":"' + $UpdateId + '"}]'
    $body = @{
        updateIDs = $payloadJson
    }
    $headers = @{
        'User-Agent'      = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SkUpdater/2.2'
        'Accept-Language' = 'en-US,en;q=0.9'
    }

    Write-Verbose "Catalog indirme bağlantısı isteniyor (UpdateID: $UpdateId)..."
    $resp = Invoke-WebRequest -Uri $dialogUrl -Method Post -Body $body -Headers $headers -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    $content = $resp.Content.Replace('www.download.windowsupdate', 'download.windowsupdate')

    $urlMatches = [regex]::Matches($content, 'https?://[^\s<>''"]+\.(?:msu|cab)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $urls = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($um in $urlMatches) {
        $u = $um.Value
        if ($seen.Add($u)) {
            $urls.Add($u)
        }
    }

    # .msu dosyalarını önceliklendir
    $msuUrls = @($urls | Where-Object { $_ -match '\.msu$' })
    if ($msuUrls.Count -gt 0) {
        return $msuUrls
    }

    return @($urls)
}

function Install-CatalogKbUpdates {
    <#
    .SYNOPSIS
        Eksik KB listesini Microsoft Update Catalog üzerinden indirir ve /norestart ile güvenli şekilde kurar.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject[]]$RequiredKbs,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$VersionInfo,

        [Parameter()]
        [string]$DownloadDir,

        [Parameter()]
        [switch]$DownloadOnly,

        [Parameter()]
        [switch]$WhatIfInstall
    )

    if ([string]::IsNullOrWhiteSpace($DownloadDir)) {
        $DownloadDir = Join-Path -Path (Get-Location).Path -ChildPath 'downloads'
    }

    if (-not (Test-Path -Path $DownloadDir)) {
        [void](New-Item -Path $DownloadDir -ItemType Directory -Force)
    }

    $results = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $rebootRequiredKbs = New-Object 'System.Collections.Generic.List[string]'
    $anyRebootRequired = $false

    foreach ($kbObj in @($RequiredKbs)) {
        $kb = $kbObj.KB
        $restartLabel = if ($kbObj.PSObject.Properties['RestartRequired'] -and $kbObj.RestartRequired) { $kbObj.RestartRequired } else { 'Bilinmiyor' }
        $kbRequiresRestartMeta = if ($kbObj.PSObject.Properties['RequiresRestart']) { [bool]$kbObj.RequiresRestart } else { $true }

        Write-Host ''
        Write-Host ("  [*] {0} işleniyor (Restart Gereksinimi: {1})..." -f $kb, $restartLabel) -ForegroundColor Cyan

        if ($WhatIfInstall) {
            Write-Host ("      [TEST MODU] {0} Catalog'dan indirilecek ve /quiet /norestart ile kurulacak." -f $kb) -ForegroundColor DarkGray
            $results.Add([PSCustomObject]@{
                KB              = $kb
                Title           = "Simülasyon Paketi ($kb)"
                Status          = 'Simüle Edildi'
                ExitCode        = 3010
                RestartRequired = $kbRequiresRestartMeta
                RestartLabel    = $restartLabel
                LocalFiles      = @()
                Message         = 'Test modu (kurulum uygulanmadı)'
            })
            if ($kbRequiresRestartMeta) {
                $anyRebootRequired = $true
                $rebootRequiredKbs.Add($kb)
            }
            continue
        }

        try {
            $entry = Find-CatalogUpdateEntry -KbNumber $kb -VersionInfo $VersionInfo
            if (-not $entry) {
                Write-Host ("      [UYARI] {0} için Microsoft Update Catalog'da mevcut sisteme uygun paket bulunamadı." -f $kb) -ForegroundColor Yellow
                $results.Add([PSCustomObject]@{
                    KB              = $kb
                    Title           = '-'
                    Status          = 'Bulunamadı'
                    ExitCode        = -1
                    RestartRequired = $false
                    RestartLabel    = $restartLabel
                    LocalFiles      = @()
                    Message         = "Catalog'da sisteminize uygun paket bulunamadı ($($kbObj.DownloadUrl))"
                })
                continue
            }

            Write-Host ("      Paket    : {0}" -f $entry.Title) -ForegroundColor White
            $urls = @(Get-CatalogDownloadUrls -UpdateId $entry.UpdateId)
            if ($urls.Count -eq 0) {
                Write-Host ("      [UYARI] {0} için doğrudan .msu/.cab indirme linki alınamadı." -f $kb) -ForegroundColor Yellow
                $results.Add([PSCustomObject]@{
                    KB              = $kb
                    Title           = $entry.Title
                    Status          = 'Link Alınamadı'
                    ExitCode        = -1
                    RestartRequired = $false
                    RestartLabel    = $restartLabel
                    LocalFiles      = @()
                    Message         = 'DownloadDialog.aspx yanıtında .msu/.cab bağlantısı bulunamadı'
                })
                continue
            }

            $kbFolder = Join-Path -Path $DownloadDir -ChildPath $kb
            if (-not (Test-Path -Path $kbFolder)) {
                [void](New-Item -Path $kbFolder -ItemType Directory -Force)
            }

            $localFiles = New-Object 'System.Collections.Generic.List[string]'
            foreach ($fileUrl in $urls) {
                $fileName = [System.IO.Path]::GetFileName(([uri]$fileUrl).LocalPath)
                if ([string]::IsNullOrWhiteSpace($fileName)) {
                    $fileName = "$kb.msu"
                }
                $destPath = Join-Path -Path $kbFolder -ChildPath $fileName

                if ((Test-Path -Path $destPath) -and ((Get-Item -Path $destPath).Length -gt 0)) {
                    Write-Host ("      Önbellek : Dosya zaten indirilmiş -> {0}" -f $destPath) -ForegroundColor DarkGray
                }
                else {
                    Write-Host ("      İndiriliyor: {0}" -f $fileName) -ForegroundColor Gray
                    $prevProgress = $ProgressPreference
                    $ProgressPreference = 'SilentlyContinue'
                    try {
                        Invoke-WebRequest -Uri $fileUrl -OutFile $destPath -UseBasicParsing -TimeoutSec 600 -ErrorAction Stop
                    }
                    finally {
                        $ProgressPreference = $prevProgress
                    }
                    $sizeMb = [Math]::Round(((Get-Item -Path $destPath).Length / 1MB), 2)
                    Write-Host ("      [OK] İndirme tamamlandı ({0} MB): {1}" -f $sizeMb, $destPath) -ForegroundColor Green
                }

                $localFiles.Add($destPath)
            }

            if ($DownloadOnly) {
                $results.Add([PSCustomObject]@{
                    KB              = $kb
                    Title           = $entry.Title
                    Status          = 'İndirildi'
                    ExitCode        = 0
                    RestartRequired = $false
                    RestartLabel    = $restartLabel
                    LocalFiles      = @($localFiles)
                    Message         = "Yalnızca indirildi (-DownloadOnly): $kbFolder"
                })
                continue
            }

            # Checkpoint/önkoşul paketlerini önce, hedef KB paketini en son kur
            $orderedPackages = @($localFiles | Sort-Object -Property @{
                Expression = { if ([System.IO.Path]::GetFileName($_) -match [regex]::Escape($kb)) { 1 } else { 0 } }
                Ascending  = $true
            })

            # İndirilen paketleri /norestart ile sırayla kur
            # NT AUTHORITY\SYSTEM (Session 0) ve Windows Server 2025 / 24H2 Checkpoint .msu paketlerinde
            # wusa.exe erişim hatası (0x80070005 / Kod 5) verebildiği için önce DISM /Add-Package kullanılır.
            $isSystemAccount = $false
            try {
                $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                $isSystemAccount = ($curSid -eq 'S-1-5-18')
            }
            catch { $isSystemAccount = $false }

            $dismExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\dism.exe'
            if (-not (Test-Path -Path $dismExe -PathType Leaf)) { $dismExe = 'dism.exe' }
            $wusaExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\wusa.exe'
            if (-not (Test-Path -Path $wusaExe -PathType Leaf)) { $wusaExe = 'wusa.exe' }
            $expandExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\expand.exe'
            if (-not (Test-Path -Path $expandExe -PathType Leaf)) { $expandExe = 'expand.exe' }

            $kbExitCode = 0
            $kbStatus = 'Kuruldu'
            $kbMessage = 'Başarıyla kuruldu'
            $kbNeedsReboot = $false

            foreach ($pkgPath in $orderedPackages) {
                $ext = [System.IO.Path]::GetExtension($pkgPath).ToLowerInvariant()
                $pkgName = [System.IO.Path]::GetFileName($pkgPath)
                Write-Host ("      Kuruluyor (/norestart): {0}" -f $pkgName) -ForegroundColor Yellow

                $dismDetail = ''
                if ($ext -in @('.msu', '.cab')) {
                    $maxBusyRetries = 3
                    for ($attempt = 1; $attempt -le $maxBusyRetries; $attempt++) {
                        $dismDetail = ''
                        $tmpOut = Join-Path -Path $env:TEMP -ChildPath ("sk_dism_out_{0}.txt" -f ([Guid]::NewGuid().ToString('N')))
                        $tmpErr = Join-Path -Path $env:TEMP -ChildPath ("sk_dism_err_{0}.txt" -f ([Guid]::NewGuid().ToString('N')))
                        try {
                            $proc = Start-Process -FilePath $dismExe `
                                -ArgumentList ('/Online /Add-Package /PackagePath:"{0}" /Quiet /NoRestart' -f $pkgPath) `
                                -RedirectStandardOutput $tmpOut `
                                -RedirectStandardError $tmpErr `
                                -NoNewWindow -Wait -PassThru -ErrorAction Stop
                            $kbExitCode = $proc.ExitCode
                            $outTxt = ''
                            if (Test-Path -Path $tmpOut -PathType Leaf) { $outTxt += ([System.IO.File]::ReadAllText($tmpOut) + "`n") }
                            if (Test-Path -Path $tmpErr -PathType Leaf) { $outTxt += [System.IO.File]::ReadAllText($tmpErr) }
                            $errLine = @($outTxt -split "`r?`n" | Where-Object { $_ -match 'Error:|Hata:|0x[0-9a-fA-F]{8}' } | Select-Object -First 2) -join ' | '
                            if ($errLine) { $dismDetail = $errLine.Trim() }
                        }
                        finally {
                            Remove-Item -Path $tmpOut, $tmpErr -Force -ErrorAction SilentlyContinue
                        }

                        # 1618 (ERROR_INSTALL_ALREADY_RUNNING): Başka bir MSI/WUSA/TrustedInstaller kurulumu sürüyor -> bekleyip tekrar dene
                        if ($kbExitCode -eq 1618 -and $attempt -lt $maxBusyRetries) {
                            Write-Host ("      [BİLGİ] Başka bir Windows kurulumu devam ediyor (Kod: 1618); 30 sn beklenip tekrar deneniyor ({0}/{1})..." -f $attempt, ($maxBusyRetries - 1)) -ForegroundColor Yellow
                            Start-Sleep -Seconds 30
                            continue
                        }
                        break
                    }

                    # Eski Windows Server 2016/2019 DISM doğrudan .msu kabul etmezse .cab çıkarıp DISM ile dene
                    $knownDoneCodes = @(0, 3010, 1641, 1618, 2359302, -2146498512, -2145124329, -2146498530)
                    if ($ext -eq '.msu' -and ($kbExitCode -notin $knownDoneCodes)) {
                        $cabTmpDir = Join-Path -Path $env:TEMP -ChildPath ("sk_msu_cab_{0}" -f ([Guid]::NewGuid().ToString('N')))
                        $cabApplied = $false
                        try {
                            [void](New-Item -Path $cabTmpDir -ItemType Directory -Force)
                            $expProc = Start-Process -FilePath $expandExe -ArgumentList ('-F:* "{0}" "{1}"' -f $pkgPath, $cabTmpDir) -NoNewWindow -Wait -PassThru -ErrorAction SilentlyContinue
                            if ($expProc -and $expProc.ExitCode -eq 0) {
                                $cabs = @(Get-ChildItem -Path $cabTmpDir -Filter '*.cab' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^WSUSSCAN\.cab$' })
                                if ($cabs.Count -gt 0) {
                                    $cabApplied = $true
                                    foreach ($cf in $cabs) {
                                        $cProc = Start-Process -FilePath $dismExe -ArgumentList ('/Online /Add-Package /PackagePath:"{0}" /Quiet /NoRestart' -f $cf.FullName) -NoNewWindow -Wait -PassThru -ErrorAction Stop
                                        $kbExitCode = $cProc.ExitCode
                                        if ($kbExitCode -notin @(0, 3010, 1641, 2359302, -2146498512)) { break }
                                    }
                                }
                            }
                        }
                        catch { }
                        finally {
                            Remove-Item -Path $cabTmpDir -Recurse -Force -ErrorAction SilentlyContinue
                        }

                        # SYSTEM oturumunda değilsek ve .cab çıkarma da sonuç vermediyse wusa.exe yedeğini dene
                        if (-not $cabApplied -and -not $isSystemAccount -and ($kbExitCode -notin $knownDoneCodes)) {
                            $wProc = Start-Process -FilePath $wusaExe -ArgumentList ('"{0}" /quiet /norestart' -f $pkgPath) -Wait -PassThru -ErrorAction Stop
                            $kbExitCode = $wProc.ExitCode
                        }
                    }
                }
                else {
                    throw "Desteklenmeyen paket uzantısı: $ext"
                }

                switch ($kbExitCode) {
                    0 {
                        $kbStatus = 'Kuruldu'
                        $kbMessage = 'Başarıyla kuruldu (ek yeniden başlatma kodu dönmedi)'
                        if ($kbRequiresRestartMeta) { $kbNeedsReboot = $true }
                    }
                    { $_ -in @(3010, 1641) } {
                        $kbStatus = 'Kuruldu (Restart Gerekli)'
                        $kbMessage = "Başarıyla kuruldu - etkinleşmesi için yeniden başlatma gerekli (Kod: $kbExitCode)"
                        $kbNeedsReboot = $true
                    }
                    1618 {
                        $kbStatus = 'Hata'
                        $kbMessage = 'Başka bir Windows kurulumu/güncellemesi (TrustedInstaller/MSI/WUSA) halen devam ediyor (Kod: 1618 / ERROR_INSTALL_ALREADY_RUNNING). Mevcut kurulum bitince sonraki çalıştırmada kurulacaktır.'
                    }
                    { $_ -in @(2359302, -2146498512) } {
                        $kbStatus = 'Zaten Kurulu'
                        $kbMessage = "Bu güncelleme sistemde zaten yüklü (Kod: $kbExitCode)"
                    }
                    { $_ -in @(-2145124329, -2146498530) } {
                        $hexCode = ('0x{0:X8}' -f ([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$kbExitCode), 0))))
                        $kbStatus = 'Uygulanamaz'
                        $kbMessage = "Bu güncelleme mevcut Windows sürümü/yapılandırması için geçerli değil ($hexCode)"
                    }
                    default {
                        $hexCode = ('0x{0:X8}' -f ([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$kbExitCode), 0))))
                        $kbStatus = 'Hata'
                        $kbMessage = "Kurulum başarısız oldu (Kod: $kbExitCode / $hexCode)"
                        if ($dismDetail) { $kbMessage += " - $dismDetail" }
                    }
                }

                if ($kbStatus -eq 'Hata') { break }
            }

            if ($kbNeedsReboot) {
                $anyRebootRequired = $true
                $rebootRequiredKbs.Add($kb)
            }

            $statusColor = switch -Wildcard ($kbStatus) {
                'Kuruldu*'     { 'Green' }
                'Zaten Kurulu' { 'Cyan' }
                default        { 'Red' }
            }
            Write-Host ("      Sonuç    : [{0}] {1}" -f $kbStatus, $kbMessage) -ForegroundColor $statusColor

            $results.Add([PSCustomObject]@{
                KB              = $kb
                Title           = $entry.Title
                Status          = $kbStatus
                ExitCode        = $kbExitCode
                RestartRequired = $kbNeedsReboot
                RestartLabel    = $restartLabel
                LocalFiles      = @($localFiles)
                Message         = $kbMessage
            })
        }
        catch {
            Write-Host ("      [HATA] {0} işlenirken hata oluştu: {1}" -f $kb, $_.Exception.Message) -ForegroundColor Red
            $results.Add([PSCustomObject]@{
                KB              = $kb
                Title           = '-'
                Status          = 'Hata'
                ExitCode        = -1
                RestartRequired = $false
                RestartLabel    = $restartLabel
                LocalFiles      = @()
                Message         = $_.Exception.Message
            })
        }
    }

    $installedCount = @($results | Where-Object { $_.Status -like 'Kuruldu*' -or $_.Status -eq 'Simüle Edildi' }).Count
    $alreadyCount   = @($results | Where-Object { $_.Status -eq 'Zaten Kurulu' }).Count
    $failedCount    = @($results | Where-Object { $_.Status -in @('Hata', 'Bulunamadı', 'Link Alınamadı', 'Uygulanamaz') }).Count

    return [PSCustomObject]@{
        PSTypeName            = 'SkUpdater.CatalogInstallReport'
        Results               = @($results)
        InstalledCount        = $installedCount
        AlreadyInstalledCount = $alreadyCount
        FailedCount           = $failedCount
        RebootRequired        = $anyRebootRequired
        RebootRequiredKbs     = @($rebootRequiredKbs)
    }
}

function Test-WingetAvailable {
    <#
    .SYNOPSIS
        Sistemde Windows Package Manager (winget.exe) aracının mevcut olup olmadığını kontrol eder.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $cmd = Get-Command -Name 'winget.exe' -ErrorAction SilentlyContinue
    return ($null -ne $cmd)
}

function Install-ThirdPartyServiceUpdates {
    <#
    .SYNOPSIS
        Eksik CVE tespit edilen ve winget ile desteklenen 3. parti servisleri sessiz şekilde günceller.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject[]]$ServiceTargets,

        [Parameter()]
        [switch]$WhatIfInstall
    )

    $targets = @($ServiceTargets)
    $hasWinget = Test-WingetAvailable
    $results = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $rebootTargets = New-Object 'System.Collections.Generic.List[string]'
    $anyReboot = $false

    foreach ($t in $targets) {
        $comp = $t.Component
        $wingetId = if ($t.PSObject.Properties['WingetId']) { $t.WingetId } else { $null }
        $rstLabel = if ($t.PSObject.Properties['RestartRequired'] -and $t.RestartRequired) { $t.RestartRequired } else { 'Bilinmiyor' }
        $requiresRestart = if ($t.PSObject.Properties['RequiresRestart']) { [bool]$t.RequiresRestart } else { $false }

        Write-Host ''
        Write-Host ("  [*] 3. Parti Servis Güncelleniyor: {0} (Restart: {1})..." -f $comp, $rstLabel) -ForegroundColor Cyan

        if ([string]::IsNullOrWhiteSpace($wingetId)) {
            Write-Host ("      [BİLGİ] {0} için otomatik güncelleme kaynağı tanımlı değil; üretici sitesinden manuel güncellenmelidir." -f $comp) -ForegroundColor Yellow
            $results.Add([PSCustomObject]@{
                KB              = $comp
                Title           = $t.ServiceName
                Status          = 'Manuel Gerekli'
                ExitCode        = -1
                RestartRequired = $false
                RestartLabel    = $rstLabel
                LocalFiles      = @()
                Message         = "Otomatik winget paketi yok ($($t.Remediation))"
            })
            continue
        }

        if ($WhatIfInstall) {
            Write-Host ("      [TEST MODU] winget upgrade --id {0} --exact --silent çalıştırılacak." -f $wingetId) -ForegroundColor DarkGray
            $results.Add([PSCustomObject]@{
                KB              = $comp
                Title           = "winget: $wingetId"
                Status          = 'Simüle Edildi'
                ExitCode        = 0
                RestartRequired = $requiresRestart
                RestartLabel    = $rstLabel
                LocalFiles      = @()
                Message         = "Test modu (winget: $wingetId)"
            })
            if ($requiresRestart) {
                $anyReboot = $true
                $rebootTargets.Add($comp)
            }
            continue
        }

        if (-not $hasWinget) {
            Write-Host '      [UYARI] winget.exe sistemde bulunamadı; otomatik 3. parti güncelleme yapılamadı.' -ForegroundColor Yellow
            $results.Add([PSCustomObject]@{
                KB              = $comp
                Title           = "winget: $wingetId"
                Status          = 'Winget Yok'
                ExitCode        = -1
                RestartRequired = $false
                RestartLabel    = $rstLabel
                LocalFiles      = @()
                Message         = 'Sistemde winget.exe bulunamadı'
            })
            continue
        }

        try {
            $argsList = "upgrade --id `"$wingetId`" --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity"
            Write-Host ("      Çalıştırılıyor: winget {0}" -f $argsList) -ForegroundColor Gray
            $proc = Start-Process -FilePath 'winget.exe' -ArgumentList $argsList -Wait -PassThru -ErrorAction Stop
            $code = $proc.ExitCode

            $st = 'Kuruldu'
            $msg = "winget ile güncellendi ($wingetId)"
            $needsRst = $false

            switch ($code) {
                0 {
                    $st = 'Kuruldu'
                    $msg = "winget ile güncellendi ($wingetId)"
                    if ($requiresRestart) { $needsRst = $true }
                }
                3010 {
                    $st = 'Kuruldu (Restart Gerekli)'
                    $msg = 'Güncellendi - yeniden başlatma gerekli (Kod: 3010)'
                    $needsRst = $true
                }
                -1978335189 {
                    # APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE (0x8A15002B)
                    $st = 'Zaten Güncel'
                    $msg = 'winget üzerinde daha yeni bir sürüm bulunmadı'
                }
                default {
                    $st = 'Hata'
                    $msg = "winget çıkış kodu: $code"
                }
            }

            if ($needsRst) {
                $anyReboot = $true
                $rebootTargets.Add($comp)
            }

            $c = if ($st -like 'Kuruldu*') { 'Green' } elseif ($st -eq 'Zaten Güncel') { 'Cyan' } else { 'Red' }
            Write-Host ("      Sonuç    : [{0}] {1}" -f $st, $msg) -ForegroundColor $c

            $results.Add([PSCustomObject]@{
                KB              = $comp
                Title           = "winget: $wingetId"
                Status          = $st
                ExitCode        = $code
                RestartRequired = $needsRst
                RestartLabel    = $rstLabel
                LocalFiles      = @()
                Message         = $msg
            })
        }
        catch {
            Write-Host ("      [HATA] {0} güncellenemedi: {1}" -f $comp, $_.Exception.Message) -ForegroundColor Red
            $results.Add([PSCustomObject]@{
                KB              = $comp
                Title           = "winget: $wingetId"
                Status          = 'Hata'
                ExitCode        = -1
                RestartRequired = $false
                RestartLabel    = $rstLabel
                LocalFiles      = @()
                Message         = $_.Exception.Message
            })
        }
    }

    $installedCount = @($results | Where-Object { $_.Status -like 'Kuruldu*' -or $_.Status -eq 'Simüle Edildi' }).Count
    $alreadyCount   = @($results | Where-Object { $_.Status -in @('Zaten Güncel', 'Zaten Kurulu') }).Count
    $failedCount    = @($results | Where-Object { $_.Status -in @('Hata', 'Winget Yok', 'Manuel Gerekli') }).Count

    return [PSCustomObject]@{
        PSTypeName            = 'SkUpdater.ThirdPartyInstallReport'
        Results               = @($results)
        InstalledCount        = $installedCount
        AlreadyInstalledCount = $alreadyCount
        FailedCount           = $failedCount
        RebootRequired        = $anyReboot
        RebootRequiredKbs     = @($rebootTargets)
    }
}

Export-ModuleMember -Function Test-IsAdministrator, Find-CatalogUpdateEntry, Get-CatalogDownloadUrls, Install-CatalogKbUpdates, Test-WingetAvailable, Install-ThirdPartyServiceUpdates
