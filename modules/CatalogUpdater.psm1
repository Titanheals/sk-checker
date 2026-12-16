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
    $isDmz = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
    $searchUrl = if ($isDmz) {
        "$($env:SK_DMZ_URL.TrimEnd('/'))/api/v1/catalog/search?q=$([System.Uri]::EscapeDataString($normalizedKb))"
    }
    else {
        "https://www.catalog.update.microsoft.com/Search.aspx?q=$normalizedKb"
    }
    $headers = @{
        'User-Agent'      = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SkUpdater/3.0'
        'Accept-Language' = 'en-US,en;q=0.9'
    }
    if ($isDmz -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_TOKEN)) {
        $headers['X-Sk-Token'] = $env:SK_DMZ_TOKEN
    }

    Write-Verbose "Microsoft Update Catalog aranıyor: $searchUrl"
    $prevProgCat = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        $response = Invoke-WebRequest -Uri $searchUrl -Headers $headers -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    }
    finally {
        $ProgressPreference = $prevProgCat
    }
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
    $isDmz = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
    if ($isDmz) {
        $dmzUrl = "$($env:SK_DMZ_URL.TrimEnd('/'))/api/v1/catalog/download-urls"
        $dmzHeaders = @{
            'Accept'     = 'application/json'
            'User-Agent' = 'SkUpdater/3.0'
        }
        if (-not [string]::IsNullOrWhiteSpace($env:SK_DMZ_TOKEN)) {
            $dmzHeaders['X-Sk-Token'] = $env:SK_DMZ_TOKEN
        }
        $dmzBody = (@{ updateId = $UpdateId } | ConvertTo-Json -Compress)
        Write-Verbose "DMZ Catalog indirme bağlantısı isteniyor (UpdateID: $UpdateId)..."
        $prevProgDmzCat = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        try {
            $dmzResp = Invoke-WebRequest -Uri $dmzUrl -Method Post -ContentType 'application/json' -Body $dmzBody -Headers $dmzHeaders -UseBasicParsing -TimeoutSec 45 -ErrorAction Stop
        }
        finally {
            $ProgressPreference = $prevProgDmzCat
        }
        $dmzDoc = $dmzResp.Content | ConvertFrom-Json
        $dmzUrls = if ($dmzDoc -and $dmzDoc.PSObject.Properties['urls'] -and $dmzDoc.urls) { @($dmzDoc.urls) } else { @() }
        $msuDmz = @($dmzUrls | Where-Object { $_ -match '\.msu$' })
        if ($msuDmz.Count -gt 0) { return $msuDmz }
        return $dmzUrls
    }

    $dialogUrl = 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx'
    $payloadJson = '[{"size":0,"languages":"","uidInfo":"' + $UpdateId + '","updateID":"' + $UpdateId + '"}]'
    $body = @{
        updateIDs = $payloadJson
    }
    $headers = @{
        'User-Agent'      = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SkUpdater/3.0'
        'Accept-Language' = 'en-US,en;q=0.9'
    }

    Write-Verbose "Catalog indirme bağlantısı isteniyor (UpdateID: $UpdateId)..."
    $prevProgDlg = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        $resp = Invoke-WebRequest -Uri $dialogUrl -Method Post -Body $body -Headers $headers -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    }
    finally {
        $ProgressPreference = $prevProgDlg
    }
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

function Invoke-WuaKbInstall {
    <#
    .SYNOPSIS
        Windows Update Agent (Microsoft.Update.Session COM) üzerinden yalnızca hedeflenen KB güncellemesini
        indirip kurar (Windows Server 2025 / 24H2 Checkpoint bağımlılıklarını yerel olarak çözer, otomatik restart atmaz).
        KB bulunamazsa veya WUA erişilemezse $null döner (Catalog/DISM yedeğine geçilmesi için).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$KbNumber,

        [Parameter()]
        [string]$RestartLabel = 'Bilinmiyor',

        [Parameter()]
        [bool]$KbRequiresRestartMeta = $true
    )

    $normalizedKb = if ($KbNumber -match '^KB') { $KbNumber.ToUpperInvariant() } else { "KB$KbNumber" }
    $kbDigits = $normalizedKb -replace '^KB', ''

    $isEnWua = ($env:SK_LANG -eq 'en')
    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        if ($isEnWua) { Write-Host ("      [*] Searching Windows Update Agent (WUA) for {0}..." -f $normalizedKb) -ForegroundColor Gray }
        else { Write-Host ("      [*] Windows Update Agent (WUA) üzerinde {0} aranıyor..." -f $normalizedKb) -ForegroundColor Gray }
        $searchResult = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")

        $matched = New-Object 'System.Collections.Generic.List[object]'
        foreach ($u in $searchResult.Updates) {
            $isMatch = $false
            try {
                foreach ($aid in $u.KBArticleIDs) {
                    if ([string]$aid -eq $kbDigits) { $isMatch = $true; break }
                }
            }
            catch { }
            if (-not $isMatch -and $u.Title -match [regex]::Escape($normalizedKb)) {
                $isMatch = $true
            }
            if ($isMatch) {
                $matched.Add($u)
            }
        }

        if ($matched.Count -eq 0) {
            Write-Verbose "WUA üzerinde $normalizedKb bulunamadı; Microsoft Update Catalog yedeğine geçiliyor."
            return $null
        }

        $titles = New-Object 'System.Collections.Generic.List[string]'
        $toDownload = New-Object -ComObject 'Microsoft.Update.UpdateColl'
        foreach ($mu in $matched) {
            if (-not $mu.EulaAccepted) {
                try { $mu.AcceptEula() } catch { }
            }
            [void]$toDownload.Add($mu)
            $titles.Add([string]$mu.Title)
        }

        $isEnWua = ($env:SK_LANG -eq 'en')
        $firstTitle = if ($titles.Count -gt 0) { $titles[0] } else { $normalizedKb }
        if ($isEnWua) {
            Write-Host ("      WUA Pkg  : {0}" -f $firstTitle) -ForegroundColor White
            Write-Host '      [*] Downloading via WUA (including 24H2 Checkpoint prerequisites)...' -ForegroundColor Gray
        }
        else {
            Write-Host ("      WUA Paket: {0}" -f $firstTitle) -ForegroundColor White
            Write-Host '      [*] WUA ile indiriliyor (24H2 Checkpoint önkoşulları dahil)...' -ForegroundColor Gray
        }

        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $toDownload
        $dlRes = $downloader.Download()

        $toInstall = New-Object -ComObject 'Microsoft.Update.UpdateColl'
        foreach ($mu in $matched) {
            if ($mu.IsDownloaded) {
                [void]$toInstall.Add($mu)
            }
        }

        if ($toInstall.Count -eq 0) {
            $dlHex = ('0x{0:X8}' -f ([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$dlRes.HResult), 0))))
            if ($isEnWua) { Write-Host ("      [WARN] WUA download incomplete ({0}, ResultCode={1}, HResult={2}); falling back to Catalog." -f $normalizedKb, $dlRes.ResultCode, $dlHex) -ForegroundColor Yellow }
            else { Write-Host ("      [UYARI] WUA indirmesi tamamlanamadı ({0}, ResultCode={1}, HResult={2}); Catalog yedeği denenecek." -f $normalizedKb, $dlRes.ResultCode, $dlHex) -ForegroundColor Yellow }
            return $null
        }

        if ($isEnWua) { Write-Host '      [*] Installing via WUA (auto-reboot disabled)...' -ForegroundColor Yellow }
        else { Write-Host '      [*] WUA ile kuruluyor (otomatik restart kapalı)...' -ForegroundColor Yellow }
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $toInstall
        try { $installer.AllowSourcePrompts = $false } catch { }
        $instRes = $installer.Install()

        $rc = [int]$instRes.ResultCode
        $hr = [int]$instRes.HResult
        $hrHex = ('0x{0:X8}' -f ([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes($hr), 0))))
        $needsReboot = [bool]$instRes.RebootRequired

        if ($rc -eq 2 -or $rc -eq 3) {
            if ($KbRequiresRestartMeta) { $needsReboot = $true }
            $st = if ($needsReboot) { 'Kuruldu (Restart Gerekli)' } else { 'Kuruldu' }
            $msg = if ($isEnWua) {
                if ($needsReboot) { "Installed via Windows Update Agent - manual restart required (WUA ResultCode: $rc)" }
                else { "Installed via Windows Update Agent (WUA ResultCode: $rc)" }
            }
            elseif ($needsReboot) {
                "Windows Update Agent ile başarıyla kuruldu - etkinleşmesi için manuel yeniden başlatma gerekli (WUA ResultCode: $rc)"
            }
            else {
                "Windows Update Agent ile başarıyla kuruldu (WUA ResultCode: $rc)"
            }
            if ($isEnWua) { Write-Host ("      Result   : [{0}] {1}" -f $(if ($needsReboot) { 'Installed (Restart Required)' } else { 'Installed' }), $msg) -ForegroundColor Green }
            else { Write-Host ("      Sonuç    : [{0}] {1}" -f $st, $msg) -ForegroundColor Green }
            return [PSCustomObject]@{
                KB              = $normalizedKb
                Title           = $firstTitle
                Status          = $st
                ExitCode        = if ($needsReboot) { 3010 } else { 0 }
                RestartRequired = $needsReboot
                RestartLabel    = $RestartLabel
                LocalFiles      = @()
                Message         = $msg
            }
        }

        if ($isEnWua) { Write-Host ("      [WARN] WUA installation failed ({0}, ResultCode={1}, HResult={2}); trying Catalog/DISM fallback." -f $normalizedKb, $rc, $hrHex) -ForegroundColor Yellow }
        else { Write-Host ("      [UYARI] WUA kurulumu başarısız oldu ({0}, ResultCode={1}, HResult={2}); Catalog/DISM yedeği denenecek." -f $normalizedKb, $rc, $hrHex) -ForegroundColor Yellow }
        return $null
    }
    catch {
        Write-Verbose "WUA kurulumu atlandı ($normalizedKb): $($_.Exception.Message)"
        return $null
    }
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

    $isEn = ($env:SK_LANG -eq 'en')
    $results = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $rebootRequiredKbs = New-Object 'System.Collections.Generic.List[string]'
    $anyRebootRequired = $false

    foreach ($kbObj in @($RequiredKbs)) {
        $kb = $kbObj.KB
        $restartLabel = if ($kbObj.PSObject.Properties['RestartRequired'] -and $kbObj.RestartRequired) { $kbObj.RestartRequired } else { 'Bilinmiyor' }
        $restartDisp = if ($isEn) { switch ($restartLabel) { 'Evet' { 'Yes' } 'Muhtemel' { 'Likely' } 'Hayır' { 'No' } default { 'Unknown' } } } else { $restartLabel }
        $kbRequiresRestartMeta = if ($kbObj.PSObject.Properties['RequiresRestart']) { [bool]$kbObj.RequiresRestart } else { $true }

        Write-Host ''
        if ($isEn) { Write-Host ("  [*] Processing {0} (Restart Required: {1})..." -f $kb, $restartDisp) -ForegroundColor Cyan }
        else { Write-Host ("  [*] {0} işleniyor (Restart Gereksinimi: {1})..." -f $kb, $restartLabel) -ForegroundColor Cyan }

        if ($WhatIfInstall) {
            if ($isEn) { Write-Host ("      [WHAT-IF] {0} would be downloaded from Catalog and installed with /quiet /norestart." -f $kb) -ForegroundColor DarkGray }
            else { Write-Host ("      [TEST MODU] {0} Catalog'dan indirilecek ve /quiet /norestart ile kurulacak." -f $kb) -ForegroundColor DarkGray }
            $results.Add([PSCustomObject]@{
                KB              = $kb
                Title           = if ($isEn) { "Simulation Package ($kb)" } else { "Simülasyon Paketi ($kb)" }
                Status          = 'Simüle Edildi'
                ExitCode        = 3010
                RestartRequired = $kbRequiresRestartMeta
                RestartLabel    = $restartLabel
                LocalFiles      = @()
                Message         = if ($isEn) { 'Simulation mode (not installed)' } else { 'Test modu (kurulum uygulanmadı)' }
            })
            if ($kbRequiresRestartMeta) {
                $anyRebootRequired = $true
                $rebootRequiredKbs.Add($kb)
            }
            continue
        }

        try {
            # 1. Öncelik: Windows Update Agent (WUA COM) - 24H2 / Server 2025 Checkpoint bağımlılıklarını yerel olarak çözer, otomatik restart atmaz
            if (-not $DownloadOnly) {
                $wuaRes = Invoke-WuaKbInstall -KbNumber $kb -RestartLabel $restartLabel -KbRequiresRestartMeta $kbRequiresRestartMeta
                if ($null -ne $wuaRes) {
                    if ($wuaRes.RestartRequired) {
                        $anyRebootRequired = $true
                        $rebootRequiredKbs.Add($kb)
                    }
                    $results.Add($wuaRes)
                    continue
                }
            }

            # 2. Yedek: Microsoft Update Catalog + DISM /Add-Package
            $entry = Find-CatalogUpdateEntry -KbNumber $kb -VersionInfo $VersionInfo
            if (-not $entry) {
                if ($isEn) { Write-Host ("      [WARN] No matching package found in Microsoft Update Catalog for {0}." -f $kb) -ForegroundColor Yellow }
                else { Write-Host ("      [UYARI] {0} için Microsoft Update Catalog'da mevcut sisteme uygun paket bulunamadı." -f $kb) -ForegroundColor Yellow }
                $results.Add([PSCustomObject]@{
                    KB              = $kb
                    Title           = '-'
                    Status          = 'Bulunamadı'
                    ExitCode        = -1
                    RestartRequired = $false
                    RestartLabel    = $restartLabel
                    LocalFiles      = @()
                    Message         = $(if ($isEn) { "No matching package found in Catalog ($($kbObj.DownloadUrl))" } else { "Catalog'da sisteminize uygun paket bulunamadı ($($kbObj.DownloadUrl))" })
                })
                continue
            }

            if ($isEn) { Write-Host ("      Package  : {0}" -f $entry.Title) -ForegroundColor White }
            else { Write-Host ("      Paket    : {0}" -f $entry.Title) -ForegroundColor White }
            $urls = @(Get-CatalogDownloadUrls -UpdateId $entry.UpdateId)
            if ($urls.Count -eq 0) {
                if ($isEn) { Write-Host ("      [WARN] Could not retrieve direct .msu/.cab download link for {0}." -f $kb) -ForegroundColor Yellow }
                else { Write-Host ("      [UYARI] {0} için doğrudan .msu/.cab indirme linki alınamadı." -f $kb) -ForegroundColor Yellow }
                $results.Add([PSCustomObject]@{
                    KB              = $kb
                    Title           = $entry.Title
                    Status          = 'Link Alınamadı'
                    ExitCode        = -1
                    RestartRequired = $false
                    RestartLabel    = $restartLabel
                    LocalFiles      = @()
                    Message         = $(if ($isEn) { 'No .msu/.cab link found in DownloadDialog.aspx response' } else { 'DownloadDialog.aspx yanıtında .msu/.cab bağlantısı bulunamadı' })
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
                    if ($isEn) { Write-Host ("      Cache    : File already downloaded -> {0}" -f $destPath) -ForegroundColor DarkGray }
                    else { Write-Host ("      Önbellek : Dosya zaten indirilmiş -> {0}" -f $destPath) -ForegroundColor DarkGray }
                }
                else {
                    $isDmzFile = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
                    $dlUri = $fileUrl
                    $dlHeaders = @{ 'User-Agent' = 'SkUpdater/3.0' }
                    if ($isDmzFile) {
                        $dlUri = "$($env:SK_DMZ_URL.TrimEnd('/'))/api/v1/catalog/file?url=$([System.Uri]::EscapeDataString($fileUrl))&kb=$([System.Uri]::EscapeDataString($kb))"
                        if (-not [string]::IsNullOrWhiteSpace($env:SK_DMZ_TOKEN)) {
                            $dlHeaders['X-Sk-Token'] = $env:SK_DMZ_TOKEN
                        }
                        if ($isEn) { Write-Host ("      Downloading (DMZ): {0}" -f $fileName) -ForegroundColor Cyan }
                        else { Write-Host ("      İndiriliyor (DMZ): {0}" -f $fileName) -ForegroundColor Cyan }
                    }
                    else {
                        if ($isEn) { Write-Host ("      Downloading: {0}" -f $fileName) -ForegroundColor Gray }
                        else { Write-Host ("      İndiriliyor: {0}" -f $fileName) -ForegroundColor Gray }
                    }
                    $prevProgress = $ProgressPreference
                    $ProgressPreference = 'SilentlyContinue'
                    try {
                        Invoke-WebRequest -Uri $dlUri -Headers $dlHeaders -OutFile $destPath -UseBasicParsing -TimeoutSec 600 -ErrorAction Stop
                    }
                    finally {
                        $ProgressPreference = $prevProgress
                    }
                    $sizeMb = [Math]::Round(((Get-Item -Path $destPath).Length / 1MB), 2)
                    if ($isEn) { Write-Host ("      [OK] Download completed ({0} MB): {1}" -f $sizeMb, $destPath) -ForegroundColor Green }
                    else { Write-Host ("      [OK] İndirme tamamlandı ({0} MB): {1}" -f $sizeMb, $destPath) -ForegroundColor Green }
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
                    Message         = if ($isEn) { "Downloaded only (-DownloadOnly): $kbFolder" } else { "Yalnızca indirildi (-DownloadOnly): $kbFolder" }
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
            $folderInstallSucceeded = $false

            # Windows Server 2025 / 24H2 çoklu Checkpoint .msu paketlerinde Microsoft'un önerdiği klasör bazlı DISM kurulumu
            if ($orderedPackages.Count -gt 1) {
                if ($isEn) { Write-Host ("      Installing (DISM Folder / Checkpoint mode - /norestart): {0}" -f $kbFolder) -ForegroundColor Yellow }
                else { Write-Host ("      Kuruluyor (DISM Klasör / Checkpoint modu - /norestart): {0}" -f $kbFolder) -ForegroundColor Yellow }
                $fOut = Join-Path -Path $env:TEMP -ChildPath ("sk_dism_fout_{0}.txt" -f ([Guid]::NewGuid().ToString('N')))
                $fErr = Join-Path -Path $env:TEMP -ChildPath ("sk_dism_ferr_{0}.txt" -f ([Guid]::NewGuid().ToString('N')))
                try {
                    $fProc = Start-Process -FilePath $dismExe `
                        -ArgumentList ('/Online /Add-Package /PackagePath:"{0}" /Quiet /NoRestart' -f $kbFolder.TrimEnd('\')) `
                        -RedirectStandardOutput $fOut `
                        -RedirectStandardError $fErr `
                        -NoNewWindow -Wait -PassThru -ErrorAction Stop
                    $fCode = $fProc.ExitCode
                    if ($fCode -in @(0, 3010, 1641, 2359302, -2146498512)) {
                        $kbExitCode = $fCode
                        $folderInstallSucceeded = $true
                        if ($fCode -in @(3010, 1641) -or ($fCode -eq 0 -and $kbRequiresRestartMeta)) {
                            $kbStatus = 'Kuruldu (Restart Gerekli)'
                            $kbMessage = "DISM klasör modu ile başarıyla kuruldu - etkinleşmesi için yeniden başlatma gerekli (Kod: $fCode)"
                            $kbNeedsReboot = $true
                        }
                        elseif ($fCode -in @(2359302, -2146498512)) {
                            $kbStatus = 'Zaten Kurulu'
                            $kbMessage = "Bu güncelleme sistemde zaten yüklü (Kod: $fCode)"
                        }
                        else {
                            $kbStatus = 'Kuruldu'
                            $kbMessage = 'DISM klasör modu ile başarıyla kuruldu'
                        }
                    }
                }
                catch { }
                finally {
                    Remove-Item -Path $fOut, $fErr -Force -ErrorAction SilentlyContinue
                }
            }

            foreach ($pkgPath in $(if ($folderInstallSucceeded) { @() } else { $orderedPackages })) {
                $ext = [System.IO.Path]::GetExtension($pkgPath).ToLowerInvariant()
                $pkgName = [System.IO.Path]::GetFileName($pkgPath)
                if ($isEn) { Write-Host ("      Installing (/norestart): {0}" -f $pkgName) -ForegroundColor Yellow }
                else { Write-Host ("      Kuruluyor (/norestart): {0}" -f $pkgName) -ForegroundColor Yellow }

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
                            if ($isEn) { Write-Host ("      [INFO] Another Windows installation is in progress (Code: 1618); waiting 30s and retrying ({0}/{1})..." -f $attempt, ($maxBusyRetries - 1)) -ForegroundColor Yellow }
                            else { Write-Host ("      [BİLGİ] Başka bir Windows kurulumu devam ediyor (Kod: 1618); 30 sn beklenip tekrar deneniyor ({0}/{1})..." -f $attempt, ($maxBusyRetries - 1)) -ForegroundColor Yellow }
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
                    throw $(if ($isEn) { "Unsupported package extension: $ext" } else { "Desteklenmeyen paket uzantısı: $ext" })
                }

                switch ($kbExitCode) {
                    0 {
                        $kbStatus = 'Kuruldu'
                        $kbMessage = if ($isEn) { 'Installed successfully (no additional restart code returned)' } else { 'Başarıyla kuruldu (ek yeniden başlatma kodu dönmedi)' }
                        if ($kbRequiresRestartMeta) { $kbNeedsReboot = $true }
                    }
                    { $_ -in @(3010, 1641) } {
                        $kbStatus = 'Kuruldu (Restart Gerekli)'
                        $kbMessage = if ($isEn) { "Installed successfully - restart required to take effect (Code: $kbExitCode)" } else { "Başarıyla kuruldu - etkinleşmesi için yeniden başlatma gerekli (Kod: $kbExitCode)" }
                        $kbNeedsReboot = $true
                    }
                    1618 {
                        $kbStatus = 'Hata'
                        $kbMessage = if ($isEn) { 'Another Windows installation/update (TrustedInstaller/MSI/WUSA) is still in progress (Code: 1618 / ERROR_INSTALL_ALREADY_RUNNING). It will be installed on the next run.' } else { 'Başka bir Windows kurulumu/güncellemesi (TrustedInstaller/MSI/WUSA) halen devam ediyor (Kod: 1618 / ERROR_INSTALL_ALREADY_RUNNING). Mevcut kurulum bitince sonraki çalıştırmada kurulacaktır.' }
                    }
                    { $_ -in @(2359302, -2146498512) } {
                        $kbStatus = 'Zaten Kurulu'
                        $kbMessage = if ($isEn) { "This update is already installed on this system (Code: $kbExitCode)" } else { "Bu güncelleme sistemde zaten yüklü (Kod: $kbExitCode)" }
                    }
                    { $_ -in @(-2145124329, -2146498530) } {
                        $hexCode = ('0x{0:X8}' -f ([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$kbExitCode), 0))))
                        $kbStatus = 'Uygulanamaz'
                        $kbMessage = if ($isEn) { "This update is not applicable to the current Windows version/configuration ($hexCode)" } else { "Bu güncelleme mevcut Windows sürümü/yapılandırması için geçerli değil ($hexCode)" }
                    }
                    default {
                        $hexCode = ('0x{0:X8}' -f ([uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$kbExitCode), 0))))
                        $kbStatus = 'Hata'
                        $kbMessage = if ($isEn) { "Installation failed (Code: $kbExitCode / $hexCode)" } else { "Kurulum başarısız oldu (Kod: $kbExitCode / $hexCode)" }
                        if ($dismDetail) { $kbMessage += " - $dismDetail" }
                    }
                }

                if ($kbStatus -eq 'Hata') { break }
            }

            if ($kbStatus -like 'Kuruldu*' -and $kbNeedsReboot) {
                $anyRebootRequired = $true
                $rebootRequiredKbs.Add($kb)
            }
            elseif ($kbStatus -notlike 'Kuruldu*') {
                $kbNeedsReboot = $false
            }

            $statusColor = switch -Wildcard ($kbStatus) {
                'Kuruldu*'     { 'Green' }
                'Zaten Kurulu' { 'Cyan' }
                default        { 'Red' }
            }
            $kbStatusEn = switch ($kbStatus) {
                'Kuruldu'                   { 'Installed' }
                'Kuruldu (Restart Gerekli)' { 'Installed (Restart Required)' }
                'Zaten Kurulu'              { 'Already Installed' }
                'Uygulanamaz'               { 'Not Applicable' }
                default                     { 'Error' }
            }
            if ($isEn) { Write-Host ("      Result   : [{0}] {1}" -f $kbStatusEn, $kbMessage) -ForegroundColor $statusColor }
            else { Write-Host ("      Sonuç    : [{0}] {1}" -f $kbStatus, $kbMessage) -ForegroundColor $statusColor }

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
            if ($isEn) { Write-Host ("      [ERROR] Error processing {0}: {1}" -f $kb, $_.Exception.Message) -ForegroundColor Red }
            else { Write-Host ("      [HATA] {0} işlenirken hata oluştu: {1}" -f $kb, $_.Exception.Message) -ForegroundColor Red }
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

    $isEn = ($env:SK_LANG -eq 'en')
    $targets = @($ServiceTargets)
    $hasWinget = Test-WingetAvailable
    $results = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $rebootTargets = New-Object 'System.Collections.Generic.List[string]'
    $anyReboot = $false

    foreach ($t in $targets) {
        $comp = $t.Component
        $wingetId = if ($t.PSObject.Properties['WingetId']) { $t.WingetId } else { $null }
        $rstLabel = if ($t.PSObject.Properties['RestartRequired'] -and $t.RestartRequired) { $t.RestartRequired } else { 'Bilinmiyor' }
        $rstDisp = if ($isEn) { switch ($rstLabel) { 'Evet' { 'Yes' } 'Muhtemel' { 'Likely' } 'Hayır' { 'No' } default { 'Unknown' } } } else { $rstLabel }
        $requiresRestart = if ($t.PSObject.Properties['RequiresRestart']) { [bool]$t.RequiresRestart } else { $false }

        Write-Host ''
        if ($isEn) { Write-Host ("  [*] Updating 3rd-Party Service: {0} (Restart: {1})..." -f $comp, $rstDisp) -ForegroundColor Cyan }
        else { Write-Host ("  [*] 3. Parti Servis Güncelleniyor: {0} (Restart: {1})..." -f $comp, $rstLabel) -ForegroundColor Cyan }

        if ([string]::IsNullOrWhiteSpace($wingetId)) {
            if ($isEn) { Write-Host ("      [INFO] No automatic update source defined for {0}; please update manually from the vendor website." -f $comp) -ForegroundColor Yellow }
            else { Write-Host ("      [BİLGİ] {0} için otomatik güncelleme kaynağı tanımlı değil; üretici sitesinden manuel güncellenmelidir." -f $comp) -ForegroundColor Yellow }
            $results.Add([PSCustomObject]@{
                KB              = $comp
                Title           = $t.ServiceName
                Status          = 'Manuel Gerekli'
                ExitCode        = -1
                RestartRequired = $false
                RestartLabel    = $rstLabel
                LocalFiles      = @()
                Message         = $(if ($isEn) { "No automatic winget package ($($t.Remediation))" } else { "Otomatik winget paketi yok ($($t.Remediation))" })
            })
            continue
        }

        if ($WhatIfInstall) {
            if ($isEn) { Write-Host ("      [WHAT-IF] Would run: winget upgrade --id {0} --exact --silent" -f $wingetId) -ForegroundColor DarkGray }
            else { Write-Host ("      [TEST MODU] winget upgrade --id {0} --exact --silent çalıştırılacak." -f $wingetId) -ForegroundColor DarkGray }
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
            if ($isEn) { Write-Host '      [WARN] winget.exe not found on this system; automatic 3rd-party update skipped.' -ForegroundColor Yellow }
            else { Write-Host '      [UYARI] winget.exe sistemde bulunamadı; otomatik 3. parti güncelleme yapılamadı.' -ForegroundColor Yellow }
            $results.Add([PSCustomObject]@{
                KB              = $comp
                Title           = "winget: $wingetId"
                Status          = 'Winget Yok'
                ExitCode        = -1
                RestartRequired = $false
                RestartLabel    = $rstLabel
                LocalFiles      = @()
                Message         = $(if ($isEn) { 'winget.exe not found on system' } else { 'Sistemde winget.exe bulunamadı' })
            })
            continue
        }

        try {
            $argsList = "upgrade --id `"$wingetId`" --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity"
            if ($isEn) { Write-Host ("      Running : winget {0}" -f $argsList) -ForegroundColor Gray }
            else { Write-Host ("      Çalıştırılıyor: winget {0}" -f $argsList) -ForegroundColor Gray }
            $proc = Start-Process -FilePath 'winget.exe' -ArgumentList $argsList -Wait -PassThru -ErrorAction Stop
            $code = $proc.ExitCode

            $st = 'Kuruldu'
            $msg = if ($isEn) { "Updated via winget ($wingetId)" } else { "winget ile güncellendi ($wingetId)" }
            $needsRst = $false

            switch ($code) {
                0 {
                    $st = 'Kuruldu'
                    $msg = if ($isEn) { "Updated via winget ($wingetId)" } else { "winget ile güncellendi ($wingetId)" }
                    if ($requiresRestart) { $needsRst = $true }
                }
                3010 {
                    $st = 'Kuruldu (Restart Gerekli)'
                    $msg = if ($isEn) { 'Updated - restart required (Code: 3010)' } else { 'Güncellendi - yeniden başlatma gerekli (Kod: 3010)' }
                    $needsRst = $true
                }
                -1978335189 {
                    # APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE (0x8A15002B)
                    $st = 'Zaten Güncel'
                    $msg = if ($isEn) { 'No newer version found on winget' } else { 'winget üzerinde daha yeni bir sürüm bulunmadı' }
                }
                default {
                    $st = 'Hata'
                    $msg = if ($isEn) { "winget exit code: $code" } else { "winget çıkış kodu: $code" }
                }
            }

            if ($needsRst) {
                $anyReboot = $true
                $rebootTargets.Add($comp)
            }

            $c = if ($st -like 'Kuruldu*') { 'Green' } elseif ($st -eq 'Zaten Güncel') { 'Cyan' } else { 'Red' }
            $stEn = switch ($st) {
                'Kuruldu'                   { 'Installed' }
                'Kuruldu (Restart Gerekli)' { 'Installed (Restart Required)' }
                'Zaten Güncel'              { 'Already Up-to-Date' }
                default                     { 'Error' }
            }
            if ($isEn) { Write-Host ("      Result  : [{0}] {1}" -f $stEn, $msg) -ForegroundColor $c }
            else { Write-Host ("      Sonuç    : [{0}] {1}" -f $st, $msg) -ForegroundColor $c }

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
            if ($isEn) { Write-Host ("      [ERROR] Failed to update {0}: {1}" -f $comp, $_.Exception.Message) -ForegroundColor Red }
            else { Write-Host ("      [HATA] {0} güncellenemedi: {1}" -f $comp, $_.Exception.Message) -ForegroundColor Red }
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
