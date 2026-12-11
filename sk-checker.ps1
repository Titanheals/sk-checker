#Requires -Version 5.1
<#
.SYNOPSIS
    Sk Updater - Windows Sürüm, Build, OS CVE/KB ve Servis CVE Kontrol CLI Aracı
.DESCRIPTION
    1. Giriş ekranında Sk Updater banner'ını ve özet kullanım bilgisini gösterir, başlamadan önce onay alır.
    2. Windows işletim sisteminin sürüm, build ve UBR (Update Build Revision) bilgilerini tespit eder.
    3. Microsoft MSRC CVRF v3.0 API'si üzerinden mevcut işletim sistemini etkileyen CVE kayıtlarını
       ve ilgili KB güncellemelerini bularak sistemin güncel olup olmadığını denetler.
    4. Makinedeki Win32 servislerini (Microsoft ve 3. parti) tarar; Microsoft servislerini MSRC
       verileriyle, 3. parti servisleri ise NIST NVD API v2.0 sürüm aralığı analiziyle CVE kontrolünden geçirir.
    5. İşlem tamamlandığında her CVE kodunu çözen ilgili KB güncellemesini özet tablo halinde sunar.
.PARAMETER Yes
    Giriş ekranındaki onay sorusunu atlayarak taramayı doğrudan başlatır (otomasyon/betik kullanımı için).
.PARAMETER SkipCve
    İşletim sistemi MSRC CVE/KB kontrolünü atlar.
.PARAMETER SkipServices
    Makinedeki servis envanteri ve servis bazlı CVE kontrolünü atlar.
.PARAMETER OnlyActiveServices
    Yalnızca çalışan/aktif servisleri inceler.
.PARAMETER SkipNvd
    3. parti servisler için NVD API v2.0 sorgusunu atlar (yalnızca yerel envanter ve MSRC eşleşmesi yapılır).
.PARAMETER MaxNvdServices
    NVD API üzerinden sorgulanacak maksimum benzersiz 3. parti ürün sayısı (varsayılan: 5).
.PARAMETER NvdApiKey
    İsteğe bağlı NIST NVD API anahtarı (rate limit artırımı için).
.PARAMETER OfflineNvdFile
    İnternet erişimi olmadan yerel bir NVD API v2.0 JSON dosyasından 3. parti servis CVE kontrolü yapar.
.PARAMETER Months
    MSRC üzerinden taranacak son aylık bülten sayısı (varsayılan: 1).
.PARAMETER ReleaseId
    Belirli MSRC bülten kimliklerini tarar (ör. '2026-Dec', '2026-Nov').
.PARAMETER CveId
    Belirli bir CVE koduna göre filtreler (ör. 'CVE-2026-105519').
.PARAMETER Severity
    Önem derecesine göre filtreler ('Critical', 'Important', 'Moderate', 'Low').
.PARAMETER OnlyMissing
    Yalnızca sistemde eksik (yamalanmamış) olan CVE kayıtlarını listeler.
.PARAMETER ProductFilter
    Otomatik işletim sistemi eşleştirmesi yerine özel MSRC ürün filtresi (regex) kullanır.
.PARAMETER OfflineFile
    İnternet erişimi olmadan yerel bir MSRC CVRF JSON dosyasından OS CVE analizi yapar.
.PARAMETER NoCache
    24 saatlik yerel önbelleği atlayıp güncel veriyi indirir.
.PARAMETER MaxCveRows
    Konsol tablosunda gösterilecek maksimum CVE satırı (0 = tümü, varsayılan: 25).
.PARAMETER MinBuild
    İsteğe bağlı minimum Windows Build numarası kontrolü (ör. 22621).
.PARAMETER MinUbr
    MinBuild ile birlikte kontrol edilecek minimum UBR değeri (varsayılan: 0).
.PARAMETER Json
    Çıktıyı JSON formatında döndürür (banner ve onay ekranı otomatik atlanır).
.PARAMETER Raw
    Çıktıyı ham PowerShell nesnesi olarak döndürür (banner ve onay ekranı otomatik atlanır).
.EXAMPLE
    .\sk-checker.ps1
.EXAMPLE
    .\sk-checker.ps1 -Yes -OnlyMissing
.EXAMPLE
    .\sk-checker.ps1 -OnlyMissing -OnlyActiveServices
.EXAMPLE
    .\sk-checker.ps1 -SkipNvd -OnlyMissing -Yes
#>
[CmdletBinding()]
param(
    [Alias('AutoConfirm', 'Force')]
    [switch]$Yes,

    [switch]$SkipCve,

    [switch]$SkipServices,

    [switch]$OnlyActiveServices,

    [switch]$SkipNvd,

    [ValidateRange(0, 50)]
    [int]$MaxNvdServices = 5,

    [string]$NvdApiKey,

    [string]$OfflineNvdFile,

    [ValidateRange(1, 24)]
    [int]$Months = 1,

    [string[]]$ReleaseId,

    [string]$CveId,

    [ValidateSet('Critical', 'Important', 'Moderate', 'Low')]
    [string[]]$Severity,

    [switch]$OnlyMissing,

    [string]$ProductFilter,

    [string]$OfflineFile,

    [switch]$NoCache,

    [ValidateRange(0, 10000)]
    [int]$MaxCveRows = 0,

    [int]$MinBuild,

    [int]$MinUbr = 0,

    [switch]$SkipMenu,

    [switch]$SkipUpdatePrompt,

    [switch]$AutoInstall,

    [switch]$DownloadOnly,

    [switch]$WhatIfInstall,

    [switch]$NoRestart,

    [switch]$Json,

    [switch]$Raw
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Türkçe karakterlerin konsolda doğru görüntülenmesi için UTF-8 kodlamasını ayarla
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
}
catch {
    # Yönlendirilmiş veya başsız (headless) ortamlarda yoksay
}

function Import-Utf8Module {
    param([Parameter(Mandatory = $true)][string]$Path)
    $rawCode = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    $modName = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    $existing = Get-Module -Name $modName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-Module -Name $modName -Force -ErrorAction SilentlyContinue
    }
    $sb = [scriptblock]::Create($rawCode)
    $mod = New-Module -Name $modName -ScriptBlock $sb
    $null = Import-Module -ModuleInfo $mod -Force -Global -Verbose:$false
}

$uiModulePath = Join-Path -Path $PSScriptRoot -ChildPath 'modules\ConsoleUI.psm1'
$sysModulePath = Join-Path -Path $PSScriptRoot -ChildPath 'modules\SystemInfo.psm1'
$cveModulePath = Join-Path -Path $PSScriptRoot -ChildPath 'modules\CveChecker.psm1'
$svcModulePath = Join-Path -Path $PSScriptRoot -ChildPath 'modules\ServiceCveChecker.psm1'
$catModulePath = Join-Path -Path $PSScriptRoot -ChildPath 'modules\CatalogUpdater.psm1'

Import-Utf8Module -Path $uiModulePath
Import-Utf8Module -Path $sysModulePath
Import-Utf8Module -Path $cveModulePath
Import-Utf8Module -Path $svcModulePath
Import-Utf8Module -Path $catModulePath

$isInteractiveOutput = (-not $Json) -and (-not $Raw)

# Giriş banner'ı ve kullanıcı onayı
if ($isInteractiveOutput) {
    Show-SkUpdaterBanner -Version '1.0'

    if (-not $Yes) {
        $confirmed = Confirm-SkUpdaterStart
        if (-not $confirmed) {
            exit 0
        }
    }
}

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$isVerbose = $PSBoundParameters.ContainsKey('Verbose')
$cacheDir = Join-Path -Path $PSScriptRoot -ChildPath 'cache'

# 1. OS and build detection
if ($isInteractiveOutput) {
    Write-SkUpdaterStep -StepNumber 1 -TotalSteps 3 -Phase 'System'
}
$versionInfo = Get-WindowsVersionInfo -Verbose:$isVerbose

if ($isInteractiveOutput) {
    Show-WindowsVersionInfo -VersionInfo $versionInfo
    if ($PSBoundParameters.ContainsKey('MinBuild')) {
        $meetsRequirement = Test-WindowsMinimumBuild -MinBuild $MinBuild -MinUbr $MinUbr -VersionInfo $versionInfo
        Write-SkUpdaterMinBuildStatus -MeetsRequirement $meetsRequirement -MinBuild $MinBuild -MinUbr $MinUbr -CurrentFullBuild $versionInfo.FullBuild
    }
}

# 2. OS MSRC CVE and KB check
$cveReport = $null
$cveError = $null

if (-not $SkipCve) {
    if ($isInteractiveOutput) {
        Write-SkUpdaterStep -StepNumber 2 -TotalSteps 3 -Phase 'OsCve'
    }

    $cveParams = @{
        VersionInfo = $versionInfo
        Months      = $Months
        CacheDir    = $cacheDir
        Verbose     = $isVerbose
    }
    if ($ReleaseId) { $cveParams['ReleaseId'] = $ReleaseId }
    if ($CveId) { $cveParams['CveId'] = $CveId }
    if ($Severity) { $cveParams['Severity'] = $Severity }
    if ($OnlyMissing) { $cveParams['OnlyMissing'] = $true }
    if ($ProductFilter) { $cveParams['ProductFilter'] = $ProductFilter }
    if ($OfflineFile) { $cveParams['OfflineFile'] = $OfflineFile }
    if ($NoCache) { $cveParams['NoCache'] = $true }

    try {
        $cveReport = Get-WindowsCveReport @cveParams
    }
    catch {
        $cveError = $_.Exception.Message
    }
}

# 3. Local services inventory and service CVE check
$serviceReport = $null
$serviceError = $null

if (-not $SkipServices) {
    if ($isInteractiveOutput) {
        Write-SkUpdaterStep -StepNumber 3 -TotalSteps 3 -Phase 'Services'
    }

    $svcParams = @{
        MaxNvdServices = $MaxNvdServices
        CacheDir       = $cacheDir
        Verbose        = $isVerbose
    }
    if ($cveReport) { $svcParams['OsCveReport'] = $cveReport }
    if ($OnlyActiveServices) { $svcParams['OnlyActiveServices'] = $true }
    if ($OnlyMissing) { $svcParams['OnlyMissing'] = $true }
    if ($SkipNvd) { $svcParams['SkipNvd'] = $true }
    if ($NvdApiKey) { $svcParams['NvdApiKey'] = $NvdApiKey }
    if ($OfflineNvdFile) { $svcParams['OfflineNvdFile'] = $OfflineNvdFile }
    if ($NoCache) { $svcParams['NoCache'] = $true }

    try {
        $serviceReport = Get-ServiceCveReport @svcParams
    }
    catch {
        $serviceError = $_.Exception.Message
    }
}

$stopwatch.Stop()

$resultBundle = [PSCustomObject]@{
    SystemInfo       = $versionInfo
    CveReport        = $cveReport
    CveError         = $cveError
    ServiceCveReport = $serviceReport
    ServiceCveError  = $serviceError
    ElapsedSeconds   = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 2)
}

if ($Json) {
    $resultBundle | ConvertTo-Json -Depth 6
    if ($cveError -or $serviceError) { exit 2 }
    exit 0
}

if ($Raw) {
    $resultBundle
    if ($cveError -or $serviceError) { exit 2 }
    exit 0
}

if (-not $SkipCve -and $cveError) {
    Write-SkUpdaterError -Scope 'OsCve' -Message $cveError
}

if (-not $SkipServices -and $serviceError) {
    Write-SkUpdaterError -Scope 'Services' -Message $serviceError
}

# Compact completion summary (Missing CVE -> KB + Restart + Missing Service CVEs)
Show-SkUpdaterCompletionSummary -CveReport $cveReport -ServiceReport $serviceReport -Elapsed $stopwatch.Elapsed

function Invoke-SkUpdaterAutoUpdate {
    param([bool]$SkipConfirm = $false)

    $requiredKbs = @(if ($cveReport -and $cveReport.RequiredKbs) { $cveReport.RequiredKbs })
    $serviceTargets = @(if ($serviceReport -and $serviceReport.PSObject.Properties['UpdatableThirdParty'] -and $serviceReport.UpdatableThirdParty) { $serviceReport.UpdatableThirdParty })

    $isAdmin = Test-IsAdministrator
    $shouldInstall = if ($SkipConfirm) {
        ($requiredKbs.Count -gt 0 -or $serviceTargets.Count -gt 0)
    }
    else {
        Confirm-SkUpdaterCatalogInstall -RequiredKbs $requiredKbs -ServiceTargets $serviceTargets -IsAdmin $isAdmin
    }

    if (-not $shouldInstall) {
        return
    }

    $combinedResults = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $allRebootItems = New-Object 'System.Collections.Generic.List[string]'
    $anyReboot = $false
    $totalInstalled = 0
    $totalAlready = 0
    $totalFailed = 0

    if ($requiredKbs.Count -gt 0) {
        $downloadDir = Join-Path -Path $PSScriptRoot -ChildPath 'downloads'
        $kbReport = Install-CatalogKbUpdates `
            -RequiredKbs $requiredKbs `
            -VersionInfo $versionInfo `
            -DownloadDir $downloadDir `
            -DownloadOnly:$DownloadOnly `
            -WhatIfInstall:$WhatIfInstall `
            -Verbose:$isVerbose

        foreach ($r in @($kbReport.Results)) { $combinedResults.Add($r) }
        $totalInstalled += $kbReport.InstalledCount
        $totalAlready += $kbReport.AlreadyInstalledCount
        $totalFailed += $kbReport.FailedCount
        if ($kbReport.RebootRequired) {
            $anyReboot = $true
            foreach ($rk in @($kbReport.RebootRequiredKbs)) { $allRebootItems.Add($rk) }
        }
    }

    if ($serviceTargets.Count -gt 0 -and -not $DownloadOnly) {
        $svcInstallReport = Install-ThirdPartyServiceUpdates `
            -ServiceTargets $serviceTargets `
            -WhatIfInstall:$WhatIfInstall `
            -Verbose:$isVerbose

        foreach ($r in @($svcInstallReport.Results)) { $combinedResults.Add($r) }
        $totalInstalled += $svcInstallReport.InstalledCount
        $totalAlready += $svcInstallReport.AlreadyInstalledCount
        $totalFailed += $svcInstallReport.FailedCount
        if ($svcInstallReport.RebootRequired) {
            $anyReboot = $true
            foreach ($rk in @($svcInstallReport.RebootRequiredKbs)) { $allRebootItems.Add($rk) }
        }
    }

    $mergedReport = [PSCustomObject]@{
        Results               = @($combinedResults)
        InstalledCount        = $totalInstalled
        AlreadyInstalledCount = $totalAlready
        FailedCount           = $totalFailed
        RebootRequired        = $anyReboot
        RebootRequiredKbs     = @($allRebootItems)
    }

    Show-CatalogInstallSummary -InstallReport $mergedReport

    if ($mergedReport.RebootRequired -and -not $DownloadOnly -and -not $NoRestart) {
        $doRestart = Confirm-SkUpdaterRestart -RebootKbs $mergedReport.RebootRequiredKbs
        if ($doRestart) {
            if ($WhatIfInstall) {
                Write-Host '  [TEST MODU] Restart-Computer simulasyon nedeniyle calistirilmadi.' -ForegroundColor Cyan
            }
            else {
                Restart-Computer -Force
            }
        }
    }
}

if ($AutoInstall -and -not $SkipUpdatePrompt) {
    Invoke-SkUpdaterAutoUpdate -SkipConfirm $true
}
elseif (-not $SkipMenu) {
    while ($true) {
        $choice = Show-SkUpdaterMenu -CveReport $cveReport -ServiceReport $serviceReport
        switch ($choice) {
            '1' {
                Invoke-SkUpdaterAutoUpdate -SkipConfirm $false
            }
            '2' {
                if ($cveReport) {
                    Show-WindowsCveReport -CveReport $cveReport -MaxCveRows $MaxCveRows
                }
                else {
                    Write-SkUpdaterError -Scope 'OsCve' -Message $(if ($cveError) { $cveError } else { 'OS CVE taramasi atlandi.' })
                }
            }
            '3' {
                if ($serviceReport) {
                    Show-ServiceCveReport -ServiceReport $serviceReport -MaxRows $MaxCveRows
                }
                else {
                    Write-SkUpdaterError -Scope 'Services' -Message $(if ($serviceError) { $serviceError } else { 'Servis taramasi atlandi.' })
                }
            }
            '4' {
                if ($serviceReport) {
                    Show-ThirdPartyServiceInventory -ServiceReport $serviceReport -MaxRows 0
                }
                else {
                    Write-SkUpdaterError -Scope 'Services' -Message $(if ($serviceError) { $serviceError } else { 'Servis taramasi atlandi.' })
                }
            }
            '5' {
                if ($cveReport) {
                    Show-PatchedWindowsCves -CveReport $cveReport -MaxRows 0
                }
                else {
                    Write-SkUpdaterError -Scope 'OsCve' -Message $(if ($cveError) { $cveError } else { 'OS CVE taramasi atlandi.' })
                }
            }
            '0' {
                break
            }
        }
        if ($choice -eq '0') { break }
    }
}

if ($cveError -or $serviceError) {
    exit 2
}
