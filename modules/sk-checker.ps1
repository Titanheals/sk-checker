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
.PARAMETER SkipContainers
    Docker, Podman ve Kubernetes konteyner CVE kontrolünü atlar.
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
.PARAMETER Remote
    Uzak bilgisayar tarama modunu (WinRM) etkinleştirir. Virgülle ayrılmış birden fazla IP adresine eşzamanlı bağlanır.
.PARAMETER Targets
    Uzak tarama yapılacak IP adresleri veya makine adları (virgülle ayrılmış string veya dizi, ör. '192.168.1.10,192.168.1.11').
.PARAMETER Credential
    Uzak bağlantı için isteğe bağlı PSCredential nesnesi. Verilmezse kullanıcı adı ve şifre elle istenir.
.PARAMETER ThrottleLimit
    Aynı anda paralel bağlanılacak maksimum uzak bilgisayar sayısı (varsayılan: 16).
.PARAMETER UseSSL
    WinRM bağlantısını HTTPS (varsayılan port 5986) üzerinden kurar.
.PARAMETER Port
    İsteğe bağlı özel WinRM portu (0 = varsayılan 5985 HTTP / 5986 HTTPS).
.PARAMETER Authentication
    WinRM kimlik doğrulama yöntemi ('Default', 'Negotiate', 'Basic', 'Credssp', 'Kerberos').
.PARAMETER RemoteTimeoutSeconds
    Her uzak bilgisayar için WinRM işlem zaman aşımı (saniye, varsayılan: 90).
.PARAMETER Schedule
    Windows Task Scheduler zamanlanmış görev ve isteğe bağlı SMTP kurulum sihirbazını açar.
.PARAMETER SendMail
    Tarama tamamlandığında doğrulanmış SMTP ayarları varsa raporu e-posta ile gönderir.
.PARAMETER Json
    Çıktıyı JSON formatında döndürür (banner ve onay ekranı otomatik atlanır).
.PARAMETER Raw
    Çıktıyı ham PowerShell nesnesi olarak döndürür (banner ve onay ekranı otomatik atlanır).
.EXAMPLE
    .\start.cmd
.EXAMPLE
    .\start.cmd -Remote
.EXAMPLE
    .\start.cmd -Remote -Targets '192.168.1.10,192.168.1.11'
.EXAMPLE
    .\modules\sk-checker.ps1 -Yes -OnlyMissing
.EXAMPLE
    .\modules\sk-checker.ps1 -OnlyMissing -OnlyActiveServices
.EXAMPLE
    .\modules\sk-checker.ps1 -SkipNvd -OnlyMissing -Yes
#>
[CmdletBinding()]
param(
    [Alias('AutoConfirm', 'Force')]
    [switch]$Yes,

    [switch]$SkipCve,

    [switch]$SkipServices,

    [switch]$SkipContainers,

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

    [switch]$AutoUpdateContainers,

    [switch]$DownloadOnly,

    [switch]$WhatIfInstall,

    [switch]$NoRestart,

    [switch]$Remote,

    [Alias('ComputerName', 'IP', 'Hosts')]
    [string[]]$Targets,

    [PSCredential]$Credential,

    [ValidateRange(1, 64)]
    [int]$ThrottleLimit = 16,

    [switch]$UseSSL,

    [ValidateRange(0, 65535)]
    [int]$Port = 0,

    [ValidateSet('Default', 'Negotiate', 'Basic', 'Credssp', 'Kerberos')]
    [string]$Authentication = 'Default',

    [ValidateRange(10, 600)]
    [int]$RemoteTimeoutSeconds = 90,

    [ValidateSet('tr', 'en')]
    [string]$Language = 'tr',

    [switch]$Schedule,

    [switch]$ScheduledRun,

    [switch]$SendMail,

    [string]$DmzServer,

    [string]$DmzToken,

    [switch]$DirectInternet,

    [switch]$DmzServerMenu,

    [switch]$DmzSync,

    [ValidateSet('', 'All', 'WindowsFast', 'Windows', 'LinuxFast', 'Linux', 'NvdCore')]
    [string]$DmzProfile = '',

    [int]$MsrcMonths = 0,

    [string]$OsvEcosystems = '',

    [ValidateSet('', 'all', 'core', 'windows', 'linux')]
    [string]$NvdScope = '',

    [switch]$SkipMsrc,

    [switch]$SkipOsv,

    [switch]$DmzServe,

    [switch]$ManualCveMenu,

    [string]$ImportCve,

    [string]$ExportCveBundle,

    [switch]$LocalCveDb,

    [switch]$Json,

    [switch]$Raw
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

trap {
    if ($ScheduledRun) {
        try {
            $errLogDir = Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'logs'
            if (-not (Test-Path -Path $errLogDir -PathType Container)) {
                [void](New-Item -Path $errLogDir -ItemType Directory -Force)
            }
            $errFile = Join-Path -Path $errLogDir -ChildPath ("sk-checker-windows-error-{0}.log" -f (Get-Date).ToString('yyyyMMdd_HHmmss'))
            $who = try { [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { 'Unknown' }
            $errMsg = "Sk-Checker ScheduledRun Hatasi ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))`r`nKullanici : $who`r`nHata      : $($_.Exception.Message)`r`nKonum     : $($_.InvocationInfo.PositionMessage)`r`n$($_.ScriptStackTrace)"
            [System.IO.File]::WriteAllText($errFile, $errMsg, [System.Text.Encoding]::UTF8)
        }
        catch { }
    }
    break
}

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

$modulesDir = $PSScriptRoot
$rootDir = Split-Path -Parent $PSScriptRoot

$uiModulePath = Join-Path -Path $modulesDir -ChildPath 'ConsoleUI.psm1'
$sysModulePath = Join-Path -Path $modulesDir -ChildPath 'SystemInfo.psm1'
$cveModulePath = Join-Path -Path $modulesDir -ChildPath 'CveChecker.psm1'
$svcModulePath = Join-Path -Path $modulesDir -ChildPath 'ServiceCveChecker.psm1'
$catModulePath = Join-Path -Path $modulesDir -ChildPath 'CatalogUpdater.psm1'
$ctrModulePath = Join-Path -Path $modulesDir -ChildPath 'ContainerChecker.psm1'
$remModulePath = Join-Path -Path $modulesDir -ChildPath 'RemoteScanner.psm1'
$dmzModulePath = Join-Path -Path $modulesDir -ChildPath 'DmzServer.psm1'
$schModulePath = Join-Path -Path $modulesDir -ChildPath 'SchedulerSmtp.psm1'

Import-Utf8Module -Path $uiModulePath
Import-Utf8Module -Path $sysModulePath
Import-Utf8Module -Path $cveModulePath
Import-Utf8Module -Path $svcModulePath
Import-Utf8Module -Path $catModulePath
Import-Utf8Module -Path $ctrModulePath
Import-Utf8Module -Path $remModulePath
Import-Utf8Module -Path $dmzModulePath
Import-Utf8Module -Path $schModulePath

if ($ScheduledRun) {
    $Yes = $true
    $SkipMenu = $true
    $NoRestart = $true
    if (-not $SkipUpdatePrompt) {
        $AutoInstall = $true
        if (-not $SkipContainers) { $AutoUpdateContainers = $true }
    }
    else {
        $AutoInstall = $false
        $AutoUpdateContainers = $false
    }
}

$isInteractiveOutput = (-not $Json) -and (-not $Raw) -and (-not $ScheduledRun)
$isVerbose = $PSBoundParameters.ContainsKey('Verbose')
$cacheDir = Join-Path -Path $rootDir -ChildPath 'cache'
$logsDir = Join-Path -Path $rootDir -ChildPath 'logs'

$langExplicit = $PSBoundParameters.ContainsKey('Language')
$savedLang = Get-SkLangConfig -RootDir $rootDir
if ($langExplicit) {
    $env:SK_LANG = $Language.ToLowerInvariant()
}
elseif ($savedLang) {
    $env:SK_LANG = $savedLang
}
else {
    $env:SK_LANG = 'tr'
}

$runRemoteMode = [bool]($Remote -or ($Targets -and $Targets.Count -gt 0))

if ($DmzSync) {
    $dmzSyncParams = @{ RootDir = $rootDir }
    switch ($DmzProfile) {
        'WindowsFast' {
            $dmzSyncParams['MsrcMonths'] = 3
            $dmzSyncParams['SkipOsv'] = $true
            $dmzSyncParams['SkipNvd'] = $true
        }
        'Windows' {
            $dmzSyncParams['MsrcMonths'] = 12
            $dmzSyncParams['SkipOsv'] = $true
            $dmzSyncParams['SkipNvd'] = $false
            $dmzSyncParams['NvdScope'] = 'windows'
        }
        'LinuxFast' {
            $dmzSyncParams['SkipMsrc'] = $true
            $dmzSyncParams['SkipNvd'] = $true
        }
        'Linux' {
            $dmzSyncParams['SkipMsrc'] = $true
            $dmzSyncParams['SkipNvd'] = $false
            $dmzSyncParams['NvdScope'] = 'linux'
        }
        'NvdCore' {
            $dmzSyncParams['SkipMsrc'] = $true
            $dmzSyncParams['SkipOsv'] = $true
            $dmzSyncParams['SkipNvd'] = $false
            $dmzSyncParams['NvdScope'] = 'core'
        }
        'All' {
            $dmzSyncParams['SkipMsrc'] = $false
            $dmzSyncParams['SkipOsv'] = $false
            $dmzSyncParams['SkipNvd'] = $false
            $dmzSyncParams['NvdScope'] = 'all'
        }
    }
    if ($MsrcMonths -gt 0) { $dmzSyncParams['MsrcMonths'] = $MsrcMonths }
    if (-not [string]::IsNullOrWhiteSpace($OsvEcosystems)) { $dmzSyncParams['OsvEcosystems'] = $OsvEcosystems }
    if (-not [string]::IsNullOrWhiteSpace($NvdScope)) { $dmzSyncParams['NvdScope'] = $NvdScope }
    if ($PSBoundParameters.ContainsKey('SkipMsrc')) { $dmzSyncParams['SkipMsrc'] = [bool]$SkipMsrc }
    if ($PSBoundParameters.ContainsKey('SkipOsv')) { $dmzSyncParams['SkipOsv'] = [bool]$SkipOsv }
    if ($PSBoundParameters.ContainsKey('SkipNvd')) { $dmzSyncParams['SkipNvd'] = [bool]$SkipNvd }
    $null = Sync-SkDmzCveRepository @dmzSyncParams
    exit 0
}

if ($DmzServe) {
    $dmzPidFile = Join-Path -Path (Join-Path -Path $rootDir -ChildPath 'config') -ChildPath 'dmz-server.pid'
    $dmzStopFile = Join-Path -Path (Join-Path -Path $rootDir -ChildPath 'config') -ChildPath 'dmz-server.stop'
    $rc = Start-SkDmzHttpServer -RootDir $rootDir -PidFile $dmzPidFile -StopFile $dmzStopFile
    exit $rc
}

if (-not [string]::IsNullOrWhiteSpace($ImportCve)) {
    $null = Import-SkManualCveSource -RootDir $rootDir -SourcePath $ImportCve
    exit 0
}

if (-not [string]::IsNullOrWhiteSpace($ExportCveBundle)) {
    $okExp = Export-SkOfflineCveBundle -RootDir $rootDir -OutputPath $ExportCveBundle
    if ($okExp) { exit 0 } else { exit 1 }
}

if ($ManualCveMenu) {
    if ($isInteractiveOutput) {
        if (-not $langExplicit -and -not $savedLang) {
            $env:SK_LANG = Select-SkUpdaterLanguage -RootDir $rootDir
        }
        Show-SkUpdaterBanner -Version '3.0'
    }
    Invoke-WindowsManualCveMenu -RootDir $rootDir
    exit 0
}

if ($DmzServerMenu) {
    if ($isInteractiveOutput) {
        if (-not $langExplicit -and -not $savedLang) {
            $env:SK_LANG = Select-SkUpdaterLanguage -RootDir $rootDir
        }
        Show-SkUpdaterBanner -Version '3.0'
    }
    Invoke-WindowsDmzServerMenu -RootDir $rootDir
    exit 0
}

if ($Schedule) {
    if ($isInteractiveOutput) {
        if (-not $langExplicit -and -not $savedLang) {
            $env:SK_LANG = Select-SkUpdaterLanguage -RootDir $rootDir
        }
        Show-SkUpdaterBanner -Version '3.0'
    }
    Invoke-WindowsScheduleWizard -RootDir $rootDir
    exit 0
}

# Giris dil secimi (ilk acilista), banner, calisma turu / DMZ / dil degistirme ve sunucu modu secimi
$dmzPromptedInteractive = $false
if ($isInteractiveOutput) {
    if (-not $Yes -and -not $langExplicit -and -not $savedLang) {
        $env:SK_LANG = Select-SkUpdaterLanguage -RootDir $rootDir
    }
    while ($true) {
        Show-SkUpdaterBanner -Version '3.0'
        if ($runRemoteMode -or $Yes) {
            break
        }
        $execType = Select-SkUpdaterExecutionType
        if ($execType -eq 'Exit') {
            exit 0
        }
        if ($execType -eq 'ChangeLang') {
            $env:SK_LANG = Select-SkUpdaterLanguage -RootDir $rootDir
            continue
        }
        if ($execType -eq 'DmzServer') {
            Invoke-WindowsDmzServerMenu -RootDir $rootDir
            continue
        }
        if ($execType -eq 'ManualCve') {
            Invoke-WindowsManualCveMenu -RootDir $rootDir
            continue
        }
        if ($execType -eq 'Schedule') {
            Invoke-WindowsScheduleWizard -RootDir $rootDir
            exit 0
        }

        if (-not $DirectInternet -and -not $LocalCveDb -and [string]::IsNullOrWhiteSpace($DmzServer)) {
            $netModeObj = Select-SkNetworkMode -RootDir $rootDir -Context 'Once'
            if ($null -eq $netModeObj) {
                continue
            }
            $dmzPromptedInteractive = $true
        }

        $selectedMode = Select-SkUpdaterMode
        if ($selectedMode -eq 'Exit') {
            exit 0
        }
        if ($selectedMode -eq 'Remote') {
            $runRemoteMode = $true
        }
        break
    }
}

if (-not $dmzPromptedInteractive) {
    $null = Set-SkDmzEnvironment -RootDir $rootDir -DmzServer $DmzServer -DmzToken $DmzToken -DirectInternet:$DirectInternet -LocalCveDb:$LocalCveDb
}

if ($env:SK_NET_MODE -eq 'local_manual') {
    if (-not (Start-SkLocalOfflineDmz -RootDir $rootDir)) {
        exit 1
    }
    $null = Register-EngineEvent -SourceIdentifier ([System.Management.Automation.PsEngineEvent]::Exiting) -Action {
        try { Stop-SkLocalOfflineDmz } catch { }
    }
}

# ==============================================================================
# CAKISMA ONLEYICI TEKIL ORNEK KILIDI (Global Kernel Mutex - SYSTEM + Admin)
# ==============================================================================
$script:skInstanceMutex = $null
$script:skInstanceLockOwned = $false

function Enter-SkInstanceLock {
    param([string]$MutexName = 'Global\Sk-Checker-Instance-Lock')
    try {
        $sec = New-Object System.Security.AccessControl.MutexSecurity
        $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $admSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $usrSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::AuthenticatedUserSid, $null)
        foreach ($sid in @($sysSid, $admSid, $usrSid)) {
            $rule = New-Object System.Security.AccessControl.MutexAccessRule(
                $sid,
                [System.Security.AccessControl.MutexRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $sec.AddAccessRule($rule)
        }
        $createdNew = $false
        $mtx = New-Object System.Threading.Mutex($false, $MutexName, [ref]$createdNew, $sec)
    }
    catch [System.UnauthorizedAccessException] {
        return $false
    }
    catch {
        try {
            $mtx = New-Object System.Threading.Mutex($false, $MutexName)
        }
        catch [System.UnauthorizedAccessException] {
            return $false
        }
        catch {
            return $true
        }
    }

    $script:skInstanceMutex = $mtx
    try {
        $acquired = $mtx.WaitOne(0, $false)
        if ($acquired) {
            $script:skInstanceLockOwned = $true
            return $true
        }
        $mtx.Dispose()
        $script:skInstanceMutex = $null
        return $false
    }
    catch [System.Threading.AbandonedMutexException] {
        # Onceki surec beklenmedik sekilde sonlanmis -> kilit artik bizde
        $script:skInstanceLockOwned = $true
        return $true
    }
}

function Exit-SkInstanceLock {
    if ($script:skInstanceLockOwned -and $null -ne $script:skInstanceMutex) {
        try { $script:skInstanceMutex.ReleaseMutex() } catch { }
        $script:skInstanceLockOwned = $false
    }
    if ($null -ne $script:skInstanceMutex) {
        try { $script:skInstanceMutex.Dispose() } catch { }
        $script:skInstanceMutex = $null
    }
}

if (-not $runRemoteMode) {
    if (-not (Enter-SkInstanceLock)) {
        if ($Json) {
            ([PSCustomObject]@{ Status = 'Skipped'; Reason = 'AlreadyRunning' } | ConvertTo-Json -Compress)
        }
        elseif ($isInteractiveOutput) {
            if ($env:SK_LANG -eq 'en') {
                Write-Host '  [WARN] Another Sk-Checker (Windows) instance is already running. Skipping this run to avoid overlap.' -ForegroundColor Yellow
            }
            else {
                Write-Host '  [UYARI] Baska bir Sk-Checker (Windows) islemi halihazirda calisiyor. Cakismayi onlemek icin bu calistirma atlandi.' -ForegroundColor Yellow
            }
            Write-Host ''
        }
        exit 0
    }
    $null = Register-EngineEvent -SourceIdentifier ([System.Management.Automation.PsEngineEvent]::Exiting) -Action {
        try { Exit-SkInstanceLock } catch { }
    }
}

# ==============================================================================
# UZAK BİLGİSAYAR TARAMA MODU (REMOTE / ÇOKLU IP - WinRM)
# ==============================================================================
if ($runRemoteMode) {
    $resolvedTargets = @(Resolve-RemoteTargetInput -Targets $Targets -InteractiveOutput $isInteractiveOutput)
    if ($resolvedTargets.Count -eq 0) {
        exit 0
    }

    $remoteCred = $Credential
    if ($null -eq $remoteCred) {
        $remoteCred = Read-RemoteCredentialPrompt -InteractiveOutput $isInteractiveOutput
        if ($null -eq $remoteCred) {
            exit 0
        }
    }

    if ($isInteractiveOutput -and -not $Yes) {
        $confirmedRemote = Confirm-SkUpdaterStart -Mode 'Remote' -Targets $resolvedTargets -Username $remoteCred.UserName
        if (-not $confirmedRemote) {
            exit 0
        }
    }

    Confirm-WinRmTrustedHosts -Targets $resolvedTargets -UseSSL:$UseSSL -CredentialUser $remoteCred.UserName -InteractiveOutput $isInteractiveOutput

    $remoteScanParams = @{
        Targets            = $resolvedTargets
        Credential         = $remoteCred
        ModulesDir         = $modulesDir
        CacheDir           = $cacheDir
        SkipCve            = $SkipCve
        SkipServices       = $SkipServices
        SkipContainers     = $SkipContainers
        OnlyActiveServices = $OnlyActiveServices
        SkipNvd            = $SkipNvd
        MaxNvdServices     = $MaxNvdServices
        Months             = $Months
        OnlyMissing        = $OnlyMissing
        NoCache            = $NoCache
        MinBuild           = $MinBuild
        MinUbr             = $MinUbr
        CheckMinBuild      = $PSBoundParameters.ContainsKey('MinBuild')
        ThrottleLimit      = $ThrottleLimit
        Port               = $Port
        UseSSL             = $UseSSL
        Authentication     = $Authentication
        TimeoutSeconds     = $RemoteTimeoutSeconds
        InteractiveOutput  = $isInteractiveOutput
        Verbose            = $isVerbose
    }
    if ($NvdApiKey) { $remoteScanParams['NvdApiKey'] = $NvdApiKey }
    if ($OfflineNvdFile) { $remoteScanParams['OfflineNvdFile'] = $OfflineNvdFile }
    if ($ReleaseId) { $remoteScanParams['ReleaseId'] = $ReleaseId }
    if ($CveId) { $remoteScanParams['CveId'] = $CveId }
    if ($Severity) { $remoteScanParams['Severity'] = $Severity }
    if ($ProductFilter) { $remoteScanParams['ProductFilter'] = $ProductFilter }
    if ($OfflineFile) { $remoteScanParams['OfflineFile'] = $OfflineFile }

    $remoteBundle = Invoke-RemoteSkCheckerScan @remoteScanParams

    $hasRemoteErrors = ($remoteBundle.FailedCount -gt 0) -or (@($remoteBundle.Results | Where-Object { $_.CveError -or $_.ServiceCveError }).Count -gt 0)

    $remoteModeFlags = @()
    if ($OnlyMissing) { $remoteModeFlags += 'OnlyMissing' }
    if ($OnlyActiveServices) { $remoteModeFlags += 'OnlyActiveServices' }
    if ($UseSSL) { $remoteModeFlags += 'UseSSL' }
    if ($Json) { $remoteModeFlags += 'Json' }
    if ($Raw) { $remoteModeFlags += 'Raw' }
    $remoteFlagsText = if ($remoteModeFlags.Count -gt 0) { $remoteModeFlags -join ', ' } else { 'Normal' }

    if ($Json) {
        $null = Write-SkCheckerLogReport `
            -OutputDir $logsDir `
            -Mode 'Remote' `
            -Version '3.0' `
            -RemoteBundle $remoteBundle `
            -RemoteUsername $remoteCred.UserName `
            -ElapsedSeconds $remoteBundle.ElapsedSeconds `
            -ModeFlags $remoteFlagsText `
            -Silent $true
        $remoteBundle | ConvertTo-Json -Depth 6
        if ($hasRemoteErrors) { exit 2 }
        exit 0
    }

    if ($Raw) {
        $null = Write-SkCheckerLogReport `
            -OutputDir $logsDir `
            -Mode 'Remote' `
            -Version '3.0' `
            -RemoteBundle $remoteBundle `
            -RemoteUsername $remoteCred.UserName `
            -ElapsedSeconds $remoteBundle.ElapsedSeconds `
            -ModeFlags $remoteFlagsText `
            -Silent $true
        $remoteBundle
        if ($hasRemoteErrors) { exit 2 }
        exit 0
    }

    Show-RemoteScanSummary -RemoteBundle $remoteBundle

    if (-not $SkipMenu -and $remoteBundle.ConnectedCount -gt 0) {
        Show-RemoteInteractiveMenu -RemoteBundle $remoteBundle -MaxCveRows $MaxCveRows
    }

    $null = Write-SkCheckerLogReport `
        -OutputDir $logsDir `
        -Mode 'Remote' `
        -Version '3.0' `
        -RemoteBundle $remoteBundle `
        -RemoteUsername $remoteCred.UserName `
        -ElapsedSeconds $remoteBundle.ElapsedSeconds `
        -ModeFlags $remoteFlagsText `
        -Silent $false

    if ($hasRemoteErrors) {
        exit 2
    }
    exit 0
}

# Lokal sunucu için işleme başlama onayı
if ($isInteractiveOutput -and -not $Yes) {
    $confirmedLocal = Confirm-SkUpdaterStart -Mode 'Local'
    if (-not $confirmedLocal) {
        exit 0
    }
}

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

# 1. OS and build detection
if ($isInteractiveOutput) {
    Write-SkUpdaterStep -StepNumber 1 -TotalSteps 4 -Phase 'System'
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
        Write-SkUpdaterStep -StepNumber 2 -TotalSteps 4 -Phase 'OsCve'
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
        Write-SkUpdaterStep -StepNumber 3 -TotalSteps 4 -Phase 'Services'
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

# 4. Docker / Podman / Kubernetes container CVE check
$containerReport = $null
$containerError = $null

if (-not $SkipContainers) {
    if ($isInteractiveOutput) {
        Write-SkUpdaterStep -StepNumber 4 -TotalSteps 4 -Phase 'Containers'
    }

    $ctrParams = @{
        CacheDir = $cacheDir
        Verbose  = $isVerbose
    }
    if ($CveId) { $ctrParams['CveId'] = $CveId }
    if ($NoCache) { $ctrParams['NoCache'] = $true }

    try {
        $containerReport = Get-ContainerCveReport @ctrParams
    }
    catch {
        $containerError = $_.Exception.Message
    }
}

$stopwatch.Stop()

$resultBundle = [PSCustomObject]@{
    SystemInfo         = $versionInfo
    CveReport          = $cveReport
    CveError           = $cveError
    ServiceCveReport   = $serviceReport
    ServiceCveError    = $serviceError
    ContainerCveReport = $containerReport
    ContainerCveError  = $containerError
    ElapsedSeconds     = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 2)
}

$localModeFlags = @()
if ($ScheduledRun) { $localModeFlags += 'ScheduledRun' }
if ($WhatIfInstall) { $localModeFlags += 'WhatIfInstall' }
if ($DownloadOnly) { $localModeFlags += 'DownloadOnly' }
if ($AutoInstall) { $localModeFlags += 'AutoInstall' }
if ($AutoUpdateContainers) { $localModeFlags += 'AutoUpdateContainers' }
if ($NoRestart) { $localModeFlags += 'NoRestart' }
if ($OnlyMissing) { $localModeFlags += 'OnlyMissing' }
if ($Json) { $localModeFlags += 'Json' }
if ($Raw) { $localModeFlags += 'Raw' }
$localFlagsText = if ($localModeFlags.Count -gt 0) { $localModeFlags -join ', ' } else { 'Normal' }
$sessionUpdateReports = New-Object 'System.Collections.Generic.List[PSCustomObject]'
$sessionContainerUpdateReports = New-Object 'System.Collections.Generic.List[PSCustomObject]'
$appliedUpdateReasons = @{}
$appliedContainerReasons = @{}
$pendingRebootRequired = $false
$pendingRebootKbs = New-Object 'System.Collections.Generic.List[string]'
$localLogWritten = $false

function Save-LocalExecutionLog {
    param([bool]$Silent = $false)
    if ($script:localLogWritten) { return }
    $script:localLogWritten = $true
    $savedLogPath = Write-SkCheckerLogReport `
        -OutputDir $logsDir `
        -Mode 'Local' `
        -Version '3.0' `
        -VersionInfo $versionInfo `
        -CveReport $cveReport `
        -CveError $cveError `
        -ServiceReport $serviceReport `
        -ServiceError $serviceError `
        -ContainerReport $containerReport `
        -ContainerError $containerError `
        -ContainerUpdateReports @($sessionContainerUpdateReports) `
        -UpdateReports @($sessionUpdateReports) `
        -ElapsedSeconds $resultBundle.ElapsedSeconds `
        -ModeFlags $localFlagsText `
        -Silent $Silent

    if (($SendMail -or $ScheduledRun) -and $savedLogPath) {
        $osRebootPending = $false
        try {
            if ((Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
                $osRebootPending = $true
            }
        }
        catch { }

        Send-WindowsReportEmailIfEnabled `
            -RootDir $rootDir `
            -LogPath $savedLogPath `
            -VersionInfo $versionInfo `
            -CveReport $cveReport `
            -ServiceReport $serviceReport `
            -ContainerReport $containerReport `
            -UpdateReports @($sessionUpdateReports) `
            -ContainerUpdateReports @($sessionContainerUpdateReports) `
            -PendingRebootRequired ($script:pendingRebootRequired -or $osRebootPending) `
            -PendingRebootItems @($script:pendingRebootKbs) `
            -UpdateReasons $script:appliedUpdateReasons `
            -ContainerReasons $script:appliedContainerReasons `
            -ScanOnly ([bool]$SkipUpdatePrompt) `
            -Silent $Silent
    }
}

if ($Json) {
    Save-LocalExecutionLog -Silent $true
    $resultBundle | ConvertTo-Json -Depth 6
    if ($cveError -or $serviceError) { exit 2 }
    exit 0
}

if ($Raw) {
    Save-LocalExecutionLog -Silent $true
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

# Compact completion summary (Missing CVE -> KB + Restart + Missing Service CVEs + Containers)
Show-SkUpdaterCompletionSummary -VersionInfo $versionInfo -CveReport $cveReport -ServiceReport $serviceReport -ContainerReport $containerReport -Elapsed $stopwatch.Elapsed

function Invoke-SkUpdaterRescan {
    $rescanSw = [System.Diagnostics.Stopwatch]::StartNew()
    if ($isInteractiveOutput) {
        Write-PostUpdateRescanHeader
    }
    $script:versionInfo = Get-WindowsVersionInfo -Verbose:$isVerbose
    if (-not $SkipCve) {
        $rCveParams = @{
            VersionInfo = $script:versionInfo
            Months      = $Months
            CacheDir    = $cacheDir
            Verbose     = $isVerbose
        }
        if ($ReleaseId) { $rCveParams['ReleaseId'] = $ReleaseId }
        if ($CveId) { $rCveParams['CveId'] = $CveId }
        if ($Severity) { $rCveParams['Severity'] = $Severity }
        if ($OnlyMissing) { $rCveParams['OnlyMissing'] = $true }
        if ($ProductFilter) { $rCveParams['ProductFilter'] = $ProductFilter }
        if ($OfflineFile) { $rCveParams['OfflineFile'] = $OfflineFile }
        if ($NoCache) { $rCveParams['NoCache'] = $true }
        try { $script:cveReport = Get-WindowsCveReport @rCveParams; $script:cveError = $null } catch { $script:cveError = $_.Exception.Message }
    }
    if (-not $SkipServices) {
        $rSvcParams = @{
            MaxNvdServices = $MaxNvdServices
            CacheDir       = $cacheDir
            Verbose        = $isVerbose
        }
        if ($script:cveReport) { $rSvcParams['OsCveReport'] = $script:cveReport }
        if ($OnlyActiveServices) { $rSvcParams['OnlyActiveServices'] = $true }
        if ($OnlyMissing) { $rSvcParams['OnlyMissing'] = $true }
        if ($SkipNvd) { $rSvcParams['SkipNvd'] = $true }
        if ($NvdApiKey) { $rSvcParams['NvdApiKey'] = $NvdApiKey }
        if ($OfflineNvdFile) { $rSvcParams['OfflineNvdFile'] = $OfflineNvdFile }
        if ($NoCache) { $rSvcParams['NoCache'] = $true }
        try { $script:serviceReport = Get-ServiceCveReport @rSvcParams; $script:serviceError = $null } catch { $script:serviceError = $_.Exception.Message }
    }
    if (-not $SkipContainers) {
        $rCtrParams = @{ CacheDir = $cacheDir; NoCache = $true; Verbose = $isVerbose }
        if ($CveId) { $rCtrParams['CveId'] = $CveId }
        try { $script:containerReport = Get-ContainerCveReport @rCtrParams; $script:containerError = $null } catch { $script:containerError = $_.Exception.Message }
    }
    $rescanSw.Stop()
    if ($isInteractiveOutput) {
        Show-SkUpdaterCompletionSummary -VersionInfo $script:versionInfo -CveReport $script:cveReport -ServiceReport $script:serviceReport -ContainerReport $script:containerReport -Elapsed $rescanSw.Elapsed
    }
}

$script:lastAutoUpdateInstalledCount = 0
$script:lastContainerUpdatedCount = 0

function Invoke-SkUpdaterAutoUpdate {
    param(
        [bool]$SkipConfirm = $false,
        [bool]$DeferReboot = $false
    )

    $script:lastAutoUpdateInstalledCount = 0

    $requiredKbs = @(if ($cveReport -and $cveReport.PSObject.Properties['RequiredKbs'] -and $cveReport.RequiredKbs) { $cveReport.RequiredKbs })
    $serviceTargets = @(if ($serviceReport -and $serviceReport.PSObject.Properties['UpdatableThirdParty'] -and $serviceReport.UpdatableThirdParty) { $serviceReport.UpdatableThirdParty })

    # Guncelleme nedenlerini (CVE kodlari ve onem dereceleri) yeniden tarama oncesinde kaydet
    if ($cveReport -and $cveReport.PSObject.Properties['Cves'] -and $cveReport.Cves) {
        foreach ($kbItem in $requiredKbs) {
            $kbCode = [string]$kbItem.KB
            if (-not $kbCode) { continue }
            $kbCves = @($cveReport.Cves | Where-Object { $_.Status -eq 'Eksik' -and $_.KB -eq $kbCode })
            if ($kbCves.Count -gt 0) {
                $sampleIds = @($kbCves | Select-Object -ExpandProperty CVE -Unique | Select-Object -First 6) -join ', '
                $topSev = ($kbCves | Select-Object -First 1).Severity
                $script:appliedUpdateReasons[$kbCode] = ("{0} CVE ({1}): {2} (Hedef Build: {3})" -f $kbCves.Count, $topSev, $sampleIds, $kbItem.FixedBuild)
            }
        }
    }
    if ($serviceReport -and $serviceReport.PSObject.Properties['ThirdPartyFindings'] -and $serviceReport.ThirdPartyFindings) {
        foreach ($stItem in $serviceTargets) {
            $compName = if ($stItem.PSObject.Properties['Component']) { [string]$stItem.Component } elseif ($stItem.PSObject.Properties['Name']) { [string]$stItem.Name } else { '' }
            if (-not $compName) { continue }
            $sCves = @($serviceReport.ThirdPartyFindings | Where-Object { $_.Status -eq 'Eksik' -and $_.Component -eq $compName })
            if ($sCves.Count -gt 0) {
                $sIds = @($sCves | Select-Object -ExpandProperty CVE -Unique | Select-Object -First 6) -join ', '
                $sSev = ($sCves | Select-Object -First 1).Severity
                $script:appliedUpdateReasons[$compName] = ("{0} Servis CVE ({1}): {2}" -f $sCves.Count, $sSev, $sIds)
            }
        }
    }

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
        $downloadDir = Join-Path -Path $rootDir -ChildPath 'downloads'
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

    $sessionUpdateReports.Add($mergedReport)
    $script:lastAutoUpdateInstalledCount = $mergedReport.InstalledCount
    Show-CatalogInstallSummary -InstallReport $mergedReport

    if ($mergedReport.RebootRequired -and -not $DownloadOnly) {
        $script:pendingRebootRequired = $true
        foreach ($rk in @($mergedReport.RebootRequiredKbs)) {
            if ($rk -and -not $script:pendingRebootKbs.Contains($rk)) {
                $script:pendingRebootKbs.Add($rk)
            }
        }
        if (-not $DeferReboot -and -not $NoRestart -and -not $ScheduledRun) {
            $doRestart = Confirm-SkUpdaterRestart -RebootKbs $mergedReport.RebootRequiredKbs
            if ($doRestart) {
                if ($WhatIfInstall) {
                    Write-Host '  [TEST MODU] Restart-Computer simulasyon nedeniyle calistirilmadi.' -ForegroundColor Cyan
                }
                else {
                    Save-LocalExecutionLog -Silent $false
                    Restart-Computer -Force
                }
            }
        }
    }
}

function Invoke-SkUpdaterContainerUpdate {
    param([bool]$SkipConfirm = $false)

    if (-not $containerReport) {
        Write-SkUpdaterError -Scope 'Containers' -Message $(if ($containerError) { $containerError } else { 'Konteyner taramasi atlandi.' })
        return
    }

    $targets = @(Resolve-ContainerUpdateTargets -ContainerReport $containerReport)
    $shouldRun = if ($SkipConfirm) {
        ($targets.Count -gt 0)
    }
    else {
        Confirm-ContainerUpdates -Targets $targets
    }

    if (-not $shouldRun) {
        return
    }

    $script:lastContainerUpdatedCount = 0
    if ($containerReport -and $containerReport.Findings) {
        foreach ($tg in $targets) {
            $mFinds = @($containerReport.Findings | Where-Object {
                $_.Runtime -eq $tg.Runtime -and ($tg.Name -eq $_.Container -or $tg.Name -like "*($($_.Container))*" -or $tg.Name -like "*$($_.Container)*")
            })
            if ($mFinds.Count -gt 0) {
                $cIds = @($mFinds | Select-Object -ExpandProperty CVE -Unique | Select-Object -First 4) -join ', '
                $script:appliedContainerReasons[$tg.Name] = ("{0} CVE acigi tespit edildi ({1})" -f $mFinds.Count, $cIds)
            }
        }
    }
    $updReport = Update-VulnerableContainers -Targets $targets -WhatIfInstall:$WhatIfInstall -Verbose:$isVerbose
    $sessionContainerUpdateReports.Add($updReport)
    $script:lastContainerUpdatedCount = $updReport.UpdatedCount
    Show-ContainerUpdateSummary -UpdateReport $updReport
}

if ($AutoInstall -and -not $SkipUpdatePrompt) {
    Invoke-SkUpdaterAutoUpdate -SkipConfirm $true -DeferReboot $true
}
if ($AutoUpdateContainers -and -not $SkipContainers -and $containerReport -and $containerReport.TotalCves -gt 0) {
    Invoke-SkUpdaterContainerUpdate -SkipConfirm $true
}
if (($ScheduledRun -or $AutoInstall -or $AutoUpdateContainers) -and -not $DownloadOnly -and -not $WhatIfInstall -and (($script:lastAutoUpdateInstalledCount -gt 0) -or ($script:lastContainerUpdatedCount -gt 0))) {
    Invoke-SkUpdaterRescan
}
if (-not $AutoInstall -and -not $AutoUpdateContainers -and -not $SkipMenu) {
    while ($true) {
        $choice = Show-SkUpdaterMenu -CveReport $cveReport -ServiceReport $serviceReport -ContainerReport $containerReport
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
            '6' {
                if ($containerReport) {
                    Show-ContainerCveReport -ContainerReport $containerReport -MaxRows $MaxCveRows
                }
                else {
                    Write-SkUpdaterError -Scope 'Containers' -Message $(if ($containerError) { $containerError } else { 'Konteyner taramasi atlandi.' })
                }
            }
            '7' {
                Invoke-SkUpdaterContainerUpdate -SkipConfirm $false
            }
            '8' {
                Invoke-SkUpdaterRescan
            }
            '0' {
                break
            }
        }
        if ($choice -eq '0') { break }
    }
}

Save-LocalExecutionLog -Silent ($ScheduledRun -or $Json -or $Raw)

# Restart her kosulda manuel yapilmalidir (zamanlanmis gorevde otomatik reboot asla calistirilmaz)
if ($script:pendingRebootRequired -and -not $DownloadOnly -and -not $NoRestart -and -not $ScheduledRun) {
    $doRestart = Confirm-SkUpdaterRestart -RebootKbs @($script:pendingRebootKbs)
    if ($doRestart) {
        if ($WhatIfInstall) {
            Write-Host '  [TEST MODU] Restart-Computer simulasyon nedeniyle calistirilmadi.' -ForegroundColor Cyan
        }
        else {
            Restart-Computer -Force
        }
    }
}

Exit-SkInstanceLock
if ($cveError -or $serviceError) {
    exit 2
}
