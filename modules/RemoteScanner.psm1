#Requires -Version 5.1
Set-StrictMode -Version Latest

function Test-RemoteIsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Test-IsIpAddress {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $ipObj = $null
    return [System.Net.IPAddress]::TryParse($Value.Trim(), [ref]$ipObj)
}

function ConvertTo-RemoteTargetList {
    <#
    .SYNOPSIS
        Virgülle ayrılmış IP adresi / makine adı girdilerini temizler, tekilleştirir ve doğrular.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string[]]$RawTargets
    )

    $valid = New-Object 'System.Collections.Generic.List[string]'
    $invalid = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($chunk in @($RawTargets)) {
        if ([string]::IsNullOrWhiteSpace($chunk)) { continue }
        $parts = $chunk -split '[,;\r\n]+'
        foreach ($part in $parts) {
            $item = $part.Trim()
            if ([string]::IsNullOrWhiteSpace($item)) { continue }
            if (-not $seen.Add($item)) { continue }

            $isIp = Test-IsIpAddress -Value $item
            $isHost = ($item -match '^[a-zA-Z0-9][a-zA-Z0-9\.\-_]{0,252}$')
            if ($isIp -or $isHost) {
                $valid.Add($item)
            }
            else {
                $invalid.Add($item)
            }
        }
    }

    return [PSCustomObject]@{
        ValidTargets   = @($valid)
        InvalidTargets = @($invalid)
    }
}

function Read-RemoteTargetsPrompt {
    <#
    .SYNOPSIS
        Kullanıcıdan virgülle ayrılmış uzak bilgisayar IP adreslerini etkileşimli olarak alır.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $isEn = ($env:SK_LANG -eq 'en')
    Write-Host '  ====================================================================' -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '             REMOTE SERVER SCAN (REMOTE / MULTI-IP - WinRM)           ' -ForegroundColor White
        Write-Host '  ====================================================================' -ForegroundColor Cyan
        Write-Host '  Separate multiple target IP addresses with commas (,).' -ForegroundColor Gray
        Write-Host '  Example: 192.168.1.10,192.168.1.11,10.0.0.25  (leave blank to cancel)' -ForegroundColor DarkGray
    }
    else {
        Write-Host '            UZAK SUNUCU TARAMASI (REMOTE / ÇOKLU IP - WinRM)          ' -ForegroundColor White
        Write-Host '  ====================================================================' -ForegroundColor Cyan
        Write-Host '  Birden fazla hedef için IP adreslerini virgül (,) ile ayırın.' -ForegroundColor Gray
        Write-Host '  Örnek: 192.168.1.10,192.168.1.11,10.0.0.25  (iptal için boş bırakın)' -ForegroundColor DarkGray
    }
    Write-Host ''

    while ($true) {
        Write-Host $(if ($isEn) { '  Target IP addresses: ' } else { '  Hedef IP adresleri: ' }) -NoNewline -ForegroundColor Yellow
        $rawInput = Read-Host

        if ([string]::IsNullOrWhiteSpace($rawInput) -or ($rawInput.Trim().ToLowerInvariant() -in @('0', 'exit', 'quit', 'q', 'iptal'))) {
            Write-Host ''
            if ($isEn) { Write-Host '  [INFO] Remote scan cancelled.' -ForegroundColor Yellow }
            else { Write-Host '  [BİLGİ] Uzak tarama iptal edildi.' -ForegroundColor Yellow }
            Write-Host ''
            return @()
        }

        $parsed = ConvertTo-RemoteTargetList -RawTargets @($rawInput)
        if ($parsed.InvalidTargets.Count -gt 0) {
            if ($isEn) { Write-Host ("  [WARN] Invalid entry skipped: {0}" -f ($parsed.InvalidTargets -join ', ')) -ForegroundColor Red }
            else { Write-Host ("  [UYARI] Geçersiz girdi atlandı: {0}" -f ($parsed.InvalidTargets -join ', ')) -ForegroundColor Red }
        }

        if ($parsed.ValidTargets.Count -gt 0) {
            if ($isEn) { Write-Host ("  [OK] {0} target(s) selected: {1}" -f $parsed.ValidTargets.Count, ($parsed.ValidTargets -join ', ')) -ForegroundColor Green }
            else { Write-Host ("  [OK] {0} hedef belirlendi: {1}" -f $parsed.ValidTargets.Count, ($parsed.ValidTargets -join ', ')) -ForegroundColor Green }
            Write-Host ''
            return ,@($parsed.ValidTargets)
        }

        if ($isEn) { Write-Host '  [ERROR] No valid IP address or hostname entered. Please try again.' -ForegroundColor Red }
        else { Write-Host '  [HATA] Geçerli bir IP adresi veya makine adı girilmedi. Tekrar deneyin.' -ForegroundColor Red }
    }
}

function Resolve-RemoteTargetInput {
    <#
    .SYNOPSIS
        Komut satırından veya etkileşimli istemden uzak sunucu hedef listesini çözümler.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter()]
        [string[]]$Targets,

        [Parameter()]
        [bool]$InteractiveOutput = $true
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $resolvedTargets = @()
    if ($Targets -and $Targets.Count -gt 0) {
        $parsedTargets = ConvertTo-RemoteTargetList -RawTargets $Targets
        if ($parsedTargets.InvalidTargets.Count -gt 0 -and $InteractiveOutput) {
            if ($isEn) { Write-Host ("  [WARN] Invalid targets skipped: {0}" -f ($parsedTargets.InvalidTargets -join ', ')) -ForegroundColor Red }
            else { Write-Host ("  [UYARI] Geçersiz hedefler atlandı: {0}" -f ($parsedTargets.InvalidTargets -join ', ')) -ForegroundColor Red }
        }
        $resolvedTargets = @($parsedTargets.ValidTargets)
        if ($resolvedTargets.Count -gt 0 -and $InteractiveOutput) {
            if ($isEn) { Write-Host ("  [OK] {0} remote target(s) selected: {1}" -f $resolvedTargets.Count, ($resolvedTargets -join ', ')) -ForegroundColor Green }
            else { Write-Host ("  [OK] {0} uzak hedef belirlendi: {1}" -f $resolvedTargets.Count, ($resolvedTargets -join ', ')) -ForegroundColor Green }
            Write-Host ''
        }
    }

    if ($resolvedTargets.Count -eq 0) {
        if (-not $InteractiveOutput) {
            if ($isEn) { throw 'At least one target IP/hostname must be specified in remote mode (-Targets "192.168.1.10,192.168.1.11").' }
            else { throw 'Uzak modda en az bir hedef IP/makine adı belirtilmelidir (-Targets "192.168.1.10,192.168.1.11").' }
        }
        $resolvedTargets = @(Read-RemoteTargetsPrompt)
    }

    return ,@($resolvedTargets)
}

function Read-RemoteCredentialPrompt {
    <#
    .SYNOPSIS
        Kullanıcıdan uzak bağlantı için kullanıcı adı ve şifreyi elle (şifre maskeli) alır.
    #>
    [CmdletBinding()]
    [OutputType([PSCredential])]
    param(
        [Parameter()]
        [bool]$InteractiveOutput = $true
    )

    $isEn = ($env:SK_LANG -eq 'en')
    if (-not $InteractiveOutput) {
        if ($isEn) { throw '-Credential parameter is required in remote mode when using -Json or -Raw.' }
        else { throw 'Uzak modda -Json veya -Raw ile çalışırken -Credential parametresi verilmelidir.' }
    }

    if ($isEn) {
        Write-Host '  Enter credentials for the remote server(s):' -ForegroundColor Yellow
        Write-Host '  (Use .\Administrator or Administrator for local accounts, DOMAIN\User for domain accounts)' -ForegroundColor DarkGray
    }
    else {
        Write-Host '  Uzak sunucu(lar) için kimlik bilgilerini girin:' -ForegroundColor Yellow
        Write-Host '  (Yerel hesap için .\Administrator veya Administrator, domain için DOMAIN\Kullanici)' -ForegroundColor DarkGray
    }

    $username = ''
    while ([string]::IsNullOrWhiteSpace($username)) {
        Write-Host $(if ($isEn) { '  Username : ' } else { '  Kullanıcı Adı : ' }) -NoNewline -ForegroundColor Cyan
        $inUser = Read-Host
        if ($null -eq $inUser) {
            Write-Host ''
            if ($isEn) { Write-Host '  [INFO] No credentials entered; operation cancelled.' -ForegroundColor Yellow }
            else { Write-Host '  [BİLGİ] Kimlik bilgisi girilmedi; işlem iptal edildi.' -ForegroundColor Yellow }
            Write-Host ''
            return $null
        }
        $username = $inUser.Trim()
        if ($username.ToLowerInvariant() -in @('0', 'exit', 'quit', 'q', 'iptal')) {
            Write-Host ''
            if ($isEn) { Write-Host '  [INFO] No credentials entered; operation cancelled.' -ForegroundColor Yellow }
            else { Write-Host '  [BİLGİ] Kimlik bilgisi girilmedi; işlem iptal edildi.' -ForegroundColor Yellow }
            Write-Host ''
            return $null
        }
        if ([string]::IsNullOrWhiteSpace($username)) {
            if ($isEn) { Write-Host '  [ERROR] Username cannot be empty (type exit or 0 to cancel).' -ForegroundColor Red }
            else { Write-Host '  [HATA] Kullanıcı adı boş bırakılamaz (iptal için exit veya 0 yazın).' -ForegroundColor Red }
        }
    }

    Write-Host $(if ($isEn) { '  Password : ' } else { '  Şifre         : ' }) -NoNewline -ForegroundColor Cyan
    $securePass = Read-Host -AsSecureString
    Write-Host ''
    if ($null -eq $securePass) {
        if ($isEn) { Write-Host '  [INFO] No credentials entered; operation cancelled.' -ForegroundColor Yellow }
        else { Write-Host '  [BİLGİ] Kimlik bilgisi girilmedi; işlem iptal edildi.' -ForegroundColor Yellow }
        Write-Host ''
        return $null
    }

    return (New-Object System.Management.Automation.PSCredential($username, $securePass))
}

function Confirm-WinRmTrustedHosts {
    <#
    .SYNOPSIS
        HTTP WinRM üzerinden IP adreslerine bağlanırken yerel TrustedHosts listesini kontrol eder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Targets,

        [Parameter()]
        [switch]$UseSSL,

        [Parameter()]
        [bool]$InteractiveOutput = $true
    )

    if ($UseSSL) { return }

    $ipTargets = @($Targets | Where-Object { Test-IsIpAddress -Value $_ })
    if ($ipTargets.Count -eq 0) { return }

    $currentVal = ''
    $canReadTrusted = $false
    try {
        $item = Get-Item -Path 'WSMan:\localhost\Client\TrustedHosts' -ErrorAction Stop
        $currentVal = [string]$item.Value
        $canReadTrusted = $true
    }
    catch {
        $canReadTrusted = $false
    }

    $isEn = ($env:SK_LANG -eq 'en')
    if (-not $canReadTrusted) {
        if ($InteractiveOutput) {
            if ($isEn) {
                Write-Host '  [NOTE] Connecting to IP addresses over HTTP WinRM requires local WinRM service and TrustedHosts configuration.' -ForegroundColor DarkGray
                Write-Host '         If connection fails, run from an Administrator PowerShell:' -ForegroundColor DarkGray
            }
            else {
                Write-Host '  [NOT] IP adresleriyle HTTP WinRM bağlantısı için yerel WinRM servisi ve TrustedHosts ayarı gerekir.' -ForegroundColor DarkGray
                Write-Host '        Bağlantı hatası alırsanız Yönetici PowerShell ile:' -ForegroundColor DarkGray
            }
            Write-Host ("        Set-Item WSMan:\localhost\Client\TrustedHosts -Value '{0}' -Concatenate -Force" -f ($ipTargets -join ',')) -ForegroundColor DarkGray
            Write-Host ''
        }
        return
    }

    $existingTokens = @($currentVal -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($existingTokens -contains '*') {
        return
    }

    $missingIps = @($ipTargets | Where-Object { $existingTokens -notcontains $_ })
    if ($missingIps.Count -eq 0) {
        return
    }

    if (-not $InteractiveOutput) {
        return
    }

    $isAdmin = Test-RemoteIsAdministrator
    if ($isEn) { Write-Host ("  [WARN] The following IP addresses are not in local WinRM TrustedHosts: {0}" -f ($missingIps -join ', ')) -ForegroundColor Yellow }
    else { Write-Host ("  [UYARI] Şu IP adresleri yerel WinRM TrustedHosts listesinde değil: {0}" -f ($missingIps -join ', ')) -ForegroundColor Yellow }

    if ($isAdmin) {
        while ($true) {
            if ($isEn) { Write-Host '  Do you want to add these IP addresses to local TrustedHosts before connecting? (Y/N): ' -NoNewline -ForegroundColor Yellow }
            else { Write-Host '  Bağlantı öncesi bu IP adreslerini yerel TrustedHosts listesine eklemek istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow }
            $ans = Read-Host
            if ($null -eq $ans) { break }
            $up = $ans.Trim().ToUpperInvariant()
            if ($up -in @('E', 'EVET', 'Y', 'YES')) {
                try {
                    $merged = @($existingTokens + $missingIps) -join ','
                    Set-Item -Path 'WSMan:\localhost\Client\TrustedHosts' -Value $merged -Force -ErrorAction Stop
                    if ($isEn) { Write-Host '  [OK] Target IP addresses added to local TrustedHosts.' -ForegroundColor Green }
                    else { Write-Host '  [OK] Hedef IP adresleri yerel TrustedHosts listesine eklendi.' -ForegroundColor Green }
                    Write-Host ''
                }
                catch {
                    if ($isEn) { Write-Host ("  [ERROR] Failed to update TrustedHosts: {0}" -f $_.Exception.Message) -ForegroundColor Red }
                    else { Write-Host ("  [HATA] TrustedHosts güncellenemedi: {0}" -f $_.Exception.Message) -ForegroundColor Red }
                    Write-Host ''
                }
                break
            }
            if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
                if ($isEn) { Write-Host '  [INFO] TrustedHosts unchanged; attempting connection with current settings.' -ForegroundColor DarkGray }
                else { Write-Host '  [BİLGİ] TrustedHosts değiştirilmedi, mevcut ayarlarla bağlantı deneniyor.' -ForegroundColor DarkGray }
                Write-Host ''
                break
            }
            if ($isEn) { Write-Host '  Please enter Y (Yes) or N (No).' -ForegroundColor Red }
            else { Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red }
        }
    }
    else {
        if ($isEn) { Write-Host '  [NOTE] Session is not elevated; if WinRM IP connection is rejected, run in Admin PowerShell:' -ForegroundColor DarkGray }
        else { Write-Host '  [NOT] Oturum Yönetici değil; IP ile WinRM bağlantısı reddedilirse Yönetici PowerShell ile:' -ForegroundColor DarkGray }
        Write-Host ("        Set-Item WSMan:\localhost\Client\TrustedHosts -Value '{0}' -Concatenate -Force" -f ($missingIps -join ',')) -ForegroundColor DarkGray
        Write-Host ''
    }
}

function Invoke-RemoteSkCheckerScan {
    <#
    .SYNOPSIS
        Birden fazla uzak Windows bilgisayara aynı anda paralel bağlanıp SystemInfo, CveChecker ve ServiceCveChecker taramalarını çalıştırır.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Targets,

        [Parameter(Mandatory = $true)]
        [PSCredential]$Credential,

        [Parameter(Mandatory = $true)]
        [string]$ModulesDir,

        [Parameter()]
        [string]$CacheDir,

        [Parameter()]
        [switch]$SkipCve,

        [Parameter()]
        [switch]$SkipServices,

        [Parameter()]
        [switch]$SkipContainers,

        [Parameter()]
        [switch]$OnlyActiveServices,

        [Parameter()]
        [switch]$SkipNvd,

        [Parameter()]
        [int]$MaxNvdServices = 5,

        [Parameter()]
        [string]$NvdApiKey,

        [Parameter()]
        [string]$OfflineNvdFile,

        [Parameter()]
        [int]$Months = 1,

        [Parameter()]
        [string[]]$ReleaseId,

        [Parameter()]
        [string]$CveId,

        [Parameter()]
        [string[]]$Severity,

        [Parameter()]
        [switch]$OnlyMissing,

        [Parameter()]
        [string]$ProductFilter,

        [Parameter()]
        [string]$OfflineFile,

        [Parameter()]
        [switch]$NoCache,

        [Parameter()]
        [int]$MinBuild = 0,

        [Parameter()]
        [int]$MinUbr = 0,

        [Parameter()]
        [bool]$CheckMinBuild = $false,

        [Parameter()]
        [ValidateRange(1, 64)]
        [int]$ThrottleLimit = 16,

        [Parameter()]
        [int]$Port = 0,

        [Parameter()]
        [switch]$UseSSL,

        [Parameter()]
        [ValidateSet('Default', 'Negotiate', 'Basic', 'Credssp', 'Kerberos')]
        [string]$Authentication = 'Default',

        [Parameter()]
        [int]$TimeoutSeconds = 90,

        [Parameter()]
        [bool]$InteractiveOutput = $true
    )

    $totalStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    # Modül kaynak kodlarını bir kez UTF-8 olarak oku (uzak makinelerde bellekte yüklenecek)
    $sysCode = [System.IO.File]::ReadAllText((Join-Path -Path $ModulesDir -ChildPath 'SystemInfo.psm1'), [System.Text.Encoding]::UTF8)
    $cveCode = if (-not $SkipCve) {
        [System.IO.File]::ReadAllText((Join-Path -Path $ModulesDir -ChildPath 'CveChecker.psm1'), [System.Text.Encoding]::UTF8)
    }
    else { '' }
    $svcCode = if (-not $SkipServices) {
        [System.IO.File]::ReadAllText((Join-Path -Path $ModulesDir -ChildPath 'ServiceCveChecker.psm1'), [System.Text.Encoding]::UTF8)
    }
    else { '' }
    $ctrCode = if (-not $SkipContainers) {
        [System.IO.File]::ReadAllText((Join-Path -Path $ModulesDir -ChildPath 'ContainerChecker.psm1'), [System.Text.Encoding]::UTF8)
    }
    else { '' }

    $isEn = ($env:SK_LANG -eq 'en')
    if ($InteractiveOutput) {
        $protoTxt = if ($UseSSL) { 'HTTPS (WinRM)' } else { 'HTTP (WinRM)' }
        if ($isEn) { Write-Host ("  [1/2] Connecting in parallel to {0} remote host(s) ({1}, throttle limit: {2})..." -f $Targets.Count, $protoTxt, $ThrottleLimit) -ForegroundColor Cyan }
        else { Write-Host ("  [1/2] {0} uzak bilgisayara aynı anda paralel bağlanılıyor ({1}, eşzamanlı limit: {2})..." -f $Targets.Count, $protoTxt, $ThrottleLimit) -ForegroundColor Cyan }
    }

    # Uzak makinede paralel çalışacak modül tarama betik bloğu
    $remoteScriptBlock = {
        param(
            [string]$SysModuleCode,
            [string]$CveModuleCode,
            [string]$SvcModuleCode,
            [string]$CtrModuleCode,
            [bool]$DoSkipCve,
            [bool]$DoSkipServices,
            [bool]$DoSkipContainers,
            [bool]$DoOnlyActiveServices
        )

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'

        $sysInfo = $null
        $sysErr = $null
        $installedKbs = @()
        $kbErr = $null
        $svcInv = $null
        $svcErr = $null
        $ctrInv = $null
        $ctrErr = $null

        try {
            $sysMod = New-Module -Name 'SkRemoteSystemInfo' -ScriptBlock ([scriptblock]::Create($SysModuleCode))
            $null = Import-Module -ModuleInfo $sysMod -Force -Verbose:$false
            $sysInfo = Get-WindowsVersionInfo
        }
        catch {
            $sysErr = $_.Exception.Message
        }

        if (-not $DoSkipCve -and -not [string]::IsNullOrWhiteSpace($CveModuleCode)) {
            try {
                $cveMod = New-Module -Name 'SkRemoteCveChecker' -ScriptBlock ([scriptblock]::Create($CveModuleCode))
                $null = Import-Module -ModuleInfo $cveMod -Force -Verbose:$false
                $kbSet = Get-InstalledKbList
                $installedKbs = [string[]]@($kbSet)
            }
            catch {
                $kbErr = $_.Exception.Message
            }
        }

        if (-not $DoSkipServices -and -not [string]::IsNullOrWhiteSpace($SvcModuleCode)) {
            try {
                $svcMod = New-Module -Name 'SkRemoteServiceChecker' -ScriptBlock ([scriptblock]::Create($SvcModuleCode))
                $null = Import-Module -ModuleInfo $svcMod -Force -Verbose:$false
                $svcInv = Get-LocalServiceInventory -OnlyActive:$DoOnlyActiveServices
            }
            catch {
                $svcErr = $_.Exception.Message
            }
        }

        if (-not $DoSkipContainers -and -not [string]::IsNullOrWhiteSpace($CtrModuleCode)) {
            try {
                $ctrMod = New-Module -Name 'SkRemoteContainerChecker' -ScriptBlock ([scriptblock]::Create($CtrModuleCode))
                $null = Import-Module -ModuleInfo $ctrMod -Force -Verbose:$false
                $ctrInv = Get-ContainerInventory -ProbePackages
            }
            catch {
                $ctrErr = $_.Exception.Message
            }
        }

        $sw.Stop()

        return [PSCustomObject]@{
            ComputerName         = $env:COMPUTERNAME
            Connected            = $true
            SystemInfo           = $sysInfo
            SystemError          = $sysErr
            InstalledKbs         = $installedKbs
            KbError              = $kbErr
            ServiceInventory     = $svcInv
            ServiceError         = $svcErr
            ContainerInventory   = $ctrInv
            ContainerError       = $ctrErr
            RemoteElapsedSeconds = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
        }
    }

    $sessOptParams = @{
        OperationTimeout = ($TimeoutSeconds * 1000)
        OpenTimeout      = 15000
        CancelTimeout    = 10000
    }
    if ($UseSSL) {
        $sessOptParams['SkipCACheck'] = $true
        $sessOptParams['SkipCNCheck'] = $true
        $sessOptParams['SkipRevocationCheck'] = $true
    }
    $sessionOption = New-PSSessionOption @sessOptParams

    $invokeParams = @{
        ComputerName   = $Targets
        Credential     = $Credential
        ThrottleLimit  = $ThrottleLimit
        Authentication = $Authentication
        SessionOption  = $sessionOption
        ScriptBlock    = $remoteScriptBlock
        ArgumentList   = @($sysCode, $cveCode, $svcCode, $ctrCode, [bool]$SkipCve, [bool]$SkipServices, [bool]$SkipContainers, [bool]$OnlyActiveServices)
        ErrorAction    = 'SilentlyContinue'
    }
    if ($UseSSL) { $invokeParams['UseSSL'] = $true }
    if ($Port -gt 0) { $invokeParams['Port'] = $Port }

    $invokeErrors = @()
    $rawResponses = @(Invoke-Command @invokeParams -ErrorVariable invokeErrors)

    # Paralel sonuçları hedef IP/ad bazında eşle
    $responseByTarget = @{}
    foreach ($resp in $rawResponses) {
        if ($null -eq $resp) { continue }
        $key = if ($resp.PSObject.Properties['PSComputerName'] -and -not [string]::IsNullOrWhiteSpace($resp.PSComputerName)) {
            $resp.PSComputerName.Trim()
        }
        elseif ($resp.PSObject.Properties['ComputerName'] -and -not [string]::IsNullOrWhiteSpace($resp.ComputerName)) {
            $resp.ComputerName.Trim()
        }
        else { '' }
        if ($key) {
            $responseByTarget[$key.ToLowerInvariant()] = $resp
        }
    }

    $errorByTarget = @{}
    foreach ($errRec in @($invokeErrors)) {
        if ($null -eq $errRec) { continue }
        $tKey = ''
        if ($errRec.TargetObject -is [string] -and -not [string]::IsNullOrWhiteSpace($errRec.TargetObject)) {
            $tKey = $errRec.TargetObject.Trim()
        }
        elseif ($errRec.PSObject.Properties['OriginInfo'] -and $errRec.OriginInfo -and $errRec.OriginInfo.PSComputerName) {
            $tKey = [string]$errRec.OriginInfo.PSComputerName
        }

        $msg = if ($errRec.Exception) { $errRec.Exception.Message } else { $errRec.ToString() }
        if ($tKey) {
            $lk = $tKey.ToLowerInvariant()
            if (-not $errorByTarget.ContainsKey($lk)) {
                $errorByTarget[$lk] = $msg
            }
        }
    }

    $connectedTargets = @($Targets | Where-Object { $responseByTarget.ContainsKey($_.ToLowerInvariant()) })
    if ($InteractiveOutput) {
        $failedConnCount = $Targets.Count - $connectedTargets.Count
        if ($isEn) {
            Write-Host ("      [OK] Parallel connection completed: {0} connected, {1} failed." -f $connectedTargets.Count, $failedConnCount) -ForegroundColor $(if ($connectedTargets.Count -gt 0) { 'Green' } else { 'Red' })
            if ($connectedTargets.Count -gt 0) {
                Write-Host '  [2/2] Running MSRC CVE/KB and Service NVD analysis for connected hosts...' -ForegroundColor Cyan
            }
        }
        else {
            Write-Host ("      [OK] Paralel bağlantı tamamlandı: {0} bağlı, {1} başarısız." -f $connectedTargets.Count, $failedConnCount) -ForegroundColor $(if ($connectedTargets.Count -gt 0) { 'Green' } else { 'Red' })
            if ($connectedTargets.Count -gt 0) {
                Write-Host '  [2/2] Bağlanılan makineler için MSRC CVE/KB ve Servis NVD analizi çalıştırılıyor...' -ForegroundColor Cyan
            }
        }
    }

    $hostResults = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $isVerbose = $PSBoundParameters.ContainsKey('Verbose')

    foreach ($target in $Targets) {
        $hostSw = [System.Diagnostics.Stopwatch]::StartNew()
        $lk = $target.ToLowerInvariant()

        if (-not $responseByTarget.ContainsKey($lk)) {
            $connErr = if ($errorByTarget.ContainsKey($lk)) {
                $errorByTarget[$lk]
            }
            elseif ($invokeErrors.Count -gt 0) {
                $invokeErrors[0].Exception.Message
            }
            else {
                'Uzak bilgisayara WinRM bağlantısı kurulamadı.'
            }

            $hostSw.Stop()
            $hostResults.Add([PSCustomObject]@{
                    Target           = $target
                    ComputerName     = '-'
                    Connected        = $false
                    ConnectionError  = $connErr
                    SystemInfo       = $null
                    MeetsMinBuild    = $null
                    CveReport          = $null
                    CveError           = $null
                    ServiceCveReport   = $null
                    ServiceCveError    = $null
                    ContainerCveReport = $null
                    ContainerCveError  = $null
                    ElapsedSeconds     = [Math]::Round($hostSw.Elapsed.TotalSeconds, 2)
                })
            continue
        }

        $rem = $responseByTarget[$lk]
        $compName = if ($rem.ComputerName) { [string]$rem.ComputerName } else { $target }
        $verInfo = $rem.SystemInfo
        $cveReport = $null
        $cveError = $rem.SystemError
        $serviceReport = $null
        $serviceError = $rem.ServiceError
        $containerReport = $null
        $containerError = if ($rem.PSObject.Properties['ContainerError']) { $rem.ContainerError } else { $null }
        $meetsMinBuild = $null

        if ($verInfo -and $CheckMinBuild) {
            $meetsMinBuild = Test-WindowsMinimumBuild -MinBuild $MinBuild -MinUbr $MinUbr -VersionInfo $verInfo
        }

        # OS CVE / KB Analizi (yerel MSRC önbelleği paylaşılır)
        if (-not $SkipCve) {
            if ($verInfo) {
                if ($rem.KbError) {
                    Write-Verbose ("[{0}] Uzak KB toplama uyarısı: {1}" -f $target, $rem.KbError)
                }

                $cveParams = @{
                    VersionInfo  = $verInfo
                    Months       = $Months
                    CacheDir     = $CacheDir
                    InstalledKbs = @($rem.InstalledKbs)
                    Verbose      = $isVerbose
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
            elseif (-not $cveError) {
                $cveError = 'Uzak makineden Windows sürüm bilgisi alınamadı.'
            }
        }

        # Servis CVE ve Maruziyet Analizi (yerel NVD önbelleği paylaşılır)
        if (-not $SkipServices) {
            if ($rem.ServiceInventory) {
                $svcParams = @{
                    MaxNvdServices   = $MaxNvdServices
                    CacheDir         = $CacheDir
                    ServiceInventory = $rem.ServiceInventory
                    Verbose          = $isVerbose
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
            elseif (-not $serviceError) {
                $serviceError = 'Uzak makineden servis envanteri alınamadı.'
            }
        }

        # Konteyner / Kubernetes CVE Analizi (yerel OSV.dev önbelleği paylaşılır)
        if (-not $SkipContainers) {
            $remCtrInv = if ($rem.PSObject.Properties['ContainerInventory']) { $rem.ContainerInventory } else { $null }
            if ($remCtrInv) {
                $ctrParams = @{
                    ContainerInventory = $remCtrInv
                    CacheDir           = $CacheDir
                    Verbose            = $isVerbose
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
        }

        $hostSw.Stop()
        $hostElapsed = [Math]::Round(($rem.RemoteElapsedSeconds + $hostSw.Elapsed.TotalSeconds), 2)

        if ($InteractiveOutput) {
            $missTxt = if ($cveReport) { "$($cveReport.MissingCveCount) OS CVE" } elseif ($SkipCve) { if ($isEn) { 'OS CVE skipped' } else { 'OS CVE atlandı' } } else { if ($isEn) { 'OS CVE error' } else { 'OS CVE hatası' } }
            $svcTxt = if ($serviceReport) { "$($serviceReport.TotalMissingFindings) " + $(if ($isEn) { 'Service CVE' } else { 'Servis CVE' }) } elseif ($SkipServices) { if ($isEn) { 'Services skipped' } else { 'Servis atlandı' } } else { if ($isEn) { 'Services error' } else { 'Servis hatası' } }
            $ctrTxt = if ($containerReport -and $containerReport.TotalContainers -gt 0) { ", $($containerReport.TotalCves) " + $(if ($isEn) { 'Container CVE' } else { 'Konteyner CVE' }) } else { '' }
            Write-Host ("      [OK] {0} ({1}) -> {2}, {3}{4}" -f $target, $compName, $missTxt, $svcTxt, $ctrTxt) -ForegroundColor Gray
        }

        $hostResults.Add([PSCustomObject]@{
                Target             = $target
                ComputerName       = $compName
                Connected          = $true
                ConnectionError    = $null
                SystemInfo         = $verInfo
                MeetsMinBuild      = $meetsMinBuild
                CveReport          = $cveReport
                CveError           = $cveError
                ServiceCveReport   = $serviceReport
                ServiceCveError    = $serviceError
                ContainerCveReport = $containerReport
                ContainerCveError  = $containerError
                ElapsedSeconds     = $hostElapsed
            })
    }

    $totalStopwatch.Stop()
    $allResults = @($hostResults)
    $connCount = @($allResults | Where-Object { $_.Connected }).Count

    return [PSCustomObject]@{
        Mode           = 'Remote'
        TotalTargets   = $Targets.Count
        ConnectedCount = $connCount
        FailedCount    = ($Targets.Count - $connCount)
        ElapsedSeconds = [Math]::Round($totalStopwatch.Elapsed.TotalSeconds, 2)
        Results        = $allResults
    }
}

function Show-RemoteScanSummary {
    <#
    .SYNOPSIS
        Çoklu uzak bilgisayar tarama sonuçlarını tek bir özet tabloda listeler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$RemoteBundle
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 94
    $dash = '-' * 90

    Write-Host ''
    Write-Host $line -ForegroundColor Green
    if ($isEn) {
        Write-Host '                    REMOTE SCAN COMPLETED - MULTI-HOST SUMMARY                                ' -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ("  Total Targets: {0}  |  Connected: {1}  |  Failed: {2}  |  Elapsed: {3:N1} sec" -f `
                $RemoteBundle.TotalTargets, $RemoteBundle.ConnectedCount, $RemoteBundle.FailedCount, $RemoteBundle.ElapsedSeconds) -ForegroundColor White
        Write-Host ''
        Write-Host ("  {0,-16} {1,-15} {2,-10} {3,-28} {4,-7} {5,-5} {6}" -f 'TARGET IP', 'HOSTNAME', 'STATUS', 'OS / BUILD', 'OS CVE', 'KB', 'SVC CVE') -ForegroundColor Gray
    }
    else {
        Write-Host '                   UZAK TARAMA TAMAMLANDI - ÇOKLU MAKİNE ÖZETİ                                ' -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ("  Toplam Hedef : {0}  |  Bağlanan: {1}  |  Bağlantı Hatası: {2}  |  Süre: {3:N1} sn" -f `
                $RemoteBundle.TotalTargets, $RemoteBundle.ConnectedCount, $RemoteBundle.FailedCount, $RemoteBundle.ElapsedSeconds) -ForegroundColor White
        Write-Host ''
        Write-Host ("  {0,-16} {1,-15} {2,-10} {3,-28} {4,-7} {5,-5} {6}" -f 'HEDEF IP', 'MAKİNE ADI', 'DURUM', 'OS / BUILD', 'OS CVE', 'KB', 'SVC CVE') -ForegroundColor Gray
    }
    Write-Host ("  " + $dash) -ForegroundColor DarkGray

    $failedItems = New-Object 'System.Collections.Generic.List[PSCustomObject]'

    foreach ($r in @($RemoteBundle.Results)) {
        $tgtShort = if ($r.Target.Length -gt 15) { $r.Target.Substring(0, 12) + '...' } else { $r.Target }
        $nameShort = if ($r.ComputerName.Length -gt 14) { $r.ComputerName.Substring(0, 11) + '...' } else { $r.ComputerName }

        if (-not $r.Connected) {
            $failedItems.Add($r)
            Write-Host ("  {0,-16} {1,-15} " -f $tgtShort, $nameShort) -NoNewline -ForegroundColor White
            Write-Host ("{0,-10} " -f $(if ($isEn) { 'Error' } else { 'Hata' })) -NoNewline -ForegroundColor Red
            Write-Host ("{0,-28} {1,-7} {2,-5} {3}" -f $(if ($isEn) { 'Unreachable' } else { 'Bağlanılamadı' }), '-', '-', '-') -ForegroundColor DarkGray
            continue
        }

        $osText = if ($r.SystemInfo) {
            $shortOs = ($r.SystemInfo.OSName -replace '^Microsoft\s+', '')
            $combined = "{0} ({1})" -f $shortOs, $r.SystemInfo.FullBuild
            if ($combined.Length -gt 27) { $combined.Substring(0, 24) + '...' } else { $combined }
        }
        else { if ($isEn) { 'Unknown' } else { 'Bilinmiyor' } }

        $osCveVal = if ($r.CveReport) { [int]$r.CveReport.MissingCveCount } else { -1 }
        $kbVal = if ($r.CveReport -and $r.CveReport.RequiredKbs) { @($r.CveReport.RequiredKbs).Count } else { 0 }
        $svcCveVal = if ($r.ServiceCveReport) { [int]$r.ServiceCveReport.TotalMissingFindings } else { -1 }

        $osCveTxt = if ($osCveVal -ge 0) { "$osCveVal" } else { '-' }
        $kbTxt = if ($osCveVal -ge 0) { "$kbVal" } else { '-' }
        $svcCveTxt = if ($svcCveVal -ge 0) { "$svcCveVal" } else { '-' }

        $stTxt = if ($osCveVal -gt 0 -or $svcCveVal -gt 0) { if ($isEn) { 'At Risk' } else { 'Riskli' } } else { if ($isEn) { 'Up to Date' } else { 'Güncel' } }
        $stColor = if ($osCveVal -gt 0 -or $svcCveVal -gt 0) { 'Yellow' } else { 'Green' }

        Write-Host ("  {0,-16} {1,-15} " -f $tgtShort, $nameShort) -NoNewline -ForegroundColor White
        Write-Host ("{0,-10} " -f $stTxt) -NoNewline -ForegroundColor $stColor
        Write-Host ("{0,-28} " -f $osText) -NoNewline -ForegroundColor Cyan
        Write-Host ("{0,-7} " -f $osCveTxt) -NoNewline -ForegroundColor $(if ($osCveVal -gt 0) { 'Red' } else { 'Green' })
        Write-Host ("{0,-5} " -f $kbTxt) -NoNewline -ForegroundColor $(if ($kbVal -gt 0) { 'Yellow' } else { 'Gray' })
        Write-Host $svcCveTxt -ForegroundColor $(if ($svcCveVal -gt 0) { 'Red' } else { 'Green' })
    }

    if ($failedItems.Count -gt 0) {
        Write-Host ''
        if ($isEn) { Write-Host '  [!] Unreachable Targets:' -ForegroundColor Red }
        else { Write-Host '  [!] Bağlantı Kurulamayan Hedefler:' -ForegroundColor Red }
        $hasTrustedHint = $false
        foreach ($fi in $failedItems) {
            $errOneLine = ([string]$fi.ConnectionError -replace '[\r\n]+', ' ').Trim()
            if ($errOneLine.Length -gt 110) { $errOneLine = $errOneLine.Substring(0, 107) + '...' }
            Write-Host ("      * {0,-16} -> {1}" -f $fi.Target, $errOneLine) -ForegroundColor Yellow
            if ($errOneLine -match 'TrustedHosts|WinRM|5985|5986') {
                $hasTrustedHint = $true
            }
        }
        if ($hasTrustedHint) {
            Write-Host ''
            if ($isEn) {
                Write-Host '  [TIP] WinRM must be enabled on remote machines: Enable-PSRemoting -Force' -ForegroundColor DarkGray
                Write-Host '        Configure TrustedHosts on the local machine or use -UseSSL for IP connections.' -ForegroundColor DarkGray
            }
            else {
                Write-Host '  [İPUCU] Uzak makinelerde WinRM açık olmalıdır: Enable-PSRemoting -Force' -ForegroundColor DarkGray
                Write-Host '          Yerel makinede IP bağlantısı için TrustedHosts veya -UseSSL kullanın.' -ForegroundColor DarkGray
            }
        }
    }

    Write-Host $line -ForegroundColor Green
    Write-Host ''
}

function Show-RemoteHostDetailMenu {
    <#
    .SYNOPSIS
        Tek bir uzak bilgisayarın ayrıntılı raporlarını (OS, CVE/KB, Servisler) inceleme alt menüsü.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$HostResult,

        [Parameter()]
        [int]$MaxCveRows = 0
    )

    if ($HostResult.SystemInfo) {
        Show-WindowsVersionInfo -VersionInfo $HostResult.SystemInfo
    }

    $elapsedSpan = [TimeSpan]::FromSeconds([double]$HostResult.ElapsedSeconds)
    $hostCtrRep = if ($HostResult.PSObject.Properties['ContainerCveReport']) { $HostResult.ContainerCveReport } else { $null }
    Show-SkUpdaterCompletionSummary `
        -VersionInfo $HostResult.SystemInfo `
        -CveReport $HostResult.CveReport `
        -ServiceReport $HostResult.ServiceCveReport `
        -ContainerReport $hostCtrRep `
        -Elapsed $elapsedSpan

    if ($HostResult.CveError) {
        Write-SkUpdaterError -Scope 'OsCve' -Message $HostResult.CveError
    }
    if ($HostResult.ServiceCveError) {
        Write-SkUpdaterError -Scope 'Services' -Message $HostResult.ServiceCveError
    }

    $missingCves = if ($HostResult.CveReport) { $HostResult.CveReport.MissingCveCount } else { 0 }
    $patchedCves = if ($HostResult.CveReport) { $HostResult.CveReport.PatchedCveCount } else { 0 }
    $svcMissing = if ($HostResult.ServiceCveReport) { $HostResult.ServiceCveReport.TotalMissingFindings } else { 0 }
    $tpTotal = if ($HostResult.ServiceCveReport -and $HostResult.ServiceCveReport.ThirdPartyProducts) { @($HostResult.ServiceCveReport.ThirdPartyProducts).Count } else { 0 }
    $ctrCves = if ($hostCtrRep) { $hostCtrRep.TotalCves } else { 0 }
    $ctrCnt = if ($hostCtrRep) { $hostCtrRep.TotalContainers } else { 0 }

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    while ($true) {
        Write-Host $line -ForegroundColor Cyan
        if ($isEn) {
            Write-Host ("  DETAIL MENU -> {0} ({1})" -f $HostResult.Target, $HostResult.ComputerName) -ForegroundColor White
            Write-Host $line -ForegroundColor Cyan
            Write-Host ("  [1] Show Windows CVE & KB Details ({0} Missing / {1} Patched)" -f $missingCves, $patchedCves) -ForegroundColor White
            Write-Host ("  [2] Show Service CVE & Exposure Report ({0} Missing)" -f $svcMissing) -ForegroundColor White
            Write-Host ("  [3] List 3rd-Party Service Inventory ({0} Products)" -f $tpTotal) -ForegroundColor White
            Write-Host ("  [4] Show Patched (Up-to-Date) Windows CVEs ({0} CVEs)" -f $patchedCves) -ForegroundColor White
            Write-Host ("  [5] Show Container / Kubernetes CVE Report ({0} CVEs / {1} Containers)" -f $ctrCves, $ctrCnt) -ForegroundColor Cyan
            Write-Host '  [0] Back to Remote Server List' -ForegroundColor DarkGray
        }
        else {
            Write-Host ("  DETAY MENÜSÜ -> {0} ({1})" -f $HostResult.Target, $HostResult.ComputerName) -ForegroundColor White
            Write-Host $line -ForegroundColor Cyan
            Write-Host ("  [1] Windows CVE ve KB Detaylarını Göster ({0} Eksik / {1} Yamalı)" -f $missingCves, $patchedCves) -ForegroundColor White
            Write-Host ("  [2] Eksik Servis CVE ve Maruziyet Raporunu Göster ({0} Eksik)" -f $svcMissing) -ForegroundColor White
            Write-Host ("  [3] 3. Parti Servis Envanterini Listele ({0} Ürün)" -f $tpTotal) -ForegroundColor White
            Write-Host ("  [4] Yamalı (Güncel) Windows CVE Listesini Göster ({0} CVE)" -f $patchedCves) -ForegroundColor White
            Write-Host ("  [5] Konteyner / Kubernetes CVE Raporunu Göster ({0} CVE / {1} Konteyner)" -f $ctrCves, $ctrCnt) -ForegroundColor Cyan
            Write-Host '  [0] Uzak Bilgisayar Listesine Dön' -ForegroundColor DarkGray
        }
        Write-Host $line -ForegroundColor Cyan

        Write-Host $(if ($isEn) { '  Your choice (0-5): ' } else { '  Seçiminiz (0-5): ' }) -NoNewline -ForegroundColor Cyan
        $ch = Read-Host
        if ($null -eq $ch) { return }
        switch ($ch.Trim()) {
            '1' {
                if ($HostResult.CveReport) {
                    Show-WindowsCveReport -CveReport $HostResult.CveReport -MaxCveRows $MaxCveRows
                }
                else {
                    Write-SkUpdaterError -Scope 'OsCve' -Message $(if ($HostResult.CveError) { $HostResult.CveError } elseif ($isEn) { 'OS CVE scan was skipped.' } else { 'OS CVE taraması atlandı.' })
                }
            }
            '2' {
                if ($HostResult.ServiceCveReport) {
                    Show-ServiceCveReport -ServiceReport $HostResult.ServiceCveReport -MaxRows $MaxCveRows
                }
                else {
                    Write-SkUpdaterError -Scope 'Services' -Message $(if ($HostResult.ServiceCveError) { $HostResult.ServiceCveError } elseif ($isEn) { 'Service scan was skipped.' } else { 'Servis taraması atlandı.' })
                }
            }
            '3' {
                if ($HostResult.ServiceCveReport) {
                    Show-ThirdPartyServiceInventory -ServiceReport $HostResult.ServiceCveReport -MaxRows 0
                }
                else {
                    Write-SkUpdaterError -Scope 'Services' -Message $(if ($HostResult.ServiceCveError) { $HostResult.ServiceCveError } elseif ($isEn) { 'Service scan was skipped.' } else { 'Servis taraması atlandı.' })
                }
            }
            '4' {
                if ($HostResult.CveReport) {
                    Show-PatchedWindowsCves -CveReport $HostResult.CveReport -MaxRows 0
                }
                else {
                    Write-SkUpdaterError -Scope 'OsCve' -Message $(if ($HostResult.CveError) { $HostResult.CveError } elseif ($isEn) { 'OS CVE scan was skipped.' } else { 'OS CVE taraması atlandı.' })
                }
            }
            '5' {
                if ($hostCtrRep) {
                    Show-ContainerCveReport -ContainerReport $hostCtrRep -MaxRows $MaxCveRows
                }
                else {
                    Write-SkUpdaterError -Scope 'Containers' -Message $(if ($isEn) { 'Container scan was skipped or no data available.' } else { 'Konteyner taraması atlandı veya veri yok.' })
                }
            }
            '0' { return }
            default {
                if ($isEn) { Write-Host '  Please enter a valid option between 0 and 5.' -ForegroundColor Red }
                else { Write-Host '  Lütfen 0 ile 5 arasında geçerli bir seçenek girin.' -ForegroundColor Red }
            }
        }
    }
}

function Show-RemoteInteractiveMenu {
    <#
    .SYNOPSIS
        Uzak tarama tamamlandıktan sonra bağlı bilgisayarlar arasında seçim yapıp detay inceleme menüsü sunar.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$RemoteBundle,

        [Parameter()]
        [int]$MaxCveRows = 0
    )

    $connected = @($RemoteBundle.Results | Where-Object { $_.Connected })
    if ($connected.Count -eq 0) {
        return
    }

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    while ($true) {
        Write-Host $line -ForegroundColor Cyan
        Write-Host $(if ($isEn) { '               SK CHECKER - REMOTE SERVER SELECTION MENU                ' } else { '               SK CHECKER - UZAK SUNUCU SEÇİM MENÜSÜ                   ' }) -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan

        for ($i = 0; $i -lt $connected.Count; $i++) {
            $item = $connected[$i]
            $num = $i + 1
            $osCve = if ($item.CveReport) { "$($item.CveReport.MissingCveCount) OS CVE" } else { if ($isEn) { 'No OS CVE' } else { 'OS CVE yok' } }
            $svcCve = if ($item.ServiceCveReport) { "$($item.ServiceCveReport.TotalMissingFindings) " + $(if ($isEn) { 'Service CVE' } else { 'Servis CVE' }) } else { if ($isEn) { 'No Services' } else { 'Servis yok' } }
            $rowColor = if (($item.CveReport -and $item.CveReport.MissingCveCount -gt 0) -or ($item.ServiceCveReport -and $item.ServiceCveReport.TotalMissingFindings -gt 0)) { 'Yellow' } else { 'Green' }
            Write-Host ("  [{0}] {1,-16} ({2})  ->  {3}, {4}" -f $num, $item.Target, $item.ComputerName, $osCve, $svcCve) -ForegroundColor $rowColor
        }
        Write-Host $(if ($isEn) { '  [R] Show Multi-Host Summary Table Again' } else { '  [R] Çoklu Makine Özet Tablosunu Tekrar Göster' }) -ForegroundColor White
        Write-Host $(if ($isEn) { '  [0] Exit' } else { '  [0] Çıkış' }) -ForegroundColor DarkGray
        Write-Host $line -ForegroundColor Cyan

        Write-Host $(if ($isEn) { "  Select host for details (0-{0} or R): " -f $connected.Count } else { "  Detay incelemek için seçim (0-{0} veya R): " -f $connected.Count }) -NoNewline -ForegroundColor Cyan
        $choice = Read-Host
        if ($null -eq $choice) { return }

        $trimmed = $choice.Trim()
        if ($trimmed -eq '0') { return }
        if ($trimmed.ToUpperInvariant() -eq 'R') {
            Show-RemoteScanSummary -RemoteBundle $RemoteBundle
            continue
        }

        $idx = 0
        if ([int]::TryParse($trimmed, [ref]$idx) -and $idx -ge 1 -and $idx -le $connected.Count) {
            Show-RemoteHostDetailMenu -HostResult $connected[$idx - 1] -MaxCveRows $MaxCveRows
        }
        else {
            if ($isEn) { Write-Host ("  Please enter a number between 0 and {0} or R." -f $connected.Count) -ForegroundColor Red }
            else { Write-Host ("  Lütfen 0 ile {0} arasında bir sayı veya R girin." -f $connected.Count) -ForegroundColor Red }
        }
    }
}

Export-ModuleMember -Function ConvertTo-RemoteTargetList, Resolve-RemoteTargetInput, Read-RemoteTargetsPrompt, Read-RemoteCredentialPrompt, Confirm-WinRmTrustedHosts, Invoke-RemoteSkCheckerScan, Show-RemoteScanSummary, Show-RemoteHostDetailMenu, Show-RemoteInteractiveMenu
