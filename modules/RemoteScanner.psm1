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
            return [string[]]@($parsed.ValidTargets)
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

    $flatTargets = New-Object 'System.Collections.Generic.List[string]'
    foreach ($t in @($resolvedTargets)) {
        if ($t -is [System.Array]) {
            foreach ($sub in $t) {
                if (-not [string]::IsNullOrWhiteSpace([string]$sub)) { $flatTargets.Add(([string]$sub).Trim()) }
            }
        }
        elseif (-not [string]::IsNullOrWhiteSpace([string]$t)) {
            $flatTargets.Add(([string]$t).Trim())
        }
    }

    return [string[]]@($flatTargets)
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

function Test-LocalMachineDomainJoined {
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        return [bool]$cs.PartOfDomain
    }
    catch {
        try {
            $cs2 = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop
            return [bool]$cs2.PartOfDomain
        }
        catch {
            return $false
        }
    }
}

function Test-TargetMatchesTrustedHosts {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [Parameter()]
        [string[]]$TrustedTokens
    )

    foreach ($tok in @($TrustedTokens)) {
        if ([string]::IsNullOrWhiteSpace($tok)) { continue }
        if ($tok -eq '*' -or $Target -like $tok) {
            return $true
        }
    }
    return $false
}

function Get-WinRmTrustedHostsPolicy {
    $gpoPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client'
    $hasGpo = $false
    $gpoList = ''
    try {
        if (Test-Path -Path $gpoPath) {
            $props = Get-ItemProperty -Path $gpoPath -ErrorAction Stop
            if ($props.PSObject.Properties['TrustedHostsList'] -and $null -ne $props.TrustedHostsList) {
                $hasGpo = $true
                $gpoList = [string]$props.TrustedHostsList
            }
        }
    }
    catch { }
    return [PSCustomObject]@{
        HasGpoList = $hasGpo
        GpoList    = $gpoList
    }
}

function Set-LocalWinRmTrustedHosts {
    <#
    .SYNOPSIS
        Yerel WinRM servisini gerekirse başlatır ve verilen hedefleri TrustedHosts listesine ekler.
        Yönetici değilse -UseElevation ile tek seferlik UAC yükselterek uygular.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$TargetsToAdd,

        [Parameter()]
        [switch]$UseElevation
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $cleanTargets = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($t in @($TargetsToAdd)) {
        if ([string]::IsNullOrWhiteSpace($t)) { continue }
        $trim = $t.Trim()
        if ($trim -match '^[a-zA-Z0-9\.\-_]+$' -and $seen.Add($trim)) {
            $cleanTargets.Add($trim)
        }
    }
    if ($cleanTargets.Count -eq 0) {
        return [PSCustomObject]@{ Ok = $false; Message = $(if ($isEn) { 'No valid target to add.' } else { 'Eklenecek geçerli hedef yok.' }) }
    }

    if ($UseElevation) {
        $joinedLiteral = ($cleanTargets | ForEach-Object { "'$_'" }) -join ','
        $elevScriptTemplate = @'
$ErrorActionPreference = 'Stop'
try {
    $svc = Get-Service -Name 'WinRM' -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.StartType -eq 'Disabled') { Set-Service -Name 'WinRM' -StartupType Manual -ErrorAction SilentlyContinue }
        if ($svc.Status -ne 'Running') { Start-Service -Name 'WinRM' -ErrorAction Stop }
    }
    $cur = ''
    try { $cur = [string](Get-Item -Path 'WSMan:\localhost\Client\TrustedHosts' -ErrorAction Stop).Value } catch { $cur = '' }
    $tokens = @($cur -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($tokens -notcontains '*') {
        $addList = @(__TARGETS__)
        $final = New-Object 'System.Collections.Generic.List[string]'
        foreach ($tk in $tokens) { $final.Add($tk) }
        foreach ($a in $addList) {
            $matched = $false
            foreach ($tk in $tokens) { if ($a -like $tk) { $matched = $true; break } }
            if (-not $matched) { $final.Add($a) }
        }
        $val = ($final -join ',')
        try {
            Set-Item -Path 'WSMan:\localhost\Client\TrustedHosts' -Value $val -Force -ErrorAction Stop
        }
        catch {
            $winrmArg = '@{TrustedHosts="' + $val + '"}'
            & winrm.cmd set winrm/config/client $winrmArg | Out-Null
            if ($LASTEXITCODE -ne 0) { exit 2 }
        }
    }
    exit 0
}
catch {
    exit 1
}
'@
        $elevScript = $elevScriptTemplate.Replace('__TARGETS__', $joinedLiteral)
        try {
            $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($elevScript))
            $proc = Start-Process -FilePath 'powershell.exe' `
                -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-EncodedCommand', $encoded) `
                -Verb RunAs -Wait -PassThru -ErrorAction Stop
            if ($proc -and $proc.ExitCode -eq 0) {
                return [PSCustomObject]@{ Ok = $true; Message = 'OK' }
            }
            $ec = if ($proc) { $proc.ExitCode } else { -1 }
            return [PSCustomObject]@{
                Ok      = $false
                Message = $(if ($isEn) { "Elevated TrustedHosts update failed (ExitCode: $ec)." } else { "Yükseltilmiş TrustedHosts güncellemesi başarısız oldu (Kod: $ec)." })
            }
        }
        catch {
            return [PSCustomObject]@{
                Ok      = $false
                Message = $(if ($isEn) { "UAC elevation cancelled or failed: $($_.Exception.Message)" } else { "Yönetici (UAC) onayı iptal edildi veya başarısız oldu: $($_.Exception.Message)" })
            }
        }
    }

    try {
        $svc = Get-Service -Name 'WinRM' -ErrorAction SilentlyContinue
        if ($svc) {
            if ($svc.StartType -eq 'Disabled') {
                Set-Service -Name 'WinRM' -StartupType Manual -ErrorAction SilentlyContinue
            }
            if ($svc.Status -ne 'Running') {
                Start-Service -Name 'WinRM' -ErrorAction Stop
            }
        }

        $currentVal = ''
        try {
            $currentVal = [string](Get-Item -Path 'WSMan:\localhost\Client\TrustedHosts' -ErrorAction Stop).Value
        }
        catch {
            $currentVal = ''
        }

        $existingTokens = @($currentVal -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
        if ($existingTokens -contains '*') {
            return [PSCustomObject]@{ Ok = $true; Message = 'OK' }
        }

        $finalTokens = New-Object 'System.Collections.Generic.List[string]'
        foreach ($tk in $existingTokens) { $finalTokens.Add($tk) }
        foreach ($cand in $cleanTargets) {
            if (-not (Test-TargetMatchesTrustedHosts -Target $cand -TrustedTokens $existingTokens)) {
                $finalTokens.Add($cand)
            }
        }
        $merged = ($finalTokens -join ',')

        try {
            Set-Item -Path 'WSMan:\localhost\Client\TrustedHosts' -Value $merged -Force -ErrorAction Stop
        }
        catch {
            $winrmArg = '@{TrustedHosts="' + $merged + '"}'
            $null = & winrm.cmd set winrm/config/client $winrmArg 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw
            }
        }
        return [PSCustomObject]@{ Ok = $true; Message = 'OK' }
    }
    catch {
        return [PSCustomObject]@{ Ok = $false; Message = $_.Exception.Message }
    }
}

$script:SkIpToDnsCache = @{}

function Get-LocalDnsSuffixList {
    param([string]$CredentialUser = '')

    $suffixes = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $addSuffix = {
        param([string]$Val)
        if ([string]::IsNullOrWhiteSpace($Val)) { return }
        $clean = $Val.Trim().TrimStart('.').TrimEnd('.')
        if ($clean -match '^[a-zA-Z0-9][a-zA-Z0-9\.\-]{0,250}$' -and $clean.Contains('.') -and $seen.Add($clean)) {
            $suffixes.Add($clean)
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($CredentialUser) -and $CredentialUser -match '@([A-Za-z0-9\.\-]+)$') {
        & $addSuffix $Matches[1]
    }

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($cs.PartOfDomain -and $cs.Domain) {
            & $addSuffix ([string]$cs.Domain)
        }
    }
    catch { }

    if ($env:USERDNSDOMAIN) {
        & $addSuffix $env:USERDNSDOMAIN
    }

    try {
        $g = Get-DnsClientGlobalSetting -ErrorAction Stop
        foreach ($s in @($g.SuffixSearchList)) { & $addSuffix ([string]$s) }
    }
    catch { }

    try {
        foreach ($c in @(Get-DnsClient -ErrorAction Stop)) {
            if ($c.ConnectionSpecificSuffix) { & $addSuffix ([string]$c.ConnectionSpecificSuffix) }
        }
    }
    catch { }

    return [string[]]@($suffixes)
}

function Test-DnsNameMatchesIp {
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostName,

        [Parameter(Mandatory = $true)]
        [string]$IpAddress
    )

    try {
        $addrs = @([System.Net.Dns]::GetHostAddresses($HostName))
        foreach ($a in $addrs) {
            if ($a -and $a.IPAddressToString -eq $IpAddress) {
                return $true
            }
        }
    }
    catch { }
    return $false
}

function Resolve-ShortNameToFqdnForIp {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ShortName,

        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter()]
        [string[]]$Suffixes
    )

    $clean = $ShortName.Trim().TrimEnd('.')
    if ([string]::IsNullOrWhiteSpace($clean) -or (Test-IsIpAddress -Value $clean)) { return $null }
    if ($clean -match '^(localhost|broadcasthost)$') { return $null }

    if ($clean.Contains('.')) {
        return $clean
    }

    foreach ($suf in @($Suffixes)) {
        if ([string]::IsNullOrWhiteSpace($suf)) { continue }
        $fqdn = "$clean.$suf"
        if (Test-DnsNameMatchesIp -HostName $fqdn -IpAddress $IpAddress) {
            return $fqdn
        }
    }

    if (Test-DnsNameMatchesIp -HostName $clean -IpAddress $IpAddress) {
        return $clean
    }

    return $null
}

function Resolve-RemoteIpToDnsName {
    <#
    .SYNOPSIS
        IP adresini Kerberos WinRM baglantisi icin DNS adina / FQDN'e cozumler.
        Sira: hosts -> DNS Client Cache -> DNS PTR -> GetHostEntry -> NetBIOS (nbtstat -A) + Forward DNS dogrulamasi.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter()]
        [string]$CredentialUser = ''
    )

    $ip = $IpAddress.Trim()
    if (-not (Test-IsIpAddress -Value $ip)) { return $null }

    $cacheKey = "$ip|$($CredentialUser.ToLowerInvariant())"
    if ($script:SkIpToDnsCache.ContainsKey($cacheKey)) {
        $cached = $script:SkIpToDnsCache[$cacheKey]
        if (((Get-Date) - $cached.Time).TotalSeconds -lt 60) {
            return $cached.Value
        }
    }

    $suffixes = @(Get-LocalDnsSuffixList -CredentialUser $CredentialUser)
    $found = $null

    # 1. Yerel hosts dosyasi (0 ms, cevrimdisi calisir)
    try {
        $hostsPath = Join-Path -Path $env:SystemRoot -ChildPath 'System32\drivers\etc\hosts'
        if (Test-Path -Path $hostsPath) {
            $bestHost = $null
            foreach ($line in [System.IO.File]::ReadAllLines($hostsPath)) {
                $noComment = ($line -replace '#.*$', '').Trim()
                if ([string]::IsNullOrWhiteSpace($noComment)) { continue }
                $cols = @($noComment -split '\s+')
                if ($cols.Count -lt 2) { continue }
                if ($cols[0] -eq $ip) {
                    for ($i = 1; $i -lt $cols.Count; $i++) {
                        $cand = $cols[$i].Trim().TrimEnd('.')
                        if ([string]::IsNullOrWhiteSpace($cand) -or (Test-IsIpAddress -Value $cand)) { continue }
                        if ($cand -match '^(localhost|broadcasthost)$') { continue }
                        if ($cand -match '^[a-zA-Z0-9][a-zA-Z0-9\.\-_]{0,252}$') {
                            if ($cand.Contains('.')) {
                                $bestHost = $cand
                                break
                            }
                            elseif (-not $bestHost) {
                                $bestHost = $cand
                            }
                        }
                    }
                }
                if ($bestHost -and $bestHost.Contains('.')) { break }
            }
            if ($bestHost) {
                $found = [PSCustomObject]@{ HostName = $bestHost; Source = 'hosts' }
            }
        }
    }
    catch { }

    # 2. Windows DNS istemci onbellegi (ag trafigi yok, ~5 ms)
    if (-not $found) {
        try {
            $cacheRows = @(Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Data -eq $ip })
            $bestCache = $null
            foreach ($row in $cacheRows) {
                foreach ($propName in @('Entry', 'Name')) {
                    if (-not $row.PSObject.Properties[$propName]) { continue }
                    $cand = [string]$row.$propName
                    if ([string]::IsNullOrWhiteSpace($cand)) { continue }
                    $cand = $cand.Trim().TrimEnd('.')
                    if ((Test-IsIpAddress -Value $cand) -or $cand -match '\.(in-addr|ip6)\.arpa$' -or $cand -match '^(localhost|broadcasthost)$') { continue }
                    if ($cand -match '^[a-zA-Z0-9][a-zA-Z0-9\.\-_]{0,252}$') {
                        if ($cand.Contains('.')) {
                            $bestCache = $cand
                            break
                        }
                        elseif (-not $bestCache) {
                            $bestCache = $cand
                        }
                    }
                }
                if ($bestCache -and $bestCache.Contains('.')) { break }
            }
            if ($bestCache) {
                $resolvedCache = if ($bestCache.Contains('.')) { $bestCache } else { Resolve-ShortNameToFqdnForIp -ShortName $bestCache -IpAddress $ip -Suffixes $suffixes }
                if ($resolvedCache) {
                    $found = [PSCustomObject]@{ HostName = $resolvedCache; Source = 'DNSCache' }
                }
            }
        }
        catch { }
    }

    # 3. DNS Reverse Lookup (PTR)
    if (-not $found) {
        try {
            $ptrRows = @(Resolve-DnsName -Name $ip -Type PTR -DnsOnly -QuickTimeout -ErrorAction Stop)
            foreach ($pr in $ptrRows) {
                if ($pr.PSObject.Properties['NameHost'] -and -not [string]::IsNullOrWhiteSpace($pr.NameHost)) {
                    $cand = ([string]$pr.NameHost).Trim().TrimEnd('.')
                    if (-not (Test-IsIpAddress -Value $cand) -and $cand -match '^[a-zA-Z0-9][a-zA-Z0-9\.\-_]{0,252}$') {
                        $resolvedPtr = if ($cand.Contains('.')) { $cand } else { Resolve-ShortNameToFqdnForIp -ShortName $cand -IpAddress $ip -Suffixes $suffixes }
                        if ($resolvedPtr) {
                            $found = [PSCustomObject]@{ HostName = $resolvedPtr; Source = 'PTR' }
                            break
                        }
                    }
                }
            }
        }
        catch { }
    }

    # 4. .NET GetHostEntryAsync (1.5 sn zaman asimi - LLMNR / sistem cozumleyici)
    if (-not $found) {
        try {
            $task = [System.Net.Dns]::GetHostEntryAsync($ip)
            if ($task.Wait(1500) -and -not $task.IsFaulted -and $task.Result) {
                $hn = ([string]$task.Result.HostName).Trim().TrimEnd('.')
                if (-not [string]::IsNullOrWhiteSpace($hn) -and $hn -ne $ip -and -not (Test-IsIpAddress -Value $hn) -and $hn -match '^[a-zA-Z0-9][a-zA-Z0-9\.\-_]{0,252}$') {
                    $resolvedHn = if ($hn.Contains('.')) { $hn } else { Resolve-ShortNameToFqdnForIp -ShortName $hn -IpAddress $ip -Suffixes $suffixes }
                    if ($resolvedHn) {
                        $found = [PSCustomObject]@{ HostName = $resolvedHn; Source = 'DNS' }
                    }
                }
            }
        }
        catch { }
    }

    # 5. NetBIOS Node Status (nbtstat -A, yalnizca IPv4, 2 sn zaman asimi) + Forward DNS dogrulamasi
    if (-not $found -and $ip -match '^\d{1,3}(\.\d{1,3}){3}$') {
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = 'nbtstat.exe'
            $psi.Arguments = "-A $ip"
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $p = New-Object System.Diagnostics.Process
            $p.StartInfo = $psi
            if ($p.Start()) {
                $outText = ''
                if ($p.WaitForExit(2000)) {
                    $outText = $p.StandardOutput.ReadToEnd()
                }
                else {
                    try { $p.Kill() } catch { }
                }
                $p.Dispose()

                if (-not [string]::IsNullOrWhiteSpace($outText)) {
                    $nbName = $null
                    $nbFallback = $null
                    foreach ($nbLine in ($outText -split '\r?\n')) {
                        # <20> (File Server Service) her zaman makine adidir (TR/EN/tum dillerde gecerli)
                        if ($nbLine -match '^\s*([A-Za-z0-9\-_]{1,15})\s+<20>\s+') {
                            $nbName = $Matches[1].Trim()
                            break
                        }
                        # <00> satiri GROUP / GRUP degilse makine adidir
                        if (-not $nbFallback -and $nbLine -match '^\s*([A-Za-z0-9\-_]{1,15})\s+<00>\s+(\S+)') {
                            if ($Matches[2] -notmatch '^(GROUP|GRUP)$') {
                                $nbFallback = $Matches[1].Trim()
                            }
                        }
                    }
                    $pickedNb = if ($nbName) { $nbName } else { $nbFallback }
                    if ($pickedNb) {
                        $verifiedFqdn = Resolve-ShortNameToFqdnForIp -ShortName $pickedNb -IpAddress $ip -Suffixes $suffixes
                        if ($verifiedFqdn) {
                            $found = [PSCustomObject]@{ HostName = $verifiedFqdn; Source = 'NetBIOS+DNS' }
                        }
                    }
                }
            }
        }
        catch { }
    }

    $script:SkIpToDnsCache[$cacheKey] = [PSCustomObject]@{ Time = (Get-Date); Value = $found }
    return $found
}

function Confirm-WinRmTrustedHosts {
    <#
    .SYNOPSIS
        HTTP WinRM üzerinden IP adreslerine (veya çalışma grubunda herhangi bir hedefe) bağlanırken
        yerel WinRM servisini ve TrustedHosts listesini kontrol eder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Targets,

        [Parameter()]
        [switch]$UseSSL,

        [Parameter()]
        [string]$CredentialUser = '',

        [Parameter()]
        [bool]$InteractiveOutput = $true
    )

    if ($UseSSL) { return }

    $isDomainJoined = Test-LocalMachineDomainJoined
    $targetsToCheck = @(if ($isDomainJoined) {
        foreach ($t in $Targets) {
            if (Test-IsIpAddress -Value $t) {
                # IP DNS adina (Kerberos) cozumlenebiliyorsa TrustedHosts gerekmez
                $dnsRes = Resolve-RemoteIpToDnsName -IpAddress $t -CredentialUser $CredentialUser
                if (-not $dnsRes) { $t }
            }
        }
    }
    else {
        $Targets
    })
    if ($targetsToCheck.Count -eq 0) { return }

    $isEn = ($env:SK_LANG -eq 'en')

    # Grup İlkesi (GPO) TrustedHosts kontrolü
    $gpo = Get-WinRmTrustedHostsPolicy
    if ($gpo.HasGpoList) {
        $gpoTokens = @($gpo.GpoList -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
        $gpoMissing = @($targetsToCheck | Where-Object { -not (Test-TargetMatchesTrustedHosts -Target $_ -TrustedTokens $gpoTokens) })
        if ($gpoMissing.Count -gt 0 -and $InteractiveOutput) {
            if ($isEn) {
                Write-Host ("  [WARN] WinRM TrustedHosts is enforced by Group Policy (GPO) and does not include: {0}" -f ($gpoMissing -join ', ')) -ForegroundColor Yellow
                Write-Host '         Local changes cannot override GPO. Use a domain FQDN (Kerberos), HTTPS (-UseSSL), or update the GPO.' -ForegroundColor DarkGray
            }
            else {
                Write-Host ("  [UYARI] WinRM TrustedHosts ayarı Grup İlkesi (GPO) ile yönetiliyor ve şu hedefleri içermiyor: {0}" -f ($gpoMissing -join ', ')) -ForegroundColor Yellow
                Write-Host '          Yerel ayar GPO üzerine yazamaz. Domain FQDN (Kerberos), HTTPS (-UseSSL) kullanın veya GPO güncelleyin.' -ForegroundColor DarkGray
            }
            Write-Host ''
        }
        return
    }

    $isAdmin = Test-RemoteIsAdministrator
    if (-not $isAdmin) {
        # Yönetici değilken mevcut TrustedHosts okunamaz; zaten ayarlıysa kullanıcıyı yormadan
        # bağlantıyı dene (TrustedHosts hatası alınırsa tarama sonrasında UAC ile tek tuşla çözüm sunulur).
        return
    }

    # Yönetici oturumunda yerel WinRM servisi kapalıysa başlatmayı öner
    $winrmSvc = Get-Service -Name 'WinRM' -ErrorAction SilentlyContinue
    if ($winrmSvc -and $winrmSvc.Status -ne 'Running') {
        if (-not $InteractiveOutput) { return }
        if ($isEn) {
            Write-Host ("  [WARN] Local WinRM service is stopped ({0}); IP / workgroup HTTP connections require WinRM + TrustedHosts." -f $winrmSvc.Status) -ForegroundColor Yellow
            Write-Host ("  Start local WinRM service and add [{0}] to TrustedHosts before connecting? (Y/N): " -f ($targetsToCheck -join ', ')) -NoNewline -ForegroundColor Yellow
        }
        else {
            Write-Host ("  [UYARI] Yerel WinRM servisi çalışmıyor ({0}); IP / çalışma grubu HTTP bağlantıları için WinRM + TrustedHosts gerekir." -f $winrmSvc.Status) -ForegroundColor Yellow
            Write-Host ("  Bağlantı öncesi yerel WinRM servisini başlatıp [{0}] hedeflerini TrustedHosts listesine eklemek istiyor musunuz? (E/H): " -f ($targetsToCheck -join ', ')) -NoNewline -ForegroundColor Yellow
        }
        while ($true) {
            $ans = Read-Host
            if ($null -eq $ans) { break }
            $up = $ans.Trim().ToUpperInvariant()
            if ($up -in @('E', 'EVET', 'Y', 'YES')) {
                $res = Set-LocalWinRmTrustedHosts -TargetsToAdd $targetsToCheck
                if ($res.Ok) {
                    if ($isEn) { Write-Host '  [OK] Local WinRM service started and target(s) added to TrustedHosts.' -ForegroundColor Green }
                    else { Write-Host '  [OK] Yerel WinRM servisi başlatıldı ve hedef(ler) TrustedHosts listesine eklendi.' -ForegroundColor Green }
                }
                else {
                    if ($isEn) { Write-Host ("  [ERROR] Failed to configure WinRM / TrustedHosts: {0}" -f $res.Message) -ForegroundColor Red }
                    else { Write-Host ("  [HATA] WinRM / TrustedHosts yapılandırılamadı: {0}" -f $res.Message) -ForegroundColor Red }
                }
                Write-Host ''
                return
            }
            if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
                if ($isEn) { Write-Host '  [INFO] WinRM/TrustedHosts unchanged; attempting connection with current settings.' -ForegroundColor DarkGray }
                else { Write-Host '  [BİLGİ] WinRM/TrustedHosts değiştirilmedi, mevcut ayarlarla bağlantı deneniyor.' -ForegroundColor DarkGray }
                Write-Host ''
                return
            }
            if ($isEn) { Write-Host '  Please enter Y (Yes) or N (No): ' -NoNewline -ForegroundColor Red }
            else { Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin: ' -NoNewline -ForegroundColor Red }
        }
        return
    }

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

    if (-not $canReadTrusted) {
        if ($InteractiveOutput) {
            if ($isEn) {
                Write-Host '  [NOTE] Unable to read local WinRM TrustedHosts; if connection fails, an automatic fix prompt will be offered.' -ForegroundColor DarkGray
            }
            else {
                Write-Host '  [NOT] Yerel WinRM TrustedHosts okunamadı; bağlantı hatası olursa otomatik ekleme seçeneği sunulacaktır.' -ForegroundColor DarkGray
            }
            Write-Host ''
        }
        return
    }

    $existingTokens = @($currentVal -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    $missingTargets = @($targetsToCheck | Where-Object { -not (Test-TargetMatchesTrustedHosts -Target $_ -TrustedTokens $existingTokens) })
    if ($missingTargets.Count -eq 0) {
        return
    }

    if (-not $InteractiveOutput) {
        return
    }

    if ($isEn) { Write-Host ("  [WARN] The following target(s) are not in local WinRM TrustedHosts: {0}" -f ($missingTargets -join ', ')) -ForegroundColor Yellow }
    else { Write-Host ("  [UYARI] Şu hedef(ler) yerel WinRM TrustedHosts listesinde değil: {0}" -f ($missingTargets -join ', ')) -ForegroundColor Yellow }

    while ($true) {
        if ($isEn) { Write-Host '  Do you want to add these target(s) to local TrustedHosts before connecting? (Y/N): ' -NoNewline -ForegroundColor Yellow }
        else { Write-Host '  Bağlantı öncesi bu hedef(ler)i yerel TrustedHosts listesine eklemek istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow }
        $ans = Read-Host
        if ($null -eq $ans) { break }
        $up = $ans.Trim().ToUpperInvariant()
        if ($up -in @('E', 'EVET', 'Y', 'YES')) {
            $res = Set-LocalWinRmTrustedHosts -TargetsToAdd $missingTargets
            if ($res.Ok) {
                if ($isEn) { Write-Host '  [OK] Target(s) added to local TrustedHosts.' -ForegroundColor Green }
                else { Write-Host '  [OK] Hedef(ler) yerel TrustedHosts listesine eklendi.' -ForegroundColor Green }
            }
            else {
                if ($isEn) { Write-Host ("  [ERROR] Failed to update TrustedHosts: {0}" -f $res.Message) -ForegroundColor Red }
                else { Write-Host ("  [HATA] TrustedHosts güncellenemedi: {0}" -f $res.Message) -ForegroundColor Red }
            }
            Write-Host ''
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

    # IP hedeflerini mumkunse otomatik DNS / FQDN adina cozumle (AD/Kerberos ile TrustedHosts ve NTLM engeline takilmadan baglanmak icin)
    $connectNames = New-Object 'System.Collections.Generic.List[string]'
    $connectNameByTarget = @{}
    $origTargetByConnectName = @{}
    $autoMappedTargets = New-Object 'System.Collections.Generic.List[string]'
    $usedConnectNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($t in $Targets) {
        if (-not (Test-IsIpAddress -Value $t)) {
            [void]$usedConnectNames.Add($t)
        }
    }

    $credUserStr = if ($Credential -and $Credential.UserName) { [string]$Credential.UserName } else { '' }
    foreach ($t in $Targets) {
        $origLower = $t.ToLowerInvariant()
        $chosenName = $t
        if (-not $UseSSL -and (Test-IsIpAddress -Value $t)) {
            $dnsInfo = Resolve-RemoteIpToDnsName -IpAddress $t -CredentialUser $credUserStr
            if ($dnsInfo -and -not [string]::IsNullOrWhiteSpace($dnsInfo.HostName) -and $usedConnectNames.Add($dnsInfo.HostName)) {
                $chosenName = $dnsInfo.HostName
                $autoMappedTargets.Add($t)
                if ($InteractiveOutput) {
                    if ($isEn) {
                        Write-Host ("  [INFO] IP -> DNS (Kerberos) resolved: {0} -> {1} ({2})" -f $t, $chosenName, $dnsInfo.Source) -ForegroundColor DarkCyan
                    }
                    else {
                        Write-Host ("  [BİLGİ] IP -> DNS (Kerberos) çözümlendi: {0} -> {1} ({2})" -f $t, $chosenName, $dnsInfo.Source) -ForegroundColor DarkCyan
                    }
                }
            }
            else {
                [void]$usedConnectNames.Add($t)
            }
        }
        $connectNames.Add($chosenName)
        $connectNameByTarget[$origLower] = $chosenName
        $origTargetByConnectName[$chosenName.ToLowerInvariant()] = $origLower
    }

    $invokeParams = @{
        ComputerName   = [string[]]@($connectNames)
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

    # Paralel sonuçları hedef IP/ad bazında eşle (otomatik DNS çözümlenen hedefleri orijinal IP anahtarına çevir)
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
            $lkResp = $key.ToLowerInvariant()
            if ($origTargetByConnectName.ContainsKey($lkResp)) {
                $lkResp = $origTargetByConnectName[$lkResp]
            }
            $responseByTarget[$lkResp] = $resp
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
            if ($origTargetByConnectName.ContainsKey($lk)) {
                $lk = $origTargetByConnectName[$lk]
            }
            if (-not $errorByTarget.ContainsKey($lk)) {
                $errorByTarget[$lk] = $msg
            }
        }
    }

    # Otomatik DNS/FQDN cozumlemesi basarisiz olan hedeflerde doğrudan ham IP ile yedek baglanti dene
    if ($autoMappedTargets.Count -gt 0) {
        $fqdnFallbackTargets = New-Object 'System.Collections.Generic.List[string]'
        foreach ($am in $autoMappedTargets) {
            if (-not $responseByTarget.ContainsKey($am.ToLowerInvariant())) {
                $fqdnFallbackTargets.Add($am)
            }
        }
        if ($fqdnFallbackTargets.Count -gt 0) {
            if ($InteractiveOutput) {
                if ($isEn) {
                    Write-Host ("  [INFO] DNS connection failed; falling back to direct IP: {0}" -f ($fqdnFallbackTargets -join ', ')) -ForegroundColor DarkGray
                }
                else {
                    Write-Host ("  [BİLGİ] DNS üzerinden bağlanılamadı; doğrudan IP ile tekrar deneniyor: {0}" -f ($fqdnFallbackTargets -join ', ')) -ForegroundColor DarkGray
                }
            }
            $fbParams = $invokeParams.Clone()
            $fbParams['ComputerName'] = [string[]]@($fqdnFallbackTargets)
            $fbErrors = @()
            $fbResponses = @(Invoke-Command @fbParams -ErrorVariable fbErrors)

            foreach ($resp in $fbResponses) {
                if ($null -eq $resp) { continue }
                $key = if ($resp.PSObject.Properties['PSComputerName'] -and -not [string]::IsNullOrWhiteSpace($resp.PSComputerName)) {
                    $resp.PSComputerName.Trim()
                }
                elseif ($resp.PSObject.Properties['ComputerName'] -and -not [string]::IsNullOrWhiteSpace($resp.ComputerName)) {
                    $resp.ComputerName.Trim()
                }
                else { '' }
                if ($key) {
                    $lkFb = $key.ToLowerInvariant()
                    $responseByTarget[$lkFb] = $resp
                    $errorByTarget.Remove($lkFb)
                }
            }
            foreach ($errRec in @($fbErrors)) {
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
                    $errorByTarget[$tKey.ToLowerInvariant()] = $msg
                }
            }
            if ($fbErrors.Count -gt 0) {
                $invokeErrors = @($fbErrors) + @($invokeErrors)
            }
        }
    }

    # Eğer yerel TrustedHosts eksikliği nedeniyle reddedilen hedefler varsa etkileşimli tek-tuş düzeltme & yeniden deneme sun
    if ($InteractiveOutput -and -not $UseSSL) {
        $trustedFailed = New-Object 'System.Collections.Generic.List[string]'
        foreach ($t in $Targets) {
            $lk = $t.ToLowerInvariant()
            if ($responseByTarget.ContainsKey($lk)) { continue }
            $errText = if ($errorByTarget.ContainsKey($lk)) {
                $errorByTarget[$lk]
            }
            elseif ($invokeErrors.Count -gt 0 -and $invokeErrors[0].Exception) {
                $invokeErrors[0].Exception.Message
            }
            else { '' }
            if ($errText -match 'TrustedHosts') {
                $trustedFailed.Add($t)
            }
        }

        if ($trustedFailed.Count -gt 0) {
            $gpoCheck = Get-WinRmTrustedHostsPolicy
            if (-not $gpoCheck.HasGpoList) {
                $isAdminNow = Test-RemoteIsAdministrator
                $tfList = $trustedFailed -join ', '
                Write-Host ''
                if ($isEn) {
                    Write-Host ("  [WARN] Local WinRM rejected connection to [{0}] because TrustedHosts is not configured." -f $tfList) -ForegroundColor Yellow
                    if ($isAdminNow) {
                        Write-Host '  Start local WinRM, add these target(s) to TrustedHosts, and retry immediately? (Y/N): ' -NoNewline -ForegroundColor Yellow
                    }
                    else {
                        Write-Host '  Open elevated (UAC) prompt to start WinRM, add target(s) to TrustedHosts, and retry immediately? (Y/N): ' -NoNewline -ForegroundColor Yellow
                    }
                }
                else {
                    Write-Host ("  [UYARI] Yerel WinRM istemcisi TrustedHosts eksikliği nedeniyle [{0}] bağlantısını reddetti." -f $tfList) -ForegroundColor Yellow
                    if ($isAdminNow) {
                        Write-Host '  Yerel WinRM başlatılıp bu hedef(ler) TrustedHosts listesine eklensin ve bağlantı hemen tekrar denensin mi? (E/H): ' -NoNewline -ForegroundColor Yellow
                    }
                    else {
                        Write-Host '  Yönetici onayı (UAC) ile yerel WinRM başlatılıp bu hedef(ler) TrustedHosts listesine eklensin ve tekrar denensin mi? (E/H): ' -NoNewline -ForegroundColor Yellow
                    }
                }

                $retryAns = Read-Host
                if ($null -ne $retryAns -and $retryAns.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) {
                    $fixRes = Set-LocalWinRmTrustedHosts -TargetsToAdd @($trustedFailed) -UseElevation:(-not $isAdminNow)
                    if ($fixRes.Ok) {
                        if ($isEn) { Write-Host ("  [OK] TrustedHosts updated ({0}). Retrying connection..." -f $tfList) -ForegroundColor Green }
                        else { Write-Host ("  [OK] TrustedHosts güncellendi ({0}). Bağlantı tekrar deneniyor..." -f $tfList) -ForegroundColor Green }

                        $retryParams = $invokeParams.Clone()
                        $retryParams['ComputerName'] = [string[]]@($trustedFailed)
                        $retryErrors = @()
                        $retryResponses = @(Invoke-Command @retryParams -ErrorVariable retryErrors)

                        foreach ($tf in $trustedFailed) {
                            $errorByTarget.Remove($tf.ToLowerInvariant())
                        }
                        foreach ($resp in $retryResponses) {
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
                        foreach ($errRec in @($retryErrors)) {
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
                                $lk2 = $tKey.ToLowerInvariant()
                                if (-not $errorByTarget.ContainsKey($lk2)) {
                                    $errorByTarget[$lk2] = $msg
                                }
                            }
                        }
                        if ($retryErrors.Count -gt 0) {
                            $invokeErrors = @($retryErrors)
                        }
                    }
                    else {
                        if ($isEn) { Write-Host ("  [ERROR] Could not update TrustedHosts: {0}" -f $fixRes.Message) -ForegroundColor Red }
                        else { Write-Host ("  [HATA] TrustedHosts güncellenemedi: {0}" -f $fixRes.Message) -ForegroundColor Red }
                    }
                }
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
                if ($isEn) { 'Failed to establish WinRM connection to the remote computer.' } else { 'Uzak bilgisayara WinRM bağlantısı kurulamadı.' }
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
                $cveError = if ($isEn) { 'Failed to retrieve Windows version info from the remote host.' } else { 'Uzak makineden Windows sürüm bilgisi alınamadı.' }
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
                $serviceError = if ($isEn) { 'Failed to retrieve service inventory from the remote host.' } else { 'Uzak makineden servis envanteri alınamadı.' }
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
        $hasAccessDeniedHint = $false
        foreach ($fi in $failedItems) {
            $errOneLine = ([string]$fi.ConnectionError -replace '[\r\n]+', ' ').Trim()
            if ($errOneLine.Length -gt 110) { $errOneLine = $errOneLine.Substring(0, 107) + '...' }
            Write-Host ("      * {0,-16} -> {1}" -f $fi.Target, $errOneLine) -ForegroundColor Yellow
            if ($errOneLine -match 'TrustedHosts|WinRM|5985|5986') {
                $hasTrustedHint = $true
            }
            if ($errOneLine -match 'Access is denied|Erişim engellendi|Erisim engellendi') {
                $hasAccessDeniedHint = $true
            }
        }
        if ($hasTrustedHint) {
            $failedListCsv = (@($failedItems | ForEach-Object { $_.Target }) -join ',')
            Write-Host ''
            if ($isEn) {
                Write-Host '  [TIP] 1) On this local PC (Admin PowerShell), configure WinRM TrustedHosts for IP / workgroup:' -ForegroundColor DarkGray
                Write-Host ("           Start-Service WinRM; Set-Item WSMan:\localhost\Client\TrustedHosts -Value '{0}' -Concatenate -Force" -f $failedListCsv) -ForegroundColor Cyan
                Write-Host '        2) On the target server(s) (Admin PowerShell), ensure WinRM is enabled:' -ForegroundColor DarkGray
                Write-Host '           Enable-PSRemoting -Force' -ForegroundColor DarkGray
                Write-Host '        3) Alternatively, add a DNS PTR record (or hosts entry) so Sk-Checker resolves IP -> Kerberos FQDN.' -ForegroundColor DarkGray
            }
            else {
                Write-Host '  [İPUCU] 1) Bu yerel bilgisayarda (Yönetici PowerShell) IP / çalışma grubu için TrustedHosts ekleyin:' -ForegroundColor DarkGray
                Write-Host ("             Start-Service WinRM; Set-Item WSMan:\localhost\Client\TrustedHosts -Value '{0}' -Concatenate -Force" -f $failedListCsv) -ForegroundColor Cyan
                Write-Host '          2) Uzak sunucuda (Yönetici PowerShell) WinRM dinleyicisinin açık olduğundan emin olun:' -ForegroundColor DarkGray
                Write-Host '             Enable-PSRemoting -Force' -ForegroundColor DarkGray
                Write-Host '          3) Alternatif: DNS PTR (Reverse Lookup) veya hosts kaydı ekleyin; Sk-Checker IP -> Kerberos FQDN çözümler.' -ForegroundColor DarkGray
            }
        }
        if ($hasAccessDeniedHint) {
            Write-Host ''
            if ($isEn) {
                Write-Host '  [TIP - ACCESS DENIED] IP connections use NTLM (often blocked on AD / Windows Server 2025).' -ForegroundColor DarkGray
                Write-Host '        1) Recommended (IP with automatic Kerberos): Add a DNS PTR (Reverse Lookup) record for the IP' -ForegroundColor Cyan
                Write-Host '           or add "<IP>  <SERVER.domain>" to local C:\Windows\System32\drivers\etc\hosts.' -ForegroundColor Cyan
                Write-Host '        2) For direct NTLM IP access: On target server run Enable-PSRemoting -Force and set' -ForegroundColor DarkGray
                Write-Host '           HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LocalAccountTokenFilterPolicy = 1' -ForegroundColor DarkGray
            }
            else {
                Write-Host '  [İPUCU - ERİŞİM ENGELLENDİ] IP bağlantıları NTLM kullanır (AD / Windows Server 2025 ortamında kısıtlı olabilir).' -ForegroundColor DarkGray
                Write-Host '          1) Önerilen (IP ile otomatik Kerberos): DNS sunucuda bu IP için PTR (Reverse Lookup) kaydı ekleyin' -ForegroundColor Cyan
                Write-Host '             veya yerel C:\Windows\System32\drivers\etc\hosts dosyasına "<IP>  <SUNUCU.domain>" ekleyin.' -ForegroundColor Cyan
                Write-Host '          2) Doğrudan NTLM ile IP bağlantısı için uzak sunucuda Enable-PSRemoting -Force ve' -ForegroundColor DarkGray
                Write-Host '             HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LocalAccountTokenFilterPolicy = 1 ayarlayın.' -ForegroundColor DarkGray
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
