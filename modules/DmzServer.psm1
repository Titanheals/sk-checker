#Requires -Version 5.1
Set-StrictMode -Version Latest

$script:SkDmzVersion = '3.0'
$script:SkDmzUserAgent = 'SkChecker-DMZ/3.0'
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:SkDmzDefaultOsvEcosystems = @(
    'Ubuntu', 'Debian', 'Alpine', 'AlmaLinux', 'Rocky Linux', 'Red Hat', 'SUSE', 'openSUSE'
)

# Combined Linux + Windows known 3rd-party service CPE catalog
$script:SkDmzKnownNvdCpes = @(
    @('openbsd', 'openssh'),
    @('f5', 'nginx'),
    @('apache', 'http_server'),
    @('postgresql', 'postgresql'),
    @('mariadb', 'mariadb'),
    @('oracle', 'mysql'),
    @('mongodb', 'mongodb'),
    @('redis', 'redis'),
    @('docker', 'docker'),
    @('linuxfoundation', 'containerd'),
    @('haproxy', 'haproxy'),
    @('caddyserver', 'caddy'),
    @('grafana', 'grafana'),
    @('prometheus', 'prometheus'),
    @('jenkins', 'jenkins'),
    @('apache', 'tomcat'),
    @('zabbix', 'zabbix'),
    @('isc', 'bind'),
    @('postfix', 'postfix'),
    @('dovecot', 'dovecot'),
    @('samba', 'samba'),
    @('squid-cache', 'squid'),
    @('fail2ban', 'fail2ban'),
    @('openvpn', 'openvpn'),
    @('wireguard', 'wireguard'),
    @('tailscale', 'tailscale'),
    @('cloudflare', 'warp'),
    @('ollama', 'ollama'),
    @('elastic', 'elasticsearch'),
    @('vmware', 'rabbitmq'),
    @('hashicorp', 'vault'),
    @('traefik', 'traefik'),
    @('zerotier', 'zerotier'),
    @('brave', 'brave'),
    @('google', 'chrome'),
    @('adobe', 'acrobat_reader'),
    @('citrix', 'workspace'),
    @('asus', 'armoury_crate'),
    @('samsung', 'magician'),
    @('docker', 'docker_desktop'),
    @('vmware', 'workstation'),
    @('oracle', 'vm_virtualbox'),
    @('anydesk', 'anydesk'),
    @('teamviewer', 'teamviewer'),
    @('filezilla-project', 'filezilla_server'),
    @('nvidia', 'gpu_display_driver'),
    @('intel', 'active_management_technology'),
    @('mozilla', 'firefox'),
    @('nordsecurity', 'nordvpn'),
    @('proton', 'vpn'),
    @('riotgames', 'vanguard'),
    @('valvesoftware', 'steam')
)

$script:SkDmzNvdCoreSet = @(
    'openbsd:openssh', 'f5:nginx', 'apache:http_server', 'postgresql:postgresql',
    'mariadb:mariadb', 'oracle:mysql', 'redis:redis', 'docker:docker',
    'apache:tomcat', 'google:chrome'
)

$script:SkDmzNvdWinSharedSet = @(
    'openbsd:openssh', 'f5:nginx', 'apache:http_server', 'postgresql:postgresql',
    'mariadb:mariadb', 'oracle:mysql', 'apache:tomcat'
)

function Get-SkDmzNvdCpesForScope {
    param([string]$Scope = 'all')
    $sc = if ([string]::IsNullOrWhiteSpace($Scope)) { 'all' } else { $Scope.Trim().ToLowerInvariant() }
    if ($sc -eq 'core') {
        return @($script:SkDmzKnownNvdCpes | Where-Object { $script:SkDmzNvdCoreSet -contains "$($_[0]):$($_[1])" })
    }
    if ($sc -eq 'linux') {
        return @($script:SkDmzKnownNvdCpes[0..32])
    }
    if ($sc -eq 'windows') {
        $shared = @($script:SkDmzKnownNvdCpes[0..32] | Where-Object { $script:SkDmzNvdWinSharedSet -contains "$($_[0]):$($_[1])" })
        $winOnly = @($script:SkDmzKnownNvdCpes[33..($script:SkDmzKnownNvdCpes.Count - 1)])
        return @($shared + $winOnly)
    }
    return @($script:SkDmzKnownNvdCpes)
}

$script:SkDmzAllowedCatalogSuffixes = @(
    '.windowsupdate.com',
    '.microsoft.com',
    '.msedge.net'
)

# ==============================================================================
# Internal Helpers
# ==============================================================================
function Enable-DmzTls12 {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    catch { }
}

function ConvertFrom-DmzJson {
    param([Parameter(Mandatory = $true)][string]$JsonText)
    $clean = $JsonText.TrimStart([char]0xFEFF)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return ($clean | ConvertFrom-Json -AsHashtable)
    }
    Add-Type -AssemblyName System.Web.Extensions
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue
    $ser.RecursionLimit = 256
    return $ser.DeserializeObject($clean)
}

function ConvertTo-DmzJson {
    param(
        [Parameter(Mandatory = $true)][object]$InputObject,
        [Parameter()][switch]$Compact
    )
    if ($Compact) {
        return ($InputObject | ConvertTo-Json -Depth 12 -Compress)
    }
    return ($InputObject | ConvertTo-Json -Depth 12)
}

function Get-DmzSafeFileName {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter()][int]$MaxLength = 100
    )
    $cleaned = ($Text.Trim() -replace '[^a-zA-Z0-9._-]+', '_').Trim('._-')
    if ([string]::IsNullOrWhiteSpace($cleaned)) { $cleaned = 'item' }
    if ($cleaned.Length -gt $MaxLength) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($cleaned))).Replace('-', '').Substring(0, 12).ToLowerInvariant()
        }
        finally { $sha.Dispose() }
        $cleaned = $cleaned.Substring(0, $MaxLength - 13) + '_' + $hash
    }
    return $cleaned
}

function Protect-DmzSecret {
    param([Parameter()][string]$PlainText)
    if ([string]::IsNullOrEmpty($PlainText)) { return '' }
    try {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $bytes = [Text.Encoding]::UTF8.GetBytes($PlainText)
        $enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
        return ('DPAPI_LM:' + [Convert]::ToBase64String($enc))
    }
    catch {
        return ('B64:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($PlainText)))
    }
}

function Unprotect-DmzSecret {
    param([Parameter()][string]$CipherText)
    if ([string]::IsNullOrEmpty($CipherText)) { return '' }
    try {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        if ($CipherText.StartsWith('DPAPI_LM:')) {
            $raw = [Convert]::FromBase64String($CipherText.Substring(9))
            $dec = [System.Security.Cryptography.ProtectedData]::Unprotect($raw, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
            return [Text.Encoding]::UTF8.GetString($dec)
        }
        elseif ($CipherText.StartsWith('B64:')) {
            return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($CipherText.Substring(4)))
        }
        return $CipherText
    }
    catch {
        return ''
    }
}

function Set-DmzConfigAcl {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not (Test-Path -Path $FilePath -PathType Leaf)) { return }
    try {
        $acl = Get-Acl -Path $FilePath -ErrorAction Stop
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRule($r) }
        $sysId = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $admId = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $curId = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
        $allow = [System.Security.AccessControl.AccessControlType]::Allow
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysId, $rights, $allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admId, $rights, $allow)))
        if ($curId -and $curId -ne $sysId -and $curId -ne $admId) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($curId, $rights, $allow)))
        }
        Set-Acl -Path $FilePath -AclObject $acl -ErrorAction Stop
    }
    catch { }
}

function Get-DmzLocalHostIp {
    try {
        $ips = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and -not [System.Net.IPAddress]::IsLoopback($_) -and $_.ToString() -notlike '169.254.*' }
        $first = @($ips | Select-Object -First 1)
        if ($first.Count -gt 0) { return $first[0].ToString() }
    }
    catch { }
    return '127.0.0.1'
}

function Test-DmzIsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Test-DmzAllowedCatalogUrl {
    param([Parameter(Mandatory = $true)][string]$Url)
    try {
        $uri = [System.Uri]$Url
        if ($uri.Scheme -notin @('http', 'https')) { return $false }
        $hostName = $uri.Host.ToLowerInvariant().TrimEnd('.')
        if ([string]::IsNullOrWhiteSpace($hostName)) { return $false }
        $parsedIp = $null
        if ([System.Net.IPAddress]::TryParse($hostName, [ref]$parsedIp)) { return $false }
        foreach ($suf in $script:SkDmzAllowedCatalogSuffixes) {
            if ($hostName.EndsWith($suf)) { return $true }
        }
        return $false
    }
    catch {
        return $false
    }
}

# ==============================================================================
# Version Comparison (Debian/Ubuntu/RPM/Alpine/SemVer compatible)
# ==============================================================================
function Compare-DmzNonDigit {
    param([string]$A, [string]$B)
    $max = [Math]::Max($A.Length, $B.Length)
    for ($i = 0; $i -lt $max; $i++) {
        $hasA = ($i -lt $A.Length)
        $hasB = ($i -lt $B.Length)
        $ca = if ($hasA) { $A[$i] } else { [char]0 }
        $cb = if ($hasB) { $B[$i] } else { [char]0 }
        if ($hasA -and $hasB -and $ca -eq $cb) { continue }
        if (-not $hasA) { return $(if ($cb -eq '~') { 1 } else { -1 }) }
        if (-not $hasB) { return $(if ($ca -eq '~') { -1 } else { 1 }) }
        $ra = if ($ca -eq '~') { -1 } elseif ([char]::IsLetter($ca)) { [int]$ca } else { [int]$ca + 256 }
        $rb = if ($cb -eq '~') { -1 } elseif ([char]::IsLetter($cb)) { [int]$cb } else { [int]$cb + 256 }
        if ($ra -ne $rb) { return $(if ($ra -lt $rb) { -1 } else { 1 }) }
    }
    return 0
}

function Compare-DmzPart {
    param([string]$A, [string]$B)
    if ($A -eq $B) { return 0 }
    $ta = @([regex]::Matches($A, '[0-9]+|[^0-9]+') | ForEach-Object { $_.Value })
    $tb = @([regex]::Matches($B, '[0-9]+|[^0-9]+') | ForEach-Object { $_.Value })
    $max = [Math]::Max($ta.Count, $tb.Count)
    for ($i = 0; $i -lt $max; $i++) {
        $sa = if ($i -lt $ta.Count) { $ta[$i] } else { '' }
        $sb = if ($i -lt $tb.Count) { $tb[$i] } else { '' }
        if ($sa -eq $sb) { continue }
        $aNum = ($sa -match '^[0-9]+$')
        $bNum = ($sb -match '^[0-9]+$')
        if ($aNum -and $bNum) {
            # Compare arbitrarily long integer strings safely
            $pa = $sa.TrimStart('0'); if ($pa -eq '') { $pa = '0' }
            $pb = $sb.TrimStart('0'); if ($pb -eq '') { $pb = '0' }
            if ($pa.Length -ne $pb.Length) { return $(if ($pa.Length -lt $pb.Length) { -1 } else { 1 }) }
            $c = [string]::CompareOrdinal($pa, $pb)
            if ($c -ne 0) { return $(if ($c -lt 0) { -1 } else { 1 }) }
        }
        elseif ($sa -eq '' -or $sb -eq '') {
            if ($sa.StartsWith('~')) { return -1 }
            if ($sb.StartsWith('~')) { return 1 }
            if ($sa -eq '') { return -1 }
            return 1
        }
        else {
            if ($aNum) { return $(if ($sb.StartsWith('~')) { 1 } else { -1 }) }
            if ($bNum) { return $(if ($sa.StartsWith('~')) { -1 } else { 1 }) }
            $c = Compare-DmzNonDigit -A $sa -B $sb
            if ($c -ne 0) { return $c }
        }
    }
    return 0
}

function Compare-SkDmzVersion {
    param([string]$VersionA, [string]$VersionB)
    if ([string]::IsNullOrEmpty($VersionA) -and [string]::IsNullOrEmpty($VersionB)) { return 0 }
    if ([string]::IsNullOrEmpty($VersionA)) { return -1 }
    if ([string]::IsNullOrEmpty($VersionB)) { return 1 }
    if ($VersionA -eq $VersionB) { return 0 }

    $epA = 0; $rA = $VersionA.Trim()
    if ($rA -match '^([0-9]+):(.*)$') { $epA = [int]$Matches[1]; $rA = $Matches[2] }
    $epB = 0; $rB = $VersionB.Trim()
    if ($rB -match '^([0-9]+):(.*)$') { $epB = [int]$Matches[1]; $rB = $Matches[2] }
    if ($epA -ne $epB) { return $(if ($epA -lt $epB) { -1 } else { 1 }) }

    $idxA = $rA.LastIndexOf('-')
    $upA = if ($idxA -ge 0) { $rA.Substring(0, $idxA) } else { $rA }
    $revA = if ($idxA -ge 0) { $rA.Substring($idxA + 1) } else { '' }

    $idxB = $rB.LastIndexOf('-')
    $upB = if ($idxB -ge 0) { $rB.Substring(0, $idxB) } else { $rB }
    $revB = if ($idxB -ge 0) { $rB.Substring($idxB + 1) } else { '' }

    $c = Compare-DmzPart -A $upA -B $upB
    if ($c -ne 0) { return $c }
    return (Compare-DmzPart -A $revA -B $revB)
}

function Test-DmzVersionMatchesAffected {
    param(
        [Parameter(Mandatory = $true)][string]$Version,
        [Parameter(Mandatory = $true)][object]$AffectedEntry
    )
    if ([string]::IsNullOrWhiteSpace($Version)) { return $false }

    $versionsList = $null
    if ($AffectedEntry -is [System.Collections.IDictionary] -and $AffectedEntry.ContainsKey('versions')) {
        $versionsList = $AffectedEntry['versions']
    }
    if ($versionsList) {
        foreach ($v in @($versionsList)) {
            if ([string]$v -eq $Version) { return $true }
        }
    }

    $ranges = $null
    if ($AffectedEntry -is [System.Collections.IDictionary] -and $AffectedEntry.ContainsKey('ranges')) {
        $ranges = $AffectedEntry['ranges']
    }
    if (-not $ranges) { return $false }

    foreach ($rng in @($ranges)) {
        if (-not ($rng -is [System.Collections.IDictionary])) { continue }
        $rtype = if ($rng.ContainsKey('type')) { ([string]$rng['type']).ToUpperInvariant() } else { '' }
        if ($rtype -notin @('ECOSYSTEM', 'SEMVER', '')) { continue }
        $events = @(if ($rng.ContainsKey('events')) { $rng['events'] })
        if ($events.Count -eq 0) { continue }

        $segments = New-Object 'System.Collections.Generic.List[object]'
        $curIntro = $null
        foreach ($ev in $events) {
            if (-not ($ev -is [System.Collections.IDictionary])) { continue }
            if ($ev.ContainsKey('introduced')) {
                if ($null -ne $curIntro) {
                    $segments.Add(@{ Intro = $curIntro; Fixed = $null; Last = $null })
                }
                $curIntro = [string]$ev['introduced']
            }
            elseif ($ev.ContainsKey('fixed')) {
                $segments.Add(@{ Intro = $(if ($null -ne $curIntro) { $curIntro } else { '0' }); Fixed = [string]$ev['fixed']; Last = $null })
                $curIntro = $null
            }
            elseif ($ev.ContainsKey('last_affected')) {
                $segments.Add(@{ Intro = $(if ($null -ne $curIntro) { $curIntro } else { '0' }); Fixed = $null; Last = [string]$ev['last_affected'] })
                $curIntro = $null
            }
            elseif ($ev.ContainsKey('limit')) {
                $segments.Add(@{ Intro = $(if ($null -ne $curIntro) { $curIntro } else { '0' }); Fixed = [string]$ev['limit']; Last = $null })
                $curIntro = $null
            }
        }
        if ($null -ne $curIntro) {
            $segments.Add(@{ Intro = $curIntro; Fixed = $null; Last = $null })
        }

        foreach ($seg in $segments) {
            if ($seg.Intro -and $seg.Intro -ne '0') {
                if ((Compare-SkDmzVersion -VersionA $Version -VersionB $seg.Intro) -lt 0) { continue }
            }
            if ($seg.Fixed) {
                if ((Compare-SkDmzVersion -VersionA $Version -VersionB $seg.Fixed) -ge 0) { continue }
            }
            if ($seg.Last) {
                if ((Compare-SkDmzVersion -VersionA $Version -VersionB $seg.Last) -gt 0) { continue }
            }
            return $true
        }
    }
    return $false
}

function Test-DmzEcosystemMatch {
    param([string]$Requested, [string]$Affected)
    $req = ($Requested -as [string]); if ($null -eq $req) { $req = '' }; $req = $req.Trim().ToLowerInvariant()
    $aff = ($Affected -as [string]); if ($null -eq $aff) { $aff = '' }; $aff = $aff.Trim().ToLowerInvariant()
    if (-not $req -or -not $aff) { return $false }
    if ($req -eq $aff) { return $true }
    if ($aff.StartsWith($req + ':')) { return $true }
    if ($req.StartsWith($aff + ':')) { return $true }
    return $false
}

function Get-DmzBaseEcosystem {
    param([string]$Ecosystem)
    $s = if ($Ecosystem) { $Ecosystem.Trim() } else { '' }
    $idx = $s.IndexOf(':')
    if ($idx -ge 0) { return $s.Substring(0, $idx).Trim().ToLowerInvariant() }
    return $s.ToLowerInvariant()
}

function Get-DmzPackageBucket {
    param([string]$PackageName)
    $clean = ($PackageName.ToLowerInvariant() -replace '[^a-z0-9]', '')
    if ($clean.Length -ge 2) { return $clean.Substring(0, 2) }
    if ($clean.Length -eq 1) { return ($clean + '_') }
    return '__'
}

# ==============================================================================
# Client Configuration & Health Check
# ==============================================================================
function Resolve-SkDmzUrl {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter()][string]$RawUrl)

    if ([string]::IsNullOrWhiteSpace($RawUrl)) { return '' }
    $s = $RawUrl.Trim().TrimEnd('/')
    if ($s -notmatch '^https?://') {
        $s = 'http://' + $s
    }
    try {
        $uri = [System.Uri]$s
        $hasExplicitPort = $s -match '^https?://(\[[^\]]+\]|[^/:]+):\d+'
        if (-not $hasExplicitPort) {
            $hostPart = if ($uri.HostNameType -eq [System.UriHostNameType]::IPv6) { "[$($uri.Host)]" } else { $uri.Host }
            $pathPart = if ($uri.AbsolutePath -and $uri.AbsolutePath -ne '/') { $uri.AbsolutePath.TrimEnd('/') } else { '' }
            return "$($uri.Scheme)://${hostPart}:8787${pathPart}"
        }
        return $s.TrimEnd('/')
    }
    catch {
        return $s.TrimEnd('/')
    }
}

function Get-SkDmzClientConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $cfgPath = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'config') -ChildPath 'dmz.json'
    $def = [PSCustomObject]@{
        NetMode = 'direct'
        DmzUrl  = ''
        Token   = ''
    }
    if (-not (Test-Path -Path $cfgPath -PathType Leaf)) { return $def }
    try {
        $raw = [System.IO.File]::ReadAllText($cfgPath, $script:Utf8NoBom)
        $obj = $raw | ConvertFrom-Json
        $mode = if ($obj.PSObject.Properties['NetMode'] -and $obj.NetMode -in @('dmz', 'local_manual')) { [string]$obj.NetMode } else { 'direct' }
        $url = if ($obj.PSObject.Properties['DmzUrl'] -and $obj.DmzUrl) { Resolve-SkDmzUrl -RawUrl ([string]$obj.DmzUrl) } else { '' }
        $tok = if ($obj.PSObject.Properties['TokenEnc'] -and $obj.TokenEnc) { Unprotect-DmzSecret -CipherText ([string]$obj.TokenEnc) } else { '' }
        return [PSCustomObject]@{
            NetMode = $mode
            DmzUrl  = $url
            Token   = $tok
        }
    }
    catch {
        return $def
    }
}

function Save-SkDmzClientConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][ValidateSet('direct', 'dmz', 'local_manual')][string]$NetMode,
        [Parameter()][string]$DmzUrl = '',
        [Parameter()][string]$Token = ''
    )

    $cfgDir = Join-Path -Path $RootDir -ChildPath 'config'
    if (-not (Test-Path -Path $cfgDir)) { [void](New-Item -Path $cfgDir -ItemType Directory -Force) }
    $cfgPath = Join-Path -Path $cfgDir -ChildPath 'dmz.json'

    $normUrl = if ($DmzUrl) { Resolve-SkDmzUrl -RawUrl $DmzUrl } else { '' }
    $payload = [ordered]@{
        NetMode  = $NetMode
        DmzUrl   = $normUrl
        TokenEnc = (Protect-DmzSecret -PlainText $Token)
    }
    $json = $payload | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($cfgPath, $json, $script:Utf8NoBom)
    Set-DmzConfigAcl -FilePath $cfgPath
    return $true
}

function Set-SkDmzEnvironment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter()][string]$DmzServer = '',
        [Parameter()][string]$DmzToken = '',
        [Parameter()][switch]$DirectInternet,
        [Parameter()][switch]$LocalCveDb
    )

    if ($DirectInternet) {
        $env:SK_NET_MODE = 'direct'
        $env:SK_DMZ_URL = ''
        $env:SK_DMZ_TOKEN = ''
        return [PSCustomObject]@{ NetMode = 'direct'; DmzUrl = ''; Token = '' }
    }

    if ($LocalCveDb) {
        $env:SK_NET_MODE = 'local_manual'
        $env:SK_DMZ_URL = ''
        $env:SK_DMZ_TOKEN = ''
        return [PSCustomObject]@{ NetMode = 'local_manual'; DmzUrl = ''; Token = '' }
    }

    $cfg = Get-SkDmzClientConfig -RootDir $RootDir
    if (-not [string]::IsNullOrWhiteSpace($DmzServer)) {
        $norm = Resolve-SkDmzUrl -RawUrl $DmzServer
        $tok = if (-not [string]::IsNullOrWhiteSpace($DmzToken)) { $DmzToken } else { $cfg.Token }
        $env:SK_NET_MODE = 'dmz'
        $env:SK_DMZ_URL = $norm
        $env:SK_DMZ_TOKEN = $tok
        return [PSCustomObject]@{ NetMode = 'dmz'; DmzUrl = $norm; Token = $tok }
    }

    if ($cfg.NetMode -eq 'local_manual') {
        $env:SK_NET_MODE = 'local_manual'
        $env:SK_DMZ_URL = ''
        $env:SK_DMZ_TOKEN = ''
        return $cfg
    }

    if ($cfg.NetMode -eq 'dmz' -and -not [string]::IsNullOrWhiteSpace($cfg.DmzUrl)) {
        $env:SK_NET_MODE = 'dmz'
        $env:SK_DMZ_URL = $cfg.DmzUrl
        $env:SK_DMZ_TOKEN = $cfg.Token
        return $cfg
    }

    $env:SK_NET_MODE = 'direct'
    $env:SK_DMZ_URL = ''
    $env:SK_DMZ_TOKEN = ''
    return [PSCustomObject]@{ NetMode = 'direct'; DmzUrl = ''; Token = '' }
}

function Test-SkDmzServerHealth {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$DmzUrl,
        [Parameter()][string]$Token = ''
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $norm = Resolve-SkDmzUrl -RawUrl $DmzUrl
    if ([string]::IsNullOrWhiteSpace($norm)) {
        return [PSCustomObject]@{ Ok = $false; Error = $(if ($isEn) { 'Empty DMZ URL' } else { 'DMZ URL boş' }) }
    }

    Enable-DmzTls12
    $healthUrl = "$norm/api/v1/health"
    $headers = @{
        'Accept'     = 'application/json'
        'User-Agent' = $script:SkDmzUserAgent
    }
    if (-not [string]::IsNullOrWhiteSpace($Token)) {
        $headers['X-Sk-Token'] = $Token
    }

    try {
        $prevProgHealth = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        try {
            $resp = Invoke-WebRequest -Uri $healthUrl -Headers $headers -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
        }
        finally {
            $ProgressPreference = $prevProgHealth
        }
        $data = ConvertFrom-DmzJson -JsonText $resp.Content
        $st = if ($data -is [System.Collections.IDictionary]) { $data } else { @{} }
        if ($st['status'] -ne 'ok' -or $st['service'] -ne 'sk-checker-dmz') {
            return [PSCustomObject]@{
                Ok    = $false
                Error = $(if ($isEn) { 'Target is not a valid Sk-Checker DMZ server.' } else { 'Hedef geçerli bir Sk-Checker DMZ sunucusu değil.' })
            }
        }
        $stats = if ($st.ContainsKey('stats') -and $st['stats'] -is [System.Collections.IDictionary]) { $st['stats'] } else { @{} }
        $ecos = if ($stats.ContainsKey('osvEcosystems') -and $stats['osvEcosystems']) { @($stats['osvEcosystems']) -join ', ' } else { '-' }
        return [PSCustomObject]@{
            Ok            = $true
            Url           = $norm
            AuthRequired  = [bool]($st.ContainsKey('authRequired') -and $st['authRequired'])
            AuthValid     = if ($st.ContainsKey('authValid')) { [bool]$st['authValid'] } else { $true }
            Platform      = [string]$st['platform']
            Hostname      = [string]$st['hostname']
            LastSyncUtc   = [string]$st['lastSyncUtc']
            MsrcReleases  = [int]($stats['msrcReleases'])
            OsvVulns      = [int]($stats['osvVulns'])
            OsvEcosystems = $ecos
            NvdProducts   = [int]($stats['nvdProducts'])
            CatalogFiles  = [int]($stats['catalogFiles'])
            Error         = $null
        }
    }
    catch {
        return [PSCustomObject]@{
            Ok    = $false
            Error = $(if ($isEn) { "Could not reach DMZ server ($healthUrl): $($_.Exception.Message)" } else { "DMZ sunucusuna erişilemedi ($healthUrl): $($_.Exception.Message)" })
        }
    }
}

function Select-SkNetworkMode {
    <#
    .SYNOPSIS
        Tek seferlik çalıştırma ve zamanlanmış görev kurulumunda Doğrudan İnternet veya İntranet / DMZ Modunu seçtirir.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter()][ValidateSet('Once', 'Schedule')][string]$Context = 'Once'
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $cfg = Get-SkDmzClientConfig -RootDir $RootDir
    $line = '=' * 72

    Write-Host $line -ForegroundColor Cyan
    Write-Host $(if ($isEn) { '            NETWORK ACCESS / CVE SOURCE SELECTION                       ' } else { '              AĞ ERİŞİMİ / CVE KAYNAĞI SEÇİMİ                           ' }) -ForegroundColor White
    Write-Host $line -ForegroundColor Cyan

    if ($isEn) {
        Write-Host '  Does this machine have direct Internet access?' -ForegroundColor Yellow
        Write-Host ''
        Write-Host '  [1] Yes — Direct Internet Access  (Fetch CVEs from MSRC / NVD / OSV.dev)' -ForegroundColor Green
        Write-Host '  [2] No  — Intranet / DMZ Server   (Fetch CVEs & KBs from Internal DMZ IP)' -ForegroundColor Cyan
        if (-not [string]::IsNullOrWhiteSpace($cfg.DmzUrl) -and $cfg.NetMode -ne 'local_manual') {
            Write-Host ("      Saved DMZ Server : {0}" -f $cfg.DmzUrl) -ForegroundColor DarkGray
        }
        Write-Host '  [3] No  — Local Manual CVE Repo   (Offline dmz-data\ without DMZ server)' -ForegroundColor White
        Write-Host '  [0] Cancel / Back' -ForegroundColor DarkGray
    }
    else {
        Write-Host '  Bu sunucunun doğrudan internet erişimi var mı?' -ForegroundColor Yellow
        Write-Host ''
        Write-Host '  [1] Evet  — Doğrudan İnternet Erişimi (CVE ve KB''leri MSRC / NVD / OSV''den Çek)' -ForegroundColor Green
        Write-Host '  [2] Hayır — İntranet / DMZ Sunucusu   (CVE ve KB''leri Uzak DMZ IP''den Çek)' -ForegroundColor Cyan
        if (-not [string]::IsNullOrWhiteSpace($cfg.DmzUrl) -and $cfg.NetMode -ne 'local_manual') {
            Write-Host ("      Kayıtlı DMZ Sunucusu : {0}" -f $cfg.DmzUrl) -ForegroundColor DarkGray
        }
        Write-Host '  [3] Hayır — Yerel / Manuel CVE Deposu (Çevrimdışı dmz-data\ ile Tara)' -ForegroundColor White
        Write-Host '  [0] İptal / Geri' -ForegroundColor DarkGray
    }
    Write-Host ''

    $defaultOpt = if ($cfg.NetMode -eq 'local_manual') { '3' } elseif ($cfg.NetMode -eq 'dmz') { '2' } else { '1' }
    $selected = ''
    while ($true) {
        Write-Host $(if ($isEn) { "  Your choice (0-3) [Default: $defaultOpt]: " } else { "  Seçiminiz (0-3) [Varsayılan: $defaultOpt]: " }) -NoNewline -ForegroundColor Yellow
        $ch = Read-Host
        if ($null -eq $ch) { return $null }
        $ch = $ch.Trim()
        if ([string]::IsNullOrWhiteSpace($ch)) { $ch = $defaultOpt }
        switch ($ch) {
            '1' {
                Save-SkDmzClientConfig -RootDir $RootDir -NetMode 'direct' -DmzUrl $cfg.DmzUrl -Token $cfg.Token | Out-Null
                $env:SK_NET_MODE = 'direct'
                $env:SK_DMZ_URL = ''
                $env:SK_DMZ_TOKEN = ''
                Write-Host ''
                Write-Host $(if ($isEn) { '  [OK] Network Mode: Direct Internet Access.' } else { '  [OK] Ağ Modu: Doğrudan İnternet Erişimi seçildi.' }) -ForegroundColor Green
                Write-Host ''
                return [PSCustomObject]@{ NetMode = 'direct'; DmzUrl = ''; Token = '' }
            }
            '2' { $selected = 'dmz'; break }
            '3' {
                $localDataDir = Join-Path -Path $RootDir -ChildPath 'dmz-data'
                $stLoc = Get-SkDmzCatalogStatus -DataDir $localDataDir
                if ($stLoc.MsrcReleases -eq 0 -and $stLoc.OsvVulns -eq 0 -and $stLoc.NvdProducts -eq 0) {
                    Write-Host ''
                    Write-Host $(if ($isEn) { "  [WARN] Local CVE repository ($localDataDir) is currently empty!" } else { "  [UYARI] Yerel CVE deposu ($localDataDir) şu anda boş!" }) -ForegroundColor Yellow
                    Write-Host $(if ($isEn) { '  Open the Manual CVE Import & Download Guide now? (Y/N): ' } else { '  Manuel CVE Ekleme & İndirme Rehberini şimdi açmak ister misiniz? (E/H): ' }) -NoNewline -ForegroundColor Yellow
                    $openM = Read-Host
                    if ($openM -and $openM.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) {
                        Write-Host ''
                        Invoke-WindowsManualCveMenu -RootDir $RootDir
                    }
                }
                Save-SkDmzClientConfig -RootDir $RootDir -NetMode 'local_manual' -DmzUrl '' -Token '' | Out-Null
                $env:SK_NET_MODE = 'local_manual'
                $env:SK_DMZ_URL = ''
                $env:SK_DMZ_TOKEN = ''
                Write-Host ''
                Write-Host $(if ($isEn) { "  [OK] Network Mode: Local / Manual Offline CVE Repository ($localDataDir)." } else { "  [OK] Ağ Modu: Yerel / Manuel Çevrimdışı CVE Deposu seçildi ($localDataDir)." }) -ForegroundColor Green
                Write-Host ''
                return [PSCustomObject]@{ NetMode = 'local_manual'; DmzUrl = ''; Token = '' }
            }
            '0' { Write-Host ''; return $null }
            default { Write-Host $(if ($isEn) { '  Please enter 0, 1, 2, or 3.' } else { '  Lütfen 0, 1, 2 veya 3 girin.' }) -ForegroundColor Red }
        }
        if ($selected -eq 'dmz') { break }
    }

    while ($true) {
        Write-Host ''
        if ($isEn) {
            Write-Host '  Enter DMZ Server IP or URL (default port 8787, e.g. 10.10.20.5 or http://10.10.20.5:8787)' -ForegroundColor Gray
            $urlPrompt = if ($cfg.DmzUrl) { "  DMZ Server IP / URL [$($cfg.DmzUrl)] (0 to cancel): " } else { '  DMZ Server IP / URL (0 to cancel): ' }
        }
        else {
            Write-Host '  DMZ Sunucu IP veya URL girin (varsayılan port 8787, örn: 10.10.20.5 veya http://10.10.20.5:8787)' -ForegroundColor Gray
            $urlPrompt = if ($cfg.DmzUrl) { "  DMZ Sunucu IP / URL [$($cfg.DmzUrl)] (iptal için 0): " } else { '  DMZ Sunucu IP / URL (iptal için 0): ' }
        }
        Write-Host $urlPrompt -NoNewline -ForegroundColor Yellow
        $inpUrl = Read-Host
        if ($null -eq $inpUrl) { return $null }
        $inpUrl = $inpUrl.Trim()
        if ($inpUrl -eq '0') { Write-Host ''; return $null }
        if ([string]::IsNullOrWhiteSpace($inpUrl)) { $inpUrl = $cfg.DmzUrl }
        if ([string]::IsNullOrWhiteSpace($inpUrl)) {
            Write-Host $(if ($isEn) { '  [WARN] DMZ server IP/URL cannot be empty.' } else { '  [UYARI] DMZ sunucu IP/URL boş bırakılamaz.' }) -ForegroundColor Yellow
            continue
        }

        $normUrl = Resolve-SkDmzUrl -RawUrl $inpUrl

        if ($isEn) {
            $tokPrompt = if ($cfg.Token) { '  API Token (press Enter to keep saved token, or type "-" to clear): ' } else { '  API Token (optional — press Enter if DMZ server has no token): ' }
        }
        else {
            $tokPrompt = if ($cfg.Token) { '  API Token (kayıtlı tokenı korumak için Enter, kaldırmak için "-"): ' } else { '  API Token (isteğe bağlı — DMZ sunucuda token yoksa Enter): ' }
        }
        Write-Host $tokPrompt -NoNewline -ForegroundColor Yellow
        $secTok = Read-Host -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secTok)
        try { $rawTok = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        $rawTok = if ($rawTok) { $rawTok.Trim() } else { '' }

        $candTok = if ($rawTok -eq '-') { '' } elseif ([string]::IsNullOrWhiteSpace($rawTok)) { $cfg.Token } else { $rawTok }

        Write-Host $(if ($isEn) { "  [*] Testing DMZ server connection: $normUrl/api/v1/health ..." } else { "  [*] DMZ sunucu bağlantısı test ediliyor: $normUrl/api/v1/health ..." }) -ForegroundColor Cyan
        $health = Test-SkDmzServerHealth -DmzUrl $normUrl -Token $candTok

        if ($health.Ok) {
            if ($health.AuthRequired -and -not $health.AuthValid) {
                Write-Host $(if ($isEn) { '  [ERROR] DMZ server requires a valid API Token (authentication failed). Please re-enter.' } else { '  [HATA] DMZ sunucusu geçerli bir API Token gerektiriyor (kimlik doğrulama başarısız). Tekrar deneyin.' }) -ForegroundColor Red
                continue
            }

            Save-SkDmzClientConfig -RootDir $RootDir -NetMode 'dmz' -DmzUrl $normUrl -Token $candTok | Out-Null
            $env:SK_NET_MODE = 'dmz'
            $env:SK_DMZ_URL = $normUrl
            $env:SK_DMZ_TOKEN = $candTok

            if ($isEn) {
                Write-Host '  [OK] Connected to Sk-Checker DMZ Server!' -ForegroundColor Green
                Write-Host ("       Host    : {0} ({1}) | Last Sync: {2}" -f $health.Hostname, $health.Platform, $(if ($health.LastSyncUtc) { $health.LastSyncUtc } else { '-' })) -ForegroundColor Gray
                Write-Host ("       Catalog : MSRC={0} | OSV={1} CVE ({2}) | NVD={3} | KBs={4}" -f $health.MsrcReleases, $health.OsvVulns, $health.OsvEcosystems, $health.NvdProducts, $health.CatalogFiles) -ForegroundColor Gray
            }
            else {
                Write-Host '  [OK] Sk-Checker DMZ Sunucusuna başarıyla bağlanıldı!' -ForegroundColor Green
                Write-Host ("       Sunucu  : {0} ({1}) | Son Senkronizasyon: {2}" -f $health.Hostname, $health.Platform, $(if ($health.LastSyncUtc) { $health.LastSyncUtc } else { '-' })) -ForegroundColor Gray
                Write-Host ("       Katalog : MSRC={0} | OSV={1} CVE ({2}) | NVD={3} | KB={4}" -f $health.MsrcReleases, $health.OsvVulns, $health.OsvEcosystems, $health.NvdProducts, $health.CatalogFiles) -ForegroundColor Gray
            }
            Write-Host ''
            return [PSCustomObject]@{ NetMode = 'dmz'; DmzUrl = $normUrl; Token = $candTok }
        }
        else {
            Write-Host ("  [ERROR] {0}" -f $health.Error) -ForegroundColor Red
            Write-Host $(if ($isEn) { '  Retry entering DMZ server details? (Y/N): ' } else { '  DMZ sunucu bilgilerini tekrar girmek ister misiniz? (E/H): ' }) -NoNewline -ForegroundColor Yellow
            $retry = Read-Host
            if ($retry -and $retry.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) {
                continue
            }
            if ($Context -eq 'Schedule') {
                Write-Host $(if ($isEn) { '  Save this DMZ address anyway for the scheduled task? (Y/N): ' } else { '  Doğrulama olmadan bu DMZ adresini zamanlanmış görev için kaydetmek ister misiniz? (E/H): ' }) -NoNewline -ForegroundColor Yellow
                $forceSave = Read-Host
                if ($forceSave -and $forceSave.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) {
                    Save-SkDmzClientConfig -RootDir $RootDir -NetMode 'dmz' -DmzUrl $normUrl -Token $candTok | Out-Null
                    $env:SK_NET_MODE = 'dmz'
                    $env:SK_DMZ_URL = $normUrl
                    $env:SK_DMZ_TOKEN = $candTok
                    Write-Host ''
                    return [PSCustomObject]@{ NetMode = 'dmz'; DmzUrl = $normUrl; Token = $candTok }
                }
            }
            Write-Host ''
            return $null
        }
    }
}

# ==============================================================================
# Server Configuration
# ==============================================================================
function Get-SkDmzServerConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $cfgPath = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'config') -ChildPath 'dmz-server.json'
    $def = [PSCustomObject]@{
        ListenHost    = '0.0.0.0'
        Port          = 8787
        Token         = ''
        MsrcMonths    = 12
        OsvEcosystems = ($script:SkDmzDefaultOsvEcosystems -join ',')
        SyncNvd       = $true
        NvdApiKey     = ''
    }
    if (-not (Test-Path -Path $cfgPath -PathType Leaf)) { return $def }
    try {
        $obj = ([System.IO.File]::ReadAllText($cfgPath, $script:Utf8NoBom)) | ConvertFrom-Json
        return [PSCustomObject]@{
            ListenHost    = if ($obj.PSObject.Properties['ListenHost'] -and $obj.ListenHost) { [string]$obj.ListenHost } else { '0.0.0.0' }
            Port          = if ($obj.PSObject.Properties['Port'] -and $obj.Port) { [int]$obj.Port } else { 8787 }
            Token         = if ($obj.PSObject.Properties['TokenEnc'] -and $obj.TokenEnc) { Unprotect-DmzSecret -CipherText ([string]$obj.TokenEnc) } else { '' }
            MsrcMonths    = if ($obj.PSObject.Properties['MsrcMonths'] -and $obj.MsrcMonths) { [int]$obj.MsrcMonths } else { 12 }
            OsvEcosystems = if ($obj.PSObject.Properties['OsvEcosystems'] -and $obj.OsvEcosystems) { [string]$obj.OsvEcosystems } else { ($script:SkDmzDefaultOsvEcosystems -join ',') }
            SyncNvd       = if ($obj.PSObject.Properties['SyncNvd']) { [bool]$obj.SyncNvd } else { $true }
            NvdApiKey     = if ($obj.PSObject.Properties['NvdApiKeyEnc'] -and $obj.NvdApiKeyEnc) { Unprotect-DmzSecret -CipherText ([string]$obj.NvdApiKeyEnc) } else { '' }
        }
    }
    catch {
        return $def
    }
}

function Save-SkDmzServerConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][PSCustomObject]$Config
    )

    $cfgDir = Join-Path -Path $RootDir -ChildPath 'config'
    if (-not (Test-Path -Path $cfgDir)) { [void](New-Item -Path $cfgDir -ItemType Directory -Force) }
    $cfgPath = Join-Path -Path $cfgDir -ChildPath 'dmz-server.json'

    $payload = [ordered]@{
        ListenHost    = $Config.ListenHost
        Port          = [int]$Config.Port
        TokenEnc      = (Protect-DmzSecret -PlainText ([string]$Config.Token))
        MsrcMonths    = [int]$Config.MsrcMonths
        OsvEcosystems = [string]$Config.OsvEcosystems
        SyncNvd       = [bool]$Config.SyncNvd
        NvdApiKeyEnc  = (Protect-DmzSecret -PlainText ([string]$Config.NvdApiKey))
    }
    [System.IO.File]::WriteAllText($cfgPath, ($payload | ConvertTo-Json -Depth 4), $script:Utf8NoBom)
    Set-DmzConfigAcl -FilePath $cfgPath
    return $true
}

# ==============================================================================
# Local Catalog Status
# ==============================================================================
function Get-SkDmzCatalogStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$DataDir)

    $msrcCvrfDir = Join-Path -Path (Join-Path -Path $DataDir -ChildPath 'msrc') -ChildPath 'cvrf'
    $msrcReleases = if (Test-Path -Path $msrcCvrfDir) { @(Get-ChildItem -Path $msrcCvrfDir -Filter '*.json' -File -ErrorAction SilentlyContinue).Count } else { 0 }

    $nvdDir = Join-Path -Path $DataDir -ChildPath 'nvd'
    $nvdProducts = if (Test-Path -Path $nvdDir) { @(Get-ChildItem -Path $nvdDir -Filter '*.json' -File -ErrorAction SilentlyContinue).Count } else { 0 }

    $catFilesDir = Join-Path -Path (Join-Path -Path $DataDir -ChildPath 'catalog') -ChildPath 'files'
    $catalogFiles = if (Test-Path -Path $catFilesDir) { @(Get-ChildItem -Path $catFilesDir -Recurse -File -ErrorAction SilentlyContinue).Count } else { 0 }

    $osvEcos = New-Object 'System.Collections.Generic.List[string]'
    $osvVulns = 0
    $ecoMetaPath = Join-Path -Path (Join-Path -Path $DataDir -ChildPath 'osv') -ChildPath 'ecosystems.json'
    if (Test-Path -Path $ecoMetaPath -PathType Leaf) {
        try {
            $meta = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($ecoMetaPath, $script:Utf8NoBom))
            if ($meta -is [System.Collections.IDictionary]) {
                foreach ($k in ($meta.Keys | Sort-Object)) {
                    $entry = $meta[$k]
                    if ($entry -is [System.Collections.IDictionary]) {
                        $dn = if ($entry.ContainsKey('displayName')) { [string]$entry['displayName'] } else { [string]$k }
                        $osvEcos.Add($dn)
                        $osvVulns += [int]$entry['vulnCount']
                    }
                }
            }
        }
        catch { }
    }

    $lastSync = ''
    $manifestPath = Join-Path -Path $DataDir -ChildPath 'manifest.json'
    if (Test-Path -Path $manifestPath -PathType Leaf) {
        try {
            $m = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($manifestPath, $script:Utf8NoBom))
            if ($m -is [System.Collections.IDictionary] -and $m.ContainsKey('lastSyncUtc')) {
                $lastSync = [string]$m['lastSyncUtc']
            }
        }
        catch { }
    }

    return [PSCustomObject]@{
        LastSyncUtc   = $lastSync
        MsrcReleases  = $msrcReleases
        OsvEcosystems = @($osvEcos)
        OsvVulns      = $osvVulns
        NvdProducts   = $nvdProducts
        CatalogFiles  = $catalogFiles
    }
}

# ==============================================================================
# OSV Bucketed JSON Indexing & Querying (Zero external dependencies on Windows)
# ==============================================================================
function Update-DmzOsvZipIndex {
    param(
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][string]$EcosystemName,
        [Parameter(Mandatory = $true)][string]$ZipPath
    )

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $baseEco = $EcosystemName.Trim().ToLowerInvariant()
    $ecoSafe = Get-DmzSafeFileName -Text $baseEco
    $ecoIndexDir = Join-Path -Path (Join-Path -Path (Join-Path -Path $DataDir -ChildPath 'osv') -ChildPath 'index') -ChildPath $ecoSafe
    if (Test-Path -Path $ecoIndexDir) {
        Remove-Item -Path $ecoIndexDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    [void](New-Item -Path $ecoIndexDir -ItemType Directory -Force)

    # bucket -> pkgName -> list of compact entries
    $buckets = @{}
    $vulnCount = 0

    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $zip.Entries) {
            if (-not $entry.FullName.EndsWith('.json', [StringComparison]::OrdinalIgnoreCase)) { continue }
            $sr = New-Object System.IO.StreamReader($entry.Open(), $script:Utf8NoBom)
            try { $raw = $sr.ReadToEnd() } finally { $sr.Dispose() }
            if ([string]::IsNullOrWhiteSpace($raw)) { continue }

            $doc = $null
            try { $doc = ConvertFrom-DmzJson -JsonText $raw } catch { continue }
            if (-not ($doc -is [System.Collections.IDictionary])) { continue }
            if ($doc.ContainsKey('withdrawn') -and $doc['withdrawn']) { continue }
            $vid = if ($doc.ContainsKey('id')) { [string]$doc['id'] } else { '' }
            if ([string]::IsNullOrWhiteSpace($vid)) { continue }

            $affected = @(if ($doc.ContainsKey('affected') -and $doc['affected']) { $doc['affected'] })
            if ($affected.Count -eq 0) { continue }

            $summary = if ($doc.ContainsKey('summary') -and $doc['summary']) {
                $s = [string]$doc['summary']
                if ($s.Length -gt 240) { $s.Substring(0, 240) } else { $s }
            }
            else { '' }
            $aliases = if ($doc.ContainsKey('aliases') -and $doc['aliases']) { @($doc['aliases']) } else { @() }
            $severity = if ($doc.ContainsKey('severity') -and $doc['severity']) { @($doc['severity']) } else { @() }
            $dbSev = ''
            if ($doc.ContainsKey('database_specific') -and $doc['database_specific'] -is [System.Collections.IDictionary] -and $doc['database_specific'].ContainsKey('severity')) {
                $dbSev = [string]$doc['database_specific']['severity']
            }

            $matchedAny = $false
            foreach ($aff in $affected) {
                if (-not ($aff -is [System.Collections.IDictionary])) { continue }
                if (-not $aff.ContainsKey('package') -or -not ($aff['package'] -is [System.Collections.IDictionary])) { continue }
                $pkg = $aff['package']
                $pname = if ($pkg.ContainsKey('name') -and $pkg['name']) { ([string]$pkg['name']).Trim().ToLowerInvariant() } else { '' }
                $peco = if ($pkg.ContainsKey('ecosystem') -and $pkg['ecosystem']) { ([string]$pkg['ecosystem']).Trim() } else { '' }
                if (-not $pname -or -not $peco) { continue }

                $bKey = Get-DmzPackageBucket -PackageName $pname
                if (-not $buckets.ContainsKey($bKey)) { $buckets[$bKey] = @{} }
                if (-not $buckets[$bKey].ContainsKey($pname)) {
                    $buckets[$bKey][$pname] = New-Object 'System.Collections.Generic.List[object]'
                }

                $rec = [ordered]@{
                    id      = $vid
                    aliases = $aliases
                    summary = $summary
                    eco     = $peco
                }
                if (@($severity).Count -gt 0) { $rec['severity'] = @($severity) }
                if ($dbSev) { $rec['db_sev'] = $dbSev }
                if ($aff.ContainsKey('ranges') -and $aff['ranges']) { $rec['ranges'] = $aff['ranges'] }
                if ($aff.ContainsKey('versions') -and $aff['versions']) { $rec['versions'] = $aff['versions'] }

                $buckets[$bKey][$pname].Add($rec)
                $matchedAny = $true
            }
            if ($matchedAny) { $vulnCount++ }
        }
    }
    finally {
        $zip.Dispose()
    }

    foreach ($bKey in $buckets.Keys) {
        $bPath = Join-Path -Path $ecoIndexDir -ChildPath "$bKey.json"
        $json = ConvertTo-DmzJson -InputObject $buckets[$bKey] -Compact
        [System.IO.File]::WriteAllText($bPath, $json, $script:Utf8NoBom)
    }

    return $vulnCount
}

function Invoke-DmzOsvBatchQueryLocal {
    param(
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][array]$Queries,
        [Parameter()][bool]$AllowOnlineFallback = $true
    )

    $results = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt $Queries.Count; $i++) {
        $results.Add(@{ vulns = @() })
    }
    if ($Queries.Count -eq 0) {
        return @{ results = @() }
    }

    $osvIndexRoot = Join-Path -Path (Join-Path -Path $DataDir -ChildPath 'osv') -ChildPath 'index'
    $indexedEcos = @{}
    if (Test-Path -Path $osvIndexRoot) {
        foreach ($d in @(Get-ChildItem -Path $osvIndexRoot -Directory -ErrorAction SilentlyContinue)) {
            $indexedEcos[$d.Name.ToLowerInvariant()] = $d.FullName
        }
    }

    $bucketCache = @{}
    $fallbackIdx = New-Object 'System.Collections.Generic.List[int]'
    $fallbackQueries = New-Object 'System.Collections.Generic.List[object]'

    for ($idx = 0; $idx -lt $Queries.Count; $idx++) {
        $q = $Queries[$idx]
        if (-not ($q -is [System.Collections.IDictionary])) { continue }
        $pkg = if ($q.ContainsKey('package') -and $q['package'] -is [System.Collections.IDictionary]) { $q['package'] } else { $null }
        if ($null -eq $pkg) { continue }
        $pname = if ($pkg.ContainsKey('name') -and $pkg['name']) { ([string]$pkg['name']).Trim().ToLowerInvariant() } else { '' }
        $reqEco = if ($pkg.ContainsKey('ecosystem') -and $pkg['ecosystem']) { ([string]$pkg['ecosystem']).Trim() } else { '' }
        $ver = if ($q.ContainsKey('version') -and $q['version']) { ([string]$q['version']).Trim() } else { '' }
        if (-not $pname -or -not $reqEco) { continue }

        $bEcoSafe = (Get-DmzSafeFileName -Text (Get-DmzBaseEcosystem -Ecosystem $reqEco)).ToLowerInvariant()
        if (-not $indexedEcos.ContainsKey($bEcoSafe)) {
            if ($AllowOnlineFallback) {
                $fallbackIdx.Add($idx)
                $fallbackQueries.Add($q)
            }
            continue
        }

        $bKey = Get-DmzPackageBucket -PackageName $pname
        $cacheKey = "$bEcoSafe/$bKey"
        if (-not $bucketCache.ContainsKey($cacheKey)) {
            $bPath = Join-Path -Path $indexedEcos[$bEcoSafe] -ChildPath "$bKey.json"
            if (Test-Path -Path $bPath -PathType Leaf) {
                try {
                    $bucketCache[$cacheKey] = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($bPath, $script:Utf8NoBom))
                }
                catch {
                    $bucketCache[$cacheKey] = @{}
                }
            }
            else {
                $bucketCache[$cacheKey] = @{}
            }
        }

        $bucketObj = $bucketCache[$cacheKey]
        if (-not ($bucketObj -is [System.Collections.IDictionary]) -or -not $bucketObj.ContainsKey($pname)) { continue }

        $matchedVulns = New-Object 'System.Collections.Generic.List[object]'
        $seen = @{}
        foreach ($rec in @($bucketObj[$pname])) {
            if (-not ($rec -is [System.Collections.IDictionary])) { continue }
            $vid = [string]$rec['id']
            if ($seen.ContainsKey($vid)) { continue }
            $affEco = [string]$rec['eco']
            if (-not (Test-DmzEcosystemMatch -Requested $reqEco -Affected $affEco)) { continue }
            if (-not (Test-DmzVersionMatchesAffected -Version $ver -AffectedEntry $rec)) { continue }

            $seen[$vid] = $true
            $outV = [ordered]@{
                id      = $vid
                aliases = if ($rec.ContainsKey('aliases')) { @($rec['aliases']) } else { @() }
                summary = if ($rec.ContainsKey('summary')) { [string]$rec['summary'] } else { '' }
            }
            if ($rec.ContainsKey('severity')) { $outV['severity'] = $rec['severity'] }
            if ($rec.ContainsKey('db_sev') -and $rec['db_sev']) { $outV['database_specific'] = @{ severity = $rec['db_sev'] } }
            if ($rec.ContainsKey('ranges')) {
                $outV['affected'] = @(
                    [ordered]@{
                        package = [ordered]@{ ecosystem = $affEco; name = $pname }
                        ranges  = $rec['ranges']
                    }
                )
            }
            $matchedVulns.Add($outV)
        }

        if ($matchedVulns.Count -gt 0) {
            $results[$idx] = @{ vulns = $matchedVulns.ToArray() }
        }
    }

    if ($fallbackQueries.Count -gt 0 -and $AllowOnlineFallback) {
        try {
            Enable-DmzTls12
            $body = ConvertTo-DmzJson -InputObject @{ queries = @($fallbackQueries) } -Compact
            $prevProgFb = $ProgressPreference
            $ProgressPreference = 'SilentlyContinue'
            try {
                $resp = Invoke-WebRequest -Uri 'https://api.osv.dev/v1/querybatch' -Method Post -ContentType 'application/json' -Body $body -Headers @{ 'User-Agent' = $script:SkDmzUserAgent } -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
            }
            finally {
                $ProgressPreference = $prevProgFb
            }
            $remoteDoc = ConvertFrom-DmzJson -JsonText $resp.Content
            $remoteRes = @(if ($remoteDoc -is [System.Collections.IDictionary] -and $remoteDoc.ContainsKey('results')) { $remoteDoc['results'] })
            for ($p = 0; $p -lt $fallbackIdx.Count; $p++) {
                if ($p -lt $remoteRes.Count) {
                    $results[$fallbackIdx[$p]] = $remoteRes[$p]
                }
            }
        }
        catch { }
    }

    return @{ results = $results.ToArray() }
}

# ==============================================================================
# Sync Engine (MSRC + OSV + NVD)
# ==============================================================================
function Sync-SkDmzCveRepository {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter()][int]$MsrcMonths = 0,
        [Parameter()][string]$OsvEcosystems = '',
        [Parameter()][ValidateSet('all', 'core', 'windows', 'linux')][string]$NvdScope = 'all',
        [Parameter()][switch]$SkipMsrc,
        [Parameter()][switch]$SkipOsv,
        [Parameter()][switch]$SkipNvd
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $cfg = Get-SkDmzServerConfig -RootDir $RootDir
    if ($MsrcMonths -le 0) { $MsrcMonths = $cfg.MsrcMonths }
    if ([string]::IsNullOrWhiteSpace($OsvEcosystems)) { $OsvEcosystems = $cfg.OsvEcosystems }
    if (-not $PSBoundParameters.ContainsKey('SkipNvd') -and -not $cfg.SyncNvd) { $SkipNvd = $true }

    $dataDir = Join-Path -Path $RootDir -ChildPath 'dmz-data'
    if (-not (Test-Path -Path $dataDir)) { [void](New-Item -Path $dataDir -ItemType Directory -Force) }
    Enable-DmzTls12

    $prevProgSync = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {

    # 1. Windows MSRC CVRF v3.0
    if (-not $SkipMsrc) {
        $msrcDir = Join-Path -Path $dataDir -ChildPath 'msrc'
        $cvrfDir = Join-Path -Path $msrcDir -ChildPath 'cvrf'
        if (-not (Test-Path -Path $cvrfDir)) { [void](New-Item -Path $cvrfDir -ItemType Directory -Force) }

        Write-Host $(if ($isEn) { "  [*] Syncing Windows MSRC CVRF v3.0 catalog (last $MsrcMonths months)..." } else { "  [*] Windows MSRC CVRF v3.0 kataloğu indiriliyor (son $MsrcMonths ay)..." }) -ForegroundColor Cyan
        try {
            $resp = Invoke-WebRequest -Uri 'https://api.msrc.microsoft.com/cvrf/v3.0/updates' -Headers @{ 'Accept' = 'application/json'; 'User-Agent' = $script:SkDmzUserAgent } -UseBasicParsing -TimeoutSec 45 -ErrorAction Stop
            [System.IO.File]::WriteAllText((Join-Path -Path $msrcDir -ChildPath 'updates.json'), $resp.Content, $script:Utf8NoBom)
            $updDoc = ConvertFrom-DmzJson -JsonText $resp.Content
            $items = if ($updDoc -is [System.Collections.IDictionary] -and $updDoc.ContainsKey('value')) { @($updDoc['value']) } else { @() }
            $sorted = @($items | Sort-Object -Property @{ Expression = { if ($_.ContainsKey('CurrentReleaseDate')) { [string]$_['CurrentReleaseDate'] } else { '' } }; Descending = $true } | Select-Object -First $MsrcMonths)

            $dl = 0; $cached = 0; $failed = 0; $idx = 0
            $totalSorted = $sorted.Count
            foreach ($it in $sorted) {
                $idx++
                $rid = if ($it -is [System.Collections.IDictionary] -and $it.ContainsKey('ID')) { ([string]$it['ID']).Trim() } else { '' }
                if ($rid -notmatch '^[0-9]{4}-[A-Za-z]{3}$') { continue }
                $dest = Join-Path -Path $cvrfDir -ChildPath "$rid.json"
                if ((Test-Path -Path $dest -PathType Leaf) -and (Get-Item $dest).Length -gt 100 -and $idx -gt 2) {
                    $cached++
                    continue
                }
                Write-Host ("      -> MSRC [{0}/{1}] {2}... " -f $idx, $totalSorted, $rid) -NoNewline -ForegroundColor Gray
                try {
                    $cResp = Invoke-WebRequest -Uri "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$rid" -Headers @{ 'Accept' = 'application/json'; 'User-Agent' = $script:SkDmzUserAgent } -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
                    [System.IO.File]::WriteAllText($dest, $cResp.Content, $script:Utf8NoBom)
                    $dl++
                    Write-Host 'OK' -ForegroundColor Green
                }
                catch {
                    $failed++
                    Write-Host ("WARN: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
                }
            }
            $totMsrc = @(Get-ChildItem -Path $cvrfDir -Filter '*.json' -File -ErrorAction SilentlyContinue).Count
            Write-Host $(if ($isEn) { "  [OK] MSRC: $totMsrc releases ready (new/updated: $dl, cached: $cached, failed: $failed)" } else { "  [OK] MSRC: $totMsrc bülten hazır (yeni/güncel: $dl, önbellek: $cached, hata: $failed)" }) -ForegroundColor Green
        }
        catch {
            Write-Host ("  [WARN] MSRC sync failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        }
    }

    # 2. Linux & Container OSV.dev bulk feeds
    if (-not $SkipOsv) {
        $osvDir = Join-Path -Path $dataDir -ChildPath 'osv'
        $zipsDir = Join-Path -Path $osvDir -ChildPath 'zips'
        if (-not (Test-Path -Path $zipsDir)) { [void](New-Item -Path $zipsDir -ItemType Directory -Force) }

        $ecoList = @($OsvEcosystems.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($ecoList.Count -eq 0) { $ecoList = $script:SkDmzDefaultOsvEcosystems }

        $metaPath = Join-Path -Path $osvDir -ChildPath 'ecosystems.json'
        $ecoMeta = @{}
        if (Test-Path -Path $metaPath -PathType Leaf) {
            try {
                $loaded = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($metaPath, $script:Utf8NoBom))
                if ($loaded -is [System.Collections.IDictionary]) { $ecoMeta = $loaded }
            }
            catch { $ecoMeta = @{} }
        }

        Write-Host $(if ($isEn) { "  [*] Syncing Linux & Container OSV.dev bulk feeds ($($ecoList.Count) ecosystems)..." } else { "  [*] Linux ve Konteyner OSV.dev toplu CVE veritabanları indiriliyor ($($ecoList.Count) ekosistem)..." }) -ForegroundColor Cyan
        $totVulns = 0
        foreach ($eco in $ecoList) {
            $bEco = $eco.ToLowerInvariant()
            $encEco = [System.Uri]::EscapeDataString($eco)
            $url = "https://osv-vulnerabilities.storage.googleapis.com/$encEco/all.zip"
            $zipPath = Join-Path -Path $zipsDir -ChildPath ((Get-DmzSafeFileName -Text $eco) + '.zip')

            Write-Host ("      -> OSV [{0}]... " -f $eco) -NoNewline -ForegroundColor Gray
            try {
                $req = [System.Net.HttpWebRequest]::Create($url)
                $req.UserAgent = $script:SkDmzUserAgent
                $req.Timeout = 300000
                $prevEtag = ''
                $prevCount = 0
                if ($ecoMeta.ContainsKey($bEco) -and $ecoMeta[$bEco] -is [System.Collections.IDictionary]) {
                    $prevEtag = [string]$ecoMeta[$bEco]['etag']
                    $prevCount = [int]$ecoMeta[$bEco]['vulnCount']
                }
                if ($prevEtag -and (Test-Path -Path $zipPath -PathType Leaf) -and $prevCount -gt 0) {
                    $req.Headers['If-None-Match'] = $prevEtag
                }

                $resp = $null
                try {
                    $resp = $req.GetResponse()
                }
                catch [System.Net.WebException] {
                    if ($_.Exception.Response -and ([int]$_.Exception.Response.StatusCode) -eq 304) {
                        Write-Host $(if ($isEn) { "up-to-date ($prevCount CVE)" } else { "güncel ($prevCount CVE)" }) -ForegroundColor Green
                        $totVulns += $prevCount
                        continue
                    }
                    throw
                }

                $newEtag = [string]$resp.Headers['ETag']
                $tmpZip = "$zipPath.tmp"
                $inStream = $resp.GetResponseStream()
                $fs = [System.IO.File]::Create($tmpZip)
                try { $inStream.CopyTo($fs) } finally { $fs.Dispose(); $inStream.Dispose(); $resp.Dispose() }
                Move-Item -Path $tmpZip -Destination $zipPath -Force

                $cnt = Update-DmzOsvZipIndex -DataDir $dataDir -EcosystemName $eco -ZipPath $zipPath
                $ecoMeta[$bEco] = [ordered]@{
                    displayName = $eco
                    vulnCount   = $cnt
                    etag        = $newEtag
                    syncedUtc   = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
                }
                $totVulns += $cnt
                Write-Host $(if ($isEn) { "OK ($cnt records indexed)" } else { "OK ($cnt kayıt indekslendi)" }) -ForegroundColor Green
            }
            catch {
                Write-Host ("ERR: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
            }
        }
        [System.IO.File]::WriteAllText($metaPath, (ConvertTo-DmzJson -InputObject $ecoMeta), $script:Utf8NoBom)
        Write-Host $(if ($isEn) { "  [OK] OSV sync finished ($totVulns CVE records ready)." } else { "  [OK] OSV senkronizasyonu tamamlandı ($totVulns CVE kaydı hazır)." }) -ForegroundColor Green
    }

    # 3. NVD API v2.0 (3rd-party services)
    if (-not $SkipNvd) {
        $nvdDir = Join-Path -Path $dataDir -ChildPath 'nvd'
        if (-not (Test-Path -Path $nvdDir)) { [void](New-Item -Path $nvdDir -ItemType Directory -Force) }
        $delayMs = if (-not [string]::IsNullOrWhiteSpace($cfg.NvdApiKey)) { 800 } else { 6200 }
        $cpes = @(Get-SkDmzNvdCpesForScope -Scope $NvdScope)
        $totalNvdCpes = $cpes.Count
        Write-Host $(if ($isEn) { "  [*] Syncing 3rd-party NVD API v2.0 CVE catalog ($totalNvdCpes products, scope: $NvdScope)..." } else { "  [*] 3. parti servisler için NVD API v2.0 kataloğu indiriliyor ($totalNvdCpes ürün, kapsam: $NvdScope)..." }) -ForegroundColor Cyan

        $dlN = 0; $cN = 0; $fN = 0; $idxN = 0
        foreach ($pair in $cpes) {
            $idxN++
            $v = $pair[0]; $p = $pair[1]
            $dest = Join-Path -Path $nvdDir -ChildPath ("cpe_{0}_{1}.json" -f (Get-DmzSafeFileName -Text $v), (Get-DmzSafeFileName -Text $p))
            if ((Test-Path -Path $dest -PathType Leaf) -and ((Get-Date) - (Get-Item $dest).LastWriteTime).TotalHours -lt 24) {
                $cN++
                continue
            }
            $cpe = [System.Uri]::EscapeDataString("cpe:2.3:a:${v}:${p}")
            $url = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=$cpe&resultsPerPage=40"
            $hdrs = @{ 'Accept' = 'application/json'; 'User-Agent' = $script:SkDmzUserAgent }
            if (-not [string]::IsNullOrWhiteSpace($cfg.NvdApiKey)) { $hdrs['apiKey'] = $cfg.NvdApiKey }
            try {
                $r = Invoke-WebRequest -Uri $url -Headers $hdrs -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
                [System.IO.File]::WriteAllText($dest, $r.Content, $script:Utf8NoBom)
                $dlN++
                if (($idxN % 5 -eq 0) -or ($idxN -eq $totalNvdCpes)) {
                    Write-Host ("      -> NVD {0}/{1} ({2}:{3}) OK" -f $idxN, $totalNvdCpes, $v, $p) -ForegroundColor Gray
                }
            }
            catch {
                $fN++
            }
            if ($idxN -lt $totalNvdCpes) { Start-Sleep -Milliseconds $delayMs }
        }
        $totNvd = @(Get-ChildItem -Path $nvdDir -Filter '*.json' -File -ErrorAction SilentlyContinue).Count
        Write-Host $(if ($isEn) { "  [OK] NVD: $totNvd product catalogs ready (new: $dlN, cached: $cN, failed: $fN)" } else { "  [OK] NVD: $totNvd ürün kataloğu hazır (yeni: $dlN, önbellek: $cN, hata: $fN)" }) -ForegroundColor Green
    }

    }
    finally {
        $ProgressPreference = $prevProgSync
    }

    $stats = Get-SkDmzCatalogStatus -DataDir $dataDir
    $manifest = [ordered]@{
        version     = $script:SkDmzVersion
        platform    = 'windows'
        lastSyncUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        stats       = [ordered]@{
            msrcReleases  = $stats.MsrcReleases
            osvEcosystems = @($stats.OsvEcosystems)
            osvVulns      = $stats.OsvVulns
            nvdProducts   = $stats.NvdProducts
            catalogFiles  = $stats.CatalogFiles
        }
    }
    [System.IO.File]::WriteAllText((Join-Path -Path $dataDir -ChildPath 'manifest.json'), (ConvertTo-DmzJson -InputObject $manifest), $script:Utf8NoBom)
    return $manifest
}

# ==============================================================================
# HTTP Server (Pure .NET System.Net.Sockets.TcpListener - No http.sys/URLACL!)
# ==============================================================================
function Get-DmzHttpReasonPhrase {
    param([int]$Code)
    switch ($Code) {
        200 { return 'OK' }
        400 { return 'Bad Request' }
        401 { return 'Unauthorized' }
        403 { return 'Forbidden' }
        404 { return 'Not Found' }
        413 { return 'Payload Too Large' }
        500 { return 'Internal Server Error' }
        502 { return 'Bad Gateway' }
        default { return 'Status' }
    }
}

function ConvertFrom-DmzQueryString {
    param([string]$Query)
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($Query)) { return $map }
    $q = $Query.TrimStart('?')
    foreach ($pair in $q.Split('&')) {
        if ([string]::IsNullOrWhiteSpace($pair)) { continue }
        $idx = $pair.IndexOf('=')
        if ($idx -ge 0) {
            $k = [System.Uri]::UnescapeDataString($pair.Substring(0, $idx).Replace('+', ' '))
            $v = [System.Uri]::UnescapeDataString($pair.Substring($idx + 1).Replace('+', ' '))
            $map[$k] = $v
        }
        else {
            $k = [System.Uri]::UnescapeDataString($pair.Replace('+', ' '))
            $map[$k] = ''
        }
    }
    return $map
}

function Read-DmzTcpHttpRequest {
    param([Parameter(Mandatory = $true)][System.Net.Sockets.NetworkStream]$Stream)

    $ms = New-Object System.IO.MemoryStream
    $buf = New-Object byte[] 8192
    $headerEnd = -1

    while ($headerEnd -lt 0) {
        $n = $Stream.Read($buf, 0, $buf.Length)
        if ($n -le 0) { break }
        $ms.Write($buf, 0, $n)
        $arr = $ms.ToArray()
        for ($i = 0; $i -le ($arr.Length - 4); $i++) {
            if ($arr[$i] -eq 13 -and $arr[$i + 1] -eq 10 -and $arr[$i + 2] -eq 13 -and $arr[$i + 3] -eq 10) {
                $headerEnd = $i
                break
            }
        }
        if ($ms.Length -gt 65536) { break }
    }

    if ($headerEnd -lt 0) {
        $ms.Dispose()
        return $null
    }

    $allBytes = $ms.ToArray()
    $ms.Dispose()
    $headerText = [Text.Encoding]::ASCII.GetString($allBytes, 0, $headerEnd)
    $lines = $headerText -split "`r`n"
    if ($lines.Count -eq 0) { return $null }

    $reqParts = $lines[0].Trim() -split '\s+'
    if ($reqParts.Count -lt 2) { return $null }
    $method = $reqParts[0].ToUpperInvariant()
    $rawTarget = $reqParts[1]

    $headers = @{}
    for ($l = 1; $l -lt $lines.Count; $l++) {
        $ci = $lines[$l].IndexOf(':')
        if ($ci -gt 0) {
            $hk = $lines[$l].Substring(0, $ci).Trim().ToLowerInvariant()
            $hv = $lines[$l].Substring($ci + 1).Trim()
            $headers[$hk] = $hv
        }
    }

    # Support Expect: 100-continue (curl / PowerShell Invoke-WebRequest POST)
    if ($headers.ContainsKey('expect') -and $headers['expect'] -match '100-continue') {
        $cont = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 100 Continue`r`n`r`n")
        $Stream.Write($cont, 0, $cont.Length)
        $Stream.Flush()
    }

    $contentLen = 0
    if ($headers.ContainsKey('content-length') -and $headers['content-length'] -match '^\d+$') {
        $contentLen = [int]$headers['content-length']
    }
    if ($contentLen -gt (20 * 1024 * 1024)) {
        return [PSCustomObject]@{ TooLarge = $true }
    }

    $bodyStart = $headerEnd + 4
    $bodyBytes = New-Object byte[] $contentLen
    $copied = 0
    if ($contentLen -gt 0) {
        $already = [Math]::Min($contentLen, $allBytes.Length - $bodyStart)
        if ($already -gt 0) {
            [Array]::Copy($allBytes, $bodyStart, $bodyBytes, 0, $already)
            $copied = $already
        }
        while ($copied -lt $contentLen) {
            $r = $Stream.Read($bodyBytes, $copied, $contentLen - $copied)
            if ($r -le 0) { break }
            $copied += $r
        }
    }

    $qIdx = $rawTarget.IndexOf('?')
    $pathOnly = if ($qIdx -ge 0) { $rawTarget.Substring(0, $qIdx) } else { $rawTarget }
    $queryOnly = if ($qIdx -ge 0) { $rawTarget.Substring($qIdx + 1) } else { '' }
    $pathNorm = $pathOnly.TrimEnd('/')
    if ([string]::IsNullOrEmpty($pathNorm)) { $pathNorm = '/' }

    return [PSCustomObject]@{
        TooLarge    = $false
        Method      = $method
        Path        = $pathNorm
        QueryString = (ConvertFrom-DmzQueryString -Query $queryOnly)
        Headers     = $headers
        BodyText    = if ($copied -gt 0) { [Text.Encoding]::UTF8.GetString($bodyBytes, 0, $copied) } else { '' }
    }
}

function Send-DmzHttpJson {
    param(
        [Parameter(Mandatory = $true)][System.IO.Stream]$Stream,
        [Parameter(Mandatory = $true)][int]$StatusCode,
        [Parameter(Mandatory = $true)][object]$BodyObject
    )
    $json = ConvertTo-DmzJson -InputObject $BodyObject -Compact
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $reason = Get-DmzHttpReasonPhrase -Code $StatusCode
    $hdr = "HTTP/1.1 $StatusCode $reason`r`nContent-Type: application/json; charset=utf-8`r`nContent-Length: $($bytes.Length)`r`nConnection: close`r`nServer: $($script:SkDmzUserAgent)`r`n`r`n"
    $hdrBytes = [Text.Encoding]::ASCII.GetBytes($hdr)
    $Stream.Write($hdrBytes, 0, $hdrBytes.Length)
    $Stream.Write($bytes, 0, $bytes.Length)
    $Stream.Flush()
}

function Send-DmzHttpFile {
    param(
        [Parameter(Mandatory = $true)][System.IO.Stream]$Stream,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter()][string]$ContentType = 'application/octet-stream'
    )
    $fi = Get-Item -Path $FilePath
    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
        $len = $fi.Length
        # Strip leading UTF-8 BOM (EF BB BF) from JSON/text responses so strict parsers never fail
        if ($len -ge 3 -and ($ContentType -like 'application/json*' -or $ContentType -like 'text/*')) {
            $bom = New-Object byte[] 3
            $r = $fs.Read($bom, 0, 3)
            if ($r -eq 3 -and $bom[0] -eq 0xEF -and $bom[1] -eq 0xBB -and $bom[2] -eq 0xBF) {
                $len -= 3
            }
            else {
                $fs.Position = 0
            }
        }
        $hdr = "HTTP/1.1 200 OK`r`nContent-Type: $ContentType`r`nContent-Length: $len`r`nConnection: close`r`nServer: $($script:SkDmzUserAgent)`r`n`r`n"
        $hdrBytes = [Text.Encoding]::ASCII.GetBytes($hdr)
        $Stream.Write($hdrBytes, 0, $hdrBytes.Length)
        $fs.CopyTo($Stream)
    }
    finally {
        $fs.Dispose()
    }
    $Stream.Flush()
}

function Start-SkDmzHttpServer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter()][string]$ListenHost = '',
        [Parameter()][int]$Port = -1,
        [Parameter()][string]$ApiToken = '',
        [Parameter()][switch]$Offline,
        [Parameter()][string]$PidFile = '',
        [Parameter()][string]$PortFile = '',
        [Parameter()][string]$StopFile = '',
        [Parameter()][int]$MaxRequests = 0
    )

    $cfg = Get-SkDmzServerConfig -RootDir $RootDir
    if ([string]::IsNullOrWhiteSpace($ListenHost)) { $ListenHost = $cfg.ListenHost }
    if ($Port -lt 0) { $Port = $cfg.Port }
    if ([string]::IsNullOrWhiteSpace($ApiToken) -and -not $PSBoundParameters.ContainsKey('ApiToken')) { $ApiToken = $cfg.Token }
    $nvdKey = $cfg.NvdApiKey

    $dataDir = Join-Path -Path $RootDir -ChildPath 'dmz-data'
    if (-not (Test-Path -Path $dataDir)) { [void](New-Item -Path $dataDir -ItemType Directory -Force) }

    $bindIp = if ($ListenHost -in @('0.0.0.0', '*', '+')) {
        [System.Net.IPAddress]::Any
    }
    elseif ($ListenHost -ieq 'localhost') {
        [System.Net.IPAddress]::Loopback
    }
    else {
        [System.Net.IPAddress]::Parse($ListenHost)
    }

    $listener = New-Object System.Net.Sockets.TcpListener($bindIp, $Port)
    try {
        $listener.Start()
    }
    catch {
        Write-Host ("  [ERROR] Failed to bind DMZ HTTP server to {0}:{1}: {2}" -f $bindIp, $Port, $_.Exception.Message) -ForegroundColor Red
        return 1
    }

    $actualPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    if (-not [string]::IsNullOrWhiteSpace($PidFile)) {
        try {
            $pDir = Split-Path -Path $PidFile -Parent
            if ($pDir -and -not (Test-Path -Path $pDir)) { [void](New-Item -Path $pDir -ItemType Directory -Force) }
            [System.IO.File]::WriteAllText($PidFile, [string]$PID, [Text.Encoding]::ASCII)
        }
        catch { }
    }
    if (-not [string]::IsNullOrWhiteSpace($PortFile)) {
        try {
            $pDir2 = Split-Path -Path $PortFile -Parent
            if ($pDir2 -and -not (Test-Path -Path $pDir2)) { [void](New-Item -Path $pDir2 -ItemType Directory -Force) }
            [System.IO.File]::WriteAllText($PortFile, [string]$actualPort, [Text.Encoding]::ASCII)
        }
        catch { }
    }
    if (-not [string]::IsNullOrWhiteSpace($StopFile) -and (Test-Path -Path $StopFile)) {
        Remove-Item -Path $StopFile -Force -ErrorAction SilentlyContinue
    }

    Write-Host ("[{0}] Sk-Checker DMZ Mirror Server v{1} listening on http://{2}:{3}/ (data={4}, auth={5})" -f ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')), $script:SkDmzVersion, $bindIp, $actualPort, $dataDir, $(if ($ApiToken) { 'on' } else { 'off' })) -ForegroundColor Green
    Enable-DmzTls12

    $handled = 0
    try {
        while ($true) {
            if (-not [string]::IsNullOrWhiteSpace($StopFile) -and (Test-Path -Path $StopFile -PathType Leaf)) {
                Remove-Item -Path $StopFile -Force -ErrorAction SilentlyContinue
                break
            }
            if (-not $listener.Pending()) {
                Start-Sleep -Milliseconds 50
                continue
            }

            $client = $null
            $stream = $null
            try {
                $client = $listener.AcceptTcpClient()
                $client.ReceiveTimeout = 30000
                $client.SendTimeout = 120000
                $stream = $client.GetStream()
                $req = Read-DmzTcpHttpRequest -Stream $stream
                if ($null -eq $req) { continue }
                if ($req.TooLarge) {
                    Send-DmzHttpJson -Stream $stream -StatusCode 413 -BodyObject @{ error = 'Payload Too Large' }
                    continue
                }

                $path = $req.Path
                $method = $req.Method
                $qs = $req.QueryString
                $provTok = if ($req.Headers.ContainsKey('x-sk-token')) { [string]$req.Headers['x-sk-token'] } else { '' }
                $tokenOk = ([string]::IsNullOrEmpty($ApiToken)) -or ([string]::Equals($provTok, $ApiToken, [StringComparison]::Ordinal))

                # 1. Health endpoint (always reachable; reports authRequired & authValid)
                if ($method -eq 'GET' -and ($path -eq '/api/v1/health' -or $path -eq '/')) {
                    $st = Get-SkDmzCatalogStatus -DataDir $dataDir
                    Send-DmzHttpJson -Stream $stream -StatusCode 200 -BodyObject ([ordered]@{
                        status       = 'ok'
                        service      = 'sk-checker-dmz'
                        version      = $script:SkDmzVersion
                        platform     = 'windows'
                        hostname     = $env:COMPUTERNAME
                        lastSyncUtc  = $st.LastSyncUtc
                        authRequired = (-not [string]::IsNullOrEmpty($ApiToken))
                        authValid    = $tokenOk
                        offline      = [bool]$Offline
                        stats        = [ordered]@{
                            msrcReleases  = $st.MsrcReleases
                            osvEcosystems = @($st.OsvEcosystems)
                            osvVulns      = $st.OsvVulns
                            nvdProducts   = $st.NvdProducts
                            catalogFiles  = $st.CatalogFiles
                        }
                    })
                }
                elseif (-not $tokenOk) {
                    Send-DmzHttpJson -Stream $stream -StatusCode 401 -BodyObject @{ error = 'Unauthorized'; message = 'Valid X-Sk-Token header required' }
                }
                # 2. MSRC updates
                elseif ($method -eq 'GET' -and $path -eq '/api/v1/msrc/updates') {
                    $dest = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'msrc') -ChildPath 'updates.json'
                    if ((Test-Path -Path $dest -PathType Leaf) -and (Get-Item $dest).Length -gt 10) {
                        Send-DmzHttpFile -Stream $stream -FilePath $dest -ContentType 'application/json; charset=utf-8'
                    }
                    elseif ($Offline) {
                        Send-DmzHttpJson -Stream $stream -StatusCode 404 -BodyObject @{ error = 'MSRC updates.json not synced on DMZ server' }
                    }
                    else {
                        try {
                            $up = Invoke-WebRequest -Uri 'https://api.msrc.microsoft.com/cvrf/v3.0/updates' -Headers @{ 'Accept' = 'application/json'; 'User-Agent' = $script:SkDmzUserAgent } -UseBasicParsing -TimeoutSec 45 -ErrorAction Stop
                            [void](New-Item -Path (Split-Path $dest -Parent) -ItemType Directory -Force)
                            [System.IO.File]::WriteAllText($dest, $up.Content, $script:Utf8NoBom)
                            Send-DmzHttpFile -Stream $stream -FilePath $dest -ContentType 'application/json; charset=utf-8'
                        }
                        catch {
                            Send-DmzHttpJson -Stream $stream -StatusCode 502 -BodyObject @{ error = "MSRC upstream failed: $($_.Exception.Message)" }
                        }
                    }
                }
                # 3. MSRC CVRF document
                elseif ($method -eq 'GET' -and $path.StartsWith('/api/v1/msrc/cvrf/')) {
                    $rid = $path.Substring('/api/v1/msrc/cvrf/'.Length)
                    if ($rid -notmatch '^[0-9]{4}-[A-Za-z]{3}$') {
                        Send-DmzHttpJson -Stream $stream -StatusCode 400 -BodyObject @{ error = 'Invalid ReleaseId format' }
                    }
                    else {
                        $dest = Join-Path -Path (Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'msrc') -ChildPath 'cvrf') -ChildPath "$rid.json"
                        if ((Test-Path -Path $dest -PathType Leaf) -and (Get-Item $dest).Length -gt 10) {
                            Send-DmzHttpFile -Stream $stream -FilePath $dest -ContentType 'application/json; charset=utf-8'
                        }
                        elseif ($Offline) {
                            Send-DmzHttpJson -Stream $stream -StatusCode 404 -BodyObject @{ error = "MSRC CVRF $rid not synced on DMZ server" }
                        }
                        else {
                            try {
                                $up = Invoke-WebRequest -Uri "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$rid" -Headers @{ 'Accept' = 'application/json'; 'User-Agent' = $script:SkDmzUserAgent } -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
                                [void](New-Item -Path (Split-Path $dest -Parent) -ItemType Directory -Force)
                                [System.IO.File]::WriteAllText($dest, $up.Content, $script:Utf8NoBom)
                                Send-DmzHttpFile -Stream $stream -FilePath $dest -ContentType 'application/json; charset=utf-8'
                            }
                            catch {
                                Send-DmzHttpJson -Stream $stream -StatusCode 502 -BodyObject @{ error = "MSRC CVRF $rid upstream failed: $($_.Exception.Message)" }
                            }
                        }
                    }
                }
                # 4. OSV batch query
                elseif ($method -eq 'POST' -and $path -eq '/api/v1/osv/querybatch') {
                    $reqObj = $null
                    try { $reqObj = ConvertFrom-DmzJson -JsonText $req.BodyText } catch { }
                    if (-not ($reqObj -is [System.Collections.IDictionary]) -or -not $reqObj.ContainsKey('queries')) {
                        Send-DmzHttpJson -Stream $stream -StatusCode 400 -BodyObject @{ error = 'Missing queries array' }
                    }
                    else {
                        $resObj = Invoke-DmzOsvBatchQueryLocal -DataDir $dataDir -Queries @($reqObj['queries']) -AllowOnlineFallback (-not $Offline)
                        Send-DmzHttpJson -Stream $stream -StatusCode 200 -BodyObject $resObj
                    }
                }
                # 5. NVD CVEs
                elseif ($method -eq 'GET' -and $path -eq '/api/v1/nvd/cves') {
                    $vms = if ($qs.ContainsKey('virtualMatchString')) { [string]$qs['virtualMatchString'] } else { '' }
                    $kw = if ($qs.ContainsKey('keywordSearch')) { [string]$qs['keywordSearch'] } else { '' }
                    $rpp = if ($qs.ContainsKey('resultsPerPage')) { [string]$qs['resultsPerPage'] } else { '40' }
                    if ($rpp -notmatch '^\d+$') { $rpp = '40' }

                    $nvdDir = Join-Path -Path $dataDir -ChildPath 'nvd'
                    if (-not (Test-Path -Path $nvdDir)) { [void](New-Item -Path $nvdDir -ItemType Directory -Force) }

                    $cacheFile = $null; $upUrl = $null
                    if (-not [string]::IsNullOrWhiteSpace($vms)) {
                        $parts = $vms.Split(':')
                        if ($parts.Count -ge 5) {
                            $cacheFile = Join-Path -Path $nvdDir -ChildPath ("cpe_{0}_{1}.json" -f (Get-DmzSafeFileName -Text $parts[3]), (Get-DmzSafeFileName -Text $parts[4]))
                        }
                        else {
                            $cacheFile = Join-Path -Path $nvdDir -ChildPath ("vms_{0}.json" -f (Get-DmzSafeFileName -Text $vms))
                        }
                        $upUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=$([System.Uri]::EscapeDataString($vms))&resultsPerPage=$rpp"
                    }
                    elseif (-not [string]::IsNullOrWhiteSpace($kw)) {
                        $cacheFile = Join-Path -Path $nvdDir -ChildPath ("kw_{0}.json" -f (Get-DmzSafeFileName -Text $kw.ToLowerInvariant()))
                        $upUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$([System.Uri]::EscapeDataString($kw))&resultsPerPage=$rpp"
                    }

                    if (-not $cacheFile) {
                        Send-DmzHttpJson -Stream $stream -StatusCode 400 -BodyObject @{ error = 'Missing virtualMatchString or keywordSearch' }
                    }
                    elseif ((Test-Path -Path $cacheFile -PathType Leaf) -and (Get-Item $cacheFile).Length -gt 10) {
                        Send-DmzHttpFile -Stream $stream -FilePath $cacheFile -ContentType 'application/json; charset=utf-8'
                    }
                    elseif ($Offline) {
                        Send-DmzHttpJson -Stream $stream -StatusCode 200 -BodyObject @{ resultsPerPage = 0; startIndex = 0; totalResults = 0; vulnerabilities = @() }
                    }
                    else {
                        try {
                            $h = @{ 'Accept' = 'application/json'; 'User-Agent' = $script:SkDmzUserAgent }
                            if (-not [string]::IsNullOrWhiteSpace($nvdKey)) { $h['apiKey'] = $nvdKey }
                            $up = Invoke-WebRequest -Uri $upUrl -Headers $h -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
                            [System.IO.File]::WriteAllText($cacheFile, $up.Content, $script:Utf8NoBom)
                            Send-DmzHttpFile -Stream $stream -FilePath $cacheFile -ContentType 'application/json; charset=utf-8'
                        }
                        catch {
                            Send-DmzHttpJson -Stream $stream -StatusCode 200 -BodyObject @{ resultsPerPage = 0; startIndex = 0; totalResults = 0; vulnerabilities = @() }
                        }
                    }
                }
                # 6. Windows Catalog Search Relay
                elseif ($method -eq 'GET' -and $path -eq '/api/v1/catalog/search') {
                    $q = if ($qs.ContainsKey('q')) { [string]$qs['q'] } else { '' }
                    if ([string]::IsNullOrWhiteSpace($q) -or $q.Length -gt 100) {
                        Send-DmzHttpJson -Stream $stream -StatusCode 400 -BodyObject @{ error = 'Invalid q parameter' }
                    }
                    else {
                        $cDir = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'catalog') -ChildPath 'search'
                        if (-not (Test-Path -Path $cDir)) { [void](New-Item -Path $cDir -ItemType Directory -Force) }
                        $cf = Join-Path -Path $cDir -ChildPath ("{0}.html" -f (Get-DmzSafeFileName -Text $q.ToUpperInvariant()))
                        $fresh = (Test-Path -Path $cf -PathType Leaf) -and ($Offline -or ((Get-Date) - (Get-Item $cf).LastWriteTime).TotalHours -lt 24)
                        if ($fresh) {
                            Send-DmzHttpFile -Stream $stream -FilePath $cf -ContentType 'text/html; charset=utf-8'
                        }
                        elseif ($Offline) {
                            Send-DmzHttpJson -Stream $stream -StatusCode 404 -BodyObject @{ error = 'Catalog search not cached on DMZ server' }
                        }
                        else {
                            try {
                                $up = Invoke-WebRequest -Uri ("https://www.catalog.update.microsoft.com/Search.aspx?q=" + [System.Uri]::EscapeDataString($q)) -Headers @{ 'User-Agent' = $script:SkDmzUserAgent } -UseBasicParsing -TimeoutSec 45 -ErrorAction Stop
                                [System.IO.File]::WriteAllText($cf, $up.Content, $script:Utf8NoBom)
                                Send-DmzHttpFile -Stream $stream -FilePath $cf -ContentType 'text/html; charset=utf-8'
                            }
                            catch {
                                Send-DmzHttpJson -Stream $stream -StatusCode 502 -BodyObject @{ error = "Catalog search failed: $($_.Exception.Message)" }
                            }
                        }
                    }
                }
                # 7. Windows Catalog DownloadDialog URLs Relay
                elseif ($method -eq 'POST' -and $path -eq '/api/v1/catalog/download-urls') {
                    $uid = ''
                    try {
                        $j = ConvertFrom-DmzJson -JsonText $req.BodyText
                        if ($j -is [System.Collections.IDictionary] -and $j.ContainsKey('updateId')) { $uid = ([string]$j['updateId']).Trim() }
                    }
                    catch { }

                    if ($uid -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
                        Send-DmzHttpJson -Stream $stream -StatusCode 400 -BodyObject @{ error = 'Invalid updateId GUID' }
                    }
                    else {
                        $uDir = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'catalog') -ChildPath 'urls'
                        if (-not (Test-Path -Path $uDir)) { [void](New-Item -Path $uDir -ItemType Directory -Force) }
                        $cf = Join-Path -Path $uDir -ChildPath ($uid.ToLowerInvariant() + '.json')
                        $fresh = (Test-Path -Path $cf -PathType Leaf) -and ($Offline -or ((Get-Date) - (Get-Item $cf).LastWriteTime).TotalHours -lt 24)
                        if ($fresh) {
                            Send-DmzHttpFile -Stream $stream -FilePath $cf -ContentType 'application/json; charset=utf-8'
                        }
                        elseif ($Offline) {
                            Send-DmzHttpJson -Stream $stream -StatusCode 404 -BodyObject @{ error = 'Download URLs not cached on DMZ server' }
                        }
                        else {
                            try {
                                $uidJson = "[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$uid`",`"updateID`":`"$uid`"}]"
                                $form = "updateIDs=$([System.Uri]::EscapeDataString($uidJson))"
                                $up = Invoke-WebRequest -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -ContentType 'application/x-www-form-urlencoded' -Body $form -Headers @{ 'User-Agent' = $script:SkDmzUserAgent } -UseBasicParsing -TimeoutSec 45 -ErrorAction Stop
                                $found = New-Object 'System.Collections.Generic.List[string]'
                                foreach ($m in [regex]::Matches($up.Content, "downloadInformation\[0\]\.files\[\d+\]\.url\s*=\s*'([^']+)'")) {
                                    $u = $m.Groups[1].Value.Replace("\'", "'").Trim()
                                    if ($u -and (Test-DmzAllowedCatalogUrl -Url $u) -and (-not $found.Contains($u))) { $found.Add($u) }
                                }
                                if ($found.Count -eq 0) {
                                    foreach ($m in [regex]::Matches($up.Content, "https?://[^\s'""]+\.(?:msu|cab|exe)", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
                                        $u = $m.Value.Trim()
                                        if ($u -and (Test-DmzAllowedCatalogUrl -Url $u) -and (-not $found.Contains($u))) { $found.Add($u) }
                                    }
                                }
                                $out = [ordered]@{ updateId = $uid; urls = @($found) }
                                [System.IO.File]::WriteAllText($cf, (ConvertTo-DmzJson -InputObject $out), $script:Utf8NoBom)
                                Send-DmzHttpJson -Stream $stream -StatusCode 200 -BodyObject $out
                            }
                            catch {
                                Send-DmzHttpJson -Stream $stream -StatusCode 502 -BodyObject @{ error = "DownloadDialog failed: $($_.Exception.Message)" }
                            }
                        }
                    }
                }
                # 8. Windows Catalog Binary Relay & Disk Cache (.msu/.cab)
                elseif ($method -eq 'GET' -and $path -eq '/api/v1/catalog/file') {
                    $fileUrl = if ($qs.ContainsKey('url')) { [string]$qs['url'] } else { '' }
                    $kb = if ($qs.ContainsKey('kb')) { ([string]$qs['kb']).Trim().ToUpperInvariant() } else { '' }
                    if (-not (Test-DmzAllowedCatalogUrl -Url $fileUrl)) {
                        Send-DmzHttpJson -Stream $stream -StatusCode 403 -BodyObject @{ error = 'URL host is not in Microsoft Update CDN allowlist' }
                    }
                    else {
                        $kbFolder = if ($kb -match '^KB[0-9]{4,10}$') { $kb } else { 'misc' }
                        $uriObj = [System.Uri]$fileUrl
                        $rawName = [System.IO.Path]::GetFileName($uriObj.AbsolutePath)
                        if ([string]::IsNullOrWhiteSpace($rawName)) { $rawName = 'update.msu' }
                        $sha = [System.Security.Cryptography.SHA256]::Create()
                        try { $uHash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($fileUrl))).Replace('-', '').Substring(0, 10).ToLowerInvariant() } finally { $sha.Dispose() }
                        $fname = "${uHash}_$(Get-DmzSafeFileName -Text $rawName -MaxLength 90)"
                        $fDir = Join-Path -Path (Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'catalog') -ChildPath 'files') -ChildPath $kbFolder
                        if (-not (Test-Path -Path $fDir)) { [void](New-Item -Path $fDir -ItemType Directory -Force) }
                        $dest = Join-Path -Path $fDir -ChildPath $fname

                        if (-not ((Test-Path -Path $dest -PathType Leaf) -and (Get-Item $dest).Length -gt 0)) {
                            if ($Offline) {
                                Send-DmzHttpJson -Stream $stream -StatusCode 404 -BodyObject @{ error = 'Update binary not cached on DMZ server' }
                                continue
                            }
                            try {
                                $tmpDest = "$dest.tmp"
                                $wc = New-Object System.Net.WebClient
                                $wc.Headers.Add('User-Agent', $script:SkDmzUserAgent)
                                try { $wc.DownloadFile($fileUrl, $tmpDest) } finally { $wc.Dispose() }
                                Move-Item -Path $tmpDest -Destination $dest -Force
                            }
                            catch {
                                Send-DmzHttpJson -Stream $stream -StatusCode 502 -BodyObject @{ error = "Failed to relay Microsoft Update file: $($_.Exception.Message)" }
                                continue
                            }
                        }
                        Send-DmzHttpFile -Stream $stream -FilePath $dest -ContentType 'application/octet-stream'
                    }
                }
                else {
                    Send-DmzHttpJson -Stream $stream -StatusCode 404 -BodyObject @{ error = 'Not Found'; path = $path }
                }
            }
            catch {
                try {
                    if ($null -ne $stream) {
                        Send-DmzHttpJson -Stream $stream -StatusCode 500 -BodyObject @{ error = $_.Exception.Message }
                    }
                }
                catch { }
            }
            finally {
                if ($null -ne $stream) { try { $stream.Dispose() } catch { } }
                if ($null -ne $client) { try { $client.Close() } catch { } }
            }

            $handled++
            if ($MaxRequests -gt 0 -and $handled -ge $MaxRequests) { break }
        }
    }
    finally {
        try { $listener.Stop() } catch { }
        if (-not [string]::IsNullOrWhiteSpace($PidFile) -and (Test-Path -Path $PidFile)) {
            Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
        }
    }
    return 0
}

# ==============================================================================
# Background Process, URLACL/Firewall, & Task Scheduler Management
# ==============================================================================
function Get-SkDmzServerRuntimeStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $pidPath = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'config') -ChildPath 'dmz-server.pid'
    if (Test-Path -Path $pidPath -PathType Leaf) {
        $rawPid = ([System.IO.File]::ReadAllText($pidPath)).Trim()
        if ($rawPid -match '^\d+$') {
            $proc = Get-Process -Id ([int]$rawPid) -ErrorAction SilentlyContinue
            if ($proc) {
                return [PSCustomObject]@{ Running = $true; Pid = [int]$rawPid }
            }
        }
    }
    return [PSCustomObject]@{ Running = $false; Pid = 0 }
}

function Start-SkDmzBackgroundServer {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $isEn = ($env:SK_LANG -eq 'en')
    $rt = Get-SkDmzServerRuntimeStatus -RootDir $RootDir
    if ($rt.Running) {
        Write-Host $(if ($isEn) { "  [INFO] DMZ HTTP Server is already running (PID: $($rt.Pid))." } else { "  [BİLGİ] DMZ HTTP Sunucusu zaten çalışıyor (PID: $($rt.Pid))." }) -ForegroundColor Yellow
        return $true
    }

    $cfg = Get-SkDmzServerConfig -RootDir $RootDir
    $psExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $scriptPath = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'modules') -ChildPath 'sk-checker.ps1'
    $argsStr = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$scriptPath`" -DmzServe"

    try {
        $proc = Start-Process -FilePath $psExe -ArgumentList $argsStr -WorkingDirectory $RootDir -WindowStyle Hidden -PassThru
        Start-Sleep -Seconds 2
        $check = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
        if ($check) {
            $ipHint = Get-DmzLocalHostIp
            if ($isEn) {
                Write-Host ("  [OK] DMZ HTTP Server started in background (PID: {0})." -f $proc.Id) -ForegroundColor Green
                Write-Host ("       Client URL : http://{0}:{1}" -f $ipHint, $cfg.Port) -ForegroundColor White
            }
            else {
                Write-Host ("  [OK] DMZ HTTP Sunucusu arka planda başlatıldı (PID: {0})." -f $proc.Id) -ForegroundColor Green
                Write-Host ("       İstemci URL : http://{0}:{1}" -f $ipHint, $cfg.Port) -ForegroundColor White
            }
            return $true
        }
        Write-Host $(if ($isEn) { '  [ERROR] DMZ HTTP Server exited immediately. Configure Windows Firewall (option [5]) or run as Administrator.' } else { '  [HATA] DMZ HTTP Sunucusu hemen kapandı. Önce [5] ile Windows Güvenlik Duvarı kuralı ekleyin veya Yönetici olarak çalıştırın.' }) -ForegroundColor Red
        return $false
    }
    catch {
        Write-Host ("  [ERROR] {0}" -f $_.Exception.Message) -ForegroundColor Red
        return $false
    }
}

function Stop-SkDmzBackgroundServer {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $isEn = ($env:SK_LANG -eq 'en')
    $rt = Get-SkDmzServerRuntimeStatus -RootDir $RootDir
    $stopFile = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'config') -ChildPath 'dmz-server.stop'
    $pidFile = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'config') -ChildPath 'dmz-server.pid'

    if ($rt.Running) {
        try {
            [System.IO.File]::WriteAllText($stopFile, 'stop', [Text.Encoding]::ASCII)
            Start-Sleep -Milliseconds 900
            $still = Get-Process -Id $rt.Pid -ErrorAction SilentlyContinue
            if ($still) { Stop-Process -Id $rt.Pid -Force -ErrorAction SilentlyContinue }
        }
        catch { }
        Remove-Item -Path $pidFile -Force -ErrorAction SilentlyContinue
        Remove-Item -Path $stopFile -Force -ErrorAction SilentlyContinue
        Write-Host $(if ($isEn) { '  [OK] DMZ HTTP Server stopped.' } else { '  [OK] DMZ HTTP Sunucusu durduruldu.' }) -ForegroundColor Green
    }
    else {
        Write-Host $(if ($isEn) { '  [INFO] DMZ HTTP Server is not currently running.' } else { '  [BİLGİ] DMZ HTTP Sunucusu şu anda çalışmıyor.' }) -ForegroundColor Yellow
    }
}

function Register-SkDmzNetworkRules {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][int]$Port)

    $isEn = ($env:SK_LANG -eq 'en')
    $ruleName = "Sk-Checker DMZ Server (TCP $Port)"
    $cmdScript = "netsh advfirewall firewall delete rule name=`"$ruleName`" 2>`$null; netsh advfirewall firewall add rule name=`"$ruleName`" dir=in action=allow protocol=TCP localport=$Port"

    if (Test-DmzIsAdmin) {
        Invoke-Expression $cmdScript | Out-Null
        Write-Host $(if ($isEn) { "  [OK] Windows Firewall inbound rule configured for TCP port $Port." } else { "  [OK] TCP $Port portu için Windows Güvenlik Duvarı gelen kuralı eklendi." }) -ForegroundColor Green
        return $true
    }
    else {
        Write-Host $(if ($isEn) { '  [*] Requesting Administrator (UAC) elevation to configure Windows Firewall rule...' } else { '  [*] Windows Güvenlik Duvarı kuralı için Yönetici (UAC) onayı isteniyor...' }) -ForegroundColor Yellow
        try {
            $psExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $proc = Start-Process -FilePath $psExe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"$cmdScript`"" -Verb RunAs -Wait -PassThru
            if ($proc.ExitCode -eq 0) {
                Write-Host $(if ($isEn) { "  [OK] Windows Firewall inbound rule configured for TCP port $Port." } else { "  [OK] TCP $Port portu için Windows Güvenlik Duvarı gelen kuralı eklendi." }) -ForegroundColor Green
                return $true
            }
        }
        catch { }
        Write-Host $(if ($isEn) { '  [WARN] Could not configure Windows Firewall rule.' } else { '  [UYARI] Windows Güvenlik Duvarı kuralı eklenemedi.' }) -ForegroundColor Yellow
        return $false
    }
}

function Register-SkDmzSyncTask {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter()][ValidateSet('Daily', 'Every6Hours', 'Weekly')][string]$Frequency = 'Daily'
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $taskName = 'Sk-Checker-DMZ-Sync'
    $psExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $scriptPath = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'modules') -ChildPath 'sk-checker.ps1'
    $psArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$scriptPath`" -DmzSync"

    if (-not (Test-DmzIsAdmin)) {
        Write-Host $(if ($isEn) { '  [*] Requesting Administrator (UAC) elevation to register SYSTEM sync task...' } else { '  [*] SYSTEM zamanlanmış indirme görevi için Yönetici (UAC) onayı isteniyor...' }) -ForegroundColor Yellow
        $modPathEsc = (Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'modules') -ChildPath 'DmzServer.psm1').Replace("'", "''")
        $rootEsc = $RootDir.Replace("'", "''")
        $langEsc = $(if ($isEn) { 'en' } else { 'tr' })
        $cmdTmpl = @'
$ErrorActionPreference = 'Stop'
$env:SK_LANG = '__LANG__'
$raw = [System.IO.File]::ReadAllText('__MOD__', [System.Text.Encoding]::UTF8)
$m = New-Module -Name 'DmzServer' -ScriptBlock ([scriptblock]::Create($raw))
$null = Import-Module -ModuleInfo $m -Force -Global -Verbose:$false
$ok = Register-SkDmzSyncTask -RootDir '__ROOT__' -Frequency '__FREQ__'
if ($ok) { exit 0 } else { exit 1 }
'@
        $cmdBody = $cmdTmpl.Replace('__LANG__', $langEsc).Replace('__MOD__', $modPathEsc).Replace('__ROOT__', $rootEsc).Replace('__FREQ__', $Frequency)
        $cmdEnc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($cmdBody))
        try {
            $p = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-EncodedCommand', $cmdEnc) -Verb RunAs -Wait -PassThru
            if ($p.ExitCode -eq 0) {
                Write-Host $(if ($isEn) { "  [OK] DMZ auto-sync task registered: $taskName ($Frequency)" } else { "  [OK] DMZ otomatik CVE indirme görevi kuruldu: $taskName ($Frequency)" }) -ForegroundColor Green
                return $true
            }
        }
        catch { }
        return $false
    }

    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $rootFolder = $svc.GetFolder('\')
        $td = $svc.NewTask(0)
        $td.RegistrationInfo.Description = 'Sk-Checker v3.0 DMZ Mirror Server Automatic CVE Synchronization'
        $td.Principal.UserId = 'NT AUTHORITY\SYSTEM'
        $td.Principal.LogonType = 5
        $td.Principal.RunLevel = 1
        $td.Settings.Enabled = $true
        $td.Settings.StartWhenAvailable = $true
        $td.Settings.DisallowStartIfOnBatteries = $false
        $td.Settings.StopIfGoingOnBatteries = $false
        $td.Settings.MultipleInstances = 2

        $startDt = (Get-Date -Hour 2 -Minute 0 -Second 0).ToString('yyyy-MM-ddTHH:mm:ss')
        if ($Frequency -eq 'Every6Hours') {
            $tr = $td.Triggers.Create(2) # Daily
            $tr.DaysInterval = 1
            $tr.StartBoundary = (Get-Date).AddMinutes(2).ToString('yyyy-MM-ddTHH:mm:ss')
            $tr.Repetition.Interval = 'PT6H'
            $tr.Repetition.Duration = 'P1D'
        }
        elseif ($Frequency -eq 'Weekly') {
            $tr = $td.Triggers.Create(3) # Weekly
            $tr.WeeksInterval = 1
            $tr.DaysOfWeek = 1 # Sunday
            $tr.StartBoundary = $startDt
        }
        else {
            $tr = $td.Triggers.Create(2) # Daily
            $tr.DaysInterval = 1
            $tr.StartBoundary = $startDt
        }
        $tr.Enabled = $true

        $act = $td.Actions.Create(0)
        $act.Path = $psExe
        $act.Arguments = $psArgs
        $act.WorkingDirectory = $RootDir.TrimEnd('\')

        $null = $rootFolder.RegisterTaskDefinition($taskName, $td, 6, 'NT AUTHORITY\SYSTEM', $null, 5)
        Write-Host $(if ($isEn) { "  [OK] DMZ auto-sync task registered: $taskName ($Frequency)" } else { "  [OK] DMZ otomatik CVE indirme görevi kuruldu: $taskName ($Frequency)" }) -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host ("  [ERROR] {0}" -f $_.Exception.Message) -ForegroundColor Red
        return $false
    }
}

function Unregister-SkDmzSyncTask {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $isEn = ($env:SK_LANG -eq 'en')
    $taskName = 'Sk-Checker-DMZ-Sync'
    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $svc.GetFolder('\').DeleteTask($taskName, 0)
        Write-Host $(if ($isEn) { "  [OK] DMZ auto-sync task removed: $taskName" } else { "  [OK] DMZ otomatik CVE indirme görevi kaldırıldı: $taskName" }) -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host $(if ($isEn) { "  [INFO] Task not found or requires Administrator rights: $taskName" } else { "  [BİLGİ] Görev bulunamadı veya Yönetici yetkisi gerekiyor: $taskName" }) -ForegroundColor Yellow
        return $false
    }
}

# ==============================================================================
# Interactive Windows DMZ Server Menu
# ==============================================================================
function Invoke-WindowsDmzServerMenu {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    $dataDir = Join-Path -Path $RootDir -ChildPath 'dmz-data'

    while ($true) {
        $cfg = Get-SkDmzServerConfig -RootDir $RootDir
        $rt = Get-SkDmzServerRuntimeStatus -RootDir $RootDir
        $st = Get-SkDmzCatalogStatus -DataDir $dataDir
        $ipHint = Get-DmzLocalHostIp

        Write-Host $line -ForegroundColor Cyan
        Write-Host $(if ($isEn) { '         SK-CHECKER DMZ MIRROR SERVER MODE (WINDOWS)                    ' } else { '         SK-CHECKER DMZ MERKEZİ CVE SUNUCU MODU (WINDOWS)               ' }) -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan

        if ($isEn) {
            Write-Host '  HTTP Server : ' -NoNewline -ForegroundColor Gray
            if ($rt.Running) { Write-Host ("Running (PID: {0})" -f $rt.Pid) -ForegroundColor Green }
            else { Write-Host 'Stopped' -ForegroundColor Yellow }
            Write-Host ("  Client URL  : http://{0}:{1}" -f $ipHint, $cfg.Port) -ForegroundColor White
            Write-Host ("  API Token   : {0}" -f $(if ($cfg.Token) { 'Enabled (X-Sk-Token)' } else { 'Disabled (Open Intranet)' })) -ForegroundColor White
            Write-Host ("  Last Sync   : {0}" -f $(if ($st.LastSyncUtc) { $st.LastSyncUtc } else { 'Never synced' })) -ForegroundColor Gray
            Write-Host ("  Catalog     : MSRC={0} | OSV={1} CVE | NVD={2} | KBs={3}" -f $st.MsrcReleases, $st.OsvVulns, $st.NvdProducts, $st.CatalogFiles) -ForegroundColor DarkGray
        }
        else {
            Write-Host '  HTTP Sunucu : ' -NoNewline -ForegroundColor Gray
            if ($rt.Running) { Write-Host ("Çalışıyor (PID: {0})" -f $rt.Pid) -ForegroundColor Green }
            else { Write-Host 'Durduruldu' -ForegroundColor Yellow }
            Write-Host ("  İstemci URL : http://{0}:{1}" -f $ipHint, $cfg.Port) -ForegroundColor White
            Write-Host ("  API Token   : {0}" -f $(if ($cfg.Token) { 'Aktif (X-Sk-Token)' } else { 'Kapalı (Açık İntranet)' })) -ForegroundColor White
            Write-Host ("  Son İndirme : {0}" -f $(if ($st.LastSyncUtc) { $st.LastSyncUtc } else { 'Henüz indirilmedi' })) -ForegroundColor Gray
            Write-Host ("  Katalog     : MSRC={0} | OSV={1} CVE | NVD={2} | KB={3}" -f $st.MsrcReleases, $st.OsvVulns, $st.NvdProducts, $st.CatalogFiles) -ForegroundColor DarkGray
        }
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

        if ($isEn) {
            Write-Host '  [1] Configure DMZ Server Settings (Port, Token, MSRC/OSV/NVD)' -ForegroundColor White
            Write-Host '  [2] Download / Sync CVE Databases Now (Fast / Selective)' -ForegroundColor Green
            Write-Host '  [3] Start DMZ HTTP Server (Background)' -ForegroundColor Cyan
            Write-Host '  [4] Stop DMZ HTTP Server' -ForegroundColor Yellow
            Write-Host '  [5] Configure Windows Firewall Inbound Rule (Required for Remote Clients)' -ForegroundColor Cyan
            Write-Host '  [6] Setup / Remove Periodic Auto-Sync Task (Task Scheduler)' -ForegroundColor White
            Write-Host '  [7] Show Detailed CVE Catalog Status' -ForegroundColor White
            Write-Host '  [8] Manual CVE Import / Custom Entry & Download Guide' -ForegroundColor Green
            Write-Host '  [0] Back / Exit' -ForegroundColor DarkGray
            Write-Host ''
            Write-Host '  Your choice (0-8): ' -NoNewline -ForegroundColor Yellow
        }
        else {
            Write-Host '  [1] DMZ Sunucu Ayarlarını Yapılandır (Port, Token, MSRC/OSV/NVD)' -ForegroundColor White
            Write-Host '  [2] CVE Veritabanlarını Şimdi İndir / Güncelle (Hızlı / Seçenekli)' -ForegroundColor Green
            Write-Host '  [3] DMZ HTTP Sunucusunu Başlat (Arka Plan)' -ForegroundColor Cyan
            Write-Host '  [4] DMZ HTTP Sunucusunu Durdur' -ForegroundColor Yellow
            Write-Host '  [5] Windows Güvenlik Duvarı Kuralı Ekle (Uzak İstemciler İçin)' -ForegroundColor Cyan
            Write-Host '  [6] Periyodik Otomatik CVE İndirme Görevi Kur / Kaldır (Task Scheduler)' -ForegroundColor White
            Write-Host '  [7] İndirilen CVE Katalog Durumunu Göster' -ForegroundColor White
            Write-Host '  [8] Manuel CVE Ekle / Dosyadan İçe Aktar & İndirme Rehberi' -ForegroundColor Green
            Write-Host '  [0] Geri / Çıkış' -ForegroundColor DarkGray
            Write-Host ''
            Write-Host '  Seçiminiz (0-8): ' -NoNewline -ForegroundColor Yellow
        }

        $ch = Read-Host
        if ($null -eq $ch) { return }
        Write-Host ''
        switch ($ch.Trim()) {
            '1' {
                Write-Host $(if ($isEn) { "  HTTP Listen Port [$($cfg.Port)]: " } else { "  HTTP Dinleme Portu [$($cfg.Port)]: " }) -NoNewline -ForegroundColor Yellow
                $v = Read-Host
                if ($v -and $v.Trim() -match '^\d+$') {
                    $pNum = [int]$v.Trim()
                    if ($pNum -ge 1 -and $pNum -le 65535) { $cfg.Port = $pNum }
                }

                $tokHint = if ($cfg.Token) { '***set***' } else { 'none' }
                Write-Host $(if ($isEn) { "  API Token (blank to keep, '-' to clear) [$tokHint]: " } else { "  API Token (korumak için boş, silmek için '-') [$tokHint]: " }) -NoNewline -ForegroundColor Yellow
                $v = Read-Host
                if ($v -and $v.Trim() -eq '-') { $cfg.Token = '' }
                elseif ($v -and -not [string]::IsNullOrWhiteSpace($v)) { $cfg.Token = $v.Trim() }

                Write-Host $(if ($isEn) { "  Windows MSRC CVRF Months [$($cfg.MsrcMonths)]: " } else { "  Windows MSRC CVRF Ay Sayısı [$($cfg.MsrcMonths)]: " }) -NoNewline -ForegroundColor Yellow
                $v = Read-Host
                if ($v -and $v.Trim() -match '^\d+$') {
                    $mNum = [int]$v.Trim()
                    if ($mNum -ge 1 -and $mNum -le 60) { $cfg.MsrcMonths = $mNum }
                }

                Write-Host $(if ($isEn) { "  OSV Ecosystems [$($cfg.OsvEcosystems)]: " } else { "  OSV Ekosistemleri [$($cfg.OsvEcosystems)]: " }) -NoNewline -ForegroundColor Yellow
                $v = Read-Host
                if ($v -and -not [string]::IsNullOrWhiteSpace($v)) { $cfg.OsvEcosystems = $v.Trim() }

                Write-Host $(if ($isEn) { '  Pre-download 3rd-party NVD CVE catalog during sync? (Y/N): ' } else { '  Senkronizasyonda 3. parti NVD CVE kataloğu da indirilsin mi? (E/H): ' }) -NoNewline -ForegroundColor Yellow
                $v = Read-Host
                if ($v -and $v.Trim().ToUpperInvariant() -in @('H', 'HAYIR', 'N', 'NO')) { $cfg.SyncNvd = $false }
                elseif ($v -and $v.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) { $cfg.SyncNvd = $true }

                $kHint = if ($cfg.NvdApiKey) { '***set***' } else { 'none' }
                Write-Host $(if ($isEn) { "  Optional NVD API Key ('-' to clear) [$kHint]: " } else { "  İsteğe Bağlı NVD API Key (silmek için '-') [$kHint]: " }) -NoNewline -ForegroundColor Yellow
                $v = Read-Host
                if ($v -and $v.Trim() -eq '-') { $cfg.NvdApiKey = '' }
                elseif ($v -and -not [string]::IsNullOrWhiteSpace($v)) { $cfg.NvdApiKey = $v.Trim() }

                Save-SkDmzServerConfig -RootDir $RootDir -Config $cfg | Out-Null
                Write-Host $(if ($isEn) { '  [OK] DMZ server configuration saved.' } else { '  [OK] DMZ sunucu ayarları kaydedildi.' }) -ForegroundColor Green
                Write-Host ''
            }
            '2' {
                Invoke-WindowsSelectiveCveDownload -RootDir $RootDir
                Write-Host ''
            }
            '3' {
                Start-SkDmzBackgroundServer -RootDir $RootDir | Out-Null
                Write-Host ''
            }
            '4' {
                Stop-SkDmzBackgroundServer -RootDir $RootDir
                Write-Host ''
            }
            '5' {
                Register-SkDmzNetworkRules -Port $cfg.Port | Out-Null
                Write-Host ''
            }
            '6' {
                if ($isEn) {
                    Write-Host '  DMZ AUTO-SYNC TASK (WINDOWS TASK SCHEDULER):' -ForegroundColor Yellow
                    Write-Host '  [1] Daily at 02:00 (Recommended)' -ForegroundColor Green
                    Write-Host '  [2] Every 6 Hours' -ForegroundColor White
                    Write-Host '  [3] Weekly (Sunday 02:00)' -ForegroundColor White
                    Write-Host '  [4] Remove Auto-Sync Task' -ForegroundColor Yellow
                    Write-Host '  [0] Back' -ForegroundColor DarkGray
                    Write-Host '  Your choice (0-4): ' -NoNewline -ForegroundColor Yellow
                }
                else {
                    Write-Host '  DMZ OTOMATİK CVE İNDİRME GÖREVİ (TASK SCHEDULER):' -ForegroundColor Yellow
                    Write-Host '  [1] Her Gün Saat 02:00 (Önerilen)' -ForegroundColor Green
                    Write-Host '  [2] Her 6 Saatte Bir' -ForegroundColor White
                    Write-Host '  [3] Haftalık (Pazar 02:00)' -ForegroundColor White
                    Write-Host '  [4] Otomatik İndirme Görevini Kaldır' -ForegroundColor Yellow
                    Write-Host '  [0] Geri' -ForegroundColor DarkGray
                    Write-Host '  Seçiminiz (0-4): ' -NoNewline -ForegroundColor Yellow
                }
                $sch = Read-Host
                if ($sch) {
                    switch ($sch.Trim()) {
                        '1' { Register-SkDmzSyncTask -RootDir $RootDir -Frequency 'Daily' | Out-Null }
                        '2' { Register-SkDmzSyncTask -RootDir $RootDir -Frequency 'Every6Hours' | Out-Null }
                        '3' { Register-SkDmzSyncTask -RootDir $RootDir -Frequency 'Weekly' | Out-Null }
                        '4' { Unregister-SkDmzSyncTask -RootDir $RootDir | Out-Null }
                    }
                }
                Write-Host ''
            }
            '7' {
                Write-Host ("  Last Sync (UTC) : {0}" -f $(if ($st.LastSyncUtc) { $st.LastSyncUtc } else { '-' })) -ForegroundColor White
                Write-Host ("  MSRC Releases   : {0}" -f $st.MsrcReleases) -ForegroundColor White
                Write-Host ("  OSV Ecosystems  : {0}" -f $(if (@($st.OsvEcosystems).Count -gt 0) { @($st.OsvEcosystems) -join ', ' } else { '-' })) -ForegroundColor White
                Write-Host ("  OSV CVE Records : {0}" -f $st.OsvVulns) -ForegroundColor White
                Write-Host ("  NVD Products    : {0}" -f $st.NvdProducts) -ForegroundColor White
                Write-Host ("  Catalog KBs     : {0}" -f $st.CatalogFiles) -ForegroundColor White
                Write-Host ''
            }
            '8' {
                Invoke-WindowsManualCveMenu -RootDir $RootDir
            }
            '0' { return }
            default {
                Write-Host $(if ($isEn) { '  Please enter a value between 0 and 8.' } else { '  Lütfen 0 ile 8 arasında bir değer girin.' }) -ForegroundColor Red
                Write-Host ''
            }
        }
    }
}

# ==============================================================================
# Ephemeral Local Offline Responder (No External DMZ Server Needed!)
# ==============================================================================
$script:SkLocalOfflineProc = $null
$script:SkLocalOfflineStopFile = ''
$script:SkLocalOfflinePortFile = ''

function Start-SkLocalOfflineDmz {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $isEn = ($env:SK_LANG -eq 'en')
    $guid = [Guid]::NewGuid().ToString('N').Substring(0, 10)
    $portFile = Join-Path -Path $env:TEMP -ChildPath "sk_local_dmz_port_$guid.txt"
    $stopFile = Join-Path -Path $env:TEMP -ChildPath "sk_local_dmz_stop_$guid.flag"
    $randTok = "skloc_$guid"
    $modPath = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'modules') -ChildPath 'DmzServer.psm1'
    $psExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'

    $modPathEsc = $modPath.Replace("'", "''")
    $rootEsc = $RootDir.Replace("'", "''")
    $portEsc = $portFile.Replace("'", "''")
    $stopEsc = $stopFile.Replace("'", "''")
    $langEsc = $(if ($isEn) { 'en' } else { 'tr' })
    $srvTmpl = @'
$ErrorActionPreference = 'Stop'
$env:SK_LANG = '__LANG__'
$raw = [System.IO.File]::ReadAllText('__MOD__', [System.Text.Encoding]::UTF8)
$m = New-Module -Name 'DmzServer' -ScriptBlock ([scriptblock]::Create($raw))
$null = Import-Module -ModuleInfo $m -Force -Global -Verbose:$false
$rc = Start-SkDmzHttpServer -RootDir '__ROOT__' -ListenHost '127.0.0.1' -Port 0 -ApiToken '__TOK__' -Offline -PortFile '__PORT__' -StopFile '__STOP__'
exit $rc
'@
    $srvBody = $srvTmpl.Replace('__LANG__', $langEsc).Replace('__MOD__', $modPathEsc).Replace('__ROOT__', $rootEsc).Replace('__TOK__', $randTok).Replace('__PORT__', $portEsc).Replace('__STOP__', $stopEsc)
    $srvEnc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($srvBody))
    $proc = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-EncodedCommand', $srvEnc) -WindowStyle Hidden -PassThru

    $script:SkLocalOfflineProc = $proc
    $script:SkLocalOfflineStopFile = $stopFile
    $script:SkLocalOfflinePortFile = $portFile

    $boundPort = 0
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 150
        if (Test-Path -Path $portFile -PathType Leaf) {
            $rawP = ([System.IO.File]::ReadAllText($portFile)).Trim()
            if ($rawP -match '^\d+$') { $boundPort = [int]$rawP; break }
        }
        if ($proc.HasExited) { break }
    }

    if ($boundPort -gt 0 -and -not $proc.HasExited) {
        $env:SK_NET_MODE = 'local_manual'
        $env:SK_DMZ_URL = "http://127.0.0.1:$boundPort"
        $env:SK_DMZ_TOKEN = $randTok
        return $true
    }

    Stop-SkLocalOfflineDmz
    Write-Host $(if ($isEn) { '  [ERROR] Failed to start local offline CVE engine.' } else { '  [HATA] Yerel çevrimdışı CVE motoru başlatılamadı.' }) -ForegroundColor Red
    return $false
}

function Stop-SkLocalOfflineDmz {
    [CmdletBinding()]
    param()
    if (-not [string]::IsNullOrWhiteSpace($script:SkLocalOfflineStopFile)) {
        try { [System.IO.File]::WriteAllText($script:SkLocalOfflineStopFile, 'stop', [Text.Encoding]::ASCII) } catch { }
        Start-Sleep -Milliseconds 200
        Remove-Item -Path $script:SkLocalOfflineStopFile -Force -ErrorAction SilentlyContinue
        $script:SkLocalOfflineStopFile = ''
    }
    if ($null -ne $script:SkLocalOfflineProc) {
        try {
            if (-not $script:SkLocalOfflineProc.HasExited) { Stop-Process -Id $script:SkLocalOfflineProc.Id -Force -ErrorAction SilentlyContinue }
        }
        catch { }
        $script:SkLocalOfflineProc = $null
    }
    if (-not [string]::IsNullOrWhiteSpace($script:SkLocalOfflinePortFile)) {
        Remove-Item -Path $script:SkLocalOfflinePortFile -Force -ErrorAction SilentlyContinue
        $script:SkLocalOfflinePortFile = ''
    }
}

# ==============================================================================
# Manual CVE Import, Custom CVE Entry, Offline Bundle Export & Download Guide
# ==============================================================================
function Update-DmzMsrcUpdatesEntry {
    param(
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][string]$ReleaseId,
        [Parameter()][string]$Title = 'Sk-Checker Manual Security Advisories'
    )
    $msrcDir = Join-Path -Path $DataDir -ChildPath 'msrc'
    if (-not (Test-Path -Path $msrcDir)) { [void](New-Item -Path $msrcDir -ItemType Directory -Force) }
    $updPath = Join-Path -Path $msrcDir -ChildPath 'updates.json'
    $nowIso = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')

    $list = New-Object 'System.Collections.Generic.List[object]'
    if (Test-Path -Path $updPath -PathType Leaf) {
        try {
            $loaded = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($updPath, $script:Utf8NoBom))
            if ($loaded -is [System.Collections.IDictionary] -and $loaded.ContainsKey('value') -and $loaded['value']) {
                foreach ($it in @($loaded['value'])) { $list.Add($it) }
            }
        }
        catch { }
    }

    $found = $false
    foreach ($it in $list) {
        if ($it -is [System.Collections.IDictionary] -and ([string]$it['ID']) -eq $ReleaseId) {
            $it['CurrentReleaseDate'] = $nowIso
            if ($Title) { $it['DocumentTitle'] = $Title }
            $found = $true
            break
        }
    }
    if (-not $found) {
        $list.Insert(0, [ordered]@{
            ID                 = $ReleaseId
            Alias              = $ReleaseId
            DocumentTitle      = $Title
            Severity           = $null
            InitialReleaseDate = $nowIso
            CurrentReleaseDate = $nowIso
            CvrfUrl            = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$ReleaseId"
        })
    }
    [System.IO.File]::WriteAllText($updPath, (ConvertTo-DmzJson -InputObject @{ value = $list.ToArray() }), $script:Utf8NoBom)
}

function Add-DmzSingleOsvDocToIndex {
    param(
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Doc,
        [Parameter()][string]$EcosystemHint = ''
    )
    if ($Doc.ContainsKey('withdrawn') -and $Doc['withdrawn']) { return 0 }
    $vid = if ($Doc.ContainsKey('id')) { ([string]$Doc['id']).Trim() } else { '' }
    if (-not $vid -or -not $Doc.ContainsKey('affected') -or -not $Doc['affected']) { return 0 }

    $summary = if ($Doc.ContainsKey('summary') -and $Doc['summary']) { ([string]$Doc['summary']) } else { '' }
    if ($summary.Length -gt 240) { $summary = $summary.Substring(0, 240) }
    $aliases = if ($Doc.ContainsKey('aliases') -and $Doc['aliases']) { @($Doc['aliases']) } else { @() }
    $severity = if ($Doc.ContainsKey('severity') -and $Doc['severity']) { @($Doc['severity']) } else { @() }
    $dbSev = ''
    if ($Doc.ContainsKey('database_specific') -and $Doc['database_specific'] -is [System.Collections.IDictionary] -and $Doc['database_specific'].ContainsKey('severity')) {
        $dbSev = [string]$Doc['database_specific']['severity']
    }

    $osvDir = Join-Path -Path $DataDir -ChildPath 'osv'
    $metaPath = Join-Path -Path $osvDir -ChildPath 'ecosystems.json'
    $ecoMeta = @{}
    if (Test-Path -Path $metaPath -PathType Leaf) {
        try {
            $m = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($metaPath, $script:Utf8NoBom))
            if ($m -is [System.Collections.IDictionary]) { $ecoMeta = $m }
        }
        catch { $ecoMeta = @{} }
    }

    $added = 0
    foreach ($aff in @($Doc['affected'])) {
        if (-not ($aff -is [System.Collections.IDictionary]) -or -not $aff.ContainsKey('package')) { continue }
        $pkg = $aff['package']
        if (-not ($pkg -is [System.Collections.IDictionary])) { continue }
        $pname = if ($pkg.ContainsKey('name') -and $pkg['name']) { ([string]$pkg['name']).Trim().ToLowerInvariant() } else { '' }
        $peco = if ($pkg.ContainsKey('ecosystem') -and $pkg['ecosystem']) { ([string]$pkg['ecosystem']).Trim() } else { $EcosystemHint }
        if (-not $pname -or -not $peco) { continue }

        $baseEco = Get-DmzBaseEcosystem -Ecosystem $peco
        $dispEco = if ($peco.Contains(':')) { $peco.Split(':')[0].Trim() } else { $peco }
        $ecoSafe = Get-DmzSafeFileName -Text $baseEco
        $ecoIdxDir = Join-Path -Path (Join-Path -Path $osvDir -ChildPath 'index') -ChildPath $ecoSafe
        if (-not (Test-Path -Path $ecoIdxDir)) { [void](New-Item -Path $ecoIdxDir -ItemType Directory -Force) }

        $bKey = Get-DmzPackageBucket -PackageName $pname
        $bPath = Join-Path -Path $ecoIdxDir -ChildPath "$bKey.json"
        $bObj = @{}
        if (Test-Path -Path $bPath -PathType Leaf) {
            try {
                $ld = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($bPath, $script:Utf8NoBom))
                if ($ld -is [System.Collections.IDictionary]) { $bObj = $ld }
            }
            catch { $bObj = @{} }
        }

        $pkgList = New-Object 'System.Collections.Generic.List[object]'
        if ($bObj.ContainsKey($pname) -and $bObj[$pname]) {
            foreach ($ex in @($bObj[$pname])) {
                if ($ex -is [System.Collections.IDictionary] -and ([string]$ex['id']) -eq $vid -and ([string]$ex['eco']) -eq $peco) { continue }
                $pkgList.Add($ex)
            }
        }
        $rec = [ordered]@{ id = $vid; aliases = $aliases; summary = $summary; eco = $peco }
        if (@($severity).Count -gt 0) { $rec['severity'] = @($severity) }
        if ($dbSev) { $rec['db_sev'] = $dbSev }
        if ($aff.ContainsKey('ranges') -and $aff['ranges']) { $rec['ranges'] = $aff['ranges'] }
        if ($aff.ContainsKey('versions') -and $aff['versions']) { $rec['versions'] = $aff['versions'] }
        $pkgList.Add($rec)
        $bObj[$pname] = $pkgList.ToArray()

        [System.IO.File]::WriteAllText($bPath, (ConvertTo-DmzJson -InputObject $bObj -Compact), $script:Utf8NoBom)

        $prevCnt = if ($ecoMeta.ContainsKey($baseEco) -and $ecoMeta[$baseEco] -is [System.Collections.IDictionary]) { [int]$ecoMeta[$baseEco]['vulnCount'] } else { 0 }
        $ecoMeta[$baseEco] = [ordered]@{
            displayName = $dispEco
            vulnCount   = ($prevCnt + 1)
            etag        = 'manual'
            syncedUtc   = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        $added = 1
    }

    if ($added -gt 0) {
        [System.IO.File]::WriteAllText($metaPath, (ConvertTo-DmzJson -InputObject $ecoMeta), $script:Utf8NoBom)
    }
    return $added
}

function Update-DmzManifestFile {
    param([Parameter(Mandatory = $true)][string]$DataDir)
    $st = Get-SkDmzCatalogStatus -DataDir $DataDir
    $manifest = [ordered]@{
        version     = $script:SkDmzVersion
        platform    = 'windows'
        lastSyncUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        stats       = [ordered]@{
            msrcReleases  = $st.MsrcReleases
            osvEcosystems = @($st.OsvEcosystems)
            osvVulns      = $st.OsvVulns
            nvdProducts   = $st.NvdProducts
            catalogFiles  = $st.CatalogFiles
        }
    }
    [System.IO.File]::WriteAllText((Join-Path -Path $DataDir -ChildPath 'manifest.json'), (ConvertTo-DmzJson -InputObject $manifest), $script:Utf8NoBom)
}

function Get-DmzGuessedOsvEcoFromZip {
    param([string]$ZipPath, [string]$EcoHint = '')
    if (-not [string]::IsNullOrWhiteSpace($EcoHint)) { return $EcoHint.Trim() }
    $base = [System.IO.Path]::GetFileNameWithoutExtension($ZipPath)
    $normMap = @{
        'ubuntu'      = 'Ubuntu'
        'debian'      = 'Debian'
        'alpine'      = 'Alpine'
        'almalinux'   = 'AlmaLinux'
        'rocky_linux' = 'Rocky Linux'
        'rocky linux' = 'Rocky Linux'
        'rocky'       = 'Rocky Linux'
        'red_hat'     = 'Red Hat'
        'red hat'     = 'Red Hat'
        'rhel'        = 'Red Hat'
        'suse'        = 'SUSE'
        'opensuse'    = 'openSUSE'
    }
    $low = $base.ToLowerInvariant().Replace('-', '_')
    if ($normMap.ContainsKey($low)) { return $normMap[$low] }

    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
        try {
            foreach ($e in $z.Entries) {
                if (-not $e.FullName.EndsWith('.json', [StringComparison]::OrdinalIgnoreCase)) { continue }
                $sr = New-Object System.IO.StreamReader($e.Open(), [Text.Encoding]::UTF8)
                try { $raw = $sr.ReadToEnd() } finally { $sr.Dispose() }
                $d = ConvertFrom-DmzJson -JsonText $raw
                if ($d -is [System.Collections.IDictionary] -and $d.ContainsKey('affected')) {
                    foreach ($a in @($d['affected'])) {
                        if ($a -is [System.Collections.IDictionary] -and $a.ContainsKey('package') -and $a['package'] -is [System.Collections.IDictionary]) {
                            $ec = [string]$a['package']['ecosystem']
                            if ($ec) { return $(if ($ec.Contains(':')) { $ec.Split(':')[0].Trim() } else { $ec.Trim() }) }
                        }
                    }
                }
                break
            }
        }
        finally { $z.Dispose() }
    }
    catch { }
    if ($base) { return $base }
    return 'Custom'
}

function Import-SkManualCveSource {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter()][string]$EcosystemHint = '',
        [Parameter()][string]$VendorHint = '',
        [Parameter()][string]$ProductHint = ''
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $cleanSrc = $SourcePath.Trim().Trim('"').Trim("'")
    if (-not (Test-Path -Path $cleanSrc)) {
        Write-Host $(if ($isEn) { "  [ERROR] Path not found: $cleanSrc" } else { "  [HATA] Dosya veya klasör bulunamadı: $cleanSrc" }) -ForegroundColor Red
        return $null
    }

    $dataDir = Join-Path -Path $RootDir -ChildPath 'dmz-data'
    if (-not (Test-Path -Path $dataDir)) { [void](New-Item -Path $dataDir -ItemType Directory -Force) }

    $counts = @{ Msrc = 0; OsvZips = 0; OsvVulns = 0; Nvd = 0; Kb = 0; Skipped = 0 }
    Write-Host $(if ($isEn) { "  [*] Importing manual CVE source: $cleanSrc" } else { "  [*] Manuel CVE kaynağı içe aktarılıyor: $cleanSrc" }) -ForegroundColor Cyan

    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $tempDirs = New-Object 'System.Collections.Generic.List[string]'

    if (Test-Path -Path $cleanSrc -PathType Container) {
        foreach ($f in @(Get-ChildItem -Path $cleanSrc -Recurse -File -ErrorAction SilentlyContinue)) { $queue.Enqueue($f.FullName) }
    }
    else {
        $queue.Enqueue((Resolve-Path -Path $cleanSrc).Path)
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem

    try {
        while ($queue.Count -gt 0) {
            $fp = $queue.Dequeue()
            $fname = [System.IO.Path]::GetFileName($fp)
            $low = $fname.ToLowerInvariant()

            if ($low -in @('manifest.json', 'ecosystems.json') -or $low.EndsWith('.sqlite') -or $low.EndsWith('.tmp')) { continue }

            # 1. Windows KB (.msu / .cab)
            if ($low.EndsWith('.msu') -or $low.EndsWith('.cab')) {
                $kb = if ($fname -match '(KB[0-9]{4,10})') { $Matches[1].ToUpperInvariant() } else { 'misc' }
                $destDir = Join-Path -Path (Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'catalog') -ChildPath 'files') -ChildPath $kb
                if (-not (Test-Path -Path $destDir)) { [void](New-Item -Path $destDir -ItemType Directory -Force) }
                $dest = Join-Path -Path $destDir -ChildPath (Get-DmzSafeFileName -Text $fname -MaxLength 110)
                Copy-Item -Path $fp -Destination $dest -Force
                $counts.Kb++
                Write-Host ("      [KB]   {0} -> catalog\files\{1}\" -f $fname, $kb) -ForegroundColor Gray
                continue
            }

            # 2. .zip (portable bundle OR OSV all.zip)
            if ($low.EndsWith('.zip')) {
                $isBundle = $false
                try {
                    $z = [System.IO.Compression.ZipFile]::OpenRead($fp)
                    try {
                        foreach ($e in $z.Entries) {
                            $en = $e.FullName.Replace('\', '/')
                            if ($en -match '^(msrc|nvd|osv|catalog|dmz-data)/') { $isBundle = $true; break }
                        }
                    }
                    finally { $z.Dispose() }
                }
                catch {
                    $counts.Skipped++
                    continue
                }

                if ($isBundle) {
                    $tmpEx = Join-Path -Path $env:TEMP -ChildPath ("sk_imp_" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
                    [void](New-Item -Path $tmpEx -ItemType Directory -Force)
                    $tempDirs.Add($tmpEx)
                    [System.IO.Compression.ZipFile]::ExtractToDirectory($fp, $tmpEx)
                    foreach ($ef in @(Get-ChildItem -Path $tmpEx -Recurse -File -ErrorAction SilentlyContinue)) { $queue.Enqueue($ef.FullName) }
                    continue
                }

                # OSV all.zip
                $ecoName = Get-DmzGuessedOsvEcoFromZip -ZipPath $fp -EcoHint $EcosystemHint
                $zipsDir = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'osv') -ChildPath 'zips'
                if (-not (Test-Path -Path $zipsDir)) { [void](New-Item -Path $zipsDir -ItemType Directory -Force) }
                $destZip = Join-Path -Path $zipsDir -ChildPath ((Get-DmzSafeFileName -Text $ecoName) + '.zip')
                if ([System.IO.Path]::GetFullPath($fp) -ne [System.IO.Path]::GetFullPath($destZip)) {
                    Copy-Item -Path $fp -Destination $destZip -Force
                }
                $cnt = Update-DmzOsvZipIndex -DataDir $dataDir -EcosystemName $ecoName -ZipPath $destZip
                $metaPath = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'osv') -ChildPath 'ecosystems.json'
                $ecoMeta = @{}
                if (Test-Path -Path $metaPath -PathType Leaf) {
                    try { $m = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($metaPath, $script:Utf8NoBom)); if ($m -is [System.Collections.IDictionary]) { $ecoMeta = $m } } catch { }
                }
                $ecoMeta[$ecoName.ToLowerInvariant()] = [ordered]@{
                    displayName = $ecoName
                    vulnCount   = $cnt
                    etag        = 'manual-import'
                    syncedUtc   = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
                }
                [System.IO.File]::WriteAllText($metaPath, (ConvertTo-DmzJson -InputObject $ecoMeta), $script:Utf8NoBom)
                $counts.OsvZips++
                $counts.OsvVulns += $cnt
                Write-Host ("      [OSV]  {0} -> [{1}] ({2} CVE)" -f $fname, $ecoName, $cnt) -ForegroundColor Green
                continue
            }

            # 3. .json (auto-detect MSRC updates / MSRC CVRF / NVD v2.0 / OSV single vuln)
            if ($low.EndsWith('.json')) {
                $doc = $null
                try { $doc = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($fp, [Text.Encoding]::UTF8)) } catch { $counts.Skipped++; continue }
                if (-not ($doc -is [System.Collections.IDictionary])) { $counts.Skipped++; continue }

                # 3a. MSRC updates.json
                if ($doc.ContainsKey('value') -and $doc['value'] -and ($low -eq 'updates.json' -or (@($doc['value']).Count -gt 0 -and $doc['value'][0] -is [System.Collections.IDictionary] -and $doc['value'][0].ContainsKey('CvrfUrl')))) {
                    $msrcDir = Join-Path -Path $dataDir -ChildPath 'msrc'
                    if (-not (Test-Path -Path $msrcDir)) { [void](New-Item -Path $msrcDir -ItemType Directory -Force) }
                    $updPath = Join-Path -Path $msrcDir -ChildPath 'updates.json'
                    $byId = @{}
                    if (Test-Path -Path $updPath -PathType Leaf) {
                        try {
                            $ex = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($updPath, $script:Utf8NoBom))
                            foreach ($it in @($ex['value'])) { if ($it -is [System.Collections.IDictionary] -and $it.ContainsKey('ID')) { $byId[[string]$it['ID']] = $it } }
                        }
                        catch { }
                    }
                    foreach ($it in @($doc['value'])) { if ($it -is [System.Collections.IDictionary] -and $it.ContainsKey('ID')) { $byId[[string]$it['ID']] = $it } }
                    $merged = @($byId.Values | Sort-Object -Property @{ Expression = { if ($_.ContainsKey('CurrentReleaseDate')) { [string]$_['CurrentReleaseDate'] } else { '' } }; Descending = $true })
                    [System.IO.File]::WriteAllText($updPath, (ConvertTo-DmzJson -InputObject @{ value = $merged }), $script:Utf8NoBom)
                    $counts.Msrc++
                    Write-Host ("      [MSRC] {0} -> msrc\updates.json ({1})" -f $fname, $merged.Count) -ForegroundColor Green
                    continue
                }

                # 3b. MSRC CVRF document
                if ($doc.ContainsKey('ProductTree') -or $doc.ContainsKey('Vulnerability') -or $doc.ContainsKey('DocumentTracking')) {
                    $stem = [System.IO.Path]::GetFileNameWithoutExtension($fname)
                    $rid = ''
                    if ($stem -match '^[0-9]{4}-[A-Za-z]{3}$') { $rid = $stem }
                    elseif ($doc.ContainsKey('DocumentTracking') -and $doc['DocumentTracking'] -is [System.Collections.IDictionary]) {
                        try {
                            $cand = [string]$doc['DocumentTracking']['Identification']['ID']['Value']
                            if ($cand -match '^[0-9]{4}-[A-Za-z]{3}$') { $rid = $cand }
                        }
                        catch { }
                    }
                    if (-not $rid) { $rid = "$([DateTime]::UtcNow.Year)-Man" }
                    $cvrfDir = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'msrc') -ChildPath 'cvrf'
                    if (-not (Test-Path -Path $cvrfDir)) { [void](New-Item -Path $cvrfDir -ItemType Directory -Force) }
                    $dest = Join-Path -Path $cvrfDir -ChildPath "$rid.json"
                    [System.IO.File]::WriteAllText($dest, (ConvertTo-DmzJson -InputObject $doc -Compact), $script:Utf8NoBom)
                    $dTitle = if ($doc.ContainsKey('DocumentTitle') -and $doc['DocumentTitle'] -is [System.Collections.IDictionary]) { [string]$doc['DocumentTitle']['Value'] } else { "Manual MSRC $rid" }
                    Update-DmzMsrcUpdatesEntry -DataDir $dataDir -ReleaseId $rid -Title $dTitle
                    $counts.Msrc++
                    Write-Host ("      [MSRC] {0} -> msrc\cvrf\{1}.json" -f $fname, $rid) -ForegroundColor Green
                    continue
                }

                # 3c. NVD API v2.0 JSON
                if ($doc.ContainsKey('vulnerabilities')) {
                    $v = $VendorHint; $p = $ProductHint
                    $stem = [System.IO.Path]::GetFileNameWithoutExtension($fname)
                    if ((-not $v -or -not $p) -and $stem -match '^cpe_([a-zA-Z0-9._-]+)_([a-zA-Z0-9._-]+)$') {
                        $v = $Matches[1].ToLowerInvariant(); $p = $Matches[2].ToLowerInvariant()
                    }
                    if (-not $v -or -not $p) {
                        foreach ($vw in @($doc['vulnerabilities'] | Select-Object -First 5)) {
                            if (-not ($vw -is [System.Collections.IDictionary]) -or -not $vw.ContainsKey('cve')) { continue }
                            $cfgs = if ($vw['cve'].ContainsKey('configurations')) { @($vw['cve']['configurations']) } else { @() }
                            foreach ($c in $cfgs) {
                                foreach ($n in @($c['nodes'])) {
                                    foreach ($cm in @($n['cpeMatch'])) {
                                        $crit = [string]$cm['criteria']
                                        $pts = $crit.Split(':')
                                        if ($pts.Count -ge 5 -and $pts[0] -eq 'cpe' -and $pts[3] -notin @('', '*') -and $pts[4] -notin @('', '*')) {
                                            $v = $pts[3].ToLowerInvariant(); $p = $pts[4].ToLowerInvariant(); break
                                        }
                                    }
                                    if ($v -and $p) { break }
                                }
                                if ($v -and $p) { break }
                            }
                            if ($v -and $p) { break }
                        }
                    }
                    $nvdDir = Join-Path -Path $dataDir -ChildPath 'nvd'
                    if (-not (Test-Path -Path $nvdDir)) { [void](New-Item -Path $nvdDir -ItemType Directory -Force) }
                    $outName = if ($v -and $p) { "cpe_$(Get-DmzSafeFileName -Text $v)_$(Get-DmzSafeFileName -Text $p).json" } else { "kw_$(Get-DmzSafeFileName -Text $stem.ToLowerInvariant()).json" }
                    $dest = Join-Path -Path $nvdDir -ChildPath $outName
                    $mergedV = New-Object 'System.Collections.Generic.List[object]'
                    $seenCve = @{}
                    if (Test-Path -Path $dest -PathType Leaf) {
                        try {
                            $oldD = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($dest, $script:Utf8NoBom))
                            foreach ($ov in @($oldD['vulnerabilities'])) {
                                $cid = [string]$ov['cve']['id']
                                if ($cid -and -not $seenCve.ContainsKey($cid)) { $seenCve[$cid] = $true; $mergedV.Add($ov) }
                            }
                        }
                        catch { }
                    }
                    foreach ($nv in @($doc['vulnerabilities'])) {
                        $cid = [string]$nv['cve']['id']
                        if ($cid -and -not $seenCve.ContainsKey($cid)) { $seenCve[$cid] = $true; $mergedV.Add($nv) }
                    }
                    $finalNvd = [ordered]@{ resultsPerPage = $mergedV.Count; startIndex = 0; totalResults = $mergedV.Count; vulnerabilities = $mergedV.ToArray() }
                    [System.IO.File]::WriteAllText($dest, (ConvertTo-DmzJson -InputObject $finalNvd -Compact), $script:Utf8NoBom)
                    $counts.Nvd++
                    Write-Host ("      [NVD]  {0} -> nvd\{1} ({2} CVE)" -f $fname, $outName, $mergedV.Count) -ForegroundColor Green
                    continue
                }

                # 3d. Single OSV vulnerability JSON
                if ($doc.ContainsKey('id') -and $doc.ContainsKey('affected')) {
                    $manDir = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'osv') -ChildPath 'manual'
                    if (-not (Test-Path -Path $manDir)) { [void](New-Item -Path $manDir -ItemType Directory -Force) }
                    $dest = Join-Path -Path $manDir -ChildPath ((Get-DmzSafeFileName -Text ([string]$doc['id'])) + '.json')
                    [System.IO.File]::WriteAllText($dest, (ConvertTo-DmzJson -InputObject $doc), $script:Utf8NoBom)
                    $cAdd = Add-DmzSingleOsvDocToIndex -DataDir $dataDir -Doc $doc -EcosystemHint $EcosystemHint
                    $counts.OsvVulns += $cAdd
                    Write-Host ("      [OSV]  {0} -> {1}" -f $fname, $doc['id']) -ForegroundColor Green
                    continue
                }

                $counts.Skipped++
                continue
            }

            $counts.Skipped++
        }
    }
    finally {
        foreach ($td in $tempDirs) {
            Remove-Item -Path $td -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Update-DmzManifestFile -DataDir $dataDir
    if ($isEn) {
        Write-Host ("  [OK] Import completed -> MSRC: {0} | OSV: {1} CVE ({2} zip) | NVD: {3} | KB: {4} | Skipped: {5}" -f $counts.Msrc, $counts.OsvVulns, $counts.OsvZips, $counts.Nvd, $counts.Kb, $counts.Skipped) -ForegroundColor Green
    }
    else {
        Write-Host ("  [OK] İçe aktarma tamamlandı -> MSRC: {0} | OSV: {1} CVE ({2} zip) | NVD: {3} | KB: {4} | Atlanan: {5}" -f $counts.Msrc, $counts.OsvVulns, $counts.OsvZips, $counts.Nvd, $counts.Kb, $counts.Skipped) -ForegroundColor Green
    }
    return [PSCustomObject]$counts
}

function Add-SkCustomCveEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][ValidateSet('osv', 'msrc', 'nvd')][string]$Kind,
        [Parameter(Mandatory = $true)][string]$CveId,
        [Parameter()][string]$Ecosystem = '',
        [Parameter()][string]$PackageName = '',
        [Parameter()][string]$Introduced = '0',
        [Parameter()][string]$FixedVersion = '',
        [Parameter()][string]$KbNumber = '',
        [Parameter()][string]$FixedBuild = '',
        [Parameter()][string]$ProductName = 'Windows Server 2025',
        [Parameter()][string]$ReleaseId = '',
        [Parameter()][string]$Vendor = '',
        [Parameter()][string]$Product = '',
        [Parameter()][string]$Severity = 'Critical',
        [Parameter()][double]$Cvss = 8.0,
        [Parameter()][string]$Summary = ''
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $dataDir = Join-Path -Path $RootDir -ChildPath 'dmz-data'
    if (-not (Test-Path -Path $dataDir)) { [void](New-Item -Path $dataDir -ItemType Directory -Force) }
    $cveClean = $CveId.Trim().ToUpperInvariant()

    if ($Kind -eq 'osv') {
        $evList = New-Object 'System.Collections.Generic.List[object]'
        $evList.Add(@{ introduced = $(if ($Introduced) { $Introduced } else { '0' }) })
        if (-not [string]::IsNullOrWhiteSpace($FixedVersion)) { $evList.Add(@{ fixed = $FixedVersion.Trim() }) }
        $doc = @{
            id                = $cveClean
            aliases           = @()
            summary           = $(if ($Summary) { $Summary } else { "Manual advisory for $PackageName ($cveClean)" })
            database_specific = @{ severity = $Severity.ToUpperInvariant() }
            affected          = @(
                @{
                    package = @{ ecosystem = $Ecosystem.Trim(); name = $PackageName.Trim() }
                    ranges  = @(@{ type = 'ECOSYSTEM'; events = $evList.ToArray() })
                }
            )
        }
        $manDir = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'osv') -ChildPath 'manual'
        if (-not (Test-Path -Path $manDir)) { [void](New-Item -Path $manDir -ItemType Directory -Force) }
        $dest = Join-Path -Path $manDir -ChildPath ("{0}_{1}.json" -f (Get-DmzSafeFileName -Text $cveClean), (Get-DmzSafeFileName -Text $PackageName))
        [System.IO.File]::WriteAllText($dest, (ConvertTo-DmzJson -InputObject $doc), $script:Utf8NoBom)
        [void](Add-DmzSingleOsvDocToIndex -DataDir $dataDir -Doc $doc)
        Update-DmzManifestFile -DataDir $dataDir
        Write-Host $(if ($isEn) { "  [OK] Added custom OSV CVE: $cveClean ($Ecosystem / $PackageName < $FixedVersion)" } else { "  [OK] Özel Linux/Konteyner OSV CVE eklendi: $cveClean ($Ecosystem / $PackageName < $FixedVersion)" }) -ForegroundColor Green
        return $true
    }

    if ($Kind -eq 'msrc') {
        $kbDigits = ($KbNumber.Trim() -replace '^KB', '')
        $kbLabel = if ($kbDigits) { "KB$kbDigits" } else { '' }
        $rid = if ($ReleaseId -match '^[0-9]{4}-[A-Za-z]{3}$') { $ReleaseId } else { "$([DateTime]::UtcNow.Year)-Man" }
        $cvrfDir = Join-Path -Path (Join-Path -Path $dataDir -ChildPath 'msrc') -ChildPath 'cvrf'
        if (-not (Test-Path -Path $cvrfDir)) { [void](New-Item -Path $cvrfDir -ItemType Directory -Force) }
        $dest = Join-Path -Path $cvrfDir -ChildPath "$rid.json"

        $doc = @{
            DocumentTitle    = @{ Value = 'Sk-Checker Manual Security Advisories' }
            DocumentTracking = @{ Identification = @{ ID = @{ Value = $rid } } }
            ProductTree      = @{ FullProductName = @() }
            Vulnerability    = @()
        }
        if (Test-Path -Path $dest -PathType Leaf) {
            try { $ld = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($dest, $script:Utf8NoBom)); if ($ld -is [System.Collections.IDictionary]) { $doc = $ld } } catch { }
        }

        $fpnList = New-Object 'System.Collections.Generic.List[object]'
        $pidVal = $null
        if ($doc.ContainsKey('ProductTree') -and $doc['ProductTree'] -is [System.Collections.IDictionary] -and $doc['ProductTree'].ContainsKey('FullProductName')) {
            foreach ($e in @($doc['ProductTree']['FullProductName'])) {
                $fpnList.Add($e)
                if ($e -is [System.Collections.IDictionary] -and ([string]$e['Value']) -ieq $ProductName.Trim()) { $pidVal = [string]$e['ProductID'] }
            }
        }
        if (-not $pidVal) {
            $pidVal = "MAN-$($fpnList.Count + 1)"
            $fpnList.Add(@{ ProductID = $pidVal; Value = $ProductName.Trim() })
        }
        $doc['ProductTree'] = @{ FullProductName = $fpnList.ToArray() }

        $vList = New-Object 'System.Collections.Generic.List[object]'
        foreach ($v in @($doc['Vulnerability'])) {
            if ($v -is [System.Collections.IDictionary] -and ([string]$v['CVE']) -ieq $cveClean) { continue }
            $vList.Add($v)
        }
        $rem = [ordered]@{
            Type            = 2
            ProductID       = @($pidVal)
            Description     = @{ Value = $(if ($kbDigits) { $kbDigits } else { '0000000' }) }
            URL             = $(if ($kbLabel) { "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=$kbLabel" } else { '' })
            RestartRequired = @{ Value = 'Yes' }
        }
        if (-not [string]::IsNullOrWhiteSpace($FixedBuild)) { $rem['FixedBuild'] = $FixedBuild.Trim() }
        $vList.Add([ordered]@{
            CVE             = $cveClean
            Title           = @{ Value = $(if ($Summary) { $Summary } else { "Manual Windows Advisory ($cveClean)" }) }
            ProductStatuses = @(@{ ProductID = @($pidVal); Type = 3 })
            Threats         = @(@{ Type = 3; ProductID = @($pidVal); Description = @{ Value = $Severity } })
            CVSSScoreSets   = @(@{ BaseScore = $Cvss; ProductID = @($pidVal) })
            Remediations    = @($rem)
        })
        $doc['Vulnerability'] = $vList.ToArray()
        [System.IO.File]::WriteAllText($dest, (ConvertTo-DmzJson -InputObject $doc), $script:Utf8NoBom)
        Update-DmzMsrcUpdatesEntry -DataDir $dataDir -ReleaseId $rid -Title 'Sk-Checker Manual Security Advisories'
        Update-DmzManifestFile -DataDir $dataDir
        Write-Host $(if ($isEn) { "  [OK] Added custom Windows MSRC CVE: $cveClean -> $kbLabel ($ProductName, Build: $FixedBuild) [$rid]" } else { "  [OK] Özel Windows MSRC CVE eklendi: $cveClean -> $kbLabel ($ProductName, Build: $FixedBuild) [$rid]" }) -ForegroundColor Green
        return $true
    }

    if ($Kind -eq 'nvd') {
        $vClean = $Vendor.Trim().ToLowerInvariant()
        $pClean = $Product.Trim().ToLowerInvariant()
        $nvdDir = Join-Path -Path $dataDir -ChildPath 'nvd'
        if (-not (Test-Path -Path $nvdDir)) { [void](New-Item -Path $nvdDir -ItemType Directory -Force) }
        $dest = Join-Path -Path $nvdDir -ChildPath ("cpe_{0}_{1}.json" -f (Get-DmzSafeFileName -Text $vClean), (Get-DmzSafeFileName -Text $pClean))

        $vList = New-Object 'System.Collections.Generic.List[object]'
        if (Test-Path -Path $dest -PathType Leaf) {
            try {
                $old = ConvertFrom-DmzJson -JsonText ([System.IO.File]::ReadAllText($dest, $script:Utf8NoBom))
                foreach ($ov in @($old['vulnerabilities'])) {
                    if (([string]$ov['cve']['id']) -ieq $cveClean) { continue }
                    $vList.Add($ov)
                }
            }
            catch { }
        }
        $nvdSev = switch ($Severity.ToUpperInvariant()) {
            'CRITICAL'  { 'CRITICAL' }
            'IMPORTANT' { 'HIGH' }
            'HIGH'      { 'HIGH' }
            'MODERATE'  { 'MEDIUM' }
            'MEDIUM'    { 'MEDIUM' }
            'LOW'       { 'LOW' }
            default     { 'HIGH' }
        }
        $cpeMatch = [ordered]@{
            vulnerable = $true
            criteria   = "cpe:2.3:a:${vClean}:${pClean}:*:*:*:*:*:*:*:*"
        }
        if (-not [string]::IsNullOrWhiteSpace($FixedVersion)) { $cpeMatch['versionEndExcluding'] = $FixedVersion.Trim() }
        $vList.Insert(0, [ordered]@{
            cve = [ordered]@{
                id             = $cveClean
                published      = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
                descriptions   = @(@{ lang = 'en'; value = $(if ($Summary) { $Summary } else { "Manual 3rd-party advisory for ${vClean}:${pClean}" }) })
                metrics        = @{ cvssMetricV31 = @(@{ cvssData = @{ baseScore = $Cvss; baseSeverity = $nvdSev } }) }
                configurations = @(@{ nodes = @(@{ operator = 'OR'; cpeMatch = @($cpeMatch) }) })
            }
        })
        $outDoc = [ordered]@{ resultsPerPage = $vList.Count; startIndex = 0; totalResults = $vList.Count; vulnerabilities = $vList.ToArray() }
        [System.IO.File]::WriteAllText($dest, (ConvertTo-DmzJson -InputObject $outDoc), $script:Utf8NoBom)
        Update-DmzManifestFile -DataDir $dataDir
        Write-Host $(if ($isEn) { "  [OK] Added custom 3rd-party NVD CVE: $cveClean (${vClean}:${pClean} < $FixedVersion)" } else { "  [OK] Özel 3. parti NVD CVE eklendi: $cveClean (${vClean}:${pClean} < $FixedVersion)" }) -ForegroundColor Green
        return $true
    }
    return $false
}

function Export-SkOfflineCveBundle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][string]$OutputPath
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $dataDir = Join-Path -Path $RootDir -ChildPath 'dmz-data'
    if (-not (Test-Path -Path $dataDir -PathType Container)) {
        Write-Host $(if ($isEn) { '  [ERROR] No dmz-data directory found to export.' } else { '  [HATA] Dışa aktarılacak dmz-data klasörü bulunamadı.' }) -ForegroundColor Red
        return $false
    }

    $outFull = $OutputPath.Trim().Trim('"')
    if (-not $outFull.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) { $outFull += '.zip' }
    $parent = Split-Path -Path $outFull -Parent
    if ($parent -and -not (Test-Path -Path $parent)) { [void](New-Item -Path $parent -ItemType Directory -Force) }
    if (Test-Path -Path $outFull) { Remove-Item -Path $outFull -Force -ErrorAction SilentlyContinue }

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $added = 0
    $dataDirFull = (Get-Item -Path $dataDir).FullName.TrimEnd('\')
    $zip = [System.IO.Compression.ZipFile]::Open($outFull, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $baseLen = $dataDirFull.Length + 1
        foreach ($f in @(Get-ChildItem -Path $dataDirFull -Recurse -File -ErrorAction SilentlyContinue)) {
            $low = $f.Name.ToLowerInvariant()
            if ($low.EndsWith('.sqlite') -or $low.EndsWith('.tmp')) { continue }
            # Exclude generated osv\index\ bucket cache if raw zips exist (importer rebuilds fast)
            $rel = $f.FullName.Substring($baseLen).Replace('\', '/')
            if ($rel.StartsWith('osv/index/')) { continue }
            [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $rel, [System.IO.Compression.CompressionLevel]::Optimal)
            $added++
        }
    }
    finally { $zip.Dispose() }

    $sizeMb = [Math]::Round(((Get-Item -Path $outFull).Length / 1MB), 2)
    Write-Host $(if ($isEn) { "  [OK] Exported portable offline CVE bundle ($added files, $sizeMb MB): $outFull" } else { "  [OK] Taşınabilir çevrimdışı CVE paketi oluşturuldu ($added dosya, $sizeMb MB): $outFull" }) -ForegroundColor Green
    return $true
}

function Show-SkCveDownloadGuide {
    [CmdletBinding()]
    param()

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    $dash = '  ' + ('-' * 68)
    Write-Host $line -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '         HOW TO DOWNLOAD CVE DATABASES MANUALLY (OFFLINE GUIDE)         ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  METHOD A — EASIEST (One-Command Offline Bundle on Any Online PC):' -ForegroundColor Green
        Write-Host $dash -ForegroundColor DarkGray
        Write-Host '  1) On any Internet-connected Windows or Linux PC, pick menu option [6]' -ForegroundColor White
        Write-Host '     (Selective Offline Download) to choose only what you need, OR run:' -ForegroundColor White
        Write-Host '     Fast (Win) : .\start.cmd -DmzSync -DmzProfile WindowsFast' -ForegroundColor Cyan
        Write-Host '     Fast (Lin) : .\start.cmd -DmzSync -SkipMsrc -SkipNvd -OsvEcosystems "Ubuntu,Alpine"' -ForegroundColor Cyan
        Write-Host '     Full Sync  : .\start.cmd -DmzSync   (Linux: ./start.cmd --dmz-sync --dmz-profile windows-fast)' -ForegroundColor Cyan
        Write-Host '     Export     : .\start.cmd -ExportCveBundle sk-offline-cve.zip' -ForegroundColor Cyan
        Write-Host '  2) Copy that single archive to this offline/DMZ server via USB/RDP/SFTP.' -ForegroundColor White
        Write-Host '  3) Select [2] Import Downloaded CVE File / Folder / Archive below.' -ForegroundColor Yellow
        Write-Host ''
        Write-Host '  METHOD B — MANUAL DIRECT DOWNLOADS FROM OFFICIAL SOURCES:' -ForegroundColor Green
        Write-Host $dash -ForegroundColor DarkGray
        Write-Host '  1) Windows OS CVEs & KBs (Microsoft MSRC CVRF v3.0 JSON):' -ForegroundColor Yellow
        Write-Host '     Catalog List : Invoke-WebRequest -Headers @{Accept="application/json"} -OutFile updates.json "https://api.msrc.microsoft.com/cvrf/v3.0/updates"' -ForegroundColor Cyan
        Write-Host '     Monthly CVRF : Invoke-WebRequest -Headers @{Accept="application/json"} -OutFile 2026-Dec.json "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec"' -ForegroundColor Cyan
        Write-Host '     (Replace 2026-Dec with any YYYY-Mon release ID listed in updates.json)' -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  2) Linux & Container OS CVEs (OSV.dev Bulk Archives - all.zip):' -ForegroundColor Yellow
        Write-Host '     Ubuntu      : https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip       -> save as Ubuntu.zip' -ForegroundColor Cyan
        Write-Host '     Debian      : https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip       -> save as Debian.zip' -ForegroundColor Cyan
        Write-Host '     Alpine      : https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip       -> save as Alpine.zip' -ForegroundColor Cyan
        Write-Host '     AlmaLinux   : https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip    -> save as AlmaLinux.zip' -ForegroundColor Cyan
        Write-Host '     Rocky Linux : https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip -> save as Rocky_Linux.zip' -ForegroundColor Cyan
        Write-Host '     Red Hat     : https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip    -> save as Red_Hat.zip' -ForegroundColor Cyan
        Write-Host '     SUSE        : https://osv-vulnerabilities.storage.googleapis.com/SUSE/all.zip         -> save as SUSE.zip' -ForegroundColor Cyan
        Write-Host '     openSUSE    : https://osv-vulnerabilities.storage.googleapis.com/openSUSE/all.zip     -> save as openSUSE.zip' -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  3) 3rd-Party Services (NIST NVD API v2.0 JSON):' -ForegroundColor Yellow
        Write-Host '     NGINX   : https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:f5:nginx&resultsPerPage=40' -ForegroundColor Cyan
        Write-Host '     Apache  : https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:apache:http_server&resultsPerPage=40' -ForegroundColor Cyan
        Write-Host '     Chrome  : https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:google:chrome&resultsPerPage=40' -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  4) Windows Update KB Packages (.msu / .cab):' -ForegroundColor Yellow
        Write-Host '     Browser : https://www.catalog.update.microsoft.com/Search.aspx?q=KBxxxxxxx' -ForegroundColor Cyan
        Write-Host '     Download matching .msu/.cab file and import it via [2].' -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  HOW TO IMPORT: Put all downloaded files into one folder (e.g. C:\Temp\CVEs)' -ForegroundColor Green
        Write-Host '  and pass that folder path to option [2] — Sk-Checker auto-detects every type!' -ForegroundColor White
        Write-Host '  Then pick [3] Local Manual CVE Repo when scanning (or serve via DMZ Server).' -ForegroundColor Cyan
    }
    else {
        Write-Host '       CVE VERİTABANLARI MANUEL NASIL İNDİRİLİR? (ÇEVRİMDIŞI REHBER)    ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  YÖNTEM A — EN KOLAY YOL (İnternetli Bir PC''de Tek Komutla Paket Oluşturma):' -ForegroundColor Green
        Write-Host $dash -ForegroundColor DarkGray
        Write-Host '  1) İnterneti olan herhangi bir Windows veya Linux PC''de [6] seçeneğiyle' -ForegroundColor White
        Write-Host '     (Seçerek Çevrimdışı İndir) yalnızca ihtiyacınız olanları indirin veya:' -ForegroundColor White
        Write-Host '     Hızlı (Win): .\start.cmd -DmzSync -DmzProfile WindowsFast' -ForegroundColor Cyan
        Write-Host '     Hızlı (Lin): .\start.cmd -DmzSync -SkipMsrc -SkipNvd -OsvEcosystems "Ubuntu,Alpine"' -ForegroundColor Cyan
        Write-Host '     Tam İndirme: .\start.cmd -DmzSync   (Linux: ./start.cmd --dmz-sync --dmz-profile windows-fast)' -ForegroundColor Cyan
        Write-Host '     Paketle    : .\start.cmd -ExportCveBundle sk-offline-cve.zip' -ForegroundColor Cyan
        Write-Host '  2) Oluşan tek arşiv dosyasını USB/RDP/SFTP ile bu internetsiz/DMZ sunucuya taşıyın.' -ForegroundColor White
        Write-Host '  3) Aşağıdan [2] İndirilen CVE Dosyasını / Klasörünü / Paketini İçe Aktar seçin.' -ForegroundColor Yellow
        Write-Host ''
        Write-Host '  YÖNTEM B — RESMİ KAYNAKLARDAN TEK TEK MANUEL İNDİRME:' -ForegroundColor Green
        Write-Host $dash -ForegroundColor DarkGray
        Write-Host '  1) Windows OS CVE & KB Bültenleri (Microsoft MSRC CVRF v3.0 JSON):' -ForegroundColor Yellow
        Write-Host '     Bülten Listesi : Invoke-WebRequest -Headers @{Accept="application/json"} -OutFile updates.json "https://api.msrc.microsoft.com/cvrf/v3.0/updates"' -ForegroundColor Cyan
        Write-Host '     Aylık Bülten   : Invoke-WebRequest -Headers @{Accept="application/json"} -OutFile 2026-Dec.json "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec"' -ForegroundColor Cyan
        Write-Host '     (2026-Dec yerine updates.json içindeki istediğiniz YYYY-Ay kodunu yazabilirsiniz)' -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  2) Linux & Konteyner OS CVE''leri (OSV.dev Toplu Arşivleri - all.zip):' -ForegroundColor Yellow
        Write-Host '     Ubuntu      : https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip       -> Ubuntu.zip olarak kaydedin' -ForegroundColor Cyan
        Write-Host '     Debian      : https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip       -> Debian.zip olarak kaydedin' -ForegroundColor Cyan
        Write-Host '     Alpine      : https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip       -> Alpine.zip olarak kaydedin' -ForegroundColor Cyan
        Write-Host '     AlmaLinux   : https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip    -> AlmaLinux.zip olarak kaydedin' -ForegroundColor Cyan
        Write-Host '     Rocky Linux : https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip -> Rocky_Linux.zip olarak kaydedin' -ForegroundColor Cyan
        Write-Host '     Red Hat     : https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip    -> Red_Hat.zip olarak kaydedin' -ForegroundColor Cyan
        Write-Host '     SUSE        : https://osv-vulnerabilities.storage.googleapis.com/SUSE/all.zip         -> SUSE.zip olarak kaydedin' -ForegroundColor Cyan
        Write-Host '     openSUSE    : https://osv-vulnerabilities.storage.googleapis.com/openSUSE/all.zip     -> openSUSE.zip olarak kaydedin' -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  3) 3. Parti Servisler (NIST NVD API v2.0 JSON):' -ForegroundColor Yellow
        Write-Host '     NGINX   : https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:f5:nginx&resultsPerPage=40' -ForegroundColor Cyan
        Write-Host '     Apache  : https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:apache:http_server&resultsPerPage=40' -ForegroundColor Cyan
        Write-Host '     Chrome  : https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:google:chrome&resultsPerPage=40' -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  4) Windows Güncelleme KB Paketleri (.msu / .cab):' -ForegroundColor Yellow
        Write-Host '     Tarayıcı : https://www.catalog.update.microsoft.com/Search.aspx?q=KBxxxxxxx' -ForegroundColor Cyan
        Write-Host '     Sisteminize uygun .msu/.cab dosyasını indirip [2] ile içe aktarın.' -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  NASIL İÇE AKTARILIR? İndirdiğiniz tüm dosyaları tek bir klasöre (ör. C:\Temp\CVEs)' -ForegroundColor Green
        Write-Host '  koyup [2] seçeneğine verin — Sk-Checker dosya türünü otomatik tanıyıp indeksler!' -ForegroundColor White
        Write-Host '  Sonra tararken [3] Yerel / Manuel CVE Deposu seçin (veya DMZ sunucusuyla dağıtın).' -ForegroundColor Cyan
    }
    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
}

function Select-SkOsvEcosystemsPrompt {
    [CmdletBinding()]
    param()

    $isEn = ($env:SK_LANG -eq 'en')
    $allEcos = @($script:SkDmzDefaultOsvEcosystems)
    if ($isEn) {
        Write-Host '  SELECT LINUX / CONTAINER DISTROS (OSV.dev):' -ForegroundColor Yellow
        Write-Host '    [1] Ubuntu      [2] Debian      [3] Alpine      [4] AlmaLinux' -ForegroundColor White
        Write-Host '    [5] Rocky Linux [6] Red Hat     [7] SUSE        [8] openSUSE' -ForegroundColor White
        Write-Host '    [A] All 8 distros  |  [0] Cancel' -ForegroundColor DarkGray
        Write-Host '  Enter numbers separated by comma (e.g. 1,3) or A [1,2,3]: ' -NoNewline -ForegroundColor Yellow
    }
    else {
        Write-Host '  LİNUX / KONTEYNER DAĞITIMLARINI SEÇİN (OSV.dev):' -ForegroundColor Yellow
        Write-Host '    [1] Ubuntu      [2] Debian      [3] Alpine      [4] AlmaLinux' -ForegroundColor White
        Write-Host '    [5] Rocky Linux [6] Red Hat     [7] SUSE        [8] openSUSE' -ForegroundColor White
        Write-Host '    [A] Tümü (8 dağıtım)  |  [0] İptal' -ForegroundColor DarkGray
        Write-Host '  Virgülle numara girin (ör. 1,3) veya A [1,2,3]: ' -NoNewline -ForegroundColor Yellow
    }

    $raw = Read-Host
    if ($null -eq $raw) { return $null }
    $trim = $raw.Trim()
    if ([string]::IsNullOrWhiteSpace($trim)) { $trim = '1,2,3' }
    if ($trim -eq '0') { return $null }

    $up = $trim.ToUpperInvariant()
    if ($up -in @('A', 'ALL', 'T', 'TUMU', 'TÜMÜ')) {
        return ($allEcos -join ',')
    }

    $picked = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($tok in ($trim -split ',')) {
        $t = $tok.Trim()
        if ($t -match '^[1-8]$') {
            $name = $allEcos[([int]$t) - 1]
            if ($seen.Add($name)) { $picked.Add($name) }
        }
    }

    if ($picked.Count -eq 0) {
        Write-Host $(if ($isEn) { '  [WARN] No valid distro selected.' } else { '  [UYARI] Geçerli bir dağıtım seçilmedi.' }) -ForegroundColor Red
        return $null
    }
    return ($picked -join ',')
}

function Select-SkNvdScopePrompt {
    [CmdletBinding()]
    param()

    $isEn = ($env:SK_LANG -eq 'en')
    if ($isEn) {
        Write-Host '  SELECT 3RD-PARTY NVD CATALOG SCOPE:' -ForegroundColor Yellow
        Write-Host '    [1] Core Server Services  (10 products, ~1 min without API key)' -ForegroundColor White
        Write-Host '    [2] Windows 3rd-Party     (26 products, ~2.5 min without API key)' -ForegroundColor White
        Write-Host '    [3] Linux & Containers    (33 products, ~3.5 min without API key)' -ForegroundColor White
        Write-Host '    [4] All Products          (52 products, ~5.5 min without API key)' -ForegroundColor DarkGray
        Write-Host '    [0] Cancel' -ForegroundColor DarkGray
        Write-Host '  Your choice (0-4) [1]: ' -NoNewline -ForegroundColor Yellow
    }
    else {
        Write-Host '  3. PARTİ NVD KATALOG KAPSAMINI SEÇİN:' -ForegroundColor Yellow
        Write-Host '    [1] Temel Sunucu Servisleri (10 ürün, API key olmadan ~1 dk)' -ForegroundColor White
        Write-Host '    [2] Windows 3. Parti        (26 ürün, API key olmadan ~2.5 dk)' -ForegroundColor White
        Write-Host '    [3] Linux & Konteyner       (33 ürün, API key olmadan ~3.5 dk)' -ForegroundColor White
        Write-Host '    [4] Tümü                    (52 ürün, API key olmadan ~5.5 dk)' -ForegroundColor DarkGray
        Write-Host '    [0] İptal' -ForegroundColor DarkGray
        Write-Host '  Seçiminiz (0-4) [1]: ' -NoNewline -ForegroundColor Yellow
    }

    $sc = Read-Host
    if ($null -eq $sc) { return $null }
    $t = $sc.Trim()
    if ([string]::IsNullOrWhiteSpace($t)) { $t = '1' }
    switch ($t) {
        '1' { return 'core' }
        '2' { return 'windows' }
        '3' { return 'linux' }
        '4' { return 'all' }
        default { return $null }
    }
}

function Invoke-WindowsSelectiveCveDownload {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    Write-Host $line -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '         OFFLINE CVE DOWNLOAD OPTIONS (FAST / SELECTIVE)                ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host '  [1] Windows OS Only - Fast    (MSRC last 3 months, no NVD)  [~5-15s]' -ForegroundColor Green
        Write-Host '  [2] Windows OS Only - Full    (MSRC 12 months + Win NVD)    [~2-3m]' -ForegroundColor White
        Write-Host '  [3] Linux / Containers Only   (Pick distros, no NVD)        [~15-90s]' -ForegroundColor Cyan
        Write-Host '  [4] Windows + Selected Linux  (Fast: 3m MSRC + picked OSV)  [~30-120s]' -ForegroundColor Cyan
        Write-Host '  [5] 3rd-Party Services Only   (NVD API v2.0 - pick scope)   [~1-5m]' -ForegroundColor White
        Write-Host '  [6] Custom Selection          (Choose MSRC / OSV / NVD each)' -ForegroundColor Yellow
        Write-Host '  [7] Download All              (Saved DMZ config: full sync) [~5-10m]' -ForegroundColor DarkGray
        Write-Host '  [0] Back / Cancel' -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  Your choice (0-7): ' -NoNewline -ForegroundColor Yellow
    }
    else {
        Write-Host '         ÇEVRİMDIŞI CVE İNDİRME SEÇENEKLERİ (HIZLI / SEÇMELİ)           ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host '  [1] Sadece Windows OS - Hızlı (MSRC son 3 ay, NVD yok)      [~5-15 sn]' -ForegroundColor Green
        Write-Host '  [2] Sadece Windows OS - Tam   (MSRC 12 ay + Win NVD)        [~2-3 dk]' -ForegroundColor White
        Write-Host '  [3] Sadece Linux / Konteyner  (Dağıtım seçimi, NVD yok)     [~15-90 sn]' -ForegroundColor Cyan
        Write-Host '  [4] Windows + Seçili Linux    (Hızlı: 3 ay MSRC + OSV)      [~30-120 sn]' -ForegroundColor Cyan
        Write-Host '  [5] Sadece 3. Parti Servisler (NVD API v2.0 - kapsam seç)   [~1-5 dk]' -ForegroundColor White
        Write-Host '  [6] Özel Seçim                (MSRC / OSV / NVD tek tek seç)' -ForegroundColor Yellow
        Write-Host '  [7] Tümünü İndir              (Kayıtlı DMZ ayarları: tam)   [~5-10 dk]' -ForegroundColor DarkGray
        Write-Host '  [0] Geri / İptal' -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  Seçiminiz (0-7): ' -NoNewline -ForegroundColor Yellow
    }

    $sel = Read-Host
    if ($null -eq $sel) { return }
    $choice = $sel.Trim()
    Write-Host ''

    $syncParams = @{ RootDir = $RootDir }
    switch ($choice) {
        '1' {
            $syncParams['MsrcMonths'] = 3
            $syncParams['SkipOsv'] = $true
            $syncParams['SkipNvd'] = $true
        }
        '2' {
            $syncParams['MsrcMonths'] = 12
            $syncParams['SkipOsv'] = $true
            $syncParams['SkipNvd'] = $false
            $syncParams['NvdScope'] = 'windows'
        }
        '3' {
            $ecos = Select-SkOsvEcosystemsPrompt
            if (-not $ecos) { return }
            $syncParams['SkipMsrc'] = $true
            $syncParams['OsvEcosystems'] = $ecos
            $syncParams['SkipNvd'] = $true
        }
        '4' {
            $ecos = Select-SkOsvEcosystemsPrompt
            if (-not $ecos) { return }
            $syncParams['MsrcMonths'] = 3
            $syncParams['OsvEcosystems'] = $ecos
            $syncParams['SkipNvd'] = $true
        }
        '5' {
            $sc = Select-SkNvdScopePrompt
            if (-not $sc) { return }
            $syncParams['SkipMsrc'] = $true
            $syncParams['SkipOsv'] = $true
            $syncParams['SkipNvd'] = $false
            $syncParams['NvdScope'] = $sc
        }
        '6' {
            $doMsrc = $false; $doOsv = $false; $doNvd = $false
            Write-Host $(if ($isEn) { '  Download Windows MSRC CVRF? (Y/N) [Y]: ' } else { '  Windows MSRC CVRF indirilsin mi? (E/H) [E]: ' }) -NoNewline -ForegroundColor Yellow
            $a = Read-Host; if ($null -eq $a) { return }
            if ([string]::IsNullOrWhiteSpace($a) -or $a.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) {
                $doMsrc = $true
                Write-Host $(if ($isEn) { '  How many recent MSRC months? (1/3/6/12/24) [3]: ' } else { '  Son kaç aylık MSRC bülteni indirilsin? (1/3/6/12/24) [3]: ' }) -NoNewline -ForegroundColor Yellow
                $mn = Read-Host
                $mVal = 3
                if ($mn -and $mn.Trim() -match '^\d+$') {
                    $tmpM = [int]$mn.Trim()
                    if ($tmpM -ge 1 -and $tmpM -le 60) { $mVal = $tmpM }
                }
                $syncParams['MsrcMonths'] = $mVal
            }

            Write-Host $(if ($isEn) { '  Download Linux / Container OSV.dev? (Y/N) [N]: ' } else { '  Linux / Konteyner OSV.dev indirilsin mi? (E/H) [H]: ' }) -NoNewline -ForegroundColor Yellow
            $a = Read-Host; if ($null -eq $a) { return }
            if ($a.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) {
                $ecos = Select-SkOsvEcosystemsPrompt
                if ($ecos) {
                    $doOsv = $true
                    $syncParams['OsvEcosystems'] = $ecos
                }
            }

            Write-Host $(if ($isEn) { '  Download 3rd-Party NVD API v2.0? (Y/N) [N]: ' } else { '  3. Parti NVD API v2.0 indirilsin mi? (E/H) [H]: ' }) -NoNewline -ForegroundColor Yellow
            $a = Read-Host; if ($null -eq $a) { return }
            if ($a.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) {
                $sc = Select-SkNvdScopePrompt
                if ($sc) {
                    $doNvd = $true
                    $syncParams['NvdScope'] = $sc
                }
            }

            if (-not $doMsrc -and -not $doOsv -and -not $doNvd) {
                Write-Host $(if ($isEn) { '  [INFO] No source selected; cancelled.' } else { '  [BİLGİ] Hiçbir kaynak seçilmedi; işlem iptal edildi.' }) -ForegroundColor Yellow
                Write-Host ''
                return
            }
            $syncParams['SkipMsrc'] = (-not $doMsrc)
            $syncParams['SkipOsv'] = (-not $doOsv)
            $syncParams['SkipNvd'] = (-not $doNvd)
        }
        '7' { }
        { $_ -in @('0', '') } { return }
        default {
            Write-Host $(if ($isEn) { '  Please enter a value between 0 and 7.' } else { '  Lütfen 0 ile 7 arasında bir değer girin.' }) -ForegroundColor Red
            return
        }
    }

    Write-Host ''
    Sync-SkDmzCveRepository @syncParams | Out-Null

    Write-Host ''
    Write-Host $(if ($isEn) { '  Export downloaded CVEs as a portable offline .zip bundle now? (Y/N) [N]: ' } else { '  İndirilen veriler şimdi taşınabilir çevrimdışı .zip paketi olarak dışa aktarılsın mı? (E/H) [H]: ' }) -NoNewline -ForegroundColor Yellow
    $expAns = Read-Host
    if ($expAns -and $expAns.Trim().ToUpperInvariant() -in @('E', 'EVET', 'Y', 'YES')) {
        $defOut = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'downloads') -ChildPath ("sk-checker-offline-cve-{0}.zip" -f (Get-Date -Format 'yyyyMMdd'))
        Write-Host $(if ($isEn) { "  Output .zip path [$defOut]: " } else { "  Çıktı .zip dosya yolu [$defOut]: " }) -NoNewline -ForegroundColor Yellow
        $op = Read-Host
        if ([string]::IsNullOrWhiteSpace($op)) { $op = $defOut }
        Write-Host ''
        Export-SkOfflineCveBundle -RootDir $RootDir -OutputPath $op | Out-Null
    }
}

function Invoke-WindowsManualCveMenu {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    $dataDir = Join-Path -Path $RootDir -ChildPath 'dmz-data'

    while ($true) {
        $st = Get-SkDmzCatalogStatus -DataDir $dataDir
        Write-Host $line -ForegroundColor Cyan
        Write-Host $(if ($isEn) { '       MANUAL CVE IMPORT, CUSTOM CVE & OFFLINE DOWNLOAD GUIDE           ' } else { '       MANUEL CVE EKLEME, İÇE AKTARMA VE ÇEVRİMDIŞI İNDİRME REHBERİ     ' }) -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  {0,-16}: MSRC={1} | OSV={2} CVE | NVD={3} | KB={4}" -f $(if ($isEn) { 'Local Catalog' } else { 'Yerel Katalog' }), $st.MsrcReleases, $st.OsvVulns, $st.NvdProducts, $st.CatalogFiles) -ForegroundColor Gray
        Write-Host ("  {0,-16}: {1}" -f $(if ($isEn) { 'Last Update' } else { 'Son Güncelleme' }), $(if ($st.LastSyncUtc) { $st.LastSyncUtc } else { '-' })) -ForegroundColor DarkGray
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

        if ($isEn) {
            Write-Host '  [1] How to Download CVE Databases Manually? (Step-by-Step Guide & URLs)' -ForegroundColor Cyan
            Write-Host '  [2] Import Downloaded CVE File / Folder / Zip Bundle (Auto-Detect)' -ForegroundColor Green
            Write-Host '  [3] Add Single Custom CVE Manually (Windows/MSRC, Linux/OSV, 3rd-Party/NVD)' -ForegroundColor White
            Write-Host '  [4] Show Detailed Local CVE Repository Status' -ForegroundColor White
            Write-Host '  [5] Export Portable Offline CVE Bundle (.zip)' -ForegroundColor Yellow
            Write-Host '  [6] Download CVE Databases for Offline Use (Fast / Selective)' -ForegroundColor Green
            Write-Host '  [0] Back' -ForegroundColor DarkGray
            Write-Host ''
            Write-Host '  Your choice (0-6): ' -NoNewline -ForegroundColor Yellow
        }
        else {
            Write-Host '  [1] CVE Dosyaları Nasıl İndirilir? (Adım Adım Rehber & Resmi Linkler)' -ForegroundColor Cyan
            Write-Host '  [2] İndirilen CVE Dosyasını / Klasörünü / Zip Paketini İçe Aktar (Oto-Tanıma)' -ForegroundColor Green
            Write-Host '  [3] Tekil Özel CVE Kaydını Elle Ekle (Windows/MSRC, Linux/OSV, 3. Parti/NVD)' -ForegroundColor White
            Write-Host '  [4] Yerel CVE Deposu Katalog Durumunu Göster' -ForegroundColor White
            Write-Host '  [5] Çevrimdışı Taşınabilir CVE Paketi Dışa Aktar (.zip)' -ForegroundColor Yellow
            Write-Host '  [6] Çevrimdışı CVE Veritabanlarını Seçerek İndir (Hızlı / Özel)' -ForegroundColor Green
            Write-Host '  [0] Geri' -ForegroundColor DarkGray
            Write-Host ''
            Write-Host '  Seçiminiz (0-6): ' -NoNewline -ForegroundColor Yellow
        }

        $ch = Read-Host
        if ($null -eq $ch) { return }
        Write-Host ''
        switch ($ch.Trim()) {
            '1' { Show-SkCveDownloadGuide }
            '2' {
                Write-Host $(if ($isEn) { '  Enter file, folder, or .zip bundle path (0 to cancel): ' } else { '  Dosya, klasör veya .zip paket yolunu girin (iptal için 0): ' }) -NoNewline -ForegroundColor Yellow
                $p = Read-Host
                if ($p -and $p.Trim() -ne '0') {
                    Write-Host ''
                    Import-SkManualCveSource -RootDir $RootDir -SourcePath $p | Out-Null
                }
                Write-Host ''
            }
            '3' {
                if ($isEn) {
                    Write-Host '  SELECT CUSTOM CVE TARGET TYPE:' -ForegroundColor Yellow
                    Write-Host '  [1] Windows OS CVE + KB Advisory  (MSRC)' -ForegroundColor Cyan
                    Write-Host '  [2] Linux / Container Package CVE (OSV)' -ForegroundColor Green
                    Write-Host '  [3] 3rd-Party Service CVE         (NVD CPE)' -ForegroundColor White
                    Write-Host '  [0] Cancel' -ForegroundColor DarkGray
                    Write-Host '  Your choice (0-3): ' -NoNewline -ForegroundColor Yellow
                }
                else {
                    Write-Host '  ÖZEL CVE HEDEF TÜRÜNÜ SEÇİN:' -ForegroundColor Yellow
                    Write-Host '  [1] Windows OS CVE + KB Kaydı       (MSRC)' -ForegroundColor Cyan
                    Write-Host '  [2] Linux / Konteyner Paket CVE''si (OSV)' -ForegroundColor Green
                    Write-Host '  [3] 3. Parti Servis CVE''si          (NVD CPE)' -ForegroundColor White
                    Write-Host '  [0] İptal' -ForegroundColor DarkGray
                    Write-Host '  Seçiminiz (0-3): ' -NoNewline -ForegroundColor Yellow
                }
                $tc = Read-Host
                if (-not $tc -or $tc.Trim() -notin @('1', '2', '3')) { Write-Host ''; continue }

                Write-Host $(if ($isEn) { '  CVE ID (e.g. CVE-2026-55555): ' } else { '  CVE Kodu (örn. CVE-2026-55555): ' }) -NoNewline -ForegroundColor Yellow
                $cid = Read-Host
                if ([string]::IsNullOrWhiteSpace($cid)) { Write-Host ''; continue }

                Write-Host $(if ($isEn) { '  Severity (Critical/Important/Moderate/Low) [Critical]: ' } else { '  Önem Derecesi (Critical/Important/Moderate/Low) [Critical]: ' }) -NoNewline -ForegroundColor Yellow
                $sev = Read-Host; if ([string]::IsNullOrWhiteSpace($sev)) { $sev = 'Critical' }

                Write-Host $(if ($isEn) { '  Short Description / Summary: ' } else { '  Kısa Açıklama / Özet: ' }) -NoNewline -ForegroundColor Yellow
                $sum = Read-Host

                if ($tc.Trim() -eq '1') {
                    Write-Host $(if ($isEn) { '  Remediation KB Number (e.g. KB5048667): ' } else { '  Çözüm KB Numarası (örn. KB5048667): ' }) -NoNewline -ForegroundColor Yellow
                    $kb = Read-Host
                    Write-Host $(if ($isEn) { '  Fixed Build (e.g. 10.0.26100.34034, optional): ' } else { '  Hedef Fixed Build (örn. 10.0.26100.34034, isteğe bağlı): ' }) -NoNewline -ForegroundColor Yellow
                    $fb = Read-Host
                    Write-Host $(if ($isEn) { '  Windows Product Name (e.g. Windows Server 2025, Windows 11 Version 24H2 for x64-based Systems): ' } else { '  Windows Ürün Adı (örn. Windows Server 2025, Windows 11 Version 24H2 for x64-based Systems): ' }) -NoNewline -ForegroundColor Yellow
                    $pn = Read-Host; if ([string]::IsNullOrWhiteSpace($pn)) { $pn = 'Windows Server 2025' }
                    Write-Host $(if ($isEn) { '  CVSS Score [8.8]: ' } else { '  CVSS Skoru [8.8]: ' }) -NoNewline -ForegroundColor Yellow
                    $cv = Read-Host; $cvD = 8.8; [void][double]::TryParse($cv, [ref]$cvD)
                    Write-Host ''
                    Add-SkCustomCveEntry -RootDir $RootDir -Kind 'msrc' -CveId $cid -KbNumber $kb -FixedBuild $fb -ProductName $pn -Severity $sev -Cvss $cvD -Summary $sum | Out-Null
                }
                elseif ($tc.Trim() -eq '2') {
                    Write-Host $(if ($isEn) { '  Ecosystem (e.g. Ubuntu:22.04, Debian:12, Alpine:v3.20): ' } else { '  Ekosistem (örn. Ubuntu:22.04, Debian:12, Alpine:v3.20): ' }) -NoNewline -ForegroundColor Yellow
                    $ec = Read-Host
                    Write-Host $(if ($isEn) { '  Package Name (e.g. openssl, nginx): ' } else { '  Paket Adı (örn. openssl, nginx): ' }) -NoNewline -ForegroundColor Yellow
                    $pk = Read-Host
                    Write-Host $(if ($isEn) { '  Fixed Version (e.g. 3.0.2-0ubuntu1.19): ' } else { '  Düzeltilmiş Sürüm (örn. 3.0.2-0ubuntu1.19): ' }) -NoNewline -ForegroundColor Yellow
                    $fx = Read-Host
                    Write-Host ''
                    Add-SkCustomCveEntry -RootDir $RootDir -Kind 'osv' -CveId $cid -Ecosystem $ec -PackageName $pk -FixedVersion $fx -Severity $sev -Summary $sum | Out-Null
                }
                else {
                    Write-Host $(if ($isEn) { '  CPE Vendor (e.g. f5, apache, google, postgresql): ' } else { '  CPE Üretici / Vendor (örn. f5, apache, google, postgresql): ' }) -NoNewline -ForegroundColor Yellow
                    $vn = Read-Host
                    Write-Host $(if ($isEn) { '  CPE Product (e.g. nginx, http_server, chrome, postgresql): ' } else { '  CPE Ürün / Product (örn. nginx, http_server, chrome, postgresql): ' }) -NoNewline -ForegroundColor Yellow
                    $pr = Read-Host
                    Write-Host $(if ($isEn) { '  Fixed Version (versionEndExcluding, e.g. 1.27.4): ' } else { '  Düzeltilmiş Sürüm (bu sürümün altı savunmasız, örn. 1.27.4): ' }) -NoNewline -ForegroundColor Yellow
                    $fx = Read-Host
                    Write-Host $(if ($isEn) { '  CVSS Score [8.0]: ' } else { '  CVSS Skoru [8.0]: ' }) -NoNewline -ForegroundColor Yellow
                    $cv = Read-Host; $cvD = 8.0; [void][double]::TryParse($cv, [ref]$cvD)
                    Write-Host ''
                    Add-SkCustomCveEntry -RootDir $RootDir -Kind 'nvd' -CveId $cid -Vendor $vn -Product $pr -FixedVersion $fx -Severity $sev -Cvss $cvD -Summary $sum | Out-Null
                }
                Write-Host ''
            }
            '4' {
                Write-Host ("  Last Sync (UTC) : {0}" -f $(if ($st.LastSyncUtc) { $st.LastSyncUtc } else { '-' })) -ForegroundColor White
                Write-Host ("  MSRC Releases   : {0}" -f $st.MsrcReleases) -ForegroundColor White
                Write-Host ("  OSV Ecosystems  : {0}" -f $(if (@($st.OsvEcosystems).Count -gt 0) { @($st.OsvEcosystems) -join ', ' } else { '-' })) -ForegroundColor White
                Write-Host ("  OSV CVE Records : {0}" -f $st.OsvVulns) -ForegroundColor White
                Write-Host ("  NVD Products    : {0}" -f $st.NvdProducts) -ForegroundColor White
                Write-Host ("  Catalog KBs     : {0}" -f $st.CatalogFiles) -ForegroundColor White
                Write-Host ''
            }
            '5' {
                $defOut = Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'downloads') -ChildPath ("sk-checker-offline-cve-{0}.zip" -f (Get-Date -Format 'yyyyMMdd'))
                Write-Host $(if ($isEn) { "  Output .zip path [$defOut]: " } else { "  Çıktı .zip dosya yolu [$defOut]: " }) -NoNewline -ForegroundColor Yellow
                $op = Read-Host
                if ([string]::IsNullOrWhiteSpace($op)) { $op = $defOut }
                Write-Host ''
                Export-SkOfflineCveBundle -RootDir $RootDir -OutputPath $op | Out-Null
                Write-Host ''
            }
            '6' {
                Invoke-WindowsSelectiveCveDownload -RootDir $RootDir
                Write-Host ''
            }
            '0' { return }
            default {
                Write-Host $(if ($isEn) { '  Please enter a value between 0 and 6.' } else { '  Lütfen 0 ile 6 arasında bir değer girin.' }) -ForegroundColor Red
                Write-Host ''
            }
        }
    }
}

Export-ModuleMember -Function @(
    'Resolve-SkDmzUrl',
    'Compare-SkDmzVersion',
    'Get-SkDmzClientConfig',
    'Save-SkDmzClientConfig',
    'Set-SkDmzEnvironment',
    'Test-SkDmzServerHealth',
    'Select-SkNetworkMode',
    'Get-SkDmzServerConfig',
    'Save-SkDmzServerConfig',
    'Get-SkDmzCatalogStatus',
    'Sync-SkDmzCveRepository',
    'Start-SkDmzHttpServer',
    'Get-SkDmzServerRuntimeStatus',
    'Start-SkDmzBackgroundServer',
    'Stop-SkDmzBackgroundServer',
    'Register-SkDmzNetworkRules',
    'Register-SkDmzSyncTask',
    'Unregister-SkDmzSyncTask',
    'Invoke-WindowsDmzServerMenu',
    'Start-SkLocalOfflineDmz',
    'Stop-SkLocalOfflineDmz',
    'Import-SkManualCveSource',
    'Add-SkCustomCveEntry',
    'Export-SkOfflineCveBundle',
    'Show-SkCveDownloadGuide',
    'Invoke-WindowsSelectiveCveDownload',
    'Invoke-WindowsManualCveMenu'
)
