#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-SvcDictValue {
    param(
        [Parameter(Mandatory = $false)]
        [object]$InputObject,
        [Parameter(Mandatory = $true)]
        [string]$Key
    )

    if ($null -eq $InputObject) { return $null }

    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.ContainsKey($Key)) {
            return $InputObject[$Key]
        }
        return $null
    }

    $prop = $InputObject.PSObject.Properties[$Key]
    if ($null -ne $prop) { return $prop.Value }
    return $null
}

function ConvertFrom-SvcJson {
    param([Parameter(Mandatory = $true)][string]$JsonText)

    $clean = $JsonText.TrimStart([char]0xFEFF)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return ($clean | ConvertFrom-Json -AsHashtable)
    }

    Add-Type -AssemblyName System.Web.Extensions
    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 256
    return $serializer.DeserializeObject($clean)
}

function Enable-SvcTls12 {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    catch { }
}

function Resolve-ServiceExecutablePath {
    <#
    .SYNOPSIS
        Servis ImagePath dizesinden gerçek çalıştırılabilir (.exe / .dll) dosya yolunu ayıklar.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$ImagePath,

        [Parameter()]
        [string]$ServiceDll
    )

    if ([string]::IsNullOrWhiteSpace($ImagePath)) {
        return $null
    }

    $expanded = [Environment]::ExpandEnvironmentVariables($ImagePath.Trim())

    # svchost.exe servisleri için ServiceDll varsa asıl servis DLL'sini tercih et
    if ($expanded -match 'svchost\.exe' -and -not [string]::IsNullOrWhiteSpace($ServiceDll)) {
        $dllPath = [Environment]::ExpandEnvironmentVariables($ServiceDll.Trim().Trim('"'))
        if (Test-Path -Path $dllPath -PathType Leaf -ErrorAction SilentlyContinue) {
            return $dllPath
        }
    }

    # Tırnaklı yol: "C:\Program Files\...\app.exe" -arg
    if ($expanded -match '^"([^"]+)"') {
        $candidate = $Matches[1]
        if (Test-Path -Path $candidate -PathType Leaf -ErrorAction SilentlyContinue) {
            return $candidate
        }
        return $candidate
    }

    # Tırnaksız yol: .exe veya .dll sınırına kadar al
    if ($expanded -match '^(.+?\.(?:exe|dll|sys))(?:\s|$)') {
        $candidate = $Matches[1].Trim()
        if ($candidate -match '^\\SystemRoot\\') {
            $candidate = $candidate -replace '^\\SystemRoot\\', "$env:SystemRoot\"
        }
        elseif ($candidate -match '^System32\\') {
            $candidate = Join-Path -Path $env:SystemRoot -ChildPath $candidate
        }
        return $candidate
    }

    return ($expanded.Split(' ')[0])
}

function Normalize-VersionString {
    param([string]$RawVersion)

    if ([string]::IsNullOrWhiteSpace($RawVersion)) {
        return $null
    }

    # "159.1.101.63 (Official Build)" veya "10, 0, 26100, 1" biçimlerini normalize et
    $clean = $RawVersion.Trim() -replace ',\s*', '.'
    if ($clean -match '(\d+(?:\.\d+){1,3})') {
        return $Matches[1]
    }
    if ($clean -match '(\d+)') {
        return $Matches[1]
    }
    return $null
}

function Compare-FlexibleVersion {
    <#
    .SYNOPSIS
        İki sürüm dizesini (ör. "1.4.5" ve "1.4.10.0") sayısal bileşen bazında karşılaştırır (-1, 0, 1).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$VersionA,
        [Parameter(Mandatory = $true)][string]$VersionB
    )

    $normA = Normalize-VersionString -RawVersion $VersionA
    $normB = Normalize-VersionString -RawVersion $VersionB
    if (-not $normA -or -not $normB) { return $null }

    $partsA = @($normA.Split('.') | ForEach-Object { [int64]$_ })
    $partsB = @($normB.Split('.') | ForEach-Object { [int64]$_ })
    $maxLen = [Math]::Max($partsA.Count, $partsB.Count)

    for ($i = 0; $i -lt $maxLen; $i++) {
        $a = if ($i -lt $partsA.Count) { $partsA[$i] } else { [int64]0 }
        $b = if ($i -lt $partsB.Count) { $partsB[$i] } else { [int64]0 }
        if ($a -lt $b) { return -1 }
        if ($a -gt $b) { return 1 }
    }
    return 0
}

function Get-LocalServiceInventory {
    <#
    .SYNOPSIS
        Makinedeki Win32 servislerini (CIM/SCM + Registry fallback) ve dosya sürüm bilgilerini toplar.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [switch]$OnlyActive
    )

    $liveMap = @{}
    $discoverySource = 'Registry'

    # 1. Canlı servis durumlarını CIM üzerinden almaya çalış
    try {
        $cimServices = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop
        $discoverySource = 'CIM + Registry'
        foreach ($cs in $cimServices) {
            $liveMap[$cs.Name] = [PSCustomObject]@{
                State       = $cs.State
                StartMode   = $cs.StartMode
                DisplayName = $cs.DisplayName
                PathName    = $cs.PathName
            }
        }
    }
    catch {
        Write-Verbose "Win32_Service (CIM) sorgulanamadı, Get-Service deneniyor: $($_.Exception.Message)"
        try {
            $psServices = Get-Service -ErrorAction Stop
            $discoverySource = 'SCM + Registry'
            foreach ($ps in $psServices) {
                $liveMap[$ps.Name] = [PSCustomObject]@{
                    State       = $ps.Status.ToString()
                    StartMode   = $null
                    DisplayName = $ps.DisplayName
                    PathName    = $null
                }
            }
        }
        catch {
            Write-Verbose "Get-Service erişilemedi, yalnızca Registry servis envanteri kullanılacak: $($_.Exception.Message)"
        }
    }

    $regBase = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $services = New-Object 'System.Collections.Generic.List[PSCustomObject]'

    if (Test-Path -Path $regBase) {
        $svcKeys = Get-ChildItem -Path $regBase -ErrorAction SilentlyContinue
        foreach ($key in $svcKeys) {
            $svcName = $key.PSChildName
            $props = Get-ItemProperty -Path $key.PSPath -ErrorAction SilentlyContinue
            if (-not $props) { continue }

            $typeVal = if ($props.PSObject.Properties['Type']) { [int]$props.Type } else { 0 }
            # Yalnızca Win32 servisleri (0x10 OwnProcess, 0x20 ShareProcess) - kernel sürücüleri hariç
            if (($typeVal -band 0x30) -eq 0 -and -not $liveMap.ContainsKey($svcName)) {
                continue
            }

            $live = if ($liveMap.ContainsKey($svcName)) { $liveMap[$svcName] } else { $null }

            $startCode = if ($props.PSObject.Properties['Start']) { [int]$props.Start } else { -1 }
            $startType = if ($live -and $live.StartMode) {
                $live.StartMode
            }
            else {
                switch ($startCode) {
                    0 { 'Boot' }
                    1 { 'System' }
                    2 { 'Auto' }
                    3 { 'Manual' }
                    4 { 'Disabled' }
                    default { 'Bilinmiyor' }
                }
            }

            $state = if ($live -and $live.State) {
                $live.State
            }
            elseif ($startType -eq 'Disabled') {
                'Disabled'
            }
            elseif ($startType -eq 'Auto') {
                'Auto (Durum Bilinmiyor)'
            }
            else {
                'Bilinmiyor'
            }

            $isActive = ($state -eq 'Running') -or ($discoverySource -eq 'Registry' -and $startType -eq 'Auto')
            if ($OnlyActive -and -not $isActive) { continue }

            $displayName = if ($live -and -not [string]::IsNullOrWhiteSpace($live.DisplayName)) {
                $live.DisplayName
            }
            elseif ($props.PSObject.Properties['DisplayName'] -and -not [string]::IsNullOrWhiteSpace($props.DisplayName)) {
                $rawDn = [string]$props.DisplayName
                if ($rawDn.StartsWith('@')) { $svcName } else { $rawDn }
            }
            else {
                $svcName
            }

            $imagePath = if ($live -and -not [string]::IsNullOrWhiteSpace($live.PathName)) {
                $live.PathName
            }
            elseif ($props.PSObject.Properties['ImagePath']) {
                [string]$props.ImagePath
            }
            else {
                ''
            }

            $serviceDll = $null
            $paramPath = Join-Path -Path $key.PSPath -ChildPath 'Parameters'
            if ($imagePath -match 'svchost\.exe' -and (Test-Path -Path $paramPath)) {
                $pProps = Get-ItemProperty -Path $paramPath -Name 'ServiceDll' -ErrorAction SilentlyContinue
                if ($pProps -and $pProps.PSObject.Properties['ServiceDll']) {
                    $serviceDll = [string]$pProps.ServiceDll
                }
            }

            $exePath = Resolve-ServiceExecutablePath -ImagePath $imagePath -ServiceDll $serviceDll
            $productName = $null
            $companyName = $null
            $fileVersion = $null
            $fileDesc = $null

            if ($exePath -and (Test-Path -Path $exePath -PathType Leaf -ErrorAction SilentlyContinue)) {
                try {
                    $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exePath)
                    $productName = if ($vi.ProductName) { $vi.ProductName.Trim() } else { $null }
                    $companyName = if ($vi.CompanyName) { $vi.CompanyName.Trim() } else { $null }
                    $fileDesc = if ($vi.FileDescription) { $vi.FileDescription.Trim() } else { $null }
                    $rawVer = if (-not [string]::IsNullOrWhiteSpace($vi.ProductVersion)) { $vi.ProductVersion } else { $vi.FileVersion }
                    $fileVersion = Normalize-VersionString -RawVersion $rawVer
                }
                catch { }
            }

            $isWindowsCore = ($exePath -and ($exePath -match '\\Windows\\System32\\|\\Windows\\SysWOW64\\|\\Windows\\WinSxS\\')) -or ($imagePath -match 'svchost\.exe')
            $isMicrosoft = $isWindowsCore -or ($companyName -and $companyName -match 'Microsoft') -or ($productName -and $productName -match '^Microsoft\b|^Windows\b')

            $services.Add([PSCustomObject]@{
                    PSTypeName      = 'SkUpdater.ServiceInfo'
                    Name            = $svcName
                    DisplayName     = $displayName
                    State           = $state
                    StartType       = $startType
                    IsActive        = $isActive
                    IsWindowsCore   = [bool]$isWindowsCore
                    IsMicrosoft     = [bool]$isMicrosoft
                    IsThirdParty    = [bool]((-not $isMicrosoft) -and (-not [string]::IsNullOrWhiteSpace($exePath)))
                    ExecutablePath  = $exePath
                    CompanyName     = $companyName
                    ProductName     = $productName
                    FileDescription = $fileDesc
                    Version         = $fileVersion
                    DiscoverySource = $discoverySource
                })
        }
    }

    return [PSCustomObject]@{
        DiscoverySource = $discoverySource
        TotalCount      = $services.Count
        ActiveCount     = @($services | Where-Object { $_.IsActive }).Count
        MicrosoftCount  = @($services | Where-Object { $_.IsMicrosoft }).Count
        ThirdPartyCount = @($services | Where-Object { $_.IsThirdParty }).Count
        Services        = @($services)
    }
}

function Get-WindowsServiceMsrcRules {
    <#
    .SYNOPSIS
        Windows / Microsoft servis adları ile MSRC CVE başlık/bileşen eşleştirme kuralları.
    #>
    return @(
        @{ Component = 'IIS (Internet Information Services)'; ServicePattern = '^(W3SVC|WAS|IISADMIN|FTPSVC)$'; CvePattern = 'Internet Information Services|\bIIS\b' }
        @{ Component = 'OpenSSH Server'; ServicePattern = '^(sshd|ssh-agent)$'; CvePattern = '\bOpenSSH\b' }
        @{ Component = 'Print Spooler'; ServicePattern = '^Spooler$'; CvePattern = 'Print Spooler|Windows Print' }
        @{ Component = 'SMB Server / Client'; ServicePattern = '^(LanmanServer|LanmanWorkstation)$'; CvePattern = '\bSMB\b|Server Message Block' }
        @{ Component = 'Remote Desktop (RDP)'; ServicePattern = '^(TermService|SessionEnv|UmRdpService)$'; CvePattern = 'Remote Desktop|Remote Assistance|\bRDP\b' }
        @{ Component = 'Hyper-V'; ServicePattern = '^(vmms|hvhost|vmcompute|vmic.+)$'; CvePattern = 'Hyper-V' }
        @{ Component = 'SNMP Service'; ServicePattern = '^(SNMP|SNMPTRAP)$'; CvePattern = '\bSNMP\b' }
        @{ Component = 'Windows Search'; ServicePattern = '^WSearch$'; CvePattern = 'Windows Search' }
        @{ Component = 'WinRM'; ServicePattern = '^WinRM$'; CvePattern = '\bWinRM\b|Windows Remote Management' }
        @{ Component = 'DNS Client / Server'; ServicePattern = '^(DNS|Dnscache)$'; CvePattern = 'Windows DNS|DNS Server|DNS Client' }
        @{ Component = 'DHCP Client / Server'; ServicePattern = '^(DHCPServer|Dhcp)$'; CvePattern = '\bDHCP\b' }
        @{ Component = 'Active Directory / Kerberos'; ServicePattern = '^(NTDS|Kdc|Netlogon)$'; CvePattern = 'Active Directory|Kerberos|Netlogon|\bLDAP\b' }
        @{ Component = 'AD Certificate Services'; ServicePattern = '^CertSvc$'; CvePattern = 'Certificate Services|\bAD CS\b' }
        @{ Component = 'Microsoft Defender'; ServicePattern = '^(WinDefend|WdNisSvc|Sense|MDCoreSvc)$'; CvePattern = 'Microsoft Defender|Windows Defender' }
        @{ Component = 'Routing & Remote Access / VPN'; ServicePattern = '^(RemoteAccess|IKEEXT|RasMan)$'; CvePattern = 'Routing and Remote Access|\bRRAS\b|IKEv2|IPsec' }
        @{ Component = 'AppX Deployment Service'; ServicePattern = '^(AppXSvc|ClipSVC)$'; CvePattern = '\bAppX\b' }
        @{ Component = 'Background Intelligent Transfer (BITS)'; ServicePattern = '^BITS$'; CvePattern = 'Background Intelligent Transfer|\bBITS\b' }
        @{ Component = 'BitLocker'; ServicePattern = '^BDESVC$'; CvePattern = 'BitLocker' }
        @{ Component = 'Task Scheduler'; ServicePattern = '^Schedule$'; CvePattern = 'Task Scheduler' }
        @{ Component = 'Windows Update / Servicing'; ServicePattern = '^(wuauserv|TrustedInstaller|UsoSvc)$'; CvePattern = 'Windows Update|Servicing Stack' }
        @{ Component = 'Microsoft Office Click-to-Run'; ServicePattern = '^(ClickToRunSvc|ose|ose64)$'; CvePattern = 'Microsoft Office|Click-to-Run' }
        @{ Component = 'Microsoft Edge Service'; ServicePattern = '^(edgeupdate|edgeupdatem|MicrosoftEdgeElevationService)$'; CvePattern = 'Microsoft Edge' }
        @{ Component = 'SQL Server'; ServicePattern = '^(MSSQLSERVER|MSSQL\$.+|SQLSERVERAGENT)$'; CvePattern = 'SQL Server' }
        @{ Component = 'Windows Cryptographic Services'; ServicePattern = '^CryptSvc$'; CvePattern = 'Cryptographic|CryptoAPI' }
        @{ Component = 'Windows Event Log'; ServicePattern = '^EventLog$'; CvePattern = 'Windows Event Log' }
        @{ Component = 'Bluetooth Support'; ServicePattern = '^bthserv$'; CvePattern = 'Bluetooth' }
        @{ Component = 'WLAN AutoConfig'; ServicePattern = '^WlanSvc$'; CvePattern = '\bWLAN\b|Wi-Fi' }
        @{ Component = 'Windows Audio'; ServicePattern = '^(AudioSrv|Audiosrv)$'; CvePattern = 'Windows Audio' }
        @{ Component = 'Web Account Manager'; ServicePattern = '^TokenBroker$'; CvePattern = 'Web Account Manager' }
    )
}

function Resolve-ThirdPartyCpeHint {
    <#
    .SYNOPSIS
        Bilinen 3. parti Windows servislerini doğru NVD CPE vendor/product bilgilerine eşler.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Service
    )

    $blob = "$($Service.Name) $($Service.DisplayName) $($Service.CompanyName) $($Service.ProductName) $($Service.FileDescription) $($Service.ExecutablePath)"

    $catalog = @(
        @{ Match = 'Cloudflare.*WARP\\warp-svc\.exe|CloudflareWARP\b'; Vendor = 'cloudflare'; Product = 'warp'; Label = 'Cloudflare WARP'; Keyword = 'Cloudflare WARP'; WingetId = 'Cloudflare.Warp'; Restart = 'Muhtemel' }
        @{ Match = 'Brave-Browser\\Application|BraveElevationService'; Vendor = 'brave'; Product = 'brave'; Label = 'Brave Browser'; Keyword = 'Brave Browser'; WingetId = 'Brave.Brave'; Restart = 'Hayır' }
        @{ Match = 'Google\\Chrome\\Application|GoogleChromeElevationService'; Vendor = 'google'; Product = 'chrome'; Label = 'Google Chrome'; Keyword = 'Google Chrome'; WingetId = 'Google.Chrome'; Restart = 'Hayır' }
        @{ Match = 'Adobe\\Acrobat\\|AcroRd32\.exe|Acrobat\.exe'; Vendor = 'adobe'; Product = 'acrobat_reader'; Label = 'Adobe Acrobat Reader'; Keyword = 'Adobe Acrobat'; WingetId = 'Adobe.Acrobat.Reader.64-bit'; Restart = 'Hayır' }
        @{ Match = 'Citrix\\ICA Client\\|CtxsDPS|appprotection\.exe'; Vendor = 'citrix'; Product = 'workspace'; Label = 'Citrix Workspace'; Keyword = 'Citrix Workspace'; WingetId = 'Citrix.Workspace'; Restart = 'Muhtemel' }
        @{ Match = 'Armoury\s*Crate\s*Service|ArmouryCrateService'; Vendor = 'asus'; Product = 'armoury_crate'; Label = 'ASUS Armoury Crate'; Keyword = 'ASUS Armoury Crate'; WingetId = $null; Restart = 'Muhtemel' }
        @{ Match = 'Samsung\s*Magician|MigrationService\.exe'; Vendor = 'samsung'; Product = 'magician'; Label = 'Samsung Magician'; Keyword = 'Samsung Magician'; WingetId = 'Samsung.SamsungMagician'; Restart = 'Hayır' }
        @{ Match = 'PostgreSQL|postgres\.exe'; Vendor = 'postgresql'; Product = 'postgresql'; Label = 'PostgreSQL'; Keyword = 'PostgreSQL'; WingetId = 'PostgreSQL.PostgreSQL'; Restart = 'Hayır' }
        @{ Match = 'MySQL|mysqld\.exe'; Vendor = 'oracle'; Product = 'mysql'; Label = 'MySQL Server'; Keyword = 'MySQL Server'; WingetId = 'Oracle.MySQL'; Restart = 'Hayır' }
        @{ Match = 'MariaDB|mariadbd\.exe'; Vendor = 'mariadb'; Product = 'mariadb'; Label = 'MariaDB'; Keyword = 'MariaDB'; WingetId = 'MariaDB.Server'; Restart = 'Hayır' }
        @{ Match = 'MongoDB|mongod\.exe'; Vendor = 'mongodb'; Product = 'mongodb'; Label = 'MongoDB'; Keyword = 'MongoDB'; WingetId = 'MongoDB.Server'; Restart = 'Hayır' }
        @{ Match = 'Apache|httpd\.exe'; Vendor = 'apache'; Product = 'http_server'; Label = 'Apache HTTP Server'; Keyword = 'Apache HTTP Server'; WingetId = $null; Restart = 'Hayır' }
        @{ Match = 'nginx\.exe|\bnginx\b'; Vendor = 'f5'; Product = 'nginx'; Label = 'NGINX'; Keyword = 'nginx'; WingetId = $null; Restart = 'Hayır' }
        @{ Match = 'Docker\s*Desktop|com\.docker\.service'; Vendor = 'docker'; Product = 'docker_desktop'; Label = 'Docker Desktop'; Keyword = 'Docker Desktop'; WingetId = 'Docker.DockerDesktop'; Restart = 'Muhtemel' }
        @{ Match = 'VMware.*Workstation|vmware-authd|vmnat'; Vendor = 'vmware'; Product = 'workstation'; Label = 'VMware Workstation'; Keyword = 'VMware Workstation'; WingetId = 'VMware.WorkstationPro'; Restart = 'Evet' }
        @{ Match = 'VirtualBox|VBoxSDS'; Vendor = 'oracle'; Product = 'vm_virtualbox'; Label = 'Oracle VirtualBox'; Keyword = 'VirtualBox'; WingetId = 'Oracle.VirtualBox'; Restart = 'Muhtemel' }
        @{ Match = '\bAnyDesk\b'; Vendor = 'anydesk'; Product = 'anydesk'; Label = 'AnyDesk'; Keyword = 'AnyDesk'; WingetId = 'AnyDesk.AnyDesk'; Restart = 'Hayır' }
        @{ Match = '\bTeamViewer\b'; Vendor = 'teamviewer'; Product = 'teamviewer'; Label = 'TeamViewer'; Keyword = 'TeamViewer'; WingetId = 'TeamViewer.TeamViewer'; Restart = 'Hayır' }
        @{ Match = '\bOpenVPN\b'; Vendor = 'openvpn'; Product = 'openvpn'; Label = 'OpenVPN'; Keyword = 'OpenVPN'; WingetId = 'OpenVPNTechnologies.OpenVPN'; Restart = 'Muhtemel' }
        @{ Match = '\bWireGuard\b'; Vendor = 'wireguard'; Product = 'wireguard'; Label = 'WireGuard'; Keyword = 'WireGuard'; WingetId = 'WireGuard.WireGuard'; Restart = 'Muhtemel' }
        @{ Match = '\bTailscale\b|tailscaled'; Vendor = 'tailscale'; Product = 'tailscale'; Label = 'Tailscale'; Keyword = 'Tailscale'; WingetId = 'Tailscale.Tailscale'; Restart = 'Hayır' }
        @{ Match = 'FileZilla\s*Server'; Vendor = 'filezilla-project'; Product = 'filezilla_server'; Label = 'FileZilla Server'; Keyword = 'FileZilla Server'; WingetId = $null; Restart = 'Hayır' }
        @{ Match = '\bGrafana\b'; Vendor = 'grafana'; Product = 'grafana'; Label = 'Grafana'; Keyword = 'Grafana'; WingetId = 'GrafanaLabs.Grafana'; Restart = 'Hayır' }
        @{ Match = '\bRedis\b|redis-server'; Vendor = 'redis'; Product = 'redis'; Label = 'Redis'; Keyword = 'Redis'; WingetId = $null; Restart = 'Hayır' }
        @{ Match = 'NVIDIA.*Display|NVDisplay\.Container'; Vendor = 'nvidia'; Product = 'gpu_display_driver'; Label = 'NVIDIA Display Driver'; Keyword = 'NVIDIA GPU Display Driver'; WingetId = $null; Restart = 'Evet' }
        @{ Match = 'Intel\(R\)\s+Management\s+Engine|\bjhi_service\b|\bLMS\.exe\b'; Vendor = 'intel'; Product = 'active_management_technology'; Label = 'Intel Management Engine'; Keyword = 'Intel AMT'; WingetId = $null; Restart = 'Evet' }
        @{ Match = 'MozillaMaintenance'; Vendor = 'mozilla'; Product = 'firefox'; Label = 'Mozilla Maintenance / Firefox'; Keyword = 'Mozilla Firefox'; WingetId = 'Mozilla.Firefox'; Restart = 'Hayır' }
        @{ Match = 'NordVPN|nordvpn-service'; Vendor = 'nordsecurity'; Product = 'nordvpn'; Label = 'NordVPN'; Keyword = 'NordVPN'; WingetId = 'NordSecurity.NordVPN'; Restart = 'Muhtemel' }
        @{ Match = 'ProtonVPN|Proton\.VPN'; Vendor = 'proton'; Product = 'vpn'; Label = 'Proton VPN'; Keyword = 'Proton VPN'; WingetId = 'Proton.ProtonVPN'; Restart = 'Muhtemel' }
        @{ Match = 'Vanguard|vgc\.exe'; Vendor = 'riotgames'; Product = 'vanguard'; Label = 'Riot Vanguard'; Keyword = 'Riot Vanguard'; WingetId = $null; Restart = 'Evet' }
        @{ Match = 'Steam\s*Client\s*Service'; Vendor = 'valvesoftware'; Product = 'steam'; Label = 'Steam Client Service'; Keyword = 'Steam Client'; WingetId = 'Valve.Steam'; Restart = 'Hayır' }
        @{ Match = '\bZeroTier\b'; Vendor = 'zerotier'; Product = 'zerotier'; Label = 'ZeroTier'; Keyword = 'ZeroTier'; WingetId = 'ZeroTier.ZeroTierOne'; Restart = 'Muhtemel' }
        @{ Match = '\bOllama\b'; Vendor = 'ollama'; Product = 'ollama'; Label = 'Ollama'; Keyword = 'Ollama'; WingetId = 'Ollama.Ollama'; Restart = 'Hayır' }
    )

    foreach ($entry in $catalog) {
        if ($blob -match $entry.Match) {
            return [PSCustomObject]@{
                Vendor          = $entry.Vendor
                Product         = $entry.Product
                Label           = $entry.Label
                Keyword         = $entry.Keyword
                WingetId        = $entry.WingetId
                RestartRequired = $entry.Restart
                IsKnown         = $true
            }
        }
    }

    # Bilinmeyen ama temiz ProductName + Version barındıran servisler için fallback
    $label = if (-not [string]::IsNullOrWhiteSpace($Service.ProductName)) {
        $Service.ProductName
    }
    elseif (-not [string]::IsNullOrWhiteSpace($Service.DisplayName)) {
        $Service.DisplayName
    }
    else {
        $Service.Name
    }

    return [PSCustomObject]@{
        Vendor          = $null
        Product         = $null
        Label           = $label
        Keyword         = $label
        WingetId        = $null
        RestartRequired = 'Bilinmiyor'
        IsKnown         = $false
    }
}

function Test-NvdCpeVersionMatch {
    <#
    .SYNOPSIS
        Bir NVD CVE'sinin configurations/cpeMatch kurallarına göre yerel sürümün etkilenip etkilenmediğini kontrol eder.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [object]$CveObject,

        [Parameter()]
        [string]$Vendor,

        [Parameter()]
        [string]$Product,

        [Parameter()]
        [string]$InstalledVersion
    )

    $isEnCpe = ($env:SK_LANG -eq 'en')
    $configs = Get-SvcDictValue -InputObject $CveObject -Key 'configurations'
    if (-not $configs) {
        return [PSCustomObject]@{ Matched = $false; FixedVersionHint = $null; Reason = $(if ($isEnCpe) { 'No configuration data' } else { 'Yapılandırma bilgisi yok' }) }
    }

    foreach ($cfg in @($configs)) {
        $nodes = Get-SvcDictValue -InputObject $cfg -Key 'nodes'
        if (-not $nodes) { continue }

        foreach ($node in @($nodes)) {
            $cpeMatches = Get-SvcDictValue -InputObject $node -Key 'cpeMatch'
            if (-not $cpeMatches) { continue }

            foreach ($m in @($cpeMatches)) {
                $isVuln = Get-SvcDictValue -InputObject $m -Key 'vulnerable'
                if ($isVuln -ne $true) { continue }

                $criteria = [string](Get-SvcDictValue -InputObject $m -Key 'criteria')
                if ([string]::IsNullOrWhiteSpace($criteria)) { continue }

                # CPE 2.3 format: cpe:2.3:part:vendor:product:version:...
                $cpeParts = $criteria.Split(':')
                if ($cpeParts.Count -lt 6) { continue }

                $cpeVendor = $cpeParts[3]
                $cpeProduct = $cpeParts[4]
                $cpeVersion = $cpeParts[5]

                if ($Vendor -and $cpeVendor -ne $Vendor) { continue }
                if ($Product -and $cpeProduct -ne $Product -and $cpeProduct -notmatch [regex]::Escape($Product)) { continue }

                # Yerel sürüm bilinmiyorsa yalnızca ürün eşleşmesi bildir
                if ([string]::IsNullOrWhiteSpace($InstalledVersion)) {
                    $hint = Get-SvcDictValue -InputObject $m -Key 'versionEndExcluding'
                    return [PSCustomObject]@{
                        Matched          = $true
                        VersionVerified  = $false
                        FixedVersionHint = if ($hint) { ">= $hint" } else { if ($isEnCpe) { 'Latest version' } else { 'Güncel sürüm' } }
                        Reason           = if ($isEnCpe) { "Product matched ($cpeVendor`:$cpeProduct), local version not verified" } else { "Ürün eşleşti ($cpeVendor`:$cpeProduct), yerel sürüm doğrulanamadı" }
                    }
                }

                # 1. Tam CPE sürüm alanı belirtilmişse (* veya - değilse)
                if ($cpeVersion -ne '*' -and $cpeVersion -ne '-') {
                    $cmpExact = Compare-FlexibleVersion -VersionA $InstalledVersion -VersionB $cpeVersion
                    if ($cmpExact -eq 0) {
                        return [PSCustomObject]@{
                            Matched          = $true
                            VersionVerified  = $true
                            FixedVersionHint = "> $cpeVersion"
                            Reason           = if ($isEnCpe) { "Installed version ($InstalledVersion) matches vulnerable version ($cpeVersion)" } else { "Kurulu sürüm ($InstalledVersion) savunmasız sürümle ($cpeVersion) birebir eşleşiyor" }
                        }
                    }
                    continue
                }

                # 2. Sürüm aralığı sınırları (versionStart* / versionEnd*)
                $vStartInc = Get-SvcDictValue -InputObject $m -Key 'versionStartIncluding'
                $vStartExc = Get-SvcDictValue -InputObject $m -Key 'versionStartExcluding'
                $vEndInc = Get-SvcDictValue -InputObject $m -Key 'versionEndIncluding'
                $vEndExc = Get-SvcDictValue -InputObject $m -Key 'versionEndExcluding'

                $hasBounds = ($vStartInc -or $vStartExc -or $vEndInc -or $vEndExc)
                if (-not $hasBounds) {
                    continue
                }

                $inRange = $true
                if ($vStartInc) {
                    $c = Compare-FlexibleVersion -VersionA $InstalledVersion -VersionB $vStartInc.ToString()
                    if ($null -eq $c -or $c -lt 0) { $inRange = $false }
                }
                if ($inRange -and $vStartExc) {
                    $c = Compare-FlexibleVersion -VersionA $InstalledVersion -VersionB $vStartExc.ToString()
                    if ($null -eq $c -or $c -le 0) { $inRange = $false }
                }
                if ($inRange -and $vEndInc) {
                    $c = Compare-FlexibleVersion -VersionA $InstalledVersion -VersionB $vEndInc.ToString()
                    if ($null -eq $c -or $c -gt 0) { $inRange = $false }
                }
                if ($inRange -and $vEndExc) {
                    $c = Compare-FlexibleVersion -VersionA $InstalledVersion -VersionB $vEndExc.ToString()
                    if ($null -eq $c -or $c -ge 0) { $inRange = $false }
                }

                if ($inRange) {
                    $fixHint = if ($vEndExc) { ">= $vEndExc" } elseif ($vEndInc) { "> $vEndInc" } else { if ($isEnCpe) { 'Vendor update' } else { 'Üretici güncellemesi' } }
                    $rangeDesc = if ($vEndExc) { "< $vEndExc" } elseif ($vEndInc) { "<= $vEndInc" } else { if ($isEnCpe) { 'in affected range' } else { 'etkilenen aralıkta' } }
                    return [PSCustomObject]@{
                        Matched          = $true
                        VersionVerified  = $true
                        FixedVersionHint = $fixHint
                        Reason           = if ($isEnCpe) { "Installed version ($InstalledVersion) is within vulnerable range ($rangeDesc)" } else { "Kurulu sürüm ($InstalledVersion) savunmasız aralıkta ($rangeDesc)" }
                    }
                }
            }
        }
    }

    return [PSCustomObject]@{ Matched = $false; VersionVerified = $false; FixedVersionHint = $null; Reason = $(if ($isEnCpe) { 'Version outside vulnerable range (safe)' } else { 'Sürüm aralık dışında (güvenli)' }) }
}

function Invoke-NvdCveQuery {
    <#
    .SYNOPSIS
        NVD API v2.0 üzerinden (24 saat önbellekli) bir ürün için CVE listesi sorgular.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$QueryKey,

        [Parameter()]
        [string]$Vendor,

        [Parameter()]
        [string]$Product,

        [Parameter()]
        [string]$Keyword,

        [Parameter()]
        [string]$NvdApiKey,

        [Parameter()]
        [string]$CacheDir,

        [Parameter()]
        [switch]$NoCache,

        [Parameter()]
        [int]$ResultsPerPage = 40
    )

    $isDmz = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
    $cacheFile = $null
    if ($CacheDir) {
        $nvdCacheDir = Join-Path -Path $CacheDir -ChildPath 'nvd'
        if (-not (Test-Path -Path $nvdCacheDir)) {
            [void](New-Item -Path $nvdCacheDir -ItemType Directory -Force)
        }
        $safeKey = $QueryKey -replace '[^a-zA-Z0-9\-_]', '_'
        $prefix = if ($isDmz) { 'dmz_' } else { '' }
        $cacheFile = Join-Path -Path $nvdCacheDir -ChildPath "$prefix$safeKey.json"

        if (-not $NoCache -and (Test-Path -Path $cacheFile)) {
            $fi = Get-Item -Path $cacheFile
            if (((Get-Date) - $fi.LastWriteTime).TotalHours -lt 24) {
                Write-Verbose "NVD önbellekten okunuyor: $cacheFile"
                $cached = [System.IO.File]::ReadAllText($cacheFile, [System.Text.Encoding]::UTF8)
                return [PSCustomObject]@{ Data = (ConvertFrom-SvcJson -JsonText $cached); FromCache = $true }
            }
        }
    }

    Enable-SvcTls12
    $nvdBase = if ($isDmz) {
        "$($env:SK_DMZ_URL.TrimEnd('/'))/api/v1/nvd/cves"
    }
    else {
        'https://services.nvd.nist.gov/rest/json/cves/2.0'
    }
    $encodedKw = [System.Uri]::EscapeDataString($Keyword)
    $url = "${nvdBase}?keywordSearch=$encodedKw&resultsPerPage=$ResultsPerPage"
    if ($Vendor -and $Product) {
        $virtualCpe = [System.Uri]::EscapeDataString("cpe:2.3:a:$Vendor`:$Product")
        $url = "${nvdBase}?virtualMatchString=$virtualCpe&resultsPerPage=$ResultsPerPage"
    }

    $headers = @{
        'Accept'     = 'application/json'
        'User-Agent' = 'SkUpdater/3.0'
    }
    if ($isDmz) {
        if (-not [string]::IsNullOrWhiteSpace($env:SK_DMZ_TOKEN)) {
            $headers['X-Sk-Token'] = $env:SK_DMZ_TOKEN
        }
    }
    elseif (-not [string]::IsNullOrWhiteSpace($NvdApiKey)) {
        $headers['apiKey'] = $NvdApiKey
    }

    Write-Verbose "NVD API sorgulanıyor: $url"
    $prevProgNvd = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        $resp = Invoke-WebRequest -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 25 -ErrorAction Stop
    }
    finally {
        $ProgressPreference = $prevProgNvd
    }
    $jsonContent = $resp.Content

    if ($cacheFile) {
        try {
            [System.IO.File]::WriteAllText($cacheFile, $jsonContent, (New-Object System.Text.UTF8Encoding($false)))
        }
        catch { }
    }

    return [PSCustomObject]@{ Data = (ConvertFrom-SvcJson -JsonText $jsonContent); FromCache = $false }
}

function Extract-NvdVulnerabilitySummary {
    param(
        [Parameter(Mandatory = $true)]
        [object]$CveObject
    )

    $cveId = [string](Get-SvcDictValue -InputObject $CveObject -Key 'id')
    $published = [string](Get-SvcDictValue -InputObject $CveObject -Key 'published')

    # Açıklama (İngilizce öncelikli)
    $desc = 'Açıklama yok'
    $descriptions = Get-SvcDictValue -InputObject $CveObject -Key 'descriptions'
    if ($descriptions) {
        foreach ($d in @($descriptions)) {
            $lang = Get-SvcDictValue -InputObject $d -Key 'lang'
            $val = Get-SvcDictValue -InputObject $d -Key 'value'
            if ($lang -eq 'en' -and $val) {
                $desc = $val.ToString()
                break
            }
        }
    }

    # CVSS v3.1 -> v3.0 -> v2 önceliği
    $score = $null
    $severity = 'Bilinmiyor'
    $metrics = Get-SvcDictValue -InputObject $CveObject -Key 'metrics'
    if ($metrics) {
        foreach ($metricKey in @('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2')) {
            $arr = Get-SvcDictValue -InputObject $metrics -Key $metricKey
            if ($arr -and @($arr).Count -gt 0) {
                $firstMetric = @($arr)[0]
                $cvssData = Get-SvcDictValue -InputObject $firstMetric -Key 'cvssData'
                if ($cvssData) {
                    $bs = Get-SvcDictValue -InputObject $cvssData -Key 'baseScore'
                    if ($null -ne $bs) { $score = [double]$bs }
                    $sev = Get-SvcDictValue -InputObject $cvssData -Key 'baseSeverity'
                    if (-not $sev) { $sev = Get-SvcDictValue -InputObject $firstMetric -Key 'baseSeverity' }
                    if ($sev) {
                        $severity = switch ($sev.ToString().ToUpperInvariant()) {
                            'CRITICAL' { 'Critical' }
                            'HIGH' { 'Important' }
                            'MEDIUM' { 'Moderate' }
                            'LOW' { 'Low' }
                            default { $sev.ToString() }
                        }
                    }
                }
                break
            }
        }
    }

    # Referans URL
    $refUrl = "https://nvd.nist.gov/vuln/detail/$cveId"

    return [PSCustomObject]@{
        CVE           = $cveId
        Published     = $published
        Severity      = $severity
        CvssBaseScore = $score
        Description   = $desc
        ReferenceUrl  = $refUrl
    }
}

function Get-ServiceCveReport {
    <#
    .SYNOPSIS
        Makinedeki servisleri tarar ve hem Microsoft servisleri (MSRC) hem 3. parti servisler (NVD API v2.0) için CVE kontrolü yapar.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [PSCustomObject]$OsCveReport,

        [Parameter()]
        [switch]$OnlyActiveServices,

        [Parameter()]
        [switch]$OnlyMissing,

        [Parameter()]
        [switch]$SkipNvd,

        [Parameter()]
        [ValidateRange(0, 50)]
        [int]$MaxNvdServices = 5,

        [Parameter()]
        [string]$NvdApiKey,

        [Parameter()]
        [string]$OfflineNvdFile,

        [Parameter()]
        [string]$CacheDir,

        [Parameter()]
        [switch]$NoCache,

        [Parameter()]
        [PSCustomObject]$ServiceInventory
    )

    $inventory = if ($null -ne $ServiceInventory) {
        $ServiceInventory
    }
    else {
        Get-LocalServiceInventory -OnlyActive:$OnlyActiveServices
    }
    $allServices = @($inventory.Services)

    # ------------------------------------------------------------------
    # 1. Microsoft / Windows Servisleri <-> MSRC CVE Eşleştirmesi
    # ------------------------------------------------------------------
    $msServiceFindings = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $missingOsCveExposure = New-Object 'System.Collections.Generic.List[PSCustomObject]'

    if ($OsCveReport -and $OsCveReport.Cves -and @($OsCveReport.Cves).Count -gt 0) {
        $rules = Get-WindowsServiceMsrcRules

        # Her kural için makinedeki eşleşen servisleri bul
        foreach ($rule in $rules) {
            $matchedSvcs = @($allServices | Where-Object { $_.Name -match $rule.ServicePattern })
            $matchingCves = @($OsCveReport.Cves | Where-Object { $_.Title -match $rule.CvePattern })
            if ($matchingCves.Count -eq 0) { continue }

            $missingCves = @($matchingCves | Where-Object { $_.Status -eq 'Eksik' })
            $activeSvcs = @($matchedSvcs | Where-Object { $_.IsActive })

            # Eksik bir OS CVE'si bir Windows servisine denk geliyorsa, servis makinede olmasa bile maruziyet raporu ekle!
            foreach ($mc in $missingCves) {
                $exposureLevel = if ($activeSvcs.Count -gt 0) {
                    'Yüksek (Servis Aktif)'
                }
                elseif ($matchedSvcs.Count -gt 0) {
                    'Orta (Servis Kurulu / Pasif)'
                }
                else {
                    'Düşük (Servis Kurulu Değil)'
                }

                $svcSummary = if ($matchedSvcs.Count -gt 0) {
                    (@($matchedSvcs | ForEach-Object { "$($_.Name) [$($_.State)]" }) -join ', ')
                }
                else {
                    'Kurulu değil'
                }

                $missingOsCveExposure.Add([PSCustomObject]@{
                        CVE           = $mc.CVE
                        Component     = $rule.Component
                        KB            = $mc.KB
                        FixedBuild    = $mc.FixedBuild
                        Severity      = $mc.Severity
                        CvssBaseScore = $mc.CvssBaseScore
                        ServicesFound = $svcSummary
                        ExposureLevel = $exposureLevel
                        Title         = $mc.Title
                    })
            }

            if ($matchedSvcs.Count -eq 0) { continue }

            $cvesToReport = @(if ($OnlyMissing) { $missingCves } else { $matchingCves })
            if ($cvesToReport.Count -eq 0) { continue }

            $svcNames = (@($matchedSvcs | ForEach-Object { $_.Name }) -join ', ')
            $svcStateText = if ($activeSvcs.Count -gt 0) { 'Aktif' } else { 'Pasif/Durdurulmuş' }

            foreach ($cve in $cvesToReport) {
                $msServiceFindings.Add([PSCustomObject]@{
                        PSTypeName    = 'SkUpdater.ServiceCveFinding'
                        Source        = 'MSRC'
                        ServiceName   = $svcNames
                        Component     = $rule.Component
                        ServiceState  = $svcStateText
                        Version       = $OsCveReport.CurrentFullVersion
                        CVE           = $cve.CVE
                        Severity      = $cve.Severity
                        CvssBaseScore = $cve.CvssBaseScore
                        Status        = $cve.Status
                        Remediation   = if ($cve.KB -ne 'Yok') { "$($cve.KB) (FixedBuild: $($cve.FixedBuild))" } else { 'Windows Update' }
                        ReferenceUrl  = $cve.DownloadUrl
                        Title         = $cve.Title
                    })
            }
        }
    }

    # ------------------------------------------------------------------
    # 2. 3. Parti Servisler <-> NVD API v2.0 (CPE + Sürüm Aralığı Kontrolü)
    # ------------------------------------------------------------------
    $thirdPartySvcs = @($allServices | Where-Object { $_.IsThirdParty })
    $thirdPartyProducts = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $seenProductKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($svc in $thirdPartySvcs) {
        $hint = Resolve-ThirdPartyCpeHint -Service $svc
        $dedupKey = if ($hint.Vendor -and $hint.Product) {
            "$($hint.Vendor):$($hint.Product):$($svc.Version)"
        }
        else {
            "$($hint.Label):$($svc.Version)"
        }

        $compareVersion = $svc.Version
        # Citrix Workspace EXE surumu "26.10.0.25" formatindayken NVD CPE "2610" (YYMM) formatini kullanir
        if ($hint.Vendor -eq 'citrix' -and $hint.Product -eq 'workspace' -and $svc.Version -match '^(\d{2})\.(\d{1,2})(?:\.(\d+))?(?:\.(\d+))?$') {
            $yy = $Matches[1]
            $mm = $Matches[2].PadLeft(2, '0')
            $rest = if ($Matches[3]) { ".$($Matches[3])" } else { '' }
            $compareVersion = "$yy$mm$rest"
        }

        if ($seenProductKeys.Add($dedupKey)) {
            $thirdPartyProducts.Add([PSCustomObject]@{
                    ServiceName     = $svc.Name
                    DisplayName     = $svc.DisplayName
                    State           = $svc.State
                    StartType       = $svc.StartType
                    IsActive        = $svc.IsActive
                    Vendor          = $hint.Vendor
                    Product         = $hint.Product
                    Label           = $hint.Label
                    Keyword         = $hint.Keyword
                    WingetId        = $hint.WingetId
                    RestartRequired = $hint.RestartRequired
                    IsKnownCpe      = $hint.IsKnown
                    Version         = $svc.Version
                    CompareVersion  = $compareVersion
                    Executable      = $svc.ExecutablePath
                    QueryKey        = $dedupKey
                })
        }
    }

    $thirdPartyFindings = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $nvdCheckedProducts = New-Object 'System.Collections.Generic.List[string]'
    $nvdErrors = New-Object 'System.Collections.Generic.List[string]'

    if (-not $SkipNvd -and ($MaxNvdServices -gt 0 -or -not [string]::IsNullOrWhiteSpace($OfflineNvdFile))) {
        # Bilinen CPE + Aktif + Sürümü belli olan ürünleri önceliklendir
        $prioritized = @($thirdPartyProducts | Sort-Object -Property @(
                @{ Expression = { if ($_.IsKnownCpe) { 0 } else { 1 } }; Ascending = $true }
                @{ Expression = { if ($_.IsActive) { 0 } else { 1 } }; Ascending = $true }
                @{ Expression = { if ($_.Version) { 0 } else { 1 } }; Ascending = $true }
                @{ Expression = { $_.Label }; Ascending = $true }
            ))

        $offlineDoc = $null
        if (-not [string]::IsNullOrWhiteSpace($OfflineNvdFile)) {
            if (-not (Test-Path -Path $OfflineNvdFile)) {
                if ($env:SK_LANG -eq 'en') { throw "Offline NVD JSON file not found: $OfflineNvdFile" }
                throw "Çevrimdışı NVD JSON dosyası bulunamadı: $OfflineNvdFile"
            }
            $rawNvd = [System.IO.File]::ReadAllText((Resolve-Path -Path $OfflineNvdFile), [System.Text.Encoding]::UTF8)
            $offlineDoc = ConvertFrom-SvcJson -JsonText $rawNvd
        }

        $targets = if ($offlineDoc) {
            @($prioritized | Where-Object { $_.IsKnownCpe })
        }
        else {
            @($prioritized | Where-Object { $_.IsKnownCpe } | Select-Object -First $MaxNvdServices)
        }

        $liveApiCalls = 0
        foreach ($prod in $targets) {
            $nvdCheckedProducts.Add("$($prod.Label) ($($prod.Version))")
            $nvdData = $null

            if ($offlineDoc) {
                $nvdData = $offlineDoc
            }
            else {
                try {
                    # API key yoksa ve doğrudan NVD sorgulanıyorsa rate limit için kısa bekleme (DMZ modunda beklenmez)
                    $isDmzNvd = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
                    if (-not $isDmzNvd -and $liveApiCalls -gt 0 -and [string]::IsNullOrWhiteSpace($NvdApiKey)) {
                        Start-Sleep -Milliseconds 1200
                    }

                    $nvdCacheKey = if ($prod.Vendor -and $prod.Product) {
                        "$($prod.Vendor)_$($prod.Product)"
                    }
                    else {
                        $prod.Keyword
                    }

                    $qResult = Invoke-NvdCveQuery `
                        -QueryKey $nvdCacheKey `
                        -Vendor $prod.Vendor `
                        -Product $prod.Product `
                        -Keyword $prod.Keyword `
                        -NvdApiKey $NvdApiKey `
                        -CacheDir $CacheDir `
                        -NoCache:$NoCache

                    $nvdData = $qResult.Data
                    if (-not $qResult.FromCache) {
                        $liveApiCalls++
                    }
                }
                catch {
                    $nvdErrors.Add("$($prod.Label): $($_.Exception.Message)")
                    continue
                }
            }

            if (-not $nvdData) { continue }
            $vulns = Get-SvcDictValue -InputObject $nvdData -Key 'vulnerabilities'
            if (-not $vulns) { continue }

            foreach ($vWrap in @($vulns)) {
                $cveObj = Get-SvcDictValue -InputObject $vWrap -Key 'cve'
                if (-not $cveObj) { continue }

                $verCheck = Test-NvdCpeVersionMatch `
                    -CveObject $cveObj `
                    -Vendor $prod.Vendor `
                    -Product $prod.Product `
                    -InstalledVersion $prod.CompareVersion

                if (-not $verCheck.Matched) { continue }

                $summary = Extract-NvdVulnerabilitySummary -CveObject $cveObj
                $statusVal = if ($verCheck.VersionVerified) { 'Eksik' } else { 'Kontrol Et' }

                if ($OnlyMissing -and $statusVal -ne 'Eksik') { continue }

                $thirdPartyFindings.Add([PSCustomObject]@{
                        PSTypeName      = 'SkUpdater.ServiceCveFinding'
                        Source          = 'NVD'
                        ServiceName     = $prod.ServiceName
                        Component       = $prod.Label
                        ServiceState    = $prod.State
                        Version         = if ($prod.Version) { $prod.Version } else { 'Bilinmiyor' }
                        WingetId        = $prod.WingetId
                        RestartRequired = $prod.RestartRequired
                        CVE             = $summary.CVE
                        Severity        = $summary.Severity
                        CvssBaseScore   = $summary.CvssBaseScore
                        Status          = $statusVal
                        Remediation     = "Güncelle ($($verCheck.FixedVersionHint))"
                        StatusReason    = $verCheck.Reason
                        ReferenceUrl    = $summary.ReferenceUrl
                        Title           = $summary.Description
                    })
            }
        }
    }

    $sortedMsFindings = @($msServiceFindings | Sort-Object -Property @(
            @{ Expression = { if ($_.Status -eq 'Eksik') { 0 } else { 1 } }; Ascending = $true }
            @{ Expression = { if ($null -ne $_.CvssBaseScore) { $_.CvssBaseScore } else { -1 } }; Descending = $true }
            @{ Expression = { $_.CVE }; Ascending = $true }
        ))

    # Aynı ürün + aynı CVE için tekrarlı bulguları tekilleştir
    $tpDedupMap = @{}
    foreach ($tf in $thirdPartyFindings) {
        $k = "$($tf.Component)|$($tf.CVE)"
        if (-not $tpDedupMap.ContainsKey($k)) {
            $tpDedupMap[$k] = $tf
        }
    }

    $sortedThirdPartyFindings = @($tpDedupMap.Values | Sort-Object -Property @(
            @{ Expression = { if ($null -ne $_.CvssBaseScore) { $_.CvssBaseScore } else { -1 } }; Descending = $true }
            @{ Expression = { $_.CVE }; Ascending = $true }
        ))

    # Eksik 3. parti servis bulgularını ürün bazında grupla (otomatik güncelleme adayları)
    $tpMissingGroups = @($sortedThirdPartyFindings | Where-Object { $_.Status -eq 'Eksik' } | Group-Object -Property Component)
    $updatableThirdParty = @(foreach ($grp in $tpMissingGroups) {
            $items = @($grp.Group)
            $first = $items[0]
            $wingetId = if ($first.PSObject.Properties['WingetId']) { $first.WingetId } else { $null }
            $rstLabel = if ($first.PSObject.Properties['RestartRequired'] -and $first.RestartRequired) { $first.RestartRequired } else { 'Bilinmiyor' }
            [PSCustomObject]@{
                PSTypeName      = 'SkUpdater.ThirdPartyUpdateTarget'
                Component       = $grp.Name
                ServiceName     = $first.ServiceName
                CurrentVersion  = $first.Version
                WingetId        = $wingetId
                CanAutoUpdate   = (-not [string]::IsNullOrWhiteSpace($wingetId))
                UpdateMethod    = if (-not [string]::IsNullOrWhiteSpace($wingetId)) { "winget ($wingetId)" } else { 'Manuel Güncelleme' }
                RestartRequired = $rstLabel
                RequiresRestart = ($rstLabel -eq 'Evet' -or $rstLabel -eq 'Muhtemel')
                CveCount        = $items.Count
                CveList         = @($items | ForEach-Object { $_.CVE })
                Remediation     = $first.Remediation
                ReferenceUrl    = $first.ReferenceUrl
            }
        })

    return [PSCustomObject]@{
        PSTypeName           = 'SkUpdater.ServiceCveReport'
        ScannedAt            = Get-Date
        DiscoverySource      = $inventory.DiscoverySource
        TotalServices        = $inventory.TotalCount
        ActiveServices       = $inventory.ActiveCount
        MicrosoftServices    = $inventory.MicrosoftCount
        ThirdPartyServices   = $inventory.ThirdPartyCount
        ThirdPartyProducts   = @($thirdPartyProducts)
        NvdCheckedProducts   = @($nvdCheckedProducts)
        NvdErrors            = @($nvdErrors)
        MissingOsCveExposure = @($missingOsCveExposure)
        MicrosoftFindings    = $sortedMsFindings
        ThirdPartyFindings   = $sortedThirdPartyFindings
        UpdatableThirdParty  = $updatableThirdParty
        TotalMissingFindings = @($sortedMsFindings | Where-Object { $_.Status -eq 'Eksik' }).Count + @($sortedThirdPartyFindings | Where-Object { $_.Status -eq 'Eksik' }).Count
    }
}

function Show-ServiceCveReport {
    <#
    .SYNOPSIS
        Yalnızca eksik CVE barındıran servisleri ve maruziyet özetini konsolda görüntüler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [PSCustomObject]$ServiceReport,

        [Parameter()]
        [int]$MaxRows = 0
    )

    process {
        $isEn = ($env:SK_LANG -eq 'en')
        $line = '=' * 72
        Write-Host ''
        Write-Host $line -ForegroundColor Cyan
        if ($isEn) {
            Write-Host '            Sk Checker - Service CVE & Exposure Report                  ' -ForegroundColor White
        }
        else {
            Write-Host '            Sk Checker - Eksik Servis CVE ve Maruziyet Raporu           ' -ForegroundColor White
        }
        Write-Host $line -ForegroundColor Cyan

        $tpProducts = @($ServiceReport.ThirdPartyProducts)
        $nvdChecked = @($ServiceReport.NvdCheckedProducts)
        $missingExp = @($ServiceReport.MissingOsCveExposure)
        $msFindings = @($ServiceReport.MicrosoftFindings)
        $tpFindings = @($ServiceReport.ThirdPartyFindings)
        $nvdErrList = @($ServiceReport.NvdErrors)

        $msMissing = @($msFindings | Where-Object { $_.Status -eq 'Eksik' })
        $msPatched = @($msFindings | Where-Object { $_.Status -eq 'Yamalı' })
        $tpMissing = @($tpFindings | Where-Object { $_.Status -eq 'Eksik' })

        if ($isEn) {
            $summaryRows = @(
                @{ Label = 'Discovery Source'; Value = $ServiceReport.DiscoverySource; Color = 'DarkGray' }
                @{ Label = 'Scanned Services'; Value = "$($ServiceReport.TotalServices) Win32 services (Active: $($ServiceReport.ActiveServices), 3rd-Party Products: $($tpProducts.Count), NVD Checked: $($nvdChecked.Count))"; Color = 'White' }
                @{ Label = 'Missing Svc CVEs'; Value = $ServiceReport.TotalMissingFindings; Color = if ($ServiceReport.TotalMissingFindings -gt 0) { 'Red' } else { 'Green' } }
            )
        }
        else {
            $summaryRows = @(
                @{ Label = 'Keşif Kaynağı'; Value = $ServiceReport.DiscoverySource; Color = 'DarkGray' }
                @{ Label = 'İncelenen Servisler'; Value = "$($ServiceReport.TotalServices) Win32 servis (Aktif: $($ServiceReport.ActiveServices), 3. Parti Ürün: $($tpProducts.Count), NVD Taranan: $($nvdChecked.Count))"; Color = 'White' }
                @{ Label = 'Eksik Servis CVE'; Value = $ServiceReport.TotalMissingFindings; Color = if ($ServiceReport.TotalMissingFindings -gt 0) { 'Red' } else { 'Green' } }
            )
        }

        foreach ($row in $summaryRows) {
            Write-Host ("  {0,-20}: " -f $row.Label) -NoNewline -ForegroundColor Gray
            Write-Host $row.Value -ForegroundColor $row.Color
        }

        # 1. Eksik OS CVE'lerinin makinedeki servis maruziyet analizi
        if ($missingExp.Count -gt 0) {
            Write-Host ''
            if ($isEn) { Write-Host '  [i] MISSING WINDOWS CVE SERVICE EXPOSURE ANALYSIS:' -ForegroundColor Yellow }
            else { Write-Host '  [i] EKSİK WINDOWS CVE SERVİS MARUZİYET ANALİZİ:' -ForegroundColor Yellow }
            Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
            foreach ($exp in $missingExp) {
                $expColor = if ($exp.ExposureLevel -match '^Yüksek') { 'Red' } elseif ($exp.ExposureLevel -match '^Orta') { 'Yellow' } else { 'Green' }
                if ($isEn) {
                    $svcDisp = if ($exp.ServicesFound -eq 'Kurulu değil') { 'Not installed' } else { $exp.ServicesFound }
                    $lvlDisp = switch ($exp.ExposureLevel) {
                        'Yüksek (Servis Aktif)'        { 'High (Service Active)' }
                        'Orta (Servis Kurulu / Pasif)' { 'Medium (Service Installed / Stopped)' }
                        'Düşük (Servis Kurulu Değil)'  { 'Low (Service Not Installed)' }
                        default                        { $exp.ExposureLevel }
                    }
                    Write-Host ("  * {0,-16} | Component: {1}" -f $exp.CVE, $exp.Component) -ForegroundColor White
                    Write-Host ("    Service Status  : {0} -> " -f $svcDisp) -NoNewline -ForegroundColor Gray
                    Write-Host $lvlDisp -ForegroundColor $expColor
                    Write-Host ("    Related KB      : {0} (FixedBuild: {1})" -f $exp.KB, $exp.FixedBuild) -ForegroundColor Cyan
                }
                else {
                    Write-Host ("  * {0,-16} | Bileşen: {1}" -f $exp.CVE, $exp.Component) -ForegroundColor White
                    Write-Host ("    Servis Durumu   : {0} -> " -f $exp.ServicesFound) -NoNewline -ForegroundColor Gray
                    Write-Host $exp.ExposureLevel -ForegroundColor $expColor
                    Write-Host ("    İlgili KB       : {0} (FixedBuild: {1})" -f $exp.KB, $exp.FixedBuild) -ForegroundColor Cyan
                }
            }
        }

        # 2. Yalnızca Eksik Microsoft Servis CVE Bulguları
        if ($msMissing.Count -gt 0) {
            Write-Host ''
            if ($isEn) {
                Write-Host '  [!] MISSING MICROSOFT SERVICE CVE FINDINGS (MSRC):' -ForegroundColor Red
                Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
                Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-18} {4}" -f 'CVE', 'SEVERITY', 'CVSS', 'SERVICE', 'REMEDIATION (KB)') -ForegroundColor Gray
            }
            else {
                Write-Host '  [!] EKSİK MİCROSOFT SERVİS CVE BULGULARI (MSRC):' -ForegroundColor Red
                Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
                Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-18} {4}" -f 'CVE', 'ÖNEM', 'CVSS', 'SERVİS', 'ÇÖZÜM (KB)') -ForegroundColor Gray
            }
            $msRowsToShow = if ($MaxRows -gt 0) { @($msMissing | Select-Object -First $MaxRows) } else { $msMissing }
            foreach ($f in $msRowsToShow) {
                $cvssStr = if ($null -ne $f.CvssBaseScore) { '{0:N1}' -f $f.CvssBaseScore } else { '-' }
                $svcShort = if ($f.ServiceName.Length -gt 17) { $f.ServiceName.Substring(0, 14) + '...' } else { $f.ServiceName }
                Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-18} {4}" -f $f.CVE, $f.Severity, $cvssStr, $svcShort, $f.Remediation) -ForegroundColor Yellow
            }
        }
        elseif ($msPatched.Count -gt 0) {
            Write-Host ''
            if ($isEn) { Write-Host ("  [OK] No missing MSRC vulnerabilities in active Microsoft services ({0} matched CVEs patched)." -f $msPatched.Count) -ForegroundColor Green }
            else { Write-Host ("  [OK] Aktif Microsoft servislerinde eksik MSRC açığı yok ({0} eşleşen CVE yamalı)." -f $msPatched.Count) -ForegroundColor Green }
        }

        # 3. Yalnızca Eksik 3. Parti Servis CVE Bulguları (NVD API v2.0)
        if ($tpMissing.Count -gt 0) {
            Write-Host ''
            if ($isEn) {
                Write-Host '  [!] MISSING 3RD-PARTY SERVICE CVE FINDINGS (NVD API v2.0):' -ForegroundColor Red
                Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
                Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-18} {4}" -f 'CVE', 'SEVERITY', 'CVSS', 'PRODUCT / VER', 'REMEDIATION') -ForegroundColor Gray
            }
            else {
                Write-Host '  [!] EKSİK 3. PARTİ SERVİS CVE BULGULARI (NVD API v2.0):' -ForegroundColor Red
                Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
                Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-18} {4}" -f 'CVE', 'ÖNEM', 'CVSS', 'ÜRÜN / SÜRÜM', 'ÇÖZÜM') -ForegroundColor Gray
            }
            $shown = 0
            foreach ($tf in $tpMissing) {
                if ($MaxRows -gt 0 -and $shown -ge $MaxRows) {
                    if ($isEn) { Write-Host "  ... and $($tpMissing.Count - $shown) more missing finding(s)." -ForegroundColor DarkGray }
                    else { Write-Host "  ... ve $($tpMissing.Count - $shown) eksik bulgu daha." -ForegroundColor DarkGray }
                    break
                }
                $cvssStr = if ($null -ne $tf.CvssBaseScore) { '{0:N1}' -f $tf.CvssBaseScore } else { '-' }
                $prodStr = "$($tf.Component) $($tf.Version)"
                if ($prodStr.Length -gt 17) { $prodStr = $prodStr.Substring(0, 14) + '...' }
                $sevColor = if ($tf.Severity -eq 'Critical') { 'Red' } elseif ($tf.Severity -eq 'Important') { 'Yellow' } else { 'Gray' }
                Write-Host ("  {0,-16} " -f $tf.CVE) -NoNewline -ForegroundColor White
                Write-Host ("{0,-10} " -f $tf.Severity) -NoNewline -ForegroundColor $sevColor
                Write-Host ("{0,-5} {1,-18} {2}" -f $cvssStr, $prodStr, $tf.Remediation) -ForegroundColor Gray
                $shown++
            }
        }
        elseif ($nvdChecked.Count -gt 0 -and $nvdErrList.Count -eq 0) {
            Write-Host ''
            if ($isEn) { Write-Host ("  [OK] No missing CVEs found across {0} 3rd-party service(s) checked via NVD." -f $nvdChecked.Count) -ForegroundColor Green }
            else { Write-Host ("  [OK] NVD üzerinden taranan {0} adet 3. parti serviste eksik CVE bulunmadı." -f $nvdChecked.Count) -ForegroundColor Green }
        }

        if ($nvdErrList.Count -gt 0) {
            Write-Host ''
            if ($isEn) { Write-Host "  [WARN] NVD query failed for some 3rd-party services ($($nvdErrList.Count) error(s)):" -ForegroundColor Yellow }
            else { Write-Host "  [UYARI] Bazı 3. parti servisler için NVD sorgusu başarısız oldu ($($nvdErrList.Count) adet):" -ForegroundColor Yellow }
            foreach ($err in ($nvdErrList | Select-Object -First 3)) {
                Write-Host "          - $err" -ForegroundColor DarkGray
            }
        }

        Write-Host $line -ForegroundColor Cyan
        Write-Host ''
    }
}

function Show-ThirdPartyServiceInventory {
    <#
    .SYNOPSIS
        Menüden istendiğinde makinede tespit edilen tüm 3. parti servis envanterini listeler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$ServiceReport,

        [Parameter()]
        [int]$MaxRows = 0
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $tpProducts = @($ServiceReport.ThirdPartyProducts)
    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '               Sk Checker - 3rd-Party Service Inventory                 ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  Total Unique 3rd-Party Products: {0}  |  NVD Checked: {1}" -f $tpProducts.Count, @($ServiceReport.NvdCheckedProducts).Count) -ForegroundColor Gray
        Write-Host ''
        Write-Host ("  {0,-24} {1,-15} {2,-12} {3}" -f 'PRODUCT', 'VERSION', 'STATE', 'SERVICE NAME') -ForegroundColor Gray
    }
    else {
        Write-Host '               Sk Checker - 3. Parti Servis Envanteri                   ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  Toplam Benzersiz 3. Parti Ürün: {0}  |  NVD Taranan: {1}" -f $tpProducts.Count, @($ServiceReport.NvdCheckedProducts).Count) -ForegroundColor Gray
        Write-Host ''
        Write-Host ("  {0,-24} {1,-15} {2,-12} {3}" -f 'ÜRÜN', 'SÜRÜM', 'DURUM', 'SERVİS ADI') -ForegroundColor Gray
    }
    Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

    $sorted = @($tpProducts | Sort-Object -Property @{ Expression = { if ($_.IsKnownCpe) { 0 } else { 1 } } }, Label)
    $shown = 0
    foreach ($p in $sorted) {
        if ($MaxRows -gt 0 -and $shown -ge $MaxRows) {
            if ($isEn) { Write-Host ("  ... and {0} more product(s)." -f ($sorted.Count - $shown)) -ForegroundColor DarkGray }
            else { Write-Host ("  ... ve {0} ürün daha." -f ($sorted.Count - $shown)) -ForegroundColor DarkGray }
            break
        }
        $lbl = if ($p.Label.Length -gt 23) { $p.Label.Substring(0, 20) + '...' } else { $p.Label }
        $ver = if ($p.Version) { $p.Version } else { '-' }
        if ($ver.Length -gt 14) { $ver = $ver.Substring(0, 11) + '...' }
        $st = if ($p.State.Length -gt 11) { $p.State.Substring(0, 8) + '...' } else { $p.State }
        Write-Host ("  {0,-24} {1,-15} {2,-12} {3}" -f $lbl, $ver, $st, $p.ServiceName) -ForegroundColor White
        $shown++
    }

    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
}

Export-ModuleMember -Function Get-LocalServiceInventory, Get-ServiceCveReport, Show-ServiceCveReport, Show-ThirdPartyServiceInventory
