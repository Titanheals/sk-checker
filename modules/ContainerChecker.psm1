#Requires -Version 5.1
Set-StrictMode -Version Latest

function Invoke-CtrProcessWithTimeout {
    <#
    .SYNOPSIS
        Harici konteyner/K8s CLI komutunu zaman aşımı korumasıyla (asla kilitlenmeden) çalıştırır.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FileName,

        [Parameter()]
        [string]$Arguments = '',

        [Parameter()]
        [int]$TimeoutSeconds = 10,

        [Parameter()]
        [string]$WorkingDirectory = ''
    )

    $cmdInfo = Get-Command -Name $FileName -ErrorAction SilentlyContinue
    if (-not $cmdInfo) {
        return [PSCustomObject]@{ Success = $false; ExitCode = 127; StdOut = ''; StdErr = 'Komut bulunamadı' }
    }

    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $cmdInfo.Source
        $psi.Arguments = $Arguments
        if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory) -and (Test-Path -Path $WorkingDirectory -PathType Container)) {
            $psi.WorkingDirectory = $WorkingDirectory
        }
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()

        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()

        $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
        if (-not $exited) {
            try { $proc.Kill() } catch { }
            return [PSCustomObject]@{ Success = $false; ExitCode = 124; StdOut = ''; StdErr = "Zaman aşımı (${TimeoutSeconds} sn)" }
        }

        [void]$outTask.Wait(2000)
        [void]$errTask.Wait(2000)
        $stdOut = if ($outTask.IsCompleted) { $outTask.Result } else { '' }
        $stdErr = if ($errTask.IsCompleted) { $errTask.Result } else { '' }
        $code = $proc.ExitCode
        $proc.Dispose()

        return [PSCustomObject]@{
            Success  = ($code -eq 0)
            ExitCode = $code
            StdOut   = $stdOut
            StdErr   = $stdErr
        }
    }
    catch {
        return [PSCustomObject]@{ Success = $false; ExitCode = 1; StdOut = ''; StdErr = $_.Exception.Message }
    }
}

function Resolve-ContainerOsEcosystem {
    param([string]$OsReleaseText)

    $id = ''
    $ver = ''
    $pretty = ''

    foreach ($line in @($OsReleaseText -split "`r?`n")) {
        if ($line -match '^ID=(.+)$') { $id = $Matches[1].Trim().Trim('"').ToLowerInvariant() }
        elseif ($line -match '^VERSION_ID=(.+)$') { $ver = $Matches[1].Trim().Trim('"') }
        elseif ($line -match '^PRETTY_NAME=(.+)$') { $pretty = $Matches[1].Trim().Trim('"') }
    }

    $major = if ($ver -match '^(\d+)') { $Matches[1] } else { '' }
    $eco = switch -Wildcard ($id) {
        'debian'    { if ($major) { "Debian:$major" } else { 'Debian' } }
        'ubuntu'    { if ($ver) { "Ubuntu:$ver" } else { 'Ubuntu' } }
        'alpine'    {
            if ($ver -match '^(\d+\.\d+)') { "Alpine:v$($Matches[1])" } else { 'Alpine' }
        }
        'almalinux' { if ($major) { "AlmaLinux:$major" } else { 'AlmaLinux' } }
        'rocky'     { if ($major) { "Rocky Linux:$major" } else { 'Rocky Linux' } }
        'rhel'      { 'Red Hat' }
        'centos'    { 'Red Hat' }
        'ol'        { 'Red Hat' }
        'fedora'    { 'Fedora' }
        'opensuse*' { 'SUSE' }
        'sles'      { 'SUSE' }
        'arch'      { 'Arch Linux' }
        default     { '' }
    }

    return [PSCustomObject]@{
        Ecosystem = $eco
        Label     = if ($pretty) { $pretty } elseif ($id) { $id } else { 'Bilinmiyor' }
    }
}

function Get-ContainerInventory {
    <#
    .SYNOPSIS
        Çalışan Docker, Podman ve Kubernetes (kubectl) konteynerlerini ve salt-okunur paket bilgilerini toplar.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [switch]$ProbePackages
    )

    $containers = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $runtimes = New-Object 'System.Collections.Generic.List[string]'

    # 1. Docker
    if (Get-Command -Name 'docker' -ErrorAction SilentlyContinue) {
        $dRes = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments 'ps --format "{{.ID}}`t{{.Names}}`t{{.Image}}`t{{.Status}}"' -TimeoutSeconds 8
        if ($dRes.Success -and -not [string]::IsNullOrWhiteSpace($dRes.StdOut)) {
            $runtimes.Add('docker')
            foreach ($line in @($dRes.StdOut -split "`r?`n")) {
                if ([string]::IsNullOrWhiteSpace($line)) { continue }
                $parts = $line -split "`t"
                if ($parts.Count -ge 3) {
                    $containers.Add([PSCustomObject]@{
                            Runtime      = 'docker'
                            ContainerId  = $parts[0].Trim()
                            Name         = $parts[1].Trim()
                            Image        = $parts[2].Trim()
                            Status       = if ($parts.Count -ge 4) { $parts[3].Trim() } else { 'Running' }
                            OsInfo       = '-'
                            Ecosystem    = ''
                            Packages     = @()
                            PackageCount = 0
                            ScanNote     = 'Bekliyor'
                        })
                }
            }
        }
    }

    # 2. Podman
    if (Get-Command -Name 'podman' -ErrorAction SilentlyContinue) {
        $pRes = Invoke-CtrProcessWithTimeout -FileName 'podman' -Arguments 'ps --format "{{.ID}}`t{{.Names}}`t{{.Image}}`t{{.Status}}"' -TimeoutSeconds 8
        if ($pRes.Success -and -not [string]::IsNullOrWhiteSpace($pRes.StdOut)) {
            $runtimes.Add('podman')
            foreach ($line in @($pRes.StdOut -split "`r?`n")) {
                if ([string]::IsNullOrWhiteSpace($line)) { continue }
                $parts = $line -split "`t"
                if ($parts.Count -ge 3) {
                    $containers.Add([PSCustomObject]@{
                            Runtime      = 'podman'
                            ContainerId  = $parts[0].Trim()
                            Name         = $parts[1].Trim()
                            Image        = $parts[2].Trim()
                            Status       = if ($parts.Count -ge 4) { $parts[3].Trim() } else { 'Running' }
                            OsInfo       = '-'
                            Ecosystem    = ''
                            Packages     = @()
                            PackageCount = 0
                            ScanNote     = 'Bekliyor'
                        })
                }
            }
        }
    }

    # 3. Kubernetes (kubectl)
    if (Get-Command -Name 'kubectl' -ErrorAction SilentlyContinue) {
        $kRes = Invoke-CtrProcessWithTimeout -FileName 'kubectl' -Arguments 'get pods -A --request-timeout=5s --field-selector=status.phase=Running -o json' -TimeoutSeconds 10
        if ($kRes.Success -and -not [string]::IsNullOrWhiteSpace($kRes.StdOut)) {
            try {
                $kObj = $kRes.StdOut | ConvertFrom-Json
                $items = @($kObj.items)
                if ($items.Count -gt 0) {
                    $runtimes.Add('kubernetes')
                    foreach ($pod in $items) {
                        $ns = [string]$pod.metadata.namespace
                        $podName = [string]$pod.metadata.name
                        foreach ($cSpec in @($pod.spec.containers)) {
                            $cName = [string]$cSpec.name
                            $cImg = [string]$cSpec.image
                            if ([string]::IsNullOrWhiteSpace($cImg)) { continue }
                            $containers.Add([PSCustomObject]@{
                                    Runtime      = 'kubernetes'
                                    ContainerId  = "$ns/$podName/$cName"
                                    Name         = "$ns/$podName ($cName)"
                                    Image        = $cImg
                                    Status       = 'Running'
                                    OsInfo       = '-'
                                    Ecosystem    = ''
                                    Packages     = @()
                                    PackageCount = 0
                                    ScanNote     = 'Bekliyor'
                                })
                        }
                    }
                }
            }
            catch {
                Write-Verbose "kubectl JSON ayrıştırılamadı: $($_.Exception.Message)"
            }
        }
    }

    # İsteğe bağlı olarak benzersiz imajlar için salt-okunur paket incelemesi (trivy/grype yokken veya uzak makinede)
    if ($ProbePackages -and $containers.Count -gt 0) {
        $probeScript = 'echo ===OS===; cat /etc/os-release 2>/dev/null || true; echo ===PKGS===; if [ -r /var/lib/dpkg/status ]; then awk "/^Package:/{p=\$2} /^Version:/{v=\$2} /^$/{if(p!=\"\"&&v!=\"\") print p \"\t\" v; p=\"\"; v=\"\"} END{if(p!=\"\"&&v!=\"\") print p \"\t\" v}" /var/lib/dpkg/status 2>/dev/null | head -n 350; elif [ -r /lib/apk/db/installed ]; then awk "/^P:/{p=substr(\$0,3)} /^V:/{v=substr(\$0,3)} /^$/{if(p!=\"\"&&v!=\"\") print p \"\t\" v; p=\"\"; v=\"\"} END{if(p!=\"\"&&v!=\"\") print p \"\t\" v}" /lib/apk/db/installed 2>/dev/null | head -n 350; elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf "%{NAME}\t%{EVR}\n" 2>/dev/null | head -n 350; fi'
        $probedByImage = @{}

        foreach ($c in $containers) {
            if ($probedByImage.ContainsKey($c.Image)) {
                $cached = $probedByImage[$c.Image]
                $c.OsInfo = $cached.OsInfo
                $c.Ecosystem = $cached.Ecosystem
                $c.Packages = $cached.Packages
                $c.PackageCount = $cached.PackageCount
                $c.ScanNote = $cached.ScanNote
                continue
            }

            $execRes = $null
            $escapedScript = $probeScript -replace '"', '\"'
            if ($c.Runtime -eq 'docker') {
                $execRes = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "exec $($c.ContainerId) sh -c `"$escapedScript`"" -TimeoutSeconds 10
            }
            elseif ($c.Runtime -eq 'podman') {
                $execRes = Invoke-CtrProcessWithTimeout -FileName 'podman' -Arguments "exec $($c.ContainerId) sh -c `"$escapedScript`"" -TimeoutSeconds 10
            }
            elseif ($c.Runtime -eq 'kubernetes') {
                $kParts = $c.ContainerId -split '/'
                if ($kParts.Count -ge 3) {
                    $execRes = Invoke-CtrProcessWithTimeout -FileName 'kubectl' -Arguments "exec -n $($kParts[0]) $($kParts[1]) -c $($kParts[2]) --request-timeout=5s -- sh -c `"$escapedScript`"" -TimeoutSeconds 10
                }
            }

            $osInfo = '-'
            $eco = ''
            $pkgs = New-Object 'System.Collections.Generic.List[PSCustomObject]'
            $note = 'Distroless / shell yok (tam tarama için trivy önerilir)'

            if ($execRes -and $execRes.Success -and -not [string]::IsNullOrWhiteSpace($execRes.StdOut)) {
                $mode = 0
                $osLines = New-Object 'System.Collections.Generic.List[string]'
                foreach ($ln in @($execRes.StdOut -split "`r?`n")) {
                    if ($ln -eq '===OS===') { $mode = 1; continue }
                    if ($ln -eq '===PKGS===') { $mode = 2; continue }
                    if ($mode -eq 1) { $osLines.Add($ln) }
                    elseif ($mode -eq 2 -and $ln -match "`t") {
                        $kv = $ln -split "`t", 2
                        if ($kv[0] -and $kv[1]) {
                            $pkgs.Add([PSCustomObject]@{ Name = $kv[0].Trim(); Version = $kv[1].Trim() })
                        }
                    }
                }
                $ecoObj = Resolve-ContainerOsEcosystem -OsReleaseText ($osLines -join "`n")
                $osInfo = $ecoObj.Label
                $eco = $ecoObj.Ecosystem
                $note = if ($eco -and $pkgs.Count -gt 0) { 'Paket envanteri alındı' } else { 'Paket veritabanı saptanamadı (trivy önerilir)' }
            }

            $c.OsInfo = $osInfo
            $c.Ecosystem = $eco
            $c.Packages = @($pkgs)
            $c.PackageCount = $pkgs.Count
            $c.ScanNote = $note
            $probedByImage[$c.Image] = $c
        }
    }

    return [PSCustomObject]@{
        Runtimes   = @($runtimes)
        Containers = @($containers)
    }
}

function Invoke-TrivyImageScan {
    param(
        [Parameter(Mandatory = $true)][string]$Image,
        [Parameter()][string]$CacheDir,
        [Parameter()][switch]$NoCache
    )

    $safeKey = ($Image -replace '[^a-zA-Z0-9._-]', '_')
    $cacheFile = $null
    if ($CacheDir) {
        $ctrCache = Join-Path -Path $CacheDir -ChildPath 'containers'
        if (-not (Test-Path -Path $ctrCache)) {
            [void](New-Item -Path $ctrCache -ItemType Directory -Force)
        }
        $cacheFile = Join-Path -Path $ctrCache -ChildPath "trivy_$safeKey.json"
    }

    $jsonText = $null
    if ($cacheFile -and -not $NoCache -and (Test-Path -Path $cacheFile)) {
        $fi = Get-Item -Path $cacheFile
        if (((Get-Date) - $fi.LastWriteTime).TotalHours -lt 24) {
            $jsonText = [System.IO.File]::ReadAllText($cacheFile, [System.Text.Encoding]::UTF8)
        }
    }

    if ([string]::IsNullOrWhiteSpace($jsonText)) {
        $res = Invoke-CtrProcessWithTimeout -FileName 'trivy' -Arguments "image --quiet --no-progress --scanners vuln --format json `"$Image`"" -TimeoutSeconds 60
        if (-not $res.Success -or [string]::IsNullOrWhiteSpace($res.StdOut)) {
            return $null
        }
        $jsonText = $res.StdOut
        if ($cacheFile) {
            try { [System.IO.File]::WriteAllText($cacheFile, $jsonText, (New-Object System.Text.UTF8Encoding($false))) } catch { }
        }
    }

    $hits = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    try {
        $data = $jsonText | ConvertFrom-Json
        foreach ($r in @($data.Results)) {
            if (-not $r.PSObject.Properties['Vulnerabilities']) { continue }
            foreach ($v in @($r.Vulnerabilities)) {
                $vid = [string]$v.VulnerabilityID
                if ($vid -notmatch '^CVE-\d{4}-\d+$') { continue }
                $pkg = if ($v.PkgName) { [string]$v.PkgName } else { '-' }
                if (-not $seen.Add("$vid|$pkg")) { continue }
                $sev = switch (([string]$v.Severity).ToUpperInvariant()) {
                    'CRITICAL' { 'Critical' }
                    'HIGH'     { 'Important' }
                    'MEDIUM'   { 'Moderate' }
                    'LOW'      { 'Low' }
                    default    { 'Bilinmiyor' }
                }
                $hits.Add([PSCustomObject]@{
                        CVE              = $vid
                        Severity         = $sev
                        Package          = $pkg
                        InstalledVersion = if ($v.InstalledVersion) { [string]$v.InstalledVersion } else { '-' }
                        FixedVersion     = if ($v.FixedVersion) { [string]$v.FixedVersion } else { 'Yamasız' }
                    })
            }
        }
    }
    catch {
        return $null
    }

    return ,@($hits)
}

function Invoke-OsvContainerPackageScan {
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$Packages,
        [Parameter(Mandatory = $true)][string]$Ecosystem,
        [Parameter()][string]$CacheDir,
        [Parameter()][switch]$NoCache
    )

    $hits = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($Packages.Count -eq 0 -or [string]::IsNullOrWhiteSpace($Ecosystem)) {
        return @($hits)
    }

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    catch { }

    $ctrCache = $null
    if ($CacheDir) {
        $ctrCache = Join-Path -Path $CacheDir -ChildPath 'containers'
        if (-not (Test-Path -Path $ctrCache)) {
            [void](New-Item -Path $ctrCache -ItemType Directory -Force)
        }
    }

    $isDmz = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
    $osvEndpoint = if ($isDmz) {
        "$($env:SK_DMZ_URL.TrimEnd('/'))/api/v1/osv/querybatch"
    }
    else {
        'https://api.osv.dev/v1/querybatch'
    }
    $osvPrefix = if ($isDmz) { 'osv_dmz_' } else { 'osv_' }

    $chunkSize = 100
    for ($offset = 0; $offset -lt $Packages.Count; $offset += $chunkSize) {
        $endIdx = [Math]::Min($offset + $chunkSize - 1, $Packages.Count - 1)
        $chunk = @($Packages[$offset..$endIdx])

        $queries = @()
        $sigBuilder = New-Object System.Text.StringBuilder
        [void]$sigBuilder.AppendLine($osvEndpoint)
        [void]$sigBuilder.AppendLine($Ecosystem)
        foreach ($p in $chunk) {
            [void]$sigBuilder.AppendLine("$($p.Name)`t$($p.Version)")
            $queries += @{
                version = $p.Version
                package = @{
                    name      = $p.Name
                    ecosystem = $Ecosystem
                }
            }
        }

        $cacheFile = $null
        if ($ctrCache) {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($sigBuilder.ToString()))
            $sha.Dispose()
            $hashHex = ([BitConverter]::ToString($hashBytes) -replace '-', '').Substring(0, 16).ToLowerInvariant()
            $safeEco = ($Ecosystem -replace '[^a-zA-Z0-9_-]', '_')
            $cacheFile = Join-Path -Path $ctrCache -ChildPath "${osvPrefix}${safeEco}_${hashHex}.json"
        }

        $respJson = $null
        if ($cacheFile -and -not $NoCache -and (Test-Path -Path $cacheFile)) {
            $fi = Get-Item -Path $cacheFile
            if (((Get-Date) - $fi.LastWriteTime).TotalHours -lt 24) {
                $respJson = [System.IO.File]::ReadAllText($cacheFile, [System.Text.Encoding]::UTF8)
            }
        }

        if ([string]::IsNullOrWhiteSpace($respJson)) {
            try {
                $body = (@{ queries = $queries } | ConvertTo-Json -Depth 5 -Compress)
                $reqHdrs = @{ 'User-Agent' = 'SkUpdater/3.0' }
                if ($isDmz -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_TOKEN)) {
                    $reqHdrs['X-Sk-Token'] = $env:SK_DMZ_TOKEN
                }
                $prevProgOsv = $ProgressPreference
                $ProgressPreference = 'SilentlyContinue'
                try {
                    $resp = Invoke-WebRequest -Uri $osvEndpoint `
                        -Method Post `
                        -ContentType 'application/json' `
                        -Body $body `
                        -Headers $reqHdrs `
                        -TimeoutSec 25 `
                        -UseBasicParsing `
                        -ErrorAction Stop
                }
                finally {
                    $ProgressPreference = $prevProgOsv
                }
                $respJson = $resp.Content
                if ($cacheFile -and $respJson) {
                    try { [System.IO.File]::WriteAllText($cacheFile, $respJson, (New-Object System.Text.UTF8Encoding($false))) } catch { }
                }
            }
            catch {
                break
            }
        }

        if ([string]::IsNullOrWhiteSpace($respJson)) { continue }

        try {
            $parsed = $respJson | ConvertFrom-Json
            $resArr = @($parsed.results)
            for ($i = 0; $i -lt $resArr.Count -and $i -lt $chunk.Count; $i++) {
                $item = $resArr[$i]
                if (-not $item -or -not $item.PSObject.Properties['vulns']) { continue }
                $pkgObj = $chunk[$i]
                foreach ($v in @($item.vulns)) {
                    $vid = [string]$v.id
                    if ($vid -match '(CVE-\d{4}-\d+)') {
                        $cveId = $Matches[1]
                        if ($seen.Add("$cveId|$($pkgObj.Name)")) {
                            $hits.Add([PSCustomObject]@{
                                    CVE              = $cveId
                                    Severity         = 'Important'
                                    Package          = $pkgObj.Name
                                    InstalledVersion = $pkgObj.Version
                                    FixedVersion     = 'İmaj güncellemesi'
                                })
                        }
                    }
                }
            }
        }
        catch { }
    }

    return @($hits)
}

function Get-ContainerCveReport {
    <#
    .SYNOPSIS
        Docker, Podman ve Kubernetes konteynerleri için CVE tarama raporu üretir.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [PSCustomObject]$ContainerInventory,

        [Parameter()]
        [string]$CveId,

        [Parameter()]
        [string]$CacheDir,

        [Parameter()]
        [switch]$NoCache
    )

    $isDmzCtr = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
    $useTrivy = (-not $isDmzCtr) -and ($null -eq $ContainerInventory) -and ($null -ne (Get-Command -Name 'trivy' -ErrorAction SilentlyContinue))
    $scannerEngine = if ($env:SK_NET_MODE -eq 'local_manual' -and $isDmzCtr) { 'Local Offline OSV (dmz-data)' } elseif ($isDmzCtr) { "DMZ OSV ($($env:SK_DMZ_URL))" } elseif ($useTrivy) { 'trivy' } else { 'OSV.dev (Saf PowerShell)' }

    $inv = if ($null -ne $ContainerInventory) {
        $ContainerInventory
    }
    else {
        Get-ContainerInventory -ProbePackages:(-not $useTrivy)
    }

    $ctrs = @($inv.Containers)
    if ($ctrs.Count -eq 0) {
        return [PSCustomObject]@{
            Runtimes        = @($inv.Runtimes)
            Scanner         = $scannerEngine
            TotalContainers = 0
            UniqueImages    = 0
            TotalCves       = 0
            CriticalCount   = 0
            ImportantCount  = 0
            Containers      = @()
            Findings        = @()
        }
    }

    $findings = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $hitsByImage = @{}
    $uniqueImages = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($c in $ctrs) {
        [void]$uniqueImages.Add($c.Image)

        if (-not $hitsByImage.ContainsKey($c.Image)) {
            $imgHits = @()
            if ($useTrivy) {
                $tHits = Invoke-TrivyImageScan -Image $c.Image -CacheDir $CacheDir -NoCache:$NoCache
                if ($null -ne $tHits) {
                    $imgHits = @($tHits)
                    $c.ScanNote = 'Tarandı (trivy)'
                }
                else {
                    $c.ScanNote = 'Trivy imajı tarayamadı'
                }
            }
            else {
                if ($c.Ecosystem -and $c.Packages -and @($c.Packages).Count -gt 0) {
                    $imgHits = @(Invoke-OsvContainerPackageScan -Packages @($c.Packages) -Ecosystem $c.Ecosystem -CacheDir $CacheDir -NoCache:$NoCache)
                    $c.ScanNote = "Tarandı ($scannerEngine, $($c.PackageCount) paket)"
                }
            }
            $hitsByImage[$c.Image] = $imgHits
        }
        else {
            if ($useTrivy) { $c.ScanNote = 'Tarandı (trivy)' }
        }

        $remHint = if ($c.Runtime -eq 'kubernetes') {
            'İmajı güncelleyip rollout yapın (kubectl set image / rollout restart)'
        }
        else {
            "İmajı güncelleyip konteyneri yeniden oluşturun ($($c.Runtime) pull + recreate)"
        }

        foreach ($h in @($hitsByImage[$c.Image])) {
            if ($CveId -and ($h.CVE -notlike "*$CveId*")) { continue }
            $findings.Add([PSCustomObject]@{
                    Runtime          = $c.Runtime
                    Container        = $c.Name
                    Image            = $c.Image
                    CVE              = $h.CVE
                    Severity         = $h.Severity
                    Package          = $h.Package
                    InstalledVersion = $h.InstalledVersion
                    FixedVersion     = $h.FixedVersion
                    Scanner          = $scannerEngine
                    Remediation      = $remHint
                })
        }
    }

    $sortedFindings = @($findings | Sort-Object -Property @{
            Expression = {
                switch ($_.Severity) {
                    'Critical'  { 0 }
                    'Important' { 1 }
                    'Moderate'  { 2 }
                    'Low'       { 3 }
                    default     { 4 }
                }
            }
        }, CVE)

    $critCount = @($sortedFindings | Where-Object { $_.Severity -eq 'Critical' }).Count
    $impCount = @($sortedFindings | Where-Object { $_.Severity -eq 'Important' }).Count

    return [PSCustomObject]@{
        Runtimes        = @($inv.Runtimes)
        Scanner         = $scannerEngine
        TotalContainers = $ctrs.Count
        UniqueImages    = $uniqueImages.Count
        TotalCves       = $sortedFindings.Count
        CriticalCount   = $critCount
        ImportantCount  = $impCount
        Containers      = $ctrs
        Findings        = $sortedFindings
    }
}

function Show-ContainerCveReport {
    <#
    .SYNOPSIS
        Konteyner ve Kubernetes CVE tarama sonuçlarını konsolda listeler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$ContainerReport,

        [Parameter()]
        [int]$MaxRows = 0
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    $dash = '-' * 68

    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '             CONTAINER & KUBERNETES CVE AUDIT REPORT                    ' -ForegroundColor White
    }
    else {
        Write-Host '            KONTEYNER & KUBERNETES CVE DENETİM RAPORU                   ' -ForegroundColor White
    }
    Write-Host $line -ForegroundColor Cyan

    if ($ContainerReport.TotalContainers -eq 0) {
        if ($isEn) { Write-Host '  [INFO] No running Docker / Podman / Kubernetes containers detected.' -ForegroundColor DarkGray }
        else { Write-Host '  [BİLGİ] Çalışan Docker / Podman / Kubernetes konteyneri tespit edilmedi.' -ForegroundColor DarkGray }
        Write-Host $line -ForegroundColor Cyan
        Write-Host ''
        return
    }

    $rtStr = if ($ContainerReport.Runtimes -and @($ContainerReport.Runtimes).Count -gt 0) { $ContainerReport.Runtimes -join ', ' } else { '-' }
    if ($isEn) {
        Write-Host ("  Runtimes          : {0}  |  Scanner: {1}" -f $rtStr, $ContainerReport.Scanner) -ForegroundColor White
        Write-Host ("  Running Containers: {0} ({1} unique images)  |  CVEs: {2} (Critical: {3}, Important: {4})" -f `
                $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $ContainerReport.TotalCves, $ContainerReport.CriticalCount, $ContainerReport.ImportantCount) -ForegroundColor White
        Write-Host ''
        Write-Host '  [Running Container / Pod Inventory]' -ForegroundColor Yellow
        Write-Host ("  {0,-11} {1,-20} {2,-24} {3}" -f 'RUNTIME', 'CONTAINER / POD', 'IMAGE', 'STATUS / NOTE') -ForegroundColor Gray
    }
    else {
        Write-Host ("  Ortamlar          : {0}  |  Tarayıcı: {1}" -f $rtStr, $ContainerReport.Scanner) -ForegroundColor White
        Write-Host ("  Çalışan Konteyner : {0} ({1} benzersiz imaj)  |  CVE: {2} (Critical: {3}, Important: {4})" -f `
                $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $ContainerReport.TotalCves, $ContainerReport.CriticalCount, $ContainerReport.ImportantCount) -ForegroundColor White
        Write-Host ''
        Write-Host '  [Çalışan Konteyner / Pod Envanteri]' -ForegroundColor Yellow
        Write-Host ("  {0,-11} {1,-20} {2,-24} {3}" -f 'ORTAM', 'KONTEYNER / POD', 'İMAJ', 'DURUM / NOT') -ForegroundColor Gray
    }
    Write-Host ('  ' + $dash) -ForegroundColor DarkGray

    foreach ($c in @($ContainerReport.Containers)) {
        $nShort = if ($c.Name.Length -gt 19) { $c.Name.Substring(0, 16) + '...' } else { $c.Name }
        $iShort = if ($c.Image.Length -gt 23) { $c.Image.Substring(0, 20) + '...' } else { $c.Image }
        $ntShort = if ($c.ScanNote.Length -gt 30) { $c.ScanNote.Substring(0, 27) + '...' } else { $c.ScanNote }
        Write-Host ("  {0,-11} " -f $c.Runtime) -NoNewline -ForegroundColor Cyan
        Write-Host ("{0,-20} " -f $nShort) -NoNewline -ForegroundColor White
        Write-Host ("{0,-24} " -f $iShort) -NoNewline -ForegroundColor Yellow
        Write-Host $ntShort -ForegroundColor DarkGray
    }

    $finds = @($ContainerReport.Findings)
    if ($finds.Count -gt 0) {
        Write-Host ''
        if ($isEn) {
            Write-Host '  [Detected Container CVE Findings]' -ForegroundColor Red
            Write-Host ("  {0,-16} {1,-10} {2,-16} {3,-18} {4}" -f 'CVE ID', 'SEVERITY', 'PACKAGE', 'IMAGE', 'FIXED VERSION') -ForegroundColor Gray
        }
        else {
            Write-Host '  [Tespit Edilen Konteyner CVE Bulguları]' -ForegroundColor Red
            Write-Host ("  {0,-16} {1,-10} {2,-16} {3,-18} {4}" -f 'CVE KODU', 'ÖNEM', 'PAKET', 'İMAJ', 'ÇÖZÜM SÜRÜMÜ') -ForegroundColor Gray
        }
        Write-Host ('  ' + $dash) -ForegroundColor DarkGray

        $shown = 0
        foreach ($f in $finds) {
            if ($MaxRows -gt 0 -and $shown -ge $MaxRows) {
                if ($isEn) { Write-Host ("  ... and {0} more container CVE(s)." -f ($finds.Count - $shown)) -ForegroundColor DarkGray }
                else { Write-Host ("  ... ve {0} konteyner CVE daha." -f ($finds.Count - $shown)) -ForegroundColor DarkGray }
                break
            }
            $sc = switch ($f.Severity) { 'Critical' { 'Red' } 'Important' { 'Yellow' } default { 'Gray' } }
            $pShort = if ($f.Package.Length -gt 15) { $f.Package.Substring(0, 12) + '...' } else { $f.Package }
            $imShort = if ($f.Image.Length -gt 17) { $f.Image.Substring(0, 14) + '...' } else { $f.Image }
            $fxShort = if ($f.FixedVersion.Length -gt 18) { $f.FixedVersion.Substring(0, 15) + '...' } else { $f.FixedVersion }

            Write-Host ("  {0,-16} " -f $f.CVE) -NoNewline -ForegroundColor White
            Write-Host ("{0,-10} " -f $f.Severity) -NoNewline -ForegroundColor $sc
            Write-Host ("{0,-16} " -f $pShort) -NoNewline -ForegroundColor Cyan
            Write-Host ("{0,-18} " -f $imShort) -NoNewline -ForegroundColor Yellow
            Write-Host $fxShort -ForegroundColor Green
            $shown++
        }

        Write-Host ''
        if ($isEn) {
            Write-Host '  [i] Containers are immutable; packages are not upgraded inside running containers.' -ForegroundColor DarkGray
            Write-Host '      Update images and redeploy containers/pods (pull + recreate / rollout).' -ForegroundColor DarkGray
        }
        else {
            Write-Host '  [i] Konteynerler immutable yapıda olduğundan içlerinde paket güncellemesi yapılmaz;' -ForegroundColor DarkGray
            Write-Host '      imajları güncelleyip konteyner/pod yeniden dağıtılmalıdır (pull + recreate / rollout).' -ForegroundColor DarkGray
        }
    }
    else {
        Write-Host ''
        if ($isEn) { Write-Host '  [OK] No missing CVE entries detected in scanned container images.' -ForegroundColor Green }
        else { Write-Host '  [OK] Taranan konteyner imajlarında eksik CVE kaydı tespit edilmedi.' -ForegroundColor Green }
    }

    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
}

function Get-ContainerMethodLabel {
    param([string]$Method)
    $isEn = ($env:SK_LANG -eq 'en')
    if ($isEn) {
        switch ($Method) {
            'docker-compose'    { 'Docker Compose (Auto)' }
            'k8s-rollout'       { 'Kubernetes Rollout (Auto)' }
            'podman-autoupdate' { 'Podman Auto-Update (Auto)' }
            'docker-standalone' { 'Standalone Docker (Safe Pull)' }
            'podman-standalone' { 'Standalone Podman (Safe Pull)' }
            default             { 'Manual / Rebuild Required' }
        }
    }
    else {
        switch ($Method) {
            'docker-compose'    { 'Docker Compose (Otomatik)' }
            'k8s-rollout'       { 'Kubernetes Rollout (Otomatik)' }
            'podman-autoupdate' { 'Podman Auto-Update (Otomatik)' }
            'docker-standalone' { 'Tekil Docker (Güvenli Pull)' }
            'podman-standalone' { 'Tekil Podman (Güvenli Pull)' }
            default             { 'Manuel / Rebuild Gerekli' }
        }
    }
}

function Resolve-ContainerUpdateTargets {
    <#
    .SYNOPSIS
        CVE tespit edilen her konteyner için güvenli güncelleme yöntemini (Compose / K8s Rollout / Podman / Standalone) belirler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$ContainerReport
    )

    $targets = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    if (-not $ContainerReport -or -not $ContainerReport.Findings -or @($ContainerReport.Findings).Count -eq 0) {
        return @($targets)
    }

    $cveCountByKey = @{}
    foreach ($f in @($ContainerReport.Findings)) {
        $k = "$($f.Runtime)|$($f.Container)"
        if ($cveCountByKey.ContainsKey($k)) { $cveCountByKey[$k]++ } else { $cveCountByKey[$k] = 1 }
    }

    $seenWorkload = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($c in @($ContainerReport.Containers)) {
        $ck = "$($c.Runtime)|$($c.Name)"
        if (-not $cveCountByKey.ContainsKey($ck)) { continue }
        $cnt = [int]$cveCountByKey[$ck]

        $method = 'manual'
        $meta = @{}
        $displayName = $c.Name

        if ($c.Runtime -eq 'docker') {
            $insp = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "inspect --format `"{{index .Config.Labels \`"com.docker.compose.project.working_dir\`"}}|{{index .Config.Labels \`"com.docker.compose.project.config_files\`"}}|{{index .Config.Labels \`"com.docker.compose.service\`"}}|{{.Image}}|{{index .Config.Labels \`"com.docker.compose.project\`"}}|{{index .Config.Labels \`"com.docker.compose.project.environment_file\`"}}`" $($c.ContainerId)" -TimeoutSeconds 8
            $wdir = ''; $cfiles = ''; $csvc = ''; $curImgId = ''; $cproj = ''; $cenvfiles = ''
            if ($insp.Success -and $insp.StdOut) {
                $parts = $insp.StdOut.Trim() -split '\|'
                if ($parts.Count -ge 1) { $wdir = $parts[0].Trim() }
                if ($parts.Count -ge 2) { $cfiles = $parts[1].Trim() }
                if ($parts.Count -ge 3) { $csvc = $parts[2].Trim() }
                if ($parts.Count -ge 4) { $curImgId = $parts[3].Trim() }
                if ($parts.Count -ge 5) { $cproj = $parts[4].Trim() }
                if ($parts.Count -ge 6) { $cenvfiles = $parts[5].Trim() }
            }

            if ($wdir -and $csvc -and (Test-Path -Path $wdir -PathType Container)) {
                if (-not $seenWorkload.Add("compose|$wdir|$csvc")) { continue }
                $method = 'docker-compose'
                $meta = @{ WorkDir = $wdir; ConfigFiles = $cfiles; Service = $csvc; OldImageId = $curImgId; Project = $cproj; EnvFiles = $cenvfiles }
                $displayName = "$csvc ($($c.Name))"
            }
            else {
                if (-not $seenWorkload.Add("docker|$($c.ContainerId)")) { continue }
                $method = 'docker-standalone'
                $meta = @{ OldImageId = $curImgId }
            }
        }
        elseif ($c.Runtime -eq 'kubernetes') {
            $kParts = $c.ContainerId -split '/'
            $kNs = $kParts[0]
            $kPod = if ($kParts.Count -ge 2) { $kParts[1] } else { '' }
            $ownRes = Invoke-CtrProcessWithTimeout -FileName 'kubectl' -Arguments "get pod -n $kNs $kPod --request-timeout=5s -o jsonpath=`"{.metadata.ownerReferences[0].kind}|{.metadata.ownerReferences[0].name}`"" -TimeoutSeconds 8
            $ownKind = ''; $ownName = ''
            if ($ownRes.Success -and $ownRes.StdOut) {
                $op = $ownRes.StdOut.Trim() -split '\|'
                if ($op.Count -ge 2) { $ownKind = $op[0].Trim(); $ownName = $op[1].Trim() }
            }

            if ($ownKind -eq 'ReplicaSet' -and $ownName) {
                $rsRes = Invoke-CtrProcessWithTimeout -FileName 'kubectl' -Arguments "get rs -n $kNs $ownName --request-timeout=5s -o jsonpath=`"{.metadata.ownerReferences[0].kind}|{.metadata.ownerReferences[0].name}`"" -TimeoutSeconds 8
                if ($rsRes.Success -and $rsRes.StdOut) {
                    $rp = $rsRes.StdOut.Trim() -split '\|'
                    if ($rp.Count -ge 2 -and $rp[0].Trim() -eq 'Deployment' -and $rp[1].Trim()) {
                        $ownKind = 'Deployment'
                        $ownName = $rp[1].Trim()
                    }
                }
            }

            if ($ownKind -in @('Deployment', 'StatefulSet', 'DaemonSet') -and $ownName) {
                if (-not $seenWorkload.Add("k8s|$kNs|$ownKind|$ownName")) { continue }
                $method = 'k8s-rollout'
                $meta = @{ Namespace = $kNs; Kind = $ownKind; Name = $ownName }
                $displayName = "$kNs/$ownKind/$ownName"
            }
            else {
                if (-not $seenWorkload.Add("k8s-pod|$kNs|$kPod")) { continue }
                $method = 'k8s-manual'
                $meta = @{ Namespace = $kNs; Pod = $kPod }
            }
        }
        elseif ($c.Runtime -eq 'podman') {
            $pAuto = Invoke-CtrProcessWithTimeout -FileName 'podman' -Arguments "inspect --format `"{{index .Config.Labels \`"io.containers.autoupdate\`"}}`" $($c.ContainerId)" -TimeoutSeconds 8
            $autoVal = if ($pAuto.Success) { $pAuto.StdOut.Trim() } else { '' }
            if ($autoVal -in @('registry', 'local')) {
                if (-not $seenWorkload.Add('podman-auto')) { continue }
                $method = 'podman-autoupdate'
                $meta = @{ ContainerId = $c.ContainerId }
            }
            else {
                $pImg = Invoke-CtrProcessWithTimeout -FileName 'podman' -Arguments "inspect --format `"{{.Image}}`" $($c.ContainerId)" -TimeoutSeconds 8
                $method = 'podman-standalone'
                $meta = @{ OldImageId = if ($pImg.Success) { $pImg.StdOut.Trim() } else { '' } }
            }
        }

        $targets.Add([PSCustomObject]@{
                Runtime     = $c.Runtime
                ContainerId = $c.ContainerId
                Name        = $displayName
                Image       = $c.Image
                CveCount    = $cnt
                Method      = $method
                MethodLabel = (Get-ContainerMethodLabel -Method $method)
                Meta        = $meta
            })
    }

    return @($targets)
}

function Confirm-ContainerUpdates {
    <#
    .SYNOPSIS
        CVE tespit edilen konteyner ve Kubernetes iş yükleri için güncelleme onayı alır.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject[]]$Targets
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $list = @($Targets | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) {
        Write-Host ''
        if ($isEn) { Write-Host '  [OK] No vulnerable running containers/pods found to update.' -ForegroundColor Green }
        else { Write-Host '  [OK] Güncellenecek CVE kodlu çalışan konteyner/pod bulunmadı.' -ForegroundColor Green }
        Write-Host ''
        return $false
    }

    $line = '=' * 72
    $dash = '-' * 68
    Write-Host ''
    Write-Host $line -ForegroundColor Yellow
    if ($isEn) {
        Write-Host '          CONTAINER & KUBERNETES AUTO-UPDATE CONFIRMATION               ' -ForegroundColor White
        Write-Host $line -ForegroundColor Yellow
        Write-Host ("  {0,-22} {1,-18} {2,-6} {3}" -f 'CONTAINER / WORKLOAD', 'IMAGE', 'CVE', 'UPDATE METHOD') -ForegroundColor Gray
    }
    else {
        Write-Host '         KONTEYNER & KUBERNETES OTOMATİK GÜNCELLEME ONAYI              ' -ForegroundColor White
        Write-Host $line -ForegroundColor Yellow
        Write-Host ("  {0,-22} {1,-18} {2,-6} {3}" -f 'KONTEYNER / İŞ YÜKÜ', 'İMAJ', 'CVE', 'GÜNCELLEME YÖNTEMİ') -ForegroundColor Gray
    }
    Write-Host ('  ' + $dash) -ForegroundColor DarkGray

    foreach ($t in $list) {
        $nShort = if ($t.Name.Length -gt 21) { $t.Name.Substring(0, 18) + '...' } else { $t.Name }
        $iShort = if ($t.Image.Length -gt 17) { $t.Image.Substring(0, 14) + '...' } else { $t.Image }
        $mCol = if ($t.Method -in @('docker-compose', 'k8s-rollout', 'podman-autoupdate')) { 'Green' } else { 'Yellow' }
        Write-Host ("  {0,-22} " -f $nShort) -NoNewline -ForegroundColor White
        Write-Host ("{0,-18} " -f $iShort) -NoNewline -ForegroundColor Cyan
        Write-Host ("{0,-6} " -f $t.CveCount) -NoNewline -ForegroundColor Red
        Write-Host $t.MethodLabel -ForegroundColor $mCol
    }

    Write-Host ''
    if ($isEn) {
        Write-Host '  [i] Docker Compose / Kubernetes / Podman Auto-Update workloads are updated with zero data loss.' -ForegroundColor DarkGray
        Write-Host '  [i] Standalone (docker run) containers are not deleted; new images are checked and pulled.' -ForegroundColor DarkGray
    }
    else {
        Write-Host '  [i] Docker Compose / Kubernetes / Podman Auto-Update iş yükleri sıfır veri kaybıyla güncellenir.' -ForegroundColor DarkGray
        Write-Host '  [i] Tekil (docker run) konteynerler silinmez; yeni imaj kontrol edilip indirilir.' -ForegroundColor DarkGray
    }
    Write-Host ''

    while ($true) {
        if ($isEn) {
            Write-Host '  Do you want to start updating the vulnerable containers/workloads above? (Y/N): ' -NoNewline -ForegroundColor Yellow
        }
        else {
            Write-Host '  Yukarıdaki CVE kodlu konteyner/iş yükleri için güncellemeyi başlatmak istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow
        }
        $ans = Read-Host
        if ($null -eq $ans) { return $false }
        $up = $ans.Trim().ToUpperInvariant()
        if ($up -in @('E', 'EVET', 'Y', 'YES')) { Write-Host ''; return $true }
        if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
            Write-Host ''
            if ($isEn) { Write-Host '  [INFO] Container update cancelled.' -ForegroundColor Yellow }
            else { Write-Host '  [BİLGİ] Konteyner güncellemesi iptal edildi.' -ForegroundColor Yellow }
            Write-Host ''
            return $false
        }
        if ($isEn) { Write-Host '  Please enter Y (Yes) or N (No).' -ForegroundColor Red }
        else { Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red }
    }
}

function Test-ContainerRunningAfterUpdate {
    <#
    .SYNOPSIS
        Güncellenen veya yeniden başlatılan konteyner / Kubernetes iş yükünün gerçekten çalışır durumda olduğunu doğrular.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Method,

        [Parameter()]
        [hashtable]$Meta = @{},

        [Parameter()]
        [string]$ContainerId = '',

        [Parameter()]
        [string]$Name = '',

        [Parameter()]
        [int]$MaxAttempts = 3
    )

    if ($MaxAttempts -lt 1) { $MaxAttempts = 1 }

    switch ($Method) {
        'docker-compose' {
            $wdir = if ($Meta -and $Meta.ContainsKey('WorkDir')) { [string]$Meta.WorkDir } else { '' }
            $csvc = if ($Meta -and $Meta.ContainsKey('Service')) { [string]$Meta.Service } else { '' }
            $wdirNorm = ($wdir -replace '\\', '/').TrimEnd('/').ToLowerInvariant()
            $lastState = 'ÇALIŞMIYOR'

            for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
                if ($MaxAttempts -gt 1) { Start-Sleep -Seconds 1 }
                $psArgs = "ps --filter `"label=com.docker.compose.service=$csvc`" --filter `"status=running`" --format `"{{.Label \`"com.docker.compose.project.working_dir\`"}}|{{.Status}}`""
                $psRes = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments $psArgs -TimeoutSeconds 8
                if ($psRes.Success -and $psRes.StdOut) {
                    $lines = @($psRes.StdOut -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
                    $matchedStatus = ''
                    $fallbackStatus = ''
                    foreach ($ln in $lines) {
                        $parts = $ln -split '\|', 2
                        if ($parts.Count -eq 2) {
                            $rowWdir = ($parts[0].Trim() -replace '\\', '/').TrimEnd('/').ToLowerInvariant()
                            $rowSt = $parts[1].Trim()
                            if ($wdirNorm -and $rowWdir -eq $wdirNorm) {
                                $matchedStatus = $rowSt
                                break
                            }
                            if (-not $fallbackStatus) { $fallbackStatus = $rowSt }
                        }
                        else {
                            if (-not $fallbackStatus) { $fallbackStatus = $ln.Trim() }
                        }
                    }

                    $activeStatus = if ($matchedStatus) { $matchedStatus } elseif (-not $wdirNorm) { $fallbackStatus } else { '' }
                    if (-not $activeStatus -and $fallbackStatus -and $lines.Count -eq 1) {
                        # Bazı ortamlarda working_dir etiketi boş/farklı formatta gelebilir
                        $activeStatus = $fallbackStatus
                    }

                    if ($activeStatus) {
                        if ($activeStatus -match '(?i)unhealthy') {
                            $lastState = if ($env:SK_LANG -eq 'en') { 'UNHEALTHY' } else { 'SAĞLIKSIZ (Unhealthy)' }
                        }
                        elseif ($activeStatus -match '(?i)restarting') {
                            $lastState = if ($env:SK_LANG -eq 'en') { 'NOT RUNNING (Restarting)' } else { 'ÇALIŞMIYOR (Restarting)' }
                        }
                        else {
                            return [PSCustomObject]@{ Running = $true; Label = $(if ($env:SK_LANG -eq 'en') { 'Running (Verified)' } else { 'Çalışıyor (Doğrulandı)' }) }
                        }
                    }
                    else {
                        $lastState = 'ÇALIŞMIYOR'
                    }
                }
                else {
                    $lastState = 'ÇALIŞMIYOR'
                }
            }

            return [PSCustomObject]@{ Running = $false; Label = $lastState }
        }

        'k8s-rollout' {
            $kNs = if ($Meta -and $Meta.ContainsKey('Namespace')) { [string]$Meta.Namespace } else { 'default' }
            $kKind = if ($Meta -and $Meta.ContainsKey('Kind')) { [string]$Meta.Kind } else { 'Deployment' }
            $kName = if ($Meta -and $Meta.ContainsKey('Name')) { [string]$Meta.Name } else { '' }
            $lastLabel = 'ÇALIŞMIYOR (0/0 Pod Ready)'

            for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
                if ($attempt -gt 1) { Start-Sleep -Seconds 1 }
                $jp = if ($kKind -eq 'DaemonSet') {
                    '{.status.numberReady}|{.status.desiredNumberScheduled}'
                }
                else {
                    '{.status.readyReplicas}|{.status.replicas}'
                }

                $kRes = Invoke-CtrProcessWithTimeout -FileName 'kubectl' -Arguments "get $kKind $kName -n $kNs --request-timeout=8s -o jsonpath=`"$jp`"" -TimeoutSeconds 10
                if ($kRes.Success -and $kRes.StdOut) {
                    $kp = $kRes.StdOut.Trim() -split '\|'
                    $ready = 0; $desired = 0
                    if ($kp.Count -ge 1 -and $kp[0].Trim() -match '^\d+$') { $ready = [int]$kp[0].Trim() }
                    if ($kp.Count -ge 2 -and $kp[1].Trim() -match '^\d+$') { $desired = [int]$kp[1].Trim() }

                    if ($ready -gt 0 -and $ready -ge $desired) {
                        return [PSCustomObject]@{ Running = $true; Label = $(if ($env:SK_LANG -eq 'en') { "Running ({0}/{1} Pod Ready)" -f $ready, $desired } else { "Çalışıyor ({0}/{1} Pod Ready)" -f $ready, $desired }) }
                    }
                    $lastLabel = if ($env:SK_LANG -eq 'en') { "NOT RUNNING ({0}/{1} Pod Ready)" -f $ready, $desired } else { "ÇALIŞMIYOR ({0}/{1} Pod Ready)" -f $ready, $desired }
                }
                else {
                    $lastLabel = 'ÇALIŞMIYOR (Pod durumu alınamadı)'
                }
            }

            return [PSCustomObject]@{ Running = $false; Label = $lastLabel }
        }

        { $_ -in @('podman-autoupdate', 'podman-standalone', 'docker-standalone') } {
            $cli = if ($Method -like 'podman*') { 'podman' } else { 'docker' }
            $cid = if ($ContainerId) { $ContainerId } elseif ($Meta -and $Meta.ContainsKey('ContainerId')) { [string]$Meta.ContainerId } else { '' }
            if (-not $cid) {
                return [PSCustomObject]@{ Running = $false; Label = $(if ($env:SK_LANG -eq 'en') { 'Unverified' } else { 'Doğrulanamadı' }) }
            }

            $lastLabel = if ($env:SK_LANG -eq 'en') { 'NOT RUNNING' } else { 'ÇALIŞMIYOR' }
            for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
                if ($attempt -gt 1) { Start-Sleep -Seconds 1 }
                $ir = Invoke-CtrProcessWithTimeout -FileName $cli -Arguments "inspect --format `"{{.State.Running}}|{{.State.Status}}`" $cid" -TimeoutSeconds 8
                if ($ir.Success -and $ir.StdOut) {
                    $ip = $ir.StdOut.Trim() -split '\|'
                    $isRun = ($ip.Count -ge 1 -and $ip[0].Trim().ToLowerInvariant() -eq 'true')
                    $stTxt = if ($ip.Count -ge 2) { $ip[1].Trim() } else { '' }
                    if ($isRun) {
                        return [PSCustomObject]@{ Running = $true; Label = $(if ($env:SK_LANG -eq 'en') { 'Running (Verified)' } else { 'Çalışıyor (Doğrulandı)' }) }
                    }
                    $lastLabel = if ($stTxt) { if ($env:SK_LANG -eq 'en') { "NOT RUNNING ($stTxt)" } else { "ÇALIŞMIYOR ($stTxt)" } } else { if ($env:SK_LANG -eq 'en') { 'NOT RUNNING' } else { 'ÇALIŞMIYOR' } }
                }
                else {
                    $lastLabel = 'ÇALIŞMIYOR'
                }
            }

            return [PSCustomObject]@{ Running = $false; Label = $lastLabel }
        }

        default {
            return [PSCustomObject]@{ Running = $false; Label = '-' }
        }
    }
}

function Invoke-ComposeServiceOsPatch {
    <#
    .SYNOPSIS
        Sabit tag / upstream yama almayan Docker Compose servisinin taban OS paketlerini
        docker-compose.yml veya proje dizinine hiç dosya bırakmadan yerinde yamar; çalışmazsa geri alır.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$WorkDir,
        [Parameter()][string]$Project = '',
        [Parameter(Mandatory = $true)][string]$Service,
        [Parameter(Mandatory = $true)][string]$ContainerId,
        [Parameter(Mandatory = $true)][string]$Image,
        [Parameter()][string]$UpstreamId = '',
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter()][string]$Prefix = '',
        [Parameter()][string]$CleanArgs = '',
        [Parameter(Mandatory = $true)][hashtable]$Meta
    )

    $isEnPatch = ($env:SK_LANG -eq 'en')
    if (-not $Image -or ($Image -match '^[0-9a-f]{12,64}$') -or ($Image -like 'sha256:*')) {
        return [PSCustomObject]@{ Success = $false; RolledBack = $false; PatchedTag = ''; Health = ''; Error = $(if ($isEnPatch) { 'In-place OS patching is not supported for untagged raw image IDs' } else { 'Etiketsiz ham imaj ID için yerinde OS yaması desteklenmiyor' }) }
    }

    $usrRes = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "inspect --format `"{{.Config.User}}`" $ContainerId" -TimeoutSeconds 8
    $origUser = if ($usrRes.Success) { $usrRes.StdOut.Trim() } else { '' }

    $safeProj = (($Project -replace '[^a-zA-Z0-9._-]', '-').Trim('-')).ToLowerInvariant()
    if (-not $safeProj) { $safeProj = 'local' }
    $safeSvc = (($Service -replace '[^a-zA-Z0-9._-]', '-').Trim('-')).ToLowerInvariant()
    if (-not $safeSvc) { $safeSvc = 'svc' }
    $backupTag = "sk-backup/$safeProj-${safeSvc}:pre-patch"

    $srcRef = if ($UpstreamId) { $UpstreamId } else { $Image }
    $tagRes = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "tag $srcRef $backupTag" -TimeoutSeconds 15
    if (-not $tagRes.Success) {
        $tagRes = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "tag $Image $backupTag" -TimeoutSeconds 15
        if (-not $tagRes.Success) {
            return [PSCustomObject]@{ Success = $false; RolledBack = $false; PatchedTag = ''; Health = ''; Error = $(if ($isEnPatch) { "Failed to back up original image ($Image)" } else { "Orijinal imaj yedeklenemedi ($Image)" }) }
        }
    }

    $patchDir = Join-Path -Path $env:TEMP -ChildPath ("sk_patch_${safeSvc}_" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $patchDir -Force | Out-Null

    try {
        $dfLines = @(
            "FROM $backupTag"
            'LABEL sk.checker.patched="true"'
            "LABEL sk.checker.upstream_id=`"$UpstreamId`""
            'USER root'
            'RUN set -e; if command -v apt-get >/dev/null 2>&1; then export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get -y --no-install-recommends upgrade && rm -rf /var/lib/apt/lists/*; elif command -v apk >/dev/null 2>&1; then apk update && apk upgrade --no-cache; elif command -v dnf >/dev/null 2>&1; then dnf -y upgrade --refresh && dnf clean all; elif command -v microdnf >/dev/null 2>&1; then microdnf -y update && microdnf clean all; elif command -v yum >/dev/null 2>&1; then yum -y update && yum clean all; else echo "SK_NO_PKG_MGR" >&2; exit 42; fi'
        )
        if ($origUser) { $dfLines += "USER $origUser" }
        [System.IO.File]::WriteAllText((Join-Path $patchDir 'Dockerfile'), ($dfLines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

        if ($isEnPatch) { Write-Host ("      [*] Pinned tag / no upstream patch; auto-patching base OS packages for {0} ({1})..." -f $Service, $Image) -ForegroundColor Cyan }
        else { Write-Host ("      [*] Sabit tag / upstream yama yok; {0} taban OS paketleri otomatik yamalanıyor ({1})..." -f $Service, $Image) -ForegroundColor Cyan }
        $bRes = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "build --no-cache -t $Image `"$patchDir`"" -TimeoutSeconds 300
        if (-not $bRes.Success) {
            $null = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "rmi $backupTag" -TimeoutSeconds 10
            $errMsg = if ($bRes.StdErr -match 'SK_NO_PKG_MGR') { if ($isEnPatch) { 'Distroless / image without a package manager' } else { 'Distroless/paket yöneticisi olmayan imaj' } } else { (($bRes.StdErr -replace '[\r\n]+', ' ').Trim()) }
            if ($errMsg.Length -gt 120) { $errMsg = $errMsg.Substring(0, 117) + '...' }
            return [PSCustomObject]@{ Success = $false; RolledBack = $false; PatchedTag = ''; Health = ''; Error = $errMsg }
        }

        $pUpArgs = ("$Prefix$CleanArgs up -d --no-deps --force-recreate $Service").Trim()
        $pUpRes = Invoke-CtrProcessWithTimeout -FileName $Exe -Arguments $pUpArgs -TimeoutSeconds 90 -WorkingDirectory $WorkDir
        if ($pUpRes.Success) {
            $chk = Test-ContainerRunningAfterUpdate -Method 'docker-compose' -Meta $Meta -ContainerId $ContainerId -Name $Service
            if ($chk.Running) {
                $null = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "rmi $backupTag" -TimeoutSeconds 10
                return [PSCustomObject]@{ Success = $true; RolledBack = $false; PatchedTag = $Image; Health = $chk.Label; Error = '' }
            }
            $failReason = if ($isEnPatch) { "Patched container failed to stay running ($($chk.Label)); rolled back to original image" } else { "Yamalı konteyner ayakta kalamadı ($($chk.Label)); orijinal imaja geri alındı" }
        }
        else {
            $failReason = if ($isEnPatch) { "Failed to start patched service: $(($pUpRes.StdErr -replace '[\r\n]+', ' ').Trim())" } else { "Yamalı servis başlatılamadı: $(($pUpRes.StdErr -replace '[\r\n]+', ' ').Trim())" }
        }

        # Otomatik geri alma (rollback)
        if ($isEnPatch) { Write-Host ("      [WARN] Failed to start patched {0}; rolling back to original image..." -f $Service) -ForegroundColor Yellow }
        else { Write-Host ("      [UYARI] {0} yamalı sürüm başlatılamadı; orijinal imaja geri alınıyor..." -f $Service) -ForegroundColor Yellow }
        $null = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "tag $backupTag $Image" -TimeoutSeconds 15
        $rbArgs = ("$Prefix$CleanArgs up -d --no-deps --force-recreate $Service").Trim()
        $null = Invoke-CtrProcessWithTimeout -FileName $Exe -Arguments $rbArgs -TimeoutSeconds 90 -WorkingDirectory $WorkDir
        $null = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "rmi $backupTag" -TimeoutSeconds 10
        $rbChk = Test-ContainerRunningAfterUpdate -Method 'docker-compose' -Meta $Meta -ContainerId $ContainerId -Name $Service -MaxAttempts 1
        $rbHealth = if ($rbChk.Running) { 'Geri Alındı (Çalışıyor)' } else { $rbChk.Label }
        return [PSCustomObject]@{ Success = $false; RolledBack = $true; PatchedTag = ''; Health = $rbHealth; Error = $failReason }
    }
    finally {
        if (Test-Path -Path $patchDir) { Remove-Item -Path $patchDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Update-VulnerableContainers {
    <#
    .SYNOPSIS
        CVE tespit edilen konteynerleri güvenli yöntemle günceller ve sonrasında çalışır durumda olduğunu doğrular (-WhatIfInstall destekli).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject[]]$Targets,

        [Parameter()]
        [switch]$WhatIfInstall
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $results = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $okCnt = 0
    $manualCnt = 0
    $failCnt = 0

    $hasComposeV2 = $false
    if (Get-Command -Name 'docker' -ErrorAction SilentlyContinue) {
        $cv = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments 'compose version' -TimeoutSeconds 5
        if ($cv.Success) { $hasComposeV2 = $true }
    }

    foreach ($t in @($Targets)) {
        if ($null -eq $t) { continue }

        if ($t.Method -eq 'docker-compose') {
            $wdir = [string]$t.Meta.WorkDir
            $cfiles = [string]$t.Meta.ConfigFiles
            $csvc = [string]$t.Meta.Service
            $oldImgId = [string]$t.Meta.OldImageId
            $cproj = if ($t.Meta.ContainsKey('Project')) { [string]$t.Meta.Project } else { '' }
            $cenvfiles = if ($t.Meta.ContainsKey('EnvFiles')) { [string]$t.Meta.EnvFiles } else { '' }

            $fArgStr = ''
            if ($hasComposeV2 -and $wdir) {
                $fArgStr += " --project-directory `"$wdir`""
            }
            if ($cproj) {
                $fArgStr += " -p `"$cproj`""
            }
            if ($cenvfiles) {
                foreach ($cef in @($cenvfiles -split ',')) {
                    $cefTrim = $cef.Trim()
                    if ($cefTrim -and (Test-Path -Path $cefTrim -PathType Leaf)) {
                        $fArgStr += " --env-file `"$cefTrim`""
                    }
                }
            }
            if ($cfiles) {
                foreach ($cf in @($cfiles -split ',')) {
                    $cfTrim = $cf.Trim()
                    if ($cfTrim -and (Test-Path -Path $cfTrim -PathType Leaf)) {
                        $fArgStr += " -f `"$cfTrim`""
                    }
                }
            }

            $exe = if ($hasComposeV2) { 'docker' } elseif (Get-Command -Name 'docker-compose' -ErrorAction SilentlyContinue) { 'docker-compose' } else { '' }
            $prefix = if ($hasComposeV2) { 'compose' } else { '' }

            if ($WhatIfInstall) {
                $simExe = if ($exe) { "$exe $prefix".Trim() } else { 'docker compose' }
                if ($isEn) { Write-Host ("  [WHAT-IF] ({0}) {1}{2} pull {3} && up -d --no-deps {3}" -f $wdir, $simExe, $fArgStr, $csvc) -ForegroundColor Cyan }
                else { Write-Host ("  [TEST MODU] ({0}) {1}{2} pull {3} && up -d --no-deps {3}" -f $wdir, $simExe, $fArgStr, $csvc) -ForegroundColor Cyan }
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Simüle Edildi'; Health = 'Simülasyon'; Detail = "Test modu: compose pull + up -d ($csvc)" })
                $okCnt++
                continue
            }

            if (-not $exe) {
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Hata'; Health = 'Doğrulanamadı'; Detail = $(if ($isEn) { 'docker compose command not found' } else { 'docker compose komutu bulunamadı' }) })
                $failCnt++
                continue
            }

            if ($isEn) { Write-Host ("  [*] Updating Docker Compose service: {0} ({1})..." -f $csvc, $wdir) -ForegroundColor Cyan }
            else { Write-Host ("  [*] Docker Compose güncelleniyor: {0} ({1})..." -f $csvc, $wdir) -ForegroundColor Cyan }
            $pullArgs = ("$prefix$fArgStr pull $csvc").Trim()
            $upArgs = ("$prefix$fArgStr up -d --no-deps $csvc").Trim()
            $pullRes = Invoke-CtrProcessWithTimeout -FileName $exe -Arguments $pullArgs -TimeoutSeconds 120 -WorkingDirectory $wdir
            $pullOk = $pullRes.Success
            $pullMethod = 'compose-pull'

            if (-not $pullOk) {
                if ($pullRes.StdErr -match '(?i)build|does not have an image|pull access denied|manifest unknown|repository does not exist') {
                    $buildArgs = ("$prefix$fArgStr build --pull $csvc").Trim()
                    $buildRes = Invoke-CtrProcessWithTimeout -FileName $exe -Arguments $buildArgs -TimeoutSeconds 180 -WorkingDirectory $wdir
                    if ($buildRes.Success) {
                        $pullOk = $true
                        $pullMethod = 'compose-build'
                    }
                }
                if (-not $pullOk -and $t.Image -and ($t.Image -notmatch '^[0-9a-f]{12,64}$') -and ($t.Image -notlike 'sha256:*')) {
                    $dpRes = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "pull $($t.Image)" -TimeoutSeconds 120
                    if ($dpRes.Success) {
                        $pullOk = $true
                        $pullMethod = 'docker-pull'
                    }
                }
            }

            $upRes = if ($pullOk) { Invoke-CtrProcessWithTimeout -FileName $exe -Arguments $upArgs -TimeoutSeconds 90 -WorkingDirectory $wdir } else { $null }

            if ($pullOk -and $upRes -and $upRes.Success) {
                $chk = Test-ContainerRunningAfterUpdate -Method 'docker-compose' -Meta $t.Meta -ContainerId $t.ContainerId -Name $t.Name
                $newInsp = Invoke-CtrProcessWithTimeout -FileName 'docker' -Arguments "image inspect --format `"{{.Id}}`" $($t.Image)" -TimeoutSeconds 8
                $newId = if ($newInsp.Success) { $newInsp.StdOut.Trim() } else { '' }
                if (-not $chk.Running) {
                    if ($isEn) { Write-Host ("      [ERROR] {0} was updated but is NOT RUNNING ({1})!" -f $csvc, $chk.Label) -ForegroundColor Red }
                    else { Write-Host ("      [HATA] {0} güncellendi ancak şu anda ÇALIŞMIYOR ({1})!" -f $csvc, $chk.Label) -ForegroundColor Red }
                    $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Hata (Çalışmıyor)'; Health = $chk.Label; Detail = $(if ($isEn) { 'Container is not running after update' } else { 'Güncelleme sonrası konteyner çalışır durumda değil' }) })
                    $failCnt++
                }
                elseif (($pullMethod -eq 'compose-build') -or ($newId -and $oldImgId -and $newId -ne $oldImgId)) {
                    if ($isEn) { Write-Host ("      [OK] {0} updated with new image -> Verification: {1}." -f $csvc, $chk.Label) -ForegroundColor Green }
                    else { Write-Host ("      [OK] {0} yeni imajla güncellendi -> Doğrulama: {1}." -f $csvc, $chk.Label) -ForegroundColor Green }
                    $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Güncellendi'; Health = $chk.Label; Detail = $(if ($isEn) { 'Pulled new image and recreated service' } else { 'Yeni imaj çekildi ve servis yeniden oluşturuldu' }) })
                    $okCnt++
                }
                else {
                    $cleanArgStr = ''
                    if ($hasComposeV2 -and $wdir) { $cleanArgStr += " --project-directory `"$wdir`"" }
                    if ($cproj) { $cleanArgStr += " -p `"$cproj`"" }
                    if ($cenvfiles) {
                        foreach ($cef2 in @($cenvfiles -split ',')) {
                            $cef2T = $cef2.Trim()
                            if ($cef2T -and (Test-Path -Path $cef2T -PathType Leaf)) { $cleanArgStr += " --env-file `"$cef2T`"" }
                        }
                    }
                    if ($cfiles) {
                        foreach ($cf2 in @($cfiles -split ',')) {
                            $cf2T = $cf2.Trim()
                            if ($cf2T -and (Test-Path -Path $cf2T -PathType Leaf) -and ([System.IO.Path]::GetFileName($cf2T) -notlike 'docker-compose.sk-patched-*.yml')) {
                                $cleanArgStr += " -f `"$cf2T`""
                            }
                        }
                    }
                    $pRes = Invoke-ComposeServiceOsPatch -WorkDir $wdir -Project $cproj -Service $csvc -ContainerId $t.ContainerId -Image $t.Image -Exe $exe -Prefix $prefix -CleanArgs $cleanArgStr -Meta $t.Meta
                    if ($pRes.Success) {
                        if ($isEn) { Write-Host ("      [OK] Base OS packages auto-patched for {0} ({1}) -> Verification: {2}." -f $csvc, $pRes.PatchedTag, $pRes.Health) -ForegroundColor Green }
                        else { Write-Host ("      [OK] {0} taban OS paketleri otomatik yamalandı ({1}) -> Doğrulama: {2}." -f $csvc, $pRes.PatchedTag, $pRes.Health) -ForegroundColor Green }
                        $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Güncellendi'; Health = $pRes.Health; Detail = $(if ($isEn) { "Base OS packages auto-patched ($($pRes.PatchedTag))" } else { "Taban OS paketleri otomatik yamalandı ($($pRes.PatchedTag))" }) })
                        $okCnt++
                    }
                    elseif ($pRes.RolledBack) {
                        if ($isEn) { Write-Host ("      [ERROR] {0} rolled back after auto-patch: {1} (Status: {2})" -f $csvc, $pRes.Error, $pRes.Health) -ForegroundColor Red }
                        else { Write-Host ("      [HATA] {0} otomatik yama sonrası geri alındı: {1} (Durum: {2})" -f $csvc, $pRes.Error, $pRes.Health) -ForegroundColor Red }
                        $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Hata (Geri Alındı)'; Health = $pRes.Health; Detail = $pRes.Error })
                        $failCnt++
                    }
                    else {
                        if ($isEn) { Write-Host ("      [INFO] Same image for {0} and auto OS patch could not be applied ({1}) -> Verification: {2}." -f $csvc, $pRes.Error, $chk.Label) -ForegroundColor Yellow }
                        else { Write-Host ("      [BİLGİ] {0} için aynı imaj ve otomatik OS yaması uygulanamadı ({1}) -> Doğrulama: {2}." -f $csvc, $pRes.Error, $chk.Label) -ForegroundColor Yellow }
                        $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Aynı İmaj (Sabit Tag)'; Health = $chk.Label; Detail = $pRes.Error })
                        $manualCnt++
                    }
                }
            }
            else {
                $errTxt = if (-not $pullOk) { $pullRes.StdErr } elseif ($upRes) { $upRes.StdErr } elseif ($isEn) { 'Unknown error' } else { 'Bilinmeyen hata' }
                $errShort = (($errTxt -replace '[\r\n]+', ' ').Trim())
                if ($errShort.Length -gt 120) { $errShort = $errShort.Substring(0, 117) + '...' }
                $chk = Test-ContainerRunningAfterUpdate -Method 'docker-compose' -Meta $t.Meta -ContainerId $t.ContainerId -Name $t.Name -MaxAttempts 1
                $hTxt = if ($chk.Running) { if ($isEn) { 'Running (Old Image)' } else { 'Çalışıyor (Eski İmaj)' } } else { $chk.Label }
                if ($isEn) { Write-Host ("      [ERROR] Compose update failed for {0}: {1} (Status: {2})" -f $csvc, $errShort, $hTxt) -ForegroundColor Red }
                else { Write-Host ("      [HATA] {0} Compose güncellemesi başarısız: {1} (Durum: {2})" -f $csvc, $errShort, $hTxt) -ForegroundColor Red }
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Hata'; Health = $hTxt; Detail = $errShort })
                $failCnt++
            }
        }
        elseif ($t.Method -eq 'k8s-rollout') {
            $kNs = [string]$t.Meta.Namespace
            $kKind = [string]$t.Meta.Kind
            $kName = [string]$t.Meta.Name

            if ($WhatIfInstall) {
                if ($isEn) { Write-Host ("  [WHAT-IF] kubectl rollout restart {0}/{1} -n {2}" -f $kKind, $kName, $kNs) -ForegroundColor Cyan }
                else { Write-Host ("  [TEST MODU] kubectl rollout restart {0}/{1} -n {2}" -f $kKind, $kName, $kNs) -ForegroundColor Cyan }
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Simüle Edildi'; Health = 'Simülasyon'; Detail = 'Test modu: kubectl rollout restart' })
                $okCnt++
                continue
            }

            if ($isEn) { Write-Host ("  [*] Starting Kubernetes rollout: {0}/{1} (-n {2})..." -f $kKind, $kName, $kNs) -ForegroundColor Cyan }
            else { Write-Host ("  [*] Kubernetes rollout başlatılıyor: {0}/{1} (-n {2})..." -f $kKind, $kName, $kNs) -ForegroundColor Cyan }
            $rr = Invoke-CtrProcessWithTimeout -FileName 'kubectl' -Arguments "rollout restart $kKind/$kName -n $kNs --request-timeout=10s" -TimeoutSeconds 20
            $rs = if ($rr.Success) { Invoke-CtrProcessWithTimeout -FileName 'kubectl' -Arguments "rollout status $kKind/$kName -n $kNs --timeout=90s" -TimeoutSeconds 100 } else { $null }

            if ($rr.Success -and $rs -and $rs.Success) {
                $chk = Test-ContainerRunningAfterUpdate -Method 'k8s-rollout' -Meta $t.Meta -ContainerId $t.ContainerId -Name $t.Name
                if ($chk.Running) {
                    if ($isEn) { Write-Host ("      [OK] {0}/{1} rolled out successfully -> Verification: {2}." -f $kKind, $kName, $chk.Label) -ForegroundColor Green }
                    else { Write-Host ("      [OK] {0}/{1} başarıyla yenilendi -> Doğrulama: {2}." -f $kKind, $kName, $chk.Label) -ForegroundColor Green }
                    $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Güncellendi'; Health = $chk.Label; Detail = 'kubectl rollout restart + status OK' })
                    $okCnt++
                }
                else {
                    if ($isEn) { Write-Host ("      [ERROR] {0}/{1} is NOT RUNNING after rollout ({2})!" -f $kKind, $kName, $chk.Label) -ForegroundColor Red }
                    else { Write-Host ("      [HATA] {0}/{1} rollout sonrası ÇALIŞMIYOR ({2})!" -f $kKind, $kName, $chk.Label) -ForegroundColor Red }
                    $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Hata (Çalışmıyor)'; Health = $chk.Label; Detail = $(if ($isEn) { "No ready pod verified after rollout ($($chk.Label))" } else { "Rollout sonrası hazır pod doğrulanamadı ($($chk.Label))" }) })
                    $failCnt++
                }
            }
            else {
                $chk = Test-ContainerRunningAfterUpdate -Method 'k8s-rollout' -Meta $t.Meta -ContainerId $t.ContainerId -Name $t.Name -MaxAttempts 1
                if ($isEn) { Write-Host ("      [ERROR] Rollout failed for {0}/{1} (Status: {3} | rollback: kubectl rollout undo {0}/{1} -n {2})." -f $kKind, $kName, $kNs, $chk.Label) -ForegroundColor Red }
                else { Write-Host ("      [HATA] {0}/{1} rollout hatası (Durum: {3} | geri al: kubectl rollout undo {0}/{1} -n {2})." -f $kKind, $kName, $kNs, $chk.Label) -ForegroundColor Red }
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Hata'; Health = $chk.Label; Detail = "Rollout error; undo: kubectl rollout undo $kKind/$kName -n $kNs" })
                $failCnt++
            }
        }
        elseif ($t.Method -eq 'podman-autoupdate') {
            if ($WhatIfInstall) {
                if ($isEn) { Write-Host '  [WHAT-IF] podman auto-update --dry-run' -ForegroundColor Cyan }
                else { Write-Host '  [TEST MODU] podman auto-update --dry-run' -ForegroundColor Cyan }
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Simüle Edildi'; Health = 'Simülasyon'; Detail = 'Test modu: podman auto-update' })
                $okCnt++
                continue
            }
            $pa = Invoke-CtrProcessWithTimeout -FileName 'podman' -Arguments 'auto-update' -TimeoutSeconds 120
            if ($pa.Success) {
                $chk = Test-ContainerRunningAfterUpdate -Method 'podman-autoupdate' -Meta $t.Meta -ContainerId $t.ContainerId -Name $t.Name
                if ($chk.Running) {
                    if ($isEn) { Write-Host ("      [OK] Podman auto-update completed -> Verification: {0}." -f $chk.Label) -ForegroundColor Green }
                    else { Write-Host ("      [OK] Podman auto-update tamamlandı -> Doğrulama: {0}." -f $chk.Label) -ForegroundColor Green }
                    $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Güncellendi'; Health = $chk.Label; Detail = 'podman auto-update OK' })
                    $okCnt++
                }
                else {
                    if ($isEn) { Write-Host ("      [ERROR] Container is NOT RUNNING after podman auto-update ({0})!" -f $chk.Label) -ForegroundColor Red }
                    else { Write-Host ("      [HATA] Podman auto-update sonrası konteyner ÇALIŞMIYOR ({0})!" -f $chk.Label) -ForegroundColor Red }
                    $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Hata (Çalışmıyor)'; Health = $chk.Label; Detail = $(if ($isEn) { 'Container not active after podman auto-update' } else { 'podman auto-update sonrası konteyner aktif değil' }) })
                    $failCnt++
                }
            }
            else {
                $chk = Test-ContainerRunningAfterUpdate -Method 'podman-autoupdate' -Meta $t.Meta -ContainerId $t.ContainerId -Name $t.Name -MaxAttempts 1
                if ($isEn) { Write-Host ("      [ERROR] Podman auto-update failed (Status: {0})." -f $chk.Label) -ForegroundColor Red }
                else { Write-Host ("      [HATA] Podman auto-update başarısız oldu (Durum: {0})." -f $chk.Label) -ForegroundColor Red }
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Hata'; Health = $chk.Label; Detail = 'podman auto-update error' })
                $failCnt++
            }
        }
        elseif ($t.Method -in @('docker-standalone', 'podman-standalone')) {
            $cli = if ($t.Method -eq 'podman-standalone') { 'podman' } else { 'docker' }
            if ($WhatIfInstall) {
                if ($isEn) { Write-Host ("  [WHAT-IF] {0} pull {1} (standalone container not removed)" -f $cli, $t.Image) -ForegroundColor Cyan }
                else { Write-Host ("  [TEST MODU] {0} pull {1} (tekil konteyner silinmez)" -f $cli, $t.Image) -ForegroundColor Cyan }
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Simüle Edildi'; Health = 'Simülasyon'; Detail = "Test modu: $cli pull $($t.Image)" })
                $manualCnt++
                continue
            }

            if ($isEn) { Write-Host ("  [*] Checking image for standalone container: {0} ({1})..." -f $t.Image, $t.Name) -ForegroundColor Gray }
            else { Write-Host ("  [*] Tekil konteyner için imaj kontrol ediliyor: {0} ({1})..." -f $t.Image, $t.Name) -ForegroundColor Gray }
            $pr = Invoke-CtrProcessWithTimeout -FileName $cli -Arguments "pull $($t.Image)" -TimeoutSeconds 120
            $chk = Test-ContainerRunningAfterUpdate -Method $t.Method -Meta $t.Meta -ContainerId $t.ContainerId -Name $t.Name -MaxAttempts 1
            $hTxt = if ($chk.Running) { if ($isEn) { 'Running (Untouched)' } else { 'Çalışıyor (Dokunulmadı)' } } else { $chk.Label }
            if ($pr.Success) {
                $ni = Invoke-CtrProcessWithTimeout -FileName $cli -Arguments "image inspect --format `"{{.Id}}`" $($t.Image)" -TimeoutSeconds 8
                $newId = if ($ni.Success) { $ni.StdOut.Trim() } else { '' }
                $oldId = [string]$t.Meta.OldImageId
                if ($newId -and $oldId -and $newId -ne $oldId) {
                    if ($isEn) { Write-Host ("      [INFO] New image pulled ({0}); recreate the container manually to preserve settings (Status: {1})." -f $t.Image, $hTxt) -ForegroundColor Yellow }
                    else { Write-Host ("      [BİLGİ] Yeni imaj indirildi ({0}); ayar kaybı olmaması için konteyneri manuel yeniden oluşturun (Durum: {1})." -f $t.Image, $hTxt) -ForegroundColor Yellow }
                    $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Yeni İmaj İndirildi'; Health = $hTxt; Detail = $(if ($isEn) { 'Container not removed; recreate with new image' } else { 'Konteyner silinmedi; yeni imajla yeniden oluşturun' }) })
                }
                else {
                    if ($isEn) { Write-Host ("      [INFO] Same image (pinned tag / local build): {0} (Status: {1})" -f $t.Image, $hTxt) -ForegroundColor Yellow }
                    else { Write-Host ("      [BİLGİ] Aynı imaj (sabit tag/yerel build): {0} (Durum: {1})" -f $t.Image, $hTxt) -ForegroundColor Yellow }
                    $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Aynı İmaj (Sabit Tag)'; Health = $hTxt; Detail = $(if ($isEn) { 'Tag upgrade or Dockerfile rebuild required' } else { 'Tag yükseltmesi veya Dockerfile rebuild gerekli' }) })
                }
            }
            else {
                $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Manuel / Rebuild'; Health = $hTxt; Detail = $(if ($isEn) { 'Registry unreachable or local Dockerfile image' } else { 'Registry erişilemedi veya yerel Dockerfile imajı' }) })
            }
            $manualCnt++
        }
        else {
            $results.Add([PSCustomObject]@{ Runtime = $t.Runtime; Target = $t.Name; Method = $t.MethodLabel; Status = 'Manuel Gerekli'; Health = '-'; Detail = $(if ($isEn) { 'No controller (Compose/Deployment) found; manual redeploy required' } else { 'Kontrolcü (Compose/Deployment) bulunamadı; manuel yeniden dağıtım gerekli' }) })
            $manualCnt++
        }
    }

    return [PSCustomObject]@{
        UpdatedCount = $okCnt
        ManualCount  = $manualCnt
        FailedCount  = $failCnt
        Results      = @($results)
    }
}

function Show-ContainerUpdateSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$UpdateReport
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    $dash = '-' * 68
    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    if ($isEn) {
        Write-Host '            CONTAINER & KUBERNETES UPDATE SUMMARY                       ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  Updated: {0}  |  Manual/Pinned Tag: {1}  |  Failed: {2}" -f $UpdateReport.UpdatedCount, $UpdateReport.ManualCount, $UpdateReport.FailedCount) -ForegroundColor White
        Write-Host ''
        Write-Host ("  {0,-20} {1,-22} {2,-24} {3}" -f 'CONTAINER / WORKLOAD', 'STATUS', 'VERIFICATION', 'NOTE') -ForegroundColor Gray
    }
    else {
        Write-Host '            KONTEYNER & KUBERNETES GÜNCELLEME ÖZETİ                     ' -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host ("  Güncellenen: {0}  |  Manuel/Sabit Tag: {1}  |  Hata: {2}" -f $UpdateReport.UpdatedCount, $UpdateReport.ManualCount, $UpdateReport.FailedCount) -ForegroundColor White
        Write-Host ''
        Write-Host ("  {0,-20} {1,-22} {2,-24} {3}" -f 'KONTEYNER / İŞ YÜKÜ', 'DURUM', 'DOĞRULAMA', 'NOT') -ForegroundColor Gray
    }
    Write-Host ('  ' + $dash) -ForegroundColor DarkGray

    foreach ($r in @($UpdateReport.Results)) {
        $sc = switch -Wildcard ($r.Status) {
            'Güncellendi'   { 'Green' }
            'Simüle Edildi' { 'Cyan' }
            'Hata*'         { 'Red' }
            default         { 'Yellow' }
        }
        $health = if ($r.PSObject.Properties['Health'] -and $r.Health) { [string]$r.Health } else { '-' }
        $hc = switch -Wildcard ($health) {
            'Çalışıyor*'  { 'Green' }
            'ÇALIŞMIYOR*' { 'Red' }
            'SAĞLIKSIZ*'  { 'Red' }
            'Simülasyon'  { 'Cyan' }
            default       { 'Yellow' }
        }
        $tShort = if ($r.Target.Length -gt 19) { $r.Target.Substring(0, 16) + '...' } else { $r.Target }
        $sShort = if ($r.Status.Length -gt 21) { $r.Status.Substring(0, 18) + '...' } else { $r.Status }
        $hShort = if ($health.Length -gt 23) { $health.Substring(0, 20) + '...' } else { $health }
        $dShort = if ($r.Detail.Length -gt 32) { $r.Detail.Substring(0, 29) + '...' } else { $r.Detail }

        Write-Host ("  {0,-20} " -f $tShort) -NoNewline -ForegroundColor White
        Write-Host ("{0,-22} " -f $sShort) -NoNewline -ForegroundColor $sc
        Write-Host ("{0,-24} " -f $hShort) -NoNewline -ForegroundColor $hc
        Write-Host $dShort -ForegroundColor DarkGray
    }

    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
}

Export-ModuleMember -Function Get-ContainerInventory, Get-ContainerCveReport, Show-ContainerCveReport, Resolve-ContainerUpdateTargets, Confirm-ContainerUpdates, Test-ContainerRunningAfterUpdate, Update-VulnerableContainers, Show-ContainerUpdateSummary
