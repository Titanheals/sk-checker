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
        [int]$TimeoutSeconds = 10
    )

    $cmdInfo = Get-Command -Name $FileName -ErrorAction SilentlyContinue
    if (-not $cmdInfo) {
        return [PSCustomObject]@{ Success = $false; ExitCode = 127; StdOut = ''; StdErr = 'Komut bulunamadı' }
    }

    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $cmdInfo.Source
        $psi.Arguments = $Arguments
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
            try { [System.IO.File]::WriteAllText($cacheFile, $jsonText, [System.Text.Encoding]::UTF8) } catch { }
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
        return ,@($hits)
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

    $chunkSize = 100
    for ($offset = 0; $offset -lt $Packages.Count; $offset += $chunkSize) {
        $endIdx = [Math]::Min($offset + $chunkSize - 1, $Packages.Count - 1)
        $chunk = @($Packages[$offset..$endIdx])

        $queries = @()
        $sigBuilder = New-Object System.Text.StringBuilder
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
            $cacheFile = Join-Path -Path $ctrCache -ChildPath "osv_${safeEco}_${hashHex}.json"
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
                $resp = Invoke-WebRequest -Uri 'https://api.osv.dev/v1/querybatch' `
                    -Method Post `
                    -ContentType 'application/json' `
                    -Body $body `
                    -Headers @{ 'User-Agent' = 'SkUpdater/1.2' } `
                    -TimeoutSec 25 `
                    -UseBasicParsing `
                    -ErrorAction Stop
                $respJson = $resp.Content
                if ($cacheFile -and $respJson) {
                    try { [System.IO.File]::WriteAllText($cacheFile, $respJson, [System.Text.Encoding]::UTF8) } catch { }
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

    return ,@($hits)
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

    $useTrivy = ($null -eq $ContainerInventory) -and ($null -ne (Get-Command -Name 'trivy' -ErrorAction SilentlyContinue))
    $scannerEngine = if ($useTrivy) { 'trivy' } else { 'OSV.dev (Saf PowerShell)' }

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

    $line = '=' * 72
    $dash = '-' * 68

    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    Write-Host '            KONTEYNER & KUBERNETES CVE DENETİM RAPORU                   ' -ForegroundColor White
    Write-Host $line -ForegroundColor Cyan

    if ($ContainerReport.TotalContainers -eq 0) {
        Write-Host '  [BİLGİ] Çalışan Docker / Podman / Kubernetes konteyneri tespit edilmedi.' -ForegroundColor DarkGray
        Write-Host $line -ForegroundColor Cyan
        Write-Host ''
        return
    }

    $rtStr = if ($ContainerReport.Runtimes -and @($ContainerReport.Runtimes).Count -gt 0) { $ContainerReport.Runtimes -join ', ' } else { '-' }
    Write-Host ("  Ortamlar          : {0}  |  Tarayıcı: {1}" -f $rtStr, $ContainerReport.Scanner) -ForegroundColor White
    Write-Host ("  Çalışan Konteyner : {0} ({1} benzersiz imaj)  |  CVE: {2} (Critical: {3}, Important: {4})" -f `
            $ContainerReport.TotalContainers, $ContainerReport.UniqueImages, $ContainerReport.TotalCves, $ContainerReport.CriticalCount, $ContainerReport.ImportantCount) -ForegroundColor White
    Write-Host ''

    Write-Host '  [Çalışan Konteyner / Pod Envanteri]' -ForegroundColor Yellow
    Write-Host ("  {0,-11} {1,-20} {2,-24} {3}" -f 'ORTAM', 'KONTEYNER / POD', 'İMAJ', 'DURUM / NOT') -ForegroundColor Gray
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
        Write-Host '  [Tespit Edilen Konteyner CVE Bulguları]' -ForegroundColor Red
        Write-Host ("  {0,-16} {1,-10} {2,-16} {3,-18} {4}" -f 'CVE KODU', 'ÖNEM', 'PAKET', 'İMAJ', 'ÇÖZÜM SÜRÜMÜ') -ForegroundColor Gray
        Write-Host ('  ' + $dash) -ForegroundColor DarkGray

        $shown = 0
        foreach ($f in $finds) {
            if ($MaxRows -gt 0 -and $shown -ge $MaxRows) {
                Write-Host ("  ... ve {0} konteyner CVE daha." -f ($finds.Count - $shown)) -ForegroundColor DarkGray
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
        Write-Host '  [i] Konteynerler immutable yapıda olduğundan içlerinde paket güncellemesi yapılmaz;' -ForegroundColor DarkGray
        Write-Host '      imajları güncelleyip konteyner/pod yeniden dağıtılmalıdır (pull + recreate / rollout).' -ForegroundColor DarkGray
    }
    else {
        Write-Host ''
        Write-Host '  [OK] Taranan konteyner imajlarında eksik CVE kaydı tespit edilmedi.' -ForegroundColor Green
    }

    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
}

Export-ModuleMember -Function Get-ContainerInventory, Get-ContainerCveReport, Show-ContainerCveReport
