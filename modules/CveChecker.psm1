#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-DictValue {
    param(
        [Parameter(Mandatory = $false)]
        [object]$InputObject,
        [Parameter(Mandatory = $true)]
        [string]$Key
    )

    if ($null -eq $InputObject) {
        return $null
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.ContainsKey($Key)) {
            return $InputObject[$Key]
        }
        return $null
    }

    $prop = $InputObject.PSObject.Properties[$Key]
    if ($null -ne $prop) {
        return $prop.Value
    }

    return $null
}

function ConvertFrom-LargeJson {
    <#
    .SYNOPSIS
        Büyük MSRC CVRF JSON dosyalarını PowerShell 5.1'in 2 MB sınırına takılmadan ayrıştırır.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$JsonText
    )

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

function Enable-Tls12 {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    catch {
        Write-Verbose "TLS 1.2 ayarlanırken uyarı: $($_.Exception.Message)"
    }
}

function Get-InstalledKbList {
    <#
    .SYNOPSIS
        Sistemde yüklü olan KB numaralarını Get-HotFix ve CBS Registry üzerinden toplar.
    #>
    [CmdletBinding()]
    param()

    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    # 1. Yöntem: Get-HotFix (WMI/CIM erişilebilir ise)
    try {
        $hotfixes = Get-HotFix -ErrorAction Stop
        foreach ($hf in $hotfixes) {
            if ($hf.HotFixID -match '^KB\d{6,7}$') {
                [void]$kbs.Add($hf.HotFixID.ToUpperInvariant())
            }
        }
    }
    catch {
        Write-Verbose "Get-HotFix sorgulanamadı, CBS Registry kullanılacak: $($_.Exception.Message)"
    }

    # 2. Yöntem: Component Based Servicing (CBS) Registry paketleri
    $cbsPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    if (Test-Path -Path $cbsPath) {
        try {
            $pkgKeys = Get-ChildItem -Path $cbsPath -ErrorAction SilentlyContinue
            foreach ($key in $pkgKeys) {
                if ($key.PSChildName -match '(KB\d{6,7})') {
                    $kbId = $Matches[1].ToUpperInvariant()
                    $state = $null
                    try {
                        $props = Get-ItemProperty -Path $key.PSPath -Name 'CurrentState' -ErrorAction SilentlyContinue
                        if ($props) {
                            $state = $props.CurrentState
                        }
                    }
                    catch { }

                    # 112 (0x70) = Installed, 80 (0x50) = Superseded (daha yeni toplu paketle kapsandı)
                    if ($null -eq $state -or $state -eq 112 -or $state -eq 80) {
                        [void]$kbs.Add($kbId)
                    }
                }
            }
        }
        catch {
            Write-Verbose "CBS paketleri okunurken hata: $($_.Exception.Message)"
        }
    }

    return ,$kbs
}

function Get-MsrcUpdatesList {
    <#
    .SYNOPSIS
        MSRC CVRF v3.0 API'sinden yayınlanan aylık güvenlik güncellemesi bülten listesini alır.
    #>
    [CmdletBinding()]
    param()

    Enable-Tls12
    $isDmz = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
    $url = if ($isDmz) {
        "$($env:SK_DMZ_URL.TrimEnd('/'))/api/v1/msrc/updates"
    }
    else {
        'https://api.msrc.microsoft.com/cvrf/v3.0/updates'
    }
    $headers = @{
        'Accept'     = 'application/json'
        'User-Agent' = 'SkUpdater/3.0'
    }
    if ($isDmz -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_TOKEN)) {
        $headers['X-Sk-Token'] = $env:SK_DMZ_TOKEN
    }

    Write-Verbose "MSRC güncelleme listesi indiriliyor: $url"
    $prevProg = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        $response = Invoke-WebRequest -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    }
    finally {
        $ProgressPreference = $prevProg
    }
    $parsed = ConvertFrom-LargeJson -JsonText $response.Content
    $items = Get-DictValue -InputObject $parsed -Key 'value'

    if (-not $items) {
        return @()
    }

    $result = foreach ($item in $items) {
        $id = Get-DictValue -InputObject $item -Key 'ID'
        $releaseDateRaw = Get-DictValue -InputObject $item -Key 'CurrentReleaseDate'
        if (-not $releaseDateRaw) {
            $releaseDateRaw = Get-DictValue -InputObject $item -Key 'InitialReleaseDate'
        }

        $parsedDate = [datetime]::MinValue
        if ($releaseDateRaw) {
            [void][datetime]::TryParse($releaseDateRaw.ToString(), [ref]$parsedDate)
        }

        [PSCustomObject]@{
            ID                 = $id
            DocumentTitle      = Get-DictValue -InputObject $item -Key 'DocumentTitle'
            InitialReleaseDate = Get-DictValue -InputObject $item -Key 'InitialReleaseDate'
            CurrentReleaseDate = Get-DictValue -InputObject $item -Key 'CurrentReleaseDate'
            ReleaseDate        = $parsedDate
            CvrfUrl            = Get-DictValue -InputObject $item -Key 'CvrfUrl'
        }
    }

    return @($result | Sort-Object -Property ReleaseDate -Descending)
}

function Get-MsrcCvrfDocument {
    <#
    .SYNOPSIS
        Belirtilen MSRC bülten kimliği (ör. 2026-Nov) için CVRF JSON belgesini önbellekli olarak indirir.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ReleaseId,

        [Parameter()]
        [string]$CacheDir,

        [Parameter()]
        [switch]$NoCache
    )

    $isDmz = ($env:SK_NET_MODE -in @('dmz', 'local_manual') -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_URL))
    $cacheFile = $null
    if ($CacheDir) {
        if (-not (Test-Path -Path $CacheDir)) {
            [void](New-Item -Path $CacheDir -ItemType Directory -Force)
        }
        $safeId = $ReleaseId -replace '[^a-zA-Z0-9\-_]', '_'
        $prefix = if ($isDmz) { 'dmz_' } else { '' }
        $cacheFile = Join-Path -Path $CacheDir -ChildPath "$prefix$safeId.json"

        if (-not $NoCache -and (Test-Path -Path $cacheFile)) {
            $fileInfo = Get-Item -Path $cacheFile
            if (((Get-Date) - $fileInfo.LastWriteTime).TotalHours -lt 24) {
                Write-Verbose "Önbellekten okunuyor: $cacheFile"
                $cachedJson = [System.IO.File]::ReadAllText($cacheFile, [System.Text.Encoding]::UTF8)
                return (ConvertFrom-LargeJson -JsonText $cachedJson)
            }
        }
    }

    Enable-Tls12
    $url = if ($isDmz) {
        "$($env:SK_DMZ_URL.TrimEnd('/'))/api/v1/msrc/cvrf/$ReleaseId"
    }
    else {
        "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$ReleaseId"
    }
    $headers = @{
        'Accept'     = 'application/json'
        'User-Agent' = 'SkUpdater/3.0'
    }
    if ($isDmz -and -not [string]::IsNullOrWhiteSpace($env:SK_DMZ_TOKEN)) {
        $headers['X-Sk-Token'] = $env:SK_DMZ_TOKEN
    }

    Write-Verbose "MSRC CVRF belgesi indiriliyor: $url"
    $prevProg = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        $response = Invoke-WebRequest -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
    }
    finally {
        $ProgressPreference = $prevProg
    }
    $jsonContent = $response.Content

    if ($cacheFile) {
        try {
            [System.IO.File]::WriteAllText($cacheFile, $jsonContent, (New-Object System.Text.UTF8Encoding($false)))
        }
        catch {
            Write-Verbose "Önbellek dosyası yazılamadı: $($_.Exception.Message)"
        }
    }

    return (ConvertFrom-LargeJson -JsonText $jsonContent)
}

function Get-CvrfProductMap {
    <#
    .SYNOPSIS
        CVRF ProductTree içerisindeki tüm ProductID -> Ürün Adı eşleşmelerini çıkarır.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$CvrfDoc
    )

    $map = @{}
    $productTree = Get-DictValue -InputObject $CvrfDoc -Key 'ProductTree'
    if (-not $productTree) {
        return $map
    }

    $fullNames = Get-DictValue -InputObject $productTree -Key 'FullProductName'
    if ($fullNames) {
        foreach ($entry in @($fullNames)) {
            $pidVal = Get-DictValue -InputObject $entry -Key 'ProductID'
            $nameVal = Get-DictValue -InputObject $entry -Key 'Value'
            if ($pidVal -and $nameVal) {
                $map[$pidVal.ToString()] = $nameVal.ToString()
            }
        }
    }

    # Branch altında tanımlanmış ek FullProductName öğelerini özyinelemeli tara
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $branches = Get-DictValue -InputObject $productTree -Key 'Branch'
    if ($branches) {
        foreach ($b in @($branches)) {
            $queue.Enqueue($b)
        }
    }

    while ($queue.Count -gt 0) {
        $node = $queue.Dequeue()
        if ($null -eq $node) { continue }

        $item = Get-DictValue -InputObject $node -Key 'Item'
        if ($item) {
            $pidVal = Get-DictValue -InputObject $item -Key 'ProductID'
            $nameVal = Get-DictValue -InputObject $item -Key 'Value'
            if ($pidVal -and $nameVal -and -not $map.ContainsKey($pidVal.ToString())) {
                $map[$pidVal.ToString()] = $nameVal.ToString()
            }
        }

        $subItems = Get-DictValue -InputObject $node -Key 'Items'
        if ($subItems) {
            foreach ($child in @($subItems)) {
                $queue.Enqueue($child)
            }
        }
    }

    return $map
}

function Find-MatchingMsrcProducts {
    <#
    .SYNOPSIS
        Mevcut Windows işletim sistemi bilgisine karşılık gelen MSRC ProductID'lerini bulur.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$ProductMap,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$VersionInfo,

        [Parameter()]
        [string]$ProductFilter
    )

    $matched = @{}

    # Kullanıcı özel ürün filtresi verdiyse doğrudan onu uygula
    if (-not [string]::IsNullOrWhiteSpace($ProductFilter)) {
        foreach ($kvp in $ProductMap.GetEnumerator()) {
            if ($kvp.Value -match $ProductFilter) {
                $matched[$kvp.Key] = $kvp.Value
            }
        }
        return $matched
    }

    # Mimari kalıbını belirle
    $archStr = [string]$VersionInfo.Architecture
    $archPattern = if ($archStr -match 'ARM64') {
        'ARM64'
    }
    elseif ($archStr -match 'x86|32-bit') {
        '32-bit'
    }
    else {
        'x64'
    }

    $osName = [string]$VersionInfo.OSName
    $displayVer = [string]$VersionInfo.DisplayVersion
    $isIoT = $osName -match 'IoT'
    $isLtsc = $osName -match 'LTS[CB]'

    if ($VersionInfo.IsWindows11) {
        $escapedVer = [regex]::Escape($displayVer)
        foreach ($kvp in $ProductMap.GetEnumerator()) {
            $name = $kvp.Value
            if ($name -notmatch '^Windows 11\b') { continue }
            if ($name -notmatch "Version\s+$escapedVer\b") { continue }
            if ($name -notmatch $archPattern) { continue }
            if (-not $isIoT -and $name -match '\bIoT\b') { continue }
            if (-not $isLtsc -and $name -match '\bLTS[CB]\b') { continue }
            $matched[$kvp.Key] = $name
        }
    }
    elseif ($VersionInfo.IsWindows10) {
        $escapedVer = [regex]::Escape($displayVer)
        foreach ($kvp in $ProductMap.GetEnumerator()) {
            $name = $kvp.Value
            if ($name -notmatch '^Windows 10\b') { continue }
            if ($name -notmatch "Version\s+$escapedVer\b") { continue }
            if ($name -notmatch $archPattern) { continue }
            if (-not $isIoT -and $name -match '\bIoT\b') { continue }
            if (-not $isLtsc -and $name -match '\bLTS[CB]\b') { continue }
            $matched[$kvp.Key] = $name
        }
    }
    elseif ($VersionInfo.IsServer) {
        $serverYear = $null
        if ($osName -match 'Windows Server\s+(\d{4})') {
            $serverYear = $Matches[1]
        }
        $isCore = ($VersionInfo.InstallationType -match 'Server Core')

        foreach ($kvp in $ProductMap.GetEnumerator()) {
            $name = $kvp.Value
            if ($name -notmatch '^Windows Server\b') { continue }
            if ($serverYear -and $name -notmatch "\b$serverYear\b") { continue }
            if (-not $serverYear -and $displayVer -and $displayVer -ne 'Bilinmiyor' -and $name -notmatch [regex]::Escape($displayVer)) { continue }
            if ($isCore -and $name -notmatch 'Server Core') { continue }
            if (-not $isCore -and $name -match 'Server Core') { continue }
            if ($archPattern -eq 'ARM64' -and $name -notmatch 'ARM64') { continue }
            if ($archPattern -eq 'x64' -and $name -match 'ARM64|32-bit') { continue }
            $matched[$kvp.Key] = $name
        }
    }

    return $matched
}

function Resolve-KbNumber {
    param(
        [string]$Description,
        [string]$Url
    )

    if (-not [string]::IsNullOrWhiteSpace($Description)) {
        if ($Description -match '\bKB(\d{6,7})\b') {
            return "KB$($Matches[1])"
        }
        if ($Description.Trim() -match '^(\d{6,7})$') {
            return "KB$($Matches[1])"
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($Url)) {
        if ($Url -match 'KB(\d{6,7})') {
            return "KB$($Matches[1])"
        }
        if ($Url -match '[?&]q=(\d{6,7})\b') {
            return "KB$($Matches[1])"
        }
    }

    return $null
}

function ConvertTo-SafeVersion {
    param([string]$VersionString)

    if ([string]::IsNullOrWhiteSpace($VersionString)) {
        return $null
    }

    $clean = $VersionString.Trim()
    $ver = $null
    if ([version]::TryParse($clean, [ref]$ver)) {
        return $ver
    }

    return $null
}

function Get-WindowsCveReport {
    <#
    .SYNOPSIS
        Mevcut Windows sürüm ve build bilgisine göre MSRC CVE kayıtlarını ve ilgili KB güncellemelerini analiz eder.
    .DESCRIPTION
        MSRC CVRF v3.0 API'si (veya çevrimdışı CVRF JSON dosyası) üzerinden mevcut işletim sistemini
        etkileyen CVE kayıtlarını bulur, her CVE için ilgili KB numarasını, FixedBuild değerini ve
        yerel sistemin yamalı olup olmadığını belirler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$VersionInfo,

        [Parameter()]
        [string[]]$ReleaseId,

        [Parameter()]
        [ValidateRange(1, 24)]
        [int]$Months = 1,

        [Parameter()]
        [string]$CveId,

        [Parameter()]
        [ValidateSet('Critical', 'Important', 'Moderate', 'Low')]
        [string[]]$Severity,

        [Parameter()]
        [switch]$OnlyMissing,

        [Parameter()]
        [string]$ProductFilter,

        [Parameter()]
        [string]$OfflineFile,

        [Parameter()]
        [string]$CacheDir,

        [Parameter()]
        [switch]$NoCache,

        [Parameter()]
        [string[]]$InstalledKbs
    )

    if ($PSBoundParameters.ContainsKey('InstalledKbs')) {
        $installedKbs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($kbItem in @($InstalledKbs)) {
            if (-not [string]::IsNullOrWhiteSpace($kbItem)) {
                [void]$installedKbs.Add($kbItem.Trim().ToUpperInvariant())
            }
        }
    }
    else {
        $installedKbs = Get-InstalledKbList
    }
    $currentVer = ConvertTo-SafeVersion -VersionString $VersionInfo.FullVersion

    # İncelenecek CVRF belgelerini belirle
    $documentsToScan = @()

    if (-not [string]::IsNullOrWhiteSpace($OfflineFile)) {
        if (-not (Test-Path -Path $OfflineFile)) {
            if ($env:SK_LANG -eq 'en') { throw "Offline CVRF JSON file not found: $OfflineFile" }
            throw "Çevrimdışı CVRF JSON dosyası bulunamadı: $OfflineFile"
        }
        $rawJson = [System.IO.File]::ReadAllText((Resolve-Path -Path $OfflineFile), [System.Text.Encoding]::UTF8)
        $doc = ConvertFrom-LargeJson -JsonText $rawJson
        $docId = [System.IO.Path]::GetFileNameWithoutExtension($OfflineFile)
        $tracking = Get-DictValue -InputObject $doc -Key 'DocumentTracking'
        $trackingId = Get-DictValue -InputObject $tracking -Key 'Identification'
        $alias = Get-DictValue -InputObject $trackingId -Key 'ID'
        $aliasVal = Get-DictValue -InputObject $alias -Key 'Value'
        if ($aliasVal) { $docId = $aliasVal.ToString() }

        $documentsToScan += [PSCustomObject]@{
            ReleaseId = $docId
            Document  = $doc
        }
    }
    else {
        $targetReleases = @()
        if ($ReleaseId -and $ReleaseId.Count -gt 0) {
            $targetReleases = @($ReleaseId)
        }
        else {
            $updates = @(Get-MsrcUpdatesList)
            if ($updates.Count -eq 0) {
                if ($env:SK_LANG -eq 'en') { throw 'Failed to retrieve release list from MSRC API.' }
                throw 'MSRC API üzerinden bülten listesi alınamadı.'
            }
            $targetReleases = @($updates | Select-Object -First $Months | ForEach-Object { $_.ID })
            $manualRels = @($updates | Where-Object { $_.ID -match '^\d{4}-Man$' } | ForEach-Object { $_.ID })
            foreach ($mr in $manualRels) {
                if ($targetReleases -notcontains $mr) { $targetReleases += $mr }
            }
        }

        foreach ($rel in $targetReleases) {
            $doc = Get-MsrcCvrfDocument -ReleaseId $rel -CacheDir $CacheDir -NoCache:$NoCache
            $documentsToScan += [PSCustomObject]@{
                ReleaseId = $rel
                Document  = $doc
            }
        }
    }

    $cveEntries = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    $matchedProductNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $scannedReleases = New-Object 'System.Collections.Generic.List[string]'
    $availableWindowsSample = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($docItem in $documentsToScan) {
        $relId = $docItem.ReleaseId
        $doc = $docItem.Document
        $scannedReleases.Add($relId)

        $productMap = Get-CvrfProductMap -CvrfDoc $doc
        $matchedProducts = Find-MatchingMsrcProducts -ProductMap $productMap -VersionInfo $VersionInfo -ProductFilter $ProductFilter

        # Eşleşme yoksa kullanıcıya ipucu verebilmek için bültendeki Windows ürünlerinden örnek topla
        if ($matchedProducts.Count -eq 0) {
            $osPrefix = if ($VersionInfo.IsServer) { '^Windows Server\b' } elseif ($VersionInfo.IsWindows11) { '^Windows 11\b' } else { '^Windows 10\b' }
            foreach ($val in $productMap.Values) {
                if ($val -match $osPrefix) {
                    [void]$availableWindowsSample.Add($val)
                }
            }
            continue
        }

        foreach ($pName in $matchedProducts.Values) {
            [void]$matchedProductNames.Add($pName)
        }

        $vulns = Get-DictValue -InputObject $doc -Key 'Vulnerability'
        if (-not $vulns) { continue }

        foreach ($vuln in @($vulns)) {
            $cveCode = Get-DictValue -InputObject $vuln -Key 'CVE'
            if (-not $cveCode) { continue }
            $cveCode = $cveCode.ToString()

            if (-not [string]::IsNullOrWhiteSpace($CveId) -and $cveCode -notmatch [regex]::Escape($CveId)) {
                continue
            }

            # Bu CVE eşleşen ProductID'lerden herhangi birini etkiliyor mu?
            $affectedPids = New-Object 'System.Collections.Generic.HashSet[string]'
            $prodStatuses = Get-DictValue -InputObject $vuln -Key 'ProductStatuses'
            if ($prodStatuses) {
                foreach ($ps in @($prodStatuses)) {
                    $pids = Get-DictValue -InputObject $ps -Key 'ProductID'
                    if ($pids) {
                        foreach ($p in @($pids)) {
                            if ($matchedProducts.ContainsKey($p.ToString())) {
                                [void]$affectedPids.Add($p.ToString())
                            }
                        }
                    }
                }
            }

            # Remediations içinde de eşleşen ProductID ara
            $remediations = Get-DictValue -InputObject $vuln -Key 'Remediations'
            $matchedRemediations = New-Object 'System.Collections.Generic.List[object]'
            if ($remediations) {
                foreach ($rem in @($remediations)) {
                    $remType = Get-DictValue -InputObject $rem -Key 'Type'
                    # Type 2 = Vendor Fix (Security Update / KB)
                    if ($null -ne $remType -and [int]$remType -ne 2) { continue }

                    $remPids = Get-DictValue -InputObject $rem -Key 'ProductID'
                    if (-not $remPids) { continue }

                    $remMatched = $false
                    foreach ($rp in @($remPids)) {
                        if ($matchedProducts.ContainsKey($rp.ToString())) {
                            $remMatched = $true
                            [void]$affectedPids.Add($rp.ToString())
                        }
                    }

                    if ($remMatched) {
                        $matchedRemediations.Add($rem)
                    }
                }
            }

            if ($affectedPids.Count -eq 0) { continue }

            # Başlık
            $titleObj = Get-DictValue -InputObject $vuln -Key 'Title'
            $title = Get-DictValue -InputObject $titleObj -Key 'Value'
            if (-not $title) { $title = 'Başlık belirtilmemiş' }

            # Önem derecesi (Severity - Threats Type 3) ve Etki (Impact - Threats Type 0)
            $severityVal = 'Bilinmiyor'
            $impactVal = 'Bilinmiyor'
            $threats = Get-DictValue -InputObject $vuln -Key 'Threats'
            if ($threats) {
                foreach ($t in @($threats)) {
                    $tPids = Get-DictValue -InputObject $t -Key 'ProductID'
                    $tMatches = $false
                    if ($tPids) {
                        foreach ($tp in @($tPids)) {
                            if ($affectedPids.Contains($tp.ToString())) {
                                $tMatches = $true
                                break
                            }
                        }
                    }
                    if (-not $tMatches) { continue }

                    $tType = Get-DictValue -InputObject $t -Key 'Type'
                    $tDescObj = Get-DictValue -InputObject $t -Key 'Description'
                    $tDesc = Get-DictValue -InputObject $tDescObj -Key 'Value'

                    if ($null -ne $tType -and [int]$tType -eq 3 -and $tDesc) {
                        $severityVal = $tDesc.ToString()
                    }
                    elseif ($null -ne $tType -and [int]$tType -eq 0 -and $tDesc) {
                        $impactVal = $tDesc.ToString()
                    }
                }
            }

            if ($Severity -and $Severity.Count -gt 0 -and ($Severity -notcontains $severityVal)) {
                continue
            }

            # CVSS BaseScore
            $cvssScore = $null
            $cvssVector = $null
            $scoreSets = Get-DictValue -InputObject $vuln -Key 'CVSSScoreSets'
            if ($scoreSets) {
                foreach ($ss in @($scoreSets)) {
                    $ssPids = Get-DictValue -InputObject $ss -Key 'ProductID'
                    $ssMatches = $false
                    if ($ssPids) {
                        foreach ($sp in @($ssPids)) {
                            if ($affectedPids.Contains($sp.ToString())) {
                                $ssMatches = $true
                                break
                            }
                        }
                    }
                    if ($ssMatches) {
                        $baseScore = Get-DictValue -InputObject $ss -Key 'BaseScore'
                        if ($null -ne $baseScore) {
                            $scoreDouble = [double]$baseScore
                            if ($null -eq $cvssScore -or $scoreDouble -gt $cvssScore) {
                                $cvssScore = $scoreDouble
                                $cvssVector = Get-DictValue -InputObject $ss -Key 'Vector'
                            }
                        }
                    }
                }
            }

            # En uygun KB Remediation kaydını seç (Security Update öncelikli)
            $selectedKb = $null
            $selectedFixedBuild = $null
            $selectedUrl = $null
            $selectedSubType = $null
            $selectedSupercedence = $null
            $selectedRestart = $null

            foreach ($rem in $matchedRemediations) {
                $descObj = Get-DictValue -InputObject $rem -Key 'Description'
                $descVal = Get-DictValue -InputObject $descObj -Key 'Value'
                $urlVal = Get-DictValue -InputObject $rem -Key 'URL'
                $kbNum = Resolve-KbNumber -Description $descVal -Url $urlVal
                $subType = Get-DictValue -InputObject $rem -Key 'SubType'
                $fixedBuild = Get-DictValue -InputObject $rem -Key 'FixedBuild'
                $supercedence = Get-DictValue -InputObject $rem -Key 'Supercedence'
                $restartObj = Get-DictValue -InputObject $rem -Key 'RestartRequired'
                $restartVal = Get-DictValue -InputObject $restartObj -Key 'Value'

                if (-not $selectedKb -or ($subType -eq 'Security Update' -and $selectedSubType -ne 'Security Update')) {
                    $selectedKb = $kbNum
                    $selectedFixedBuild = if ($fixedBuild) { $fixedBuild.ToString() } else { $null }
                    $selectedUrl = if ($urlVal) { $urlVal.ToString() } elseif ($kbNum) { "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=$kbNum" } else { $null }
                    $selectedSubType = if ($subType) { $subType.ToString() } else { 'Vendor Fix' }
                    $selectedSupercedence = if ($supercedence) { Resolve-KbNumber -Description $supercedence.ToString() -Url '' } else { $null }
                    $selectedRestart = if ($restartVal) { $restartVal.ToString() } else { 'Bilinmiyor' }
                }
            }

            # Yerel sistemde yamalı mı kontrol et (KB + FixedBuild)
            $status = 'Bilinmiyor'
            $statusReason = 'Yama/FixedBuild bilgisi eksik'
            $fixedVer = ConvertTo-SafeVersion -VersionString $selectedFixedBuild

            if ($selectedKb -and $installedKbs.Contains($selectedKb)) {
                $status = 'Yamalı'
                $statusReason = "$selectedKb sistemde kurulu"
            }
            elseif ($currentVer -and $fixedVer) {
                if ($currentVer -ge $fixedVer) {
                    $status = 'Yamalı'
                    $statusReason = "Mevcut sürüm ($currentVer) >= FixedBuild ($fixedVer)"
                }
                else {
                    $status = 'Eksik'
                    $statusReason = "Mevcut sürüm ($currentVer) < FixedBuild ($fixedVer)"
                }
            }
            elseif ($selectedKb) {
                $status = 'Eksik'
                $statusReason = "$selectedKb kurulu güncellemeler arasında bulunamadı"
            }

            if ($OnlyMissing -and $status -ne 'Eksik') {
                continue
            }

            $matchedNamesForCve = @($affectedPids | ForEach-Object { $matchedProducts[$_] } | Select-Object -Unique)

            $cveEntries.Add([PSCustomObject]@{
                PSTypeName      = 'SkUpdater.CveEntry'
                CVE             = $cveCode
                Title           = $title.ToString()
                Severity        = $severityVal
                Impact          = $impactVal
                CvssBaseScore   = $cvssScore
                CvssVector      = $cvssVector
                KB              = if ($selectedKb) { $selectedKb } else { 'Yok' }
                FixedBuild      = if ($selectedFixedBuild) { $selectedFixedBuild } else { '-' }
                SubType         = if ($selectedSubType) { $selectedSubType } else { '-' }
                Supercedence    = if ($selectedSupercedence) { $selectedSupercedence } else { '-' }
                RestartRequired = if ($selectedRestart) { $selectedRestart } else { '-' }
                DownloadUrl     = if ($selectedUrl) { $selectedUrl } else { '-' }
                Status          = $status
                StatusReason    = $statusReason
                ReleaseId       = $relId
                MatchedProduct  = ($matchedNamesForCve -join '; ')
            })
        }
    }

    # Aynı CVE birden fazla ayda tekrarlandıysa en güncel kaydı tut
    $dedupMap = @{}
    foreach ($entry in $cveEntries) {
        if (-not $dedupMap.ContainsKey($entry.CVE)) {
            $dedupMap[$entry.CVE] = $entry
        }
    }

    $sortedCves = @($dedupMap.Values | Sort-Object -Property @(
        @{ Expression = { switch ($_.Status) { 'Eksik' { 0 } 'Bilinmiyor' { 1 } default { 2 } } }; Ascending = $true }
        @{ Expression = { if ($null -ne $_.CvssBaseScore) { $_.CvssBaseScore } else { -1 } }; Descending = $true }
        @{ Expression = { $_.CVE }; Ascending = $true }
    ))

    # Eksik KB özeti oluştur
    $missingKbGroups = @($sortedCves | Where-Object { $_.Status -eq 'Eksik' -and $_.KB -ne 'Yok' } | Group-Object -Property KB)
    $rawRequiredKbs = @(foreach ($grp in $missingKbGroups) {
        $items = @($grp.Group)
        $first = $items[0]
        $critCount = @($items | Where-Object { $_.Severity -eq 'Critical' }).Count
        $impCount = @($items | Where-Object { $_.Severity -eq 'Important' }).Count
        $scoredItems = @($items | Where-Object { $null -ne $_.CvssBaseScore })
        $maxCvss = if ($scoredItems.Count -gt 0) {
            ($scoredItems | Measure-Object -Property CvssBaseScore -Maximum).Maximum
        }
        else {
            $null
        }

        $restartValues = @($items | ForEach-Object { [string]$_.RestartRequired })
        $restartLabel = if (@($restartValues | Where-Object { $_ -match '^Yes$' }).Count -gt 0) {
            'Evet'
        }
        elseif (@($restartValues | Where-Object { $_ -match '^May' }).Count -gt 0) {
            'Muhtemel'
        }
        elseif (@($restartValues | Where-Object { $_ -match '^No$' }).Count -gt 0) {
            'Hayır'
        }
        else {
            'Bilinmiyor'
        }
        $requiresRestart = ($restartLabel -eq 'Evet' -or $restartLabel -eq 'Muhtemel')

        [PSCustomObject]@{
            PSTypeName      = 'SkUpdater.KbSummary'
            KB              = $grp.Name
            FixedBuild      = $first.FixedBuild
            SubType         = $first.SubType
            ReleaseId       = $first.ReleaseId
            CveCount        = $items.Count
            CriticalCount   = $critCount
            ImportantCount  = $impCount
            MaxCvss         = $maxCvss
            RestartRequired = $restartLabel
            RequiresRestart = $requiresRestart
            DownloadUrl     = $first.DownloadUrl
            CveList         = @($items | ForEach-Object { $_.CVE })
        }
    })
    $requiredKbs = @($rawRequiredKbs | Sort-Object -Property @(
        @{ Expression = { $_.CriticalCount }; Descending = $true }
        @{ Expression = { $_.CveCount }; Descending = $true }
    ))

    # Tüm ilişkili KB'ler (yamalı + eksik)
    $allKbGroups = @($sortedCves | Where-Object { $_.KB -ne 'Yok' } | Group-Object -Property KB)
    $rawAllRelatedKbs = @(foreach ($grp in $allKbGroups) {
        $items = @($grp.Group)
        $first = $items[0]
        $missingInGrp = @($items | Where-Object { $_.Status -eq 'Eksik' }).Count
        [PSCustomObject]@{
            KB            = $grp.Name
            FixedBuild    = $first.FixedBuild
            Status        = if ($missingInGrp -gt 0) { 'Eksik' } else { 'Yamalı' }
            CveCount      = $items.Count
            MissingCves   = $missingInGrp
            ReleaseId     = $first.ReleaseId
            DownloadUrl   = $first.DownloadUrl
        }
    })
    $allRelatedKbs = @($rawAllRelatedKbs | Sort-Object -Property MissingCves -Descending)

    $missingCount = @($sortedCves | Where-Object { $_.Status -eq 'Eksik' }).Count
    $patchedCount = @($sortedCves | Where-Object { $_.Status -eq 'Yamalı' }).Count
    $unknownCount = @($sortedCves | Where-Object { $_.Status -eq 'Bilinmiyor' }).Count
    $criticalMissing = @($sortedCves | Where-Object { $_.Status -eq 'Eksik' -and $_.Severity -eq 'Critical' }).Count
    $importantMissing = @($sortedCves | Where-Object { $_.Status -eq 'Eksik' -and $_.Severity -eq 'Important' }).Count

    return [PSCustomObject]@{
        PSTypeName             = 'SkUpdater.CveReport'
        ScannedAt              = Get-Date
        OSName                 = $VersionInfo.OSName
        DisplayVersion         = $VersionInfo.DisplayVersion
        CurrentFullVersion     = $VersionInfo.FullVersion
        InstalledKbCount       = $installedKbs.Count
        ScannedReleases        = @($scannedReleases)
        MatchedProducts        = @($matchedProductNames)
        AvailableWindowsSample = @($availableWindowsSample | Sort-Object)
        TotalCves              = $sortedCves.Count
        MissingCveCount        = $missingCount
        PatchedCveCount        = $patchedCount
        UnknownCveCount        = $unknownCount
        CriticalMissingCount   = $criticalMissing
        ImportantMissingCount  = $importantMissing
        RequiredKbs            = $requiredKbs
        AllRelatedKbs          = $allRelatedKbs
        Cves                   = $sortedCves
    }
}

function Show-WindowsCveReport {
    <#
    .SYNOPSIS
        Get-WindowsCveReport çıktısını konsolda düzenli ve renkli bir rapor olarak görüntüler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [PSCustomObject]$CveReport,

        [Parameter()]
        [int]$MaxCveRows = 0
    )

    process {
        $isEn = ($env:SK_LANG -eq 'en')
        $line = '=' * 72
        Write-Host ''
        Write-Host $line -ForegroundColor Cyan
        if ($isEn) {
            Write-Host '                 Sk Checker - CVE & KB Security Report                  ' -ForegroundColor White
        }
        else {
            Write-Host '                 Sk Checker - CVE ve KB Güvenlik Raporu                 ' -ForegroundColor White
        }
        Write-Host $line -ForegroundColor Cyan

        $matchedText = if ($CveReport.MatchedProducts.Count -gt 0) {
            $CveReport.MatchedProducts -join ', '
        }
        else {
            if ($isEn) { 'No match found' } else { 'Eşleşme bulunamadı' }
        }

        if ($isEn) {
            $summaryRows = @(
                @{ Label = 'Scanned Bulletins'; Value = ($CveReport.ScannedReleases -join ', '); Color = 'White' }
                @{ Label = 'Matched MSRC Prod'; Value = $matchedText; Color = if ($CveReport.MatchedProducts.Count -gt 0) { 'Green' } else { 'Yellow' } }
                @{ Label = 'Current Version';   Value = "$($CveReport.OSName) $($CveReport.DisplayVersion) ($($CveReport.CurrentFullVersion))"; Color = 'White' }
                @{ Label = 'Installed KBs';     Value = "$($CveReport.InstalledKbCount) detected"; Color = 'DarkGray' }
                @{ Label = 'Total CVEs';        Value = $CveReport.TotalCves; Color = 'White' }
                @{ Label = 'Missing (Vuln)';    Value = "$($CveReport.MissingCveCount) (Critical: $($CveReport.CriticalMissingCount), Important: $($CveReport.ImportantMissingCount))"; Color = if ($CveReport.MissingCveCount -gt 0) { 'Red' } else { 'Green' } }
                @{ Label = 'Patched (Current)'; Value = $CveReport.PatchedCveCount; Color = 'Green' }
            )
        }
        else {
            $summaryRows = @(
                @{ Label = 'Taranan Bültenler'; Value = ($CveReport.ScannedReleases -join ', '); Color = 'White' }
                @{ Label = 'Eşleşen MSRC Ürün'; Value = $matchedText; Color = if ($CveReport.MatchedProducts.Count -gt 0) { 'Green' } else { 'Yellow' } }
                @{ Label = 'Mevcut Sürüm';      Value = "$($CveReport.OSName) $($CveReport.DisplayVersion) ($($CveReport.CurrentFullVersion))"; Color = 'White' }
                @{ Label = 'Yüklü KB Sayısı';   Value = "$($CveReport.InstalledKbCount) adet tespit edildi"; Color = 'DarkGray' }
                @{ Label = 'Toplam CVE';        Value = $CveReport.TotalCves; Color = 'White' }
                @{ Label = 'Eksik (Savunmasız)';Value = "$($CveReport.MissingCveCount) (Critical: $($CveReport.CriticalMissingCount), Important: $($CveReport.ImportantMissingCount))"; Color = if ($CveReport.MissingCveCount -gt 0) { 'Red' } else { 'Green' } }
                @{ Label = 'Yamalı (Güncel)';   Value = $CveReport.PatchedCveCount; Color = 'Green' }
            )
        }

        foreach ($row in $summaryRows) {
            Write-Host ("  {0,-20}: " -f $row.Label) -NoNewline -ForegroundColor Gray
            Write-Host $row.Value -ForegroundColor $row.Color
        }

        if ($CveReport.MatchedProducts.Count -eq 0) {
            Write-Host ''
            if ($isEn) {
                Write-Host "  [INFO] No exact MSRC product match found for current version ($($CveReport.OSName) $($CveReport.DisplayVersion))." -ForegroundColor Yellow
                Write-Host '         e.g. Insider Preview or newly released builds may not yet appear in the MSRC product tree.' -ForegroundColor DarkGray
                if ($CveReport.AvailableWindowsSample.Count -gt 0) {
                    Write-Host '         Similar Windows products in this bulletin:' -ForegroundColor Gray
                    foreach ($sample in ($CveReport.AvailableWindowsSample | Select-Object -First 8)) {
                        Write-Host "            - $sample" -ForegroundColor DarkGray
                    }
                    Write-Host '         Tip: Use -ProductFilter "Windows 11 Version 24H2 for x64" to query a specific product.' -ForegroundColor Cyan
                }
            }
            else {
                Write-Host "  [BİLGİ] Mevcut sürüm ($($CveReport.OSName) $($CveReport.DisplayVersion)) için taranan MSRC bülteninde birebir ürün eşleşmesi bulunamadı." -ForegroundColor Yellow
                Write-Host '          Örn. Insider Preview veya yeni çıkan sürümler MSRC ürün ağacında henüz yer almayabilir.' -ForegroundColor DarkGray
                if ($CveReport.AvailableWindowsSample.Count -gt 0) {
                    Write-Host '          Bu bültendeki benzer Windows ürünleri:' -ForegroundColor Gray
                    foreach ($sample in ($CveReport.AvailableWindowsSample | Select-Object -First 8)) {
                        Write-Host "            - $sample" -ForegroundColor DarkGray
                    }
                    Write-Host '          İpucu: -ProductFilter "Windows 11 Version 24H2 for x64" parametresi ile belirli bir ürünü sorgulayabilirsiniz.' -ForegroundColor Cyan
                }
            }
            Write-Host $line -ForegroundColor Cyan
            Write-Host ''
            return
        }

        # Gerekli (Eksik) KB listesi
        if (@($CveReport.RequiredKbs).Count -gt 0) {
            Write-Host ''
            if ($isEn) { Write-Host '  [!] REQUIRED KB UPDATES TO INSTALL:' -ForegroundColor Red }
            else { Write-Host '  [!] YÜKLENMESİ GEREKEN KB GÜNCELLEMELERİ:' -ForegroundColor Red }
            Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
            foreach ($kb in @($CveReport.RequiredKbs)) {
                $cvssText = if ($null -ne $kb.MaxCvss) { if ($isEn) { "Max CVSS: $($kb.MaxCvss)" } else { "Maks. CVSS: $($kb.MaxCvss)" } } else { 'CVSS: -' }
                $rstRaw = if ($kb.PSObject.Properties['RestartRequired'] -and $kb.RestartRequired) { $kb.RestartRequired } else { 'Bilinmiyor' }
                $restartText = if ($isEn) {
                    switch ($rstRaw) { 'Evet' { 'Yes' } 'Muhtemel' { 'Likely' } 'Hayır' { 'No' } default { 'Unknown' } }
                }
                else { $rstRaw }
                Write-Host ("  * {0,-11} | FixedBuild: {1,-16} | {2} CVE (Crit:{3}, Imp:{4}) | {5} | Restart: {6}" -f $kb.KB, $kb.FixedBuild, $kb.CveCount, $kb.CriticalCount, $kb.ImportantCount, $cvssText, $restartText) -ForegroundColor Yellow
                if ($isEn) { Write-Host "    Download   : $($kb.DownloadUrl)" -ForegroundColor Cyan }
                else { Write-Host "    İndirme    : $($kb.DownloadUrl)" -ForegroundColor Cyan }
            }
        }
        elseif ($CveReport.AllRelatedKbs.Count -gt 0) {
            Write-Host ''
            if ($isEn) {
                Write-Host '  [OK] No missing security KB updates detected in scanned bulletins.' -ForegroundColor Green
                Write-Host '       Related (covered/patched) KB entries:' -ForegroundColor Gray
                foreach ($kb in $CveReport.AllRelatedKbs) {
                    Write-Host ("       - {0,-11} | FixedBuild: {1,-16} | {2} CVE | Status: {3}" -f $kb.KB, $kb.FixedBuild, $kb.CveCount, $kb.Status) -ForegroundColor DarkGray
                }
            }
            else {
                Write-Host '  [OK] Taranan bültenlerde eksik güvenlik KB güncellemesi tespit edilmedi.' -ForegroundColor Green
                Write-Host '       İlişkili (kapsanmış/yamalı) KB kayıtları:' -ForegroundColor Gray
                foreach ($kb in $CveReport.AllRelatedKbs) {
                    Write-Host ("       - {0,-11} | FixedBuild: {1,-16} | {2} CVE | Durum: {3}" -f $kb.KB, $kb.FixedBuild, $kb.CveCount, $kb.Status) -ForegroundColor DarkGray
                }
            }
        }

        # CVE Detay Tablosu (yalnızca eksik olanlar listelenir, yamalılar sayı olarak özetlenir)
        $allCves = @($CveReport.Cves)
        $missingCveRows = @($allCves | Where-Object { $_.Status -eq 'Eksik' })

        Write-Host ''
        if ($isEn) { Write-Host '  CVE DETAILS (MISSING VULNERABILITIES ONLY):' -ForegroundColor White }
        else { Write-Host '  CVE DETAYLARI (YALNIZCA EKSİK AÇIKLAR):' -ForegroundColor White }
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

        if ($missingCveRows.Count -gt 0) {
            if ($isEn) { Write-Host ("  {0,-16} {1,-8} {2,-10} {3,-5} {4,-11} {5}" -f 'CVE', 'STATUS', 'SEVERITY', 'CVSS', 'KB', 'TITLE') -ForegroundColor Gray }
            else { Write-Host ("  {0,-16} {1,-8} {2,-10} {3,-5} {4,-11} {5}" -f 'CVE', 'DURUM', 'ÖNEM', 'CVSS', 'KB', 'BAŞLIK') -ForegroundColor Gray }
            Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

            $shown = 0
            foreach ($cve in $missingCveRows) {
                if ($MaxCveRows -gt 0 -and $shown -ge $MaxCveRows) {
                    $remaining = $missingCveRows.Count - $shown
                    if ($isEn) { Write-Host "  ... and $remaining more missing CVE(s). Use -MaxCveRows 0 or -Json to view all." -ForegroundColor DarkGray }
                    else { Write-Host "  ... ve $remaining eksik CVE daha. Tümünü görmek için -MaxCveRows 0 veya -Json kullanın." -ForegroundColor DarkGray }
                    break
                }

                $cvssStr = if ($null -ne $cve.CvssBaseScore) { '{0:N1}' -f $cve.CvssBaseScore } else { '-' }
                $shortTitle = if ($cve.Title.Length -gt 38) { $cve.Title.Substring(0, 35) + '...' } else { $cve.Title }
                $stDisp = if ($isEn -and $cve.Status -eq 'Eksik') { 'Missing' } else { $cve.Status }

                Write-Host ("  {0,-16} " -f $cve.CVE) -NoNewline -ForegroundColor White
                Write-Host ("{0,-8} " -f $stDisp) -NoNewline -ForegroundColor Red
                Write-Host ("{0,-10} {1,-5} {2,-11} {3}" -f $cve.Severity, $cvssStr, $cve.KB, $shortTitle) -ForegroundColor Gray
                $shown++
            }
        }
        else {
            if ($isEn) { Write-Host '  [OK] No missing (unpatched) Windows CVEs found.' -ForegroundColor Green }
            else { Write-Host '  [OK] Eksik (yamalanmamış) Windows CVE bulunmadı.' -ForegroundColor Green }
        }

        if ($CveReport.PatchedCveCount -gt 0) {
            Write-Host ''
            if ($isEn) { Write-Host ("  [OK] Total {0} vulnerability/vulnerabilities are patched." -f $CveReport.PatchedCveCount) -ForegroundColor Green }
            else { Write-Host ("  [OK] Toplam {0} adet güvenlik açığı yamalanmış durumdadır." -f $CveReport.PatchedCveCount) -ForegroundColor Green }
        }
        if ($CveReport.UnknownCveCount -gt 0) {
            if ($isEn) { Write-Host ("  [i]  {0} entry/entries have undetermined status." -f $CveReport.UnknownCveCount) -ForegroundColor DarkGray }
            else { Write-Host ("  [i]  Durumu belirlenemeyen {0} adet kayıt mevcuttur." -f $CveReport.UnknownCveCount) -ForegroundColor DarkGray }
        }

        Write-Host $line -ForegroundColor Cyan
        Write-Host ''
    }
}

function Show-PatchedWindowsCves {
    <#
    .SYNOPSIS
        Menüden istendiğinde yamalanmış (güncel) Windows CVE kayıtlarını ayrı başlık altında listeler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$CveReport,

        [Parameter()]
        [int]$MaxRows = 0
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $patchedRows = @($CveReport.Cves | Where-Object { $_.Status -eq 'Yamalı' })
    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Green
    if ($isEn) {
        Write-Host '            Sk Checker - Patched (Up-to-Date) Windows CVE List          ' -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ("  Total Patched CVEs: {0}" -f $patchedRows.Count) -ForegroundColor Green
    }
    else {
        Write-Host '            Sk Checker - Yamalanmış (Güncel) Windows CVE Listesi        ' -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ("  Toplam Yamalı CVE: {0}" -f $patchedRows.Count) -ForegroundColor Green
    }

    if ($patchedRows.Count -eq 0) {
        if ($isEn) { Write-Host '  No patched CVE entries to display.' -ForegroundColor Gray }
        else { Write-Host '  Listelenecek yamalı CVE kaydı yok.' -ForegroundColor Gray }
        Write-Host $line -ForegroundColor Green
        Write-Host ''
        return
    }

    Write-Host ''
    if ($isEn) { Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-11} {4}" -f 'CVE', 'SEVERITY', 'CVSS', 'KB', 'TITLE') -ForegroundColor Gray }
    else { Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-11} {4}" -f 'CVE', 'ÖNEM', 'CVSS', 'KB', 'BAŞLIK') -ForegroundColor Gray }
    Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

    $shown = 0
    foreach ($cve in $patchedRows) {
        if ($MaxRows -gt 0 -and $shown -ge $MaxRows) {
            if ($isEn) { Write-Host ("  ... and {0} more patched CVE(s). Use -MaxCveRows 0 to view all." -f ($patchedRows.Count - $shown)) -ForegroundColor DarkGray }
            else { Write-Host ("  ... ve {0} yamalı CVE daha. Tümünü görmek için -MaxCveRows 0 kullanın." -f ($patchedRows.Count - $shown)) -ForegroundColor DarkGray }
            break
        }
        $cvssStr = if ($null -ne $cve.CvssBaseScore) { '{0:N1}' -f $cve.CvssBaseScore } else { '-' }
        $shortTitle = if ($cve.Title.Length -gt 38) { $cve.Title.Substring(0, 35) + '...' } else { $cve.Title }
        Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-11} {4}" -f $cve.CVE, $cve.Severity, $cvssStr, $cve.KB, $shortTitle) -ForegroundColor Gray
        $shown++
    }

    Write-Host $line -ForegroundColor Green
    Write-Host ''
}

Export-ModuleMember -Function Get-InstalledKbList, Get-MsrcUpdatesList, Get-MsrcCvrfDocument, Get-WindowsCveReport, Show-WindowsCveReport, Show-PatchedWindowsCves
