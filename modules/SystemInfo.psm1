#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-SafeProperty {
    param(
        [Parameter(Mandatory = $false)]
        [object]$InputObject,
        [Parameter(Mandatory = $true)]
        [string]$PropertyName
    )

    if ($null -eq $InputObject) {
        return $null
    }

    $prop = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -ne $prop) {
        return $prop.Value
    }

    return $null
}

function Get-WindowsVersionInfo {
    <#
    .SYNOPSIS
        Windows işletim sistemi bilgilerini UBR (Update Build Revision) dahil olmak üzere ayrıntılı olarak okur.
    .DESCRIPTION
        Registry (CurrentVersion) ve CIM (Win32_OperatingSystem) kaynaklarını birleştirerek
        doğru işletim sistemi adını (Windows 10/11 ayrımı dahil), sürümünü, build numarasını,
        UBR değerini ve mimarisini yapılandırılmış bir nesne olarak döndürür.
    #>
    [CmdletBinding()]
    param()

    $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $reg = Get-ItemProperty -Path $regPath -ErrorAction Stop

    # CIM üzerinden işletim sistemi bilgilerini al (erişilemezse Registry fallback kullanılır)
    $cimOs = $null
    try {
        $cimOs = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    }
    catch {
        Write-Verbose "CIM (Win32_OperatingSystem) sorgulanamadı, Registry verileri kullanılacak: $($_.Exception.Message)"
    }

    $regMajor       = Get-SafeProperty -InputObject $reg -PropertyName 'CurrentMajorVersionNumber'
    $regMinor       = Get-SafeProperty -InputObject $reg -PropertyName 'CurrentMinorVersionNumber'
    $regBuildNumber = Get-SafeProperty -InputObject $reg -PropertyName 'CurrentBuildNumber'
    $regBuild       = Get-SafeProperty -InputObject $reg -PropertyName 'CurrentBuild'
    $regUbr         = Get-SafeProperty -InputObject $reg -PropertyName 'UBR'
    $regDisplayVer  = Get-SafeProperty -InputObject $reg -PropertyName 'DisplayVersion'
    $regReleaseId   = Get-SafeProperty -InputObject $reg -PropertyName 'ReleaseId'
    $regInstallType = Get-SafeProperty -InputObject $reg -PropertyName 'InstallationType'
    $regProductName = Get-SafeProperty -InputObject $reg -PropertyName 'ProductName'
    $regEditionId   = Get-SafeProperty -InputObject $reg -PropertyName 'EditionID'
    $regBuildLabEx  = Get-SafeProperty -InputObject $reg -PropertyName 'BuildLabEx'
    $regInstallDate = Get-SafeProperty -InputObject $reg -PropertyName 'InstallDate'

    $cimVersion     = Get-SafeProperty -InputObject $cimOs -PropertyName 'Version'
    $cimBuildNumber = Get-SafeProperty -InputObject $cimOs -PropertyName 'BuildNumber'
    $cimCaption     = Get-SafeProperty -InputObject $cimOs -PropertyName 'Caption'
    $cimArch        = Get-SafeProperty -InputObject $cimOs -PropertyName 'OSArchitecture'
    $cimInstallDate = Get-SafeProperty -InputObject $cimOs -PropertyName 'InstallDate'

    # Major / Minor / Build / UBR değerlerini ayrıştır
    $major = if ($null -ne $regMajor) {
        [int]$regMajor
    }
    elseif ($cimVersion) {
        [int]($cimVersion.Split('.')[0])
    }
    else {
        [System.Environment]::OSVersion.Version.Major
    }

    $minor = if ($null -ne $regMinor) {
        [int]$regMinor
    }
    elseif ($cimVersion) {
        [int]($cimVersion.Split('.')[1])
    }
    else {
        [System.Environment]::OSVersion.Version.Minor
    }

    $build = if ($regBuildNumber) {
        [int]$regBuildNumber
    }
    elseif ($regBuild) {
        [int]$regBuild
    }
    elseif ($cimBuildNumber) {
        [int]$cimBuildNumber
    }
    else {
        [System.Environment]::OSVersion.Version.Build
    }

    $ubr = if ($null -ne $regUbr) {
        [int]$regUbr
    }
    else {
        0
    }

    # DisplayVersion (21H2, 22H2, 23H2, 24H2 vb.); eski Windows 10 sürümlerinde ReleaseId kullanılır
    $displayVersion = if (-not [string]::IsNullOrWhiteSpace($regDisplayVer)) {
        $regDisplayVer
    }
    elseif (-not [string]::IsNullOrWhiteSpace($regReleaseId)) {
        $regReleaseId
    }
    else {
        'Bilinmiyor'
    }

    $installationType = if ($regInstallType) { $regInstallType } else { 'Bilinmiyor' }
    $isServer = $installationType -match 'Server'
    $isWindows11 = (-not $isServer) -and ($major -eq 10) -and ($build -ge 22000)
    $isWindows10 = (-not $isServer) -and ($major -eq 10) -and ($build -lt 22000)

    # İşletim sistemi adını belirle (Registry ProductName, Windows 11'de uyumluluk nedeniyle "Windows 10" yazabilir)
    $osName = if (-not [string]::IsNullOrWhiteSpace($cimCaption)) {
        $cimCaption.Trim()
    }
    elseif (-not [string]::IsNullOrWhiteSpace($regProductName)) {
        $name = $regProductName.Trim()
        if ($isWindows11 -and $name -match 'Windows 10') {
            $name = $name -replace 'Windows 10', 'Windows 11'
        }
        $name
    }
    else {
        'Microsoft Windows'
    }

    # Mimari bilgisi
    $architecture = if (-not [string]::IsNullOrWhiteSpace($cimArch)) {
        $cimArch.Trim()
    }
    elseif ($env:PROCESSOR_ARCHITECTURE) {
        $env:PROCESSOR_ARCHITECTURE
    }
    else {
        if ([System.Environment]::Is64BitOperatingSystem) { '64-bit' } else { '32-bit' }
    }

    # Kurulum tarihi
    $installDate = if ($cimInstallDate) {
        $cimInstallDate
    }
    elseif ($regInstallDate) {
        ([DateTimeOffset]::FromUnixTimeSeconds([int64]$regInstallDate)).LocalDateTime
    }
    else {
        $null
    }

    $fullBuild = "{0}.{1}" -f $build, $ubr
    $fullVersion = "{0}.{1}.{2}.{3}" -f $major, $minor, $build, $ubr

    [PSCustomObject]@{
        PSTypeName        = 'SkUpdater.WindowsVersionInfo'
        OSName            = $osName
        Edition           = if ($regEditionId) { $regEditionId } else { 'Bilinmiyor' }
        InstallationType  = $installationType
        DisplayVersion    = $displayVersion
        MajorVersion      = $major
        MinorVersion      = $minor
        BuildNumber       = $build
        UBR               = $ubr
        FullBuild         = $fullBuild
        FullVersion       = $fullVersion
        BuildLabEx        = if ($regBuildLabEx) { $regBuildLabEx } else { 'Bilinmiyor' }
        Architecture      = $architecture
        IsWindows11       = $isWindows11
        IsWindows10       = $isWindows10
        IsServer          = $isServer
        InstallDate       = $installDate
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
    }
}

function Show-WindowsVersionInfo {
    <#
    .SYNOPSIS
        Get-WindowsVersionInfo çıktısını konsolda okunabilir bir özet olarak görüntüler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [PSCustomObject]$VersionInfo
    )

    process {
        $isEn = ($env:SK_LANG -eq 'en')
        $installDateText = if ($VersionInfo.InstallDate) {
            if ($isEn) {
                $VersionInfo.InstallDate.ToString('yyyy-MM-dd HH:mm:ss')
            }
            else {
                $VersionInfo.InstallDate.ToString('dd.MM.yyyy HH:mm:ss')
            }
        }
        else {
            if ($isEn) { 'Unknown' } else { 'Bilinmiyor' }
        }

        Write-Host ''
        Write-Host '============================================================' -ForegroundColor Cyan
        if ($isEn) {
            Write-Host '              Sk Checker - System Information               ' -ForegroundColor White
        }
        else {
            Write-Host '                 Sk Checker - Sistem Bilgisi                ' -ForegroundColor White
        }
        Write-Host '============================================================' -ForegroundColor Cyan

        if ($isEn) {
            $rows = @(
                @{ Label = 'Operating System'; Value = $VersionInfo.OSName; Color = 'Green' }
                @{ Label = 'Feature Version';  Value = $VersionInfo.DisplayVersion; Color = 'White' }
                @{ Label = 'Full Version';     Value = $VersionInfo.FullVersion; Color = 'Yellow' }
                @{ Label = 'Build / UBR';      Value = "$($VersionInfo.FullBuild) (Build: $($VersionInfo.BuildNumber), UBR: $($VersionInfo.UBR))"; Color = 'Yellow' }
                @{ Label = 'Edition';          Value = "$($VersionInfo.Edition) ($($VersionInfo.InstallationType))"; Color = 'White' }
                @{ Label = 'Architecture';     Value = $VersionInfo.Architecture; Color = 'White' }
                @{ Label = 'BuildLabEx';       Value = $VersionInfo.BuildLabEx; Color = 'DarkGray' }
                @{ Label = 'Install Date';     Value = $installDateText; Color = 'White' }
                @{ Label = 'PowerShell';       Value = $VersionInfo.PowerShellVersion; Color = 'DarkGray' }
            )
        }
        else {
            $rows = @(
                @{ Label = 'İşletim Sistemi'; Value = $VersionInfo.OSName; Color = 'Green' }
                @{ Label = 'Sürüm (Feature)'; Value = $VersionInfo.DisplayVersion; Color = 'White' }
                @{ Label = 'Tam Versiyon';    Value = $VersionInfo.FullVersion; Color = 'Yellow' }
                @{ Label = 'Build / UBR';     Value = "$($VersionInfo.FullBuild) (Build: $($VersionInfo.BuildNumber), UBR: $($VersionInfo.UBR))"; Color = 'Yellow' }
                @{ Label = 'Sürüm Türü';      Value = "$($VersionInfo.Edition) ($($VersionInfo.InstallationType))"; Color = 'White' }
                @{ Label = 'Mimari';          Value = $VersionInfo.Architecture; Color = 'White' }
                @{ Label = 'BuildLabEx';      Value = $VersionInfo.BuildLabEx; Color = 'DarkGray' }
                @{ Label = 'Kurulum Tarihi';  Value = $installDateText; Color = 'White' }
                @{ Label = 'PowerShell';      Value = $VersionInfo.PowerShellVersion; Color = 'DarkGray' }
            )
        }

        foreach ($row in $rows) {
            Write-Host ("  {0,-18}: " -f $row.Label) -NoNewline -ForegroundColor Gray
            Write-Host $row.Value -ForegroundColor $row.Color
        }

        Write-Host '============================================================' -ForegroundColor Cyan
        Write-Host ''
    }
}

function Test-WindowsMinimumBuild {
    <#
    .SYNOPSIS
        Mevcut Windows sisteminin belirtilen minimum Build ve UBR gereksinimini karşılayıp karşılamadığını kontrol eder.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [int]$MinBuild,

        [Parameter()]
        [int]$MinUbr = 0,

        [Parameter()]
        [PSCustomObject]$VersionInfo
    )

    if ($null -eq $VersionInfo) {
        $VersionInfo = Get-WindowsVersionInfo
    }

    if ($VersionInfo.BuildNumber -gt $MinBuild) {
        return $true
    }

    if ($VersionInfo.BuildNumber -eq $MinBuild -and $VersionInfo.UBR -ge $MinUbr) {
        return $true
    }

    return $false
}

Export-ModuleMember -Function Get-WindowsVersionInfo, Show-WindowsVersionInfo, Test-WindowsMinimumBuild
