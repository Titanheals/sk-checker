#Requires -Version 5.1
Set-StrictMode -Version Latest

function Show-SkUpdaterBanner {
    <#
    .SYNOPSIS
        Sk Updater giriş ekranı banner'ını ve aracın özet açıklamasını konsolda gösterir.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Version = '1.0'
    )

    $banner = @(
        '   ____  _  __    ____ _   _ _____ ____ _  _______ ____  '
        '  / ___|| |/ /   / ___| | | | ____/ ___| |/ / ____|  _ \ '
        '  \___ \| '' /   | |   | |_| |  _|| |   | '' /|  _| | |_) |'
        '   ___) | . \   | |___|  _  | |__| |___| . \| |___|  _ < '
        '  |____/|_|\_\   \____|_| |_|_____\____|_|\_\_____|_| \_\'
    )

    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    foreach ($bLine in $banner) {
        Write-Host $bLine -ForegroundColor Cyan
    }
    Write-Host ("  Windows Güvenlik, CVE/KB ve Servis Denetim Aracı  |  v{0}" -f $Version) -ForegroundColor White
    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  BU ARAÇ NE İŞE YARAR?' -ForegroundColor Yellow
    Write-Host '  - Windows sürümünü, Build ve UBR numarasına kadar hassas şekilde tespit eder.' -ForegroundColor Gray
    Write-Host '  - Microsoft MSRC CVRF v3.0 verileriyle mevcut işletim sistemine ait CVE' -ForegroundColor Gray
    Write-Host '    açıklarını kontrol eder ve her açığı çözen KB güncellemesini bulur.' -ForegroundColor Gray
    Write-Host '  - Makinedeki Microsoft ve 3. parti servisleri tarayarak servis bazlı' -ForegroundColor Gray
    Write-Host '    CVE açıklarını (MSRC + NIST NVD API v2.0) ve maruziyet riskini raporlar.' -ForegroundColor Gray
    Write-Host ''
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host ''
}

function Confirm-SkUpdaterStart {
    <#
    .SYNOPSIS
        Taramaya başlamadan önce kullanıcıdan E/H onayı alır.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    while ($true) {
        Write-Host '  Taramayı başlatmak istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow
        $answer = Read-Host

        if ($null -eq $answer) {
            return $false
        }

        $trimmed = $answer.Trim().ToUpperInvariant()
        if ($trimmed -in @('E', 'EVET', 'Y', 'YES')) {
            Write-Host ''
            return $true
        }
        if ($trimmed -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
            Write-Host ''
            Write-Host '  [BİLGİ] İşlem kullanıcı tarafından iptal edildi.' -ForegroundColor Yellow
            Write-Host ''
            return $false
        }

        Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red
    }
}

function Show-SkUpdaterCompletionSummary {
    <#
    .SYNOPSIS
        Tarama tamamlandığında ilgili CVE kodlarını çözen KB güncellemelerini özet tablo halinde gösterir.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [PSCustomObject]$VersionInfo,

        [Parameter()]
        [PSCustomObject]$CveReport,

        [Parameter()]
        [PSCustomObject]$ServiceReport,

        [Parameter()]
        [TimeSpan]$Elapsed
    )

    $line = '=' * 72
    $elapsedText = if ($Elapsed) {
        '{0:N1} sn' -f $Elapsed.TotalSeconds
    }
    else {
        '-'
    }

    Write-Host ''
    Write-Host $line -ForegroundColor Green
    Write-Host '             İŞLEM TAMAMLANDI - CVE -> KB ÇÖZÜM ÖZETİ                  ' -ForegroundColor White
    Write-Host $line -ForegroundColor Green
    if ($VersionInfo) {
        Write-Host ("  Sistem            : {0} {1} ({2})" -f $VersionInfo.OSName, $VersionInfo.DisplayVersion, $VersionInfo.FullVersion) -ForegroundColor White
    }
    Write-Host ("  Tamamlanma Süresi : {0}" -f $elapsedText) -ForegroundColor DarkGray

    # 1. İşletim Sistemi CVE -> KB Eşleştirme Özeti
    if ($CveReport) {
        $missingCves = @($CveReport.Cves | Where-Object { $_.Status -eq 'Eksik' })
        $patchedCves = @($CveReport.Cves | Where-Object { $_.Status -eq 'Yamalı' })

        if ($missingCves.Count -gt 0) {
            Write-Host ("  Windows Durumu    : {0} adet eksik CVE bulundu - ilgili KB güncellemeleri aşağıdadır:" -f $missingCves.Count) -ForegroundColor Red
            Write-Host ''
            Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
            Write-Host ("  {0,-16} {1,-10} {2,-5} {3,-12} {4}" -f 'CVE KODU', 'ÖNEM', 'CVSS', 'ÇÖZÜM KB', 'HEDEF BUILD (FixedBuild)') -ForegroundColor Gray
            Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

            foreach ($cve in $missingCves) {
                $cvssStr = if ($null -ne $cve.CvssBaseScore) { '{0:N1}' -f $cve.CvssBaseScore } else { '-' }
                $sevColor = switch ($cve.Severity) {
                    'Critical'  { 'Red' }
                    'Important' { 'Yellow' }
                    default     { 'Gray' }
                }
                Write-Host ("  {0,-16} " -f $cve.CVE) -NoNewline -ForegroundColor White
                Write-Host ("{0,-10} " -f $cve.Severity) -NoNewline -ForegroundColor $sevColor
                Write-Host ("{0,-5} " -f $cvssStr) -NoNewline -ForegroundColor Gray
                Write-Host ("{0,-12} " -f $cve.KB) -NoNewline -ForegroundColor Cyan
                Write-Host $cve.FixedBuild -ForegroundColor Yellow
            }

            if ($CveReport.RequiredKbs -and @($CveReport.RequiredKbs).Count -gt 0) {
                Write-Host ''
                Write-Host '  Yüklenecek KB Güncellemeleri ve Restart Gereksinimi:' -ForegroundColor Yellow
                foreach ($kb in @($CveReport.RequiredKbs)) {
                    $restartTxt = if ($kb.PSObject.Properties['RestartRequired'] -and $kb.RestartRequired) { $kb.RestartRequired } else { 'Bilinmiyor' }
                    $restartColor = if ($restartTxt -eq 'Evet') { 'Red' } elseif ($restartTxt -eq 'Muhtemel') { 'Yellow' } else { 'Green' }
                    Write-Host ("  * {0,-11} ({1} CVE çözer) | Restart: " -f $kb.KB, $kb.CveCount) -NoNewline -ForegroundColor Cyan
                    Write-Host ("{0,-10}" -f $restartTxt) -NoNewline -ForegroundColor $restartColor
                    Write-Host (" -> {0}" -f $kb.DownloadUrl) -ForegroundColor DarkGray
                }
            }
        }
        else {
            Write-Host ("  Windows Durumu    : Eksik güvenlik açığı bulunmadı ({0} CVE güncel/yamalı)." -f $patchedCves.Count) -ForegroundColor Green
            if ($CveReport.AllRelatedKbs -and @($CveReport.AllRelatedKbs).Count -gt 0) {
                $kbList = (@($CveReport.AllRelatedKbs | Select-Object -First 5 | ForEach-Object { $_.KB }) -join ', ')
                Write-Host ("  Kapsayan KB'ler   : {0}" -f $kbList) -ForegroundColor DarkGray
            }
        }
    }
    else {
        Write-Host '  Windows Durumu    : OS CVE kontrolü atlandı veya tamamlanamadı.' -ForegroundColor Yellow
    }

    # 2. Servis Bazlı Eksik CVE Özeti (varsa)
    if ($ServiceReport) {
        $tpFindings = @($ServiceReport.ThirdPartyFindings | Where-Object { $_.Status -eq 'Eksik' })
        if ($tpFindings.Count -gt 0) {
            Write-Host ''
            Write-Host ("  3. Parti Servisler: {0} adet eksik CVE bulundu:" -f $tpFindings.Count) -ForegroundColor Red
            Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
            Write-Host ("  {0,-16} {1,-10} {2,-20} {3}" -f 'CVE KODU', 'ÖNEM', 'SERVİS / ÜRÜN', 'ÖNERİLEN ÇÖZÜM') -ForegroundColor Gray
            foreach ($tf in $tpFindings) {
                $prodShort = if ($tf.Component.Length -gt 19) { $tf.Component.Substring(0, 16) + '...' } else { $tf.Component }
                Write-Host ("  {0,-16} {1,-10} {2,-20} {3}" -f $tf.CVE, $tf.Severity, $prodShort, $tf.Remediation) -ForegroundColor Yellow
            }
        }
        else {
            Write-Host ("  Servis Durumu     : Taranan servislerde ek açık tespit edilmedi ({0} Win32 servis incelendi)." -f $ServiceReport.TotalServices) -ForegroundColor Green
        }
    }

    Write-Host $line -ForegroundColor Green
    Write-Host ''
}

function Write-SkUpdaterStep {
    param(
        [Parameter(Mandatory = $true)][int]$StepNumber,
        [Parameter(Mandatory = $true)][int]$TotalSteps,
        [Parameter(Mandatory = $true)][ValidateSet('System', 'OsCve', 'Services')][string]$Phase
    )

    $msg = switch ($Phase) {
        'System'   { 'İşletim sistemi ve build sürümü kontrol ediliyor...' }
        'OsCve'    { 'İşletim sistemi CVE kayıtları ve çözüm KB güncellemeleri taranıyor...' }
        'Services' { 'Makine üzerindeki servisler ve servis CVE durumları inceleniyor...' }
    }
    Write-Host ("  [{0}/{1}] {2}" -f $StepNumber, $TotalSteps, $msg) -ForegroundColor Cyan
}

function Write-SkUpdaterMinBuildStatus {
    param(
        [Parameter(Mandatory = $true)][bool]$MeetsRequirement,
        [Parameter(Mandatory = $true)][int]$MinBuild,
        [Parameter(Mandatory = $true)][int]$MinUbr,
        [Parameter(Mandatory = $true)][string]$CurrentFullBuild
    )

    if ($MeetsRequirement) {
        Write-Host "  [OK] Sistem minimum build gereksinimini ($MinBuild.$MinUbr) karşılıyor." -ForegroundColor Green
    }
    else {
        Write-Host "  [UYARI] Sistem minimum build gereksinimini ($MinBuild.$MinUbr) karşılamıyor. Mevcut: $CurrentFullBuild" -ForegroundColor Red
    }
}

function Write-SkUpdaterError {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('OsCve', 'Services')][string]$Scope,
        [Parameter(Mandatory = $true)][string]$Message
    )

    Write-Host ''
    if ($Scope -eq 'OsCve') {
        Write-Host "  [HATA] İşletim sistemi CVE/KB kontrolü tamamlanamadı: $Message" -ForegroundColor Red
        Write-Host '         İnternet bağlantınızı kontrol edin veya -OfflineFile ile yerel CVRF JSON kullanın.' -ForegroundColor DarkGray
    }
    else {
        Write-Host "  [HATA] Servis CVE kontrolü tamamlanamadı: $Message" -ForegroundColor Red
    }
    Write-Host ''
}

function Confirm-SkUpdaterCatalogInstall {
    <#
    .SYNOPSIS
        Bulunan eksik Windows KB ve uygun 3. parti servis güncellemelerinin otomatik indirilip kurulması için onay alır.
        Her güncellemenin yanında yeniden başlatma (Restart) gereksinimini belirtir.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()]
        [PSCustomObject[]]$RequiredKbs,

        [Parameter()]
        [PSCustomObject[]]$ServiceTargets,

        [Parameter()]
        [bool]$IsAdmin = $true
    )

    $kbs = @($RequiredKbs | Where-Object { $null -ne $_ })
    $svcs = @($ServiceTargets | Where-Object { $null -ne $_ })
    if ($kbs.Count -eq 0 -and $svcs.Count -eq 0) {
        Write-Host ''
        Write-Host '  [OK] Kurulması gereken eksik güncelleme bulunamadı.' -ForegroundColor Green
        Write-Host ''
        return $false
    }

    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Yellow
    Write-Host '               OTOMATİK GÜNCELLEME ONAYI (CATALOG / SERVİS)            ' -ForegroundColor White
    Write-Host $line -ForegroundColor Yellow

    if ($kbs.Count -gt 0) {
        Write-Host '  [Windows KB Güncellemeleri - Microsoft Update Catalog]' -ForegroundColor Cyan
        Write-Host ("  {0,-12} {1,-18} {2,-10} {3}" -f 'KB KODU', 'HEDEF BUILD', 'CVE SAYISI', 'RESTART GEREKLİ Mİ?') -ForegroundColor Gray
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

        foreach ($kb in $kbs) {
            $restartVal = if ($kb.PSObject.Properties['RestartRequired'] -and $kb.RestartRequired) { $kb.RestartRequired } else { 'Bilinmiyor' }
            $restartDesc = switch ($restartVal) {
                'Evet'     { 'Evet (Yeniden başlatma gerektirir)' }
                'Muhtemel' { 'Muhtemel (Yeniden başlatma gerekebilir)' }
                'Hayır'    { 'Hayır (Yeniden başlatma gerekmez)' }
                default    { 'Bilinmiyor (Kurulum sonrası kontrol edilir)' }
            }
            $restartColor = switch ($restartVal) {
                'Evet'     { 'Red' }
                'Muhtemel' { 'Yellow' }
                'Hayır'    { 'Green' }
                default    { 'Gray' }
            }

            Write-Host ("  {0,-12} {1,-18} {2,-10} " -f $kb.KB, $kb.FixedBuild, "$($kb.CveCount) CVE") -NoNewline -ForegroundColor White
            Write-Host $restartDesc -ForegroundColor $restartColor
        }
        Write-Host ''
    }

    if ($svcs.Count -gt 0) {
        Write-Host '  [3. Parti Servis Güncellemeleri - Uygun Yöntem (winget)]' -ForegroundColor Cyan
        Write-Host ("  {0,-20} {1,-22} {2,-8} {3}" -f 'ÜRÜN / SERVİS', 'YÖNTEM', 'CVE', 'RESTART GEREKLİ Mİ?') -ForegroundColor Gray
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

        foreach ($s in $svcs) {
            $compShort = if ($s.Component.Length -gt 19) { $s.Component.Substring(0, 16) + '...' } else { $s.Component }
            $methodShort = if ($s.UpdateMethod.Length -gt 21) { $s.UpdateMethod.Substring(0, 18) + '...' } else { $s.UpdateMethod }
            $restartVal = if ($s.PSObject.Properties['RestartRequired'] -and $s.RestartRequired) { $s.RestartRequired } else { 'Bilinmiyor' }
            $restartColor = switch ($restartVal) {
                'Evet'     { 'Red' }
                'Muhtemel' { 'Yellow' }
                'Hayır'    { 'Green' }
                default    { 'Gray' }
            }
            Write-Host ("  {0,-20} {1,-22} {2,-8} " -f $compShort, $methodShort, "$($s.CveCount) CVE") -NoNewline -ForegroundColor White
            Write-Host $restartVal -ForegroundColor $restartColor
        }
        Write-Host ''
    }

    if ($kbs.Count -gt 0 -and -not $IsAdmin) {
        Write-Host '  [UYARI] Oturum Yönetici (Administrator) yetkisinde değil!' -ForegroundColor Red
        Write-Host '          KB kurulumu sırasında UAC onayı istenebilir veya wusa.exe yetki hatası verebilir.' -ForegroundColor DarkGray
        Write-Host ''
    }

    Write-Host '  [i] Kurulumlar /norestart ile yapılır; bilgisayar siz onaylamadan yeniden başlatılmaz.' -ForegroundColor DarkGray
    Write-Host ''

    while ($true) {
        Write-Host '  Güncellemeleri otomatik çekip kurmak istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow
        $answer = Read-Host

        if ($null -eq $answer) {
            return $false
        }

        $trimmed = $answer.Trim().ToUpperInvariant()
        if ($trimmed -in @('E', 'EVET', 'Y', 'YES')) {
            Write-Host ''
            return $true
        }
        if ($trimmed -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
            Write-Host ''
            Write-Host '  [BİLGİ] Otomatik güncelleme iptal edildi.' -ForegroundColor Yellow
            Write-Host ''
            return $false
        }

        Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red
    }
}

function Show-CatalogInstallSummary {
    <#
    .SYNOPSIS
        Catalog güncelleme kurulum sonuçlarını özet tablo halinde gösterir.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$InstallReport
    )

    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Cyan
    Write-Host '             OTOMATİK GÜNCELLEME KURULUM ÖZETİ                         ' -ForegroundColor White
    Write-Host $line -ForegroundColor Cyan

    Write-Host ("  Kurulan: {0}  |  Zaten Kurulu: {1}  |  Başarısız: {2}" -f $InstallReport.InstalledCount, $InstallReport.AlreadyInstalledCount, $InstallReport.FailedCount) -ForegroundColor White
    Write-Host ''
    Write-Host ("  {0,-12} {1,-26} {2,-12} {3}" -f 'KB KODU', 'DURUM', 'RESTART', 'NOT') -ForegroundColor Gray
    Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray

    foreach ($r in @($InstallReport.Results)) {
        $stColor = switch -Wildcard ($r.Status) {
            'Kuruldu*'      { 'Green' }
            'Simüle Edildi' { 'Cyan' }
            'İndirildi'     { 'Cyan' }
            'Zaten Kurulu'  { 'Cyan' }
            default         { 'Red' }
        }
        $rstStr = if ($r.RestartRequired) { 'Gerekli' } else { 'Hayır' }
        $rstColor = if ($r.RestartRequired) { 'Yellow' } else { 'Green' }
        $msgShort = if ($r.Message.Length -gt 28) { $r.Message.Substring(0, 25) + '...' } else { $r.Message }

        Write-Host ("  {0,-12} " -f $r.KB) -NoNewline -ForegroundColor White
        Write-Host ("{0,-26} " -f $r.Status) -NoNewline -ForegroundColor $stColor
        Write-Host ("{0,-12} " -f $rstStr) -NoNewline -ForegroundColor $rstColor
        Write-Host $msgShort -ForegroundColor DarkGray
    }

    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
}

function Confirm-SkUpdaterRestart {
    <#
    .SYNOPSIS
        Kurulum tamamlandıktan sonra yeniden başlatma gerektiren güncellemeler için son restart onayını alır.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()]
        [string[]]$RebootKbs
    )

    $kbList = @($RebootKbs)
    Write-Host '  ====================================================================' -ForegroundColor Yellow
    Write-Host '  [!] YENİDEN BAŞLATMA GEREKLİ' -ForegroundColor Yellow
    if ($kbList.Count -gt 0) {
        Write-Host ("      Yeniden başlatma gerektiren güncellemeler: {0}" -f ($kbList -join ', ')) -ForegroundColor White
    }
    Write-Host '  ====================================================================' -ForegroundColor Yellow
    Write-Host ''

    while ($true) {
        Write-Host '  Bilgisayarı şimdi yeniden başlatmak istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow
        $answer = Read-Host

        if ($null -eq $answer) {
            return $false
        }

        $trimmed = $answer.Trim().ToUpperInvariant()
        if ($trimmed -in @('E', 'EVET', 'Y', 'YES')) {
            Write-Host ''
            Write-Host '  [BİLGİ] Sistem yeniden başlatılıyor...' -ForegroundColor Red
            return $true
        }
        if ($trimmed -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
            Write-Host ''
            Write-Host '  [BİLGİ] Yeniden başlatma ertelendi. Güncellemelerin etkinleşmesi için uygun bir zamanda sistemi yeniden başlatın.' -ForegroundColor Green
            Write-Host ''
            return $false
        }

        Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red
    }
}

function Show-SkUpdaterMenu {
    <#
    .SYNOPSIS
        Tarama sonrası etkileşimli işlem menüsünü gösterir; 1. seçenek otomatik güncelleme, diğerleri başlık bazlı detay listelemedir.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [PSCustomObject]$CveReport,

        [Parameter()]
        [PSCustomObject]$ServiceReport
    )

    $kbCount      = if ($CveReport -and $CveReport.RequiredKbs) { @($CveReport.RequiredKbs).Count } else { 0 }
    $missingCves  = if ($CveReport) { $CveReport.MissingCveCount } else { 0 }
    $patchedCves  = if ($CveReport) { $CveReport.PatchedCveCount } else { 0 }
    $svcMissing   = if ($ServiceReport) { $ServiceReport.TotalMissingFindings } else { 0 }
    $tpUpdatable  = if ($ServiceReport -and $ServiceReport.PSObject.Properties['UpdatableThirdParty']) { @($ServiceReport.UpdatableThirdParty).Count } else { 0 }
    $tpTotalCount = if ($ServiceReport -and $ServiceReport.ThirdPartyProducts) { @($ServiceReport.ThirdPartyProducts).Count } else { 0 }

    $line = '=' * 72
    Write-Host $line -ForegroundColor Cyan
    Write-Host '                         SK CHECKER - İŞLEM MENÜSÜ                      ' -ForegroundColor White
    Write-Host $line -ForegroundColor Cyan
    Write-Host ("  [1] Güncellemeleri Otomatik Yap ({0} Windows KB, {1} Servis)" -f $kbCount, $tpUpdatable) -ForegroundColor Yellow
    Write-Host ("  [2] Windows CVE ve KB Detaylarını Göster ({0} Eksik / {1} Yamalı)" -f $missingCves, $patchedCves) -ForegroundColor White
    Write-Host ("  [3] Eksik Servis CVE ve Maruziyet Raporunu Göster ({0} Eksik)" -f $svcMissing) -ForegroundColor White
    Write-Host ("  [4] 3. Parti Servis Envanterini Listele ({0} Ürün)" -f $tpTotalCount) -ForegroundColor White
    Write-Host ("  [5] Yamalı (Güncel) Windows CVE Listesini Göster ({0} CVE)" -f $patchedCves) -ForegroundColor White
    Write-Host '  [0] Çıkış' -ForegroundColor DarkGray
    Write-Host $line -ForegroundColor Cyan

    while ($true) {
        Write-Host '  Seçiminiz (0-5): ' -NoNewline -ForegroundColor Cyan
        $choice = Read-Host
        if ($null -eq $choice) { return '0' }
        $trimmed = $choice.Trim()
        if ($trimmed -in @('0', '1', '2', '3', '4', '5')) {
            return $trimmed
        }
        Write-Host '  Lütfen 0 ile 5 arasında geçerli bir seçenek girin.' -ForegroundColor Red
    }
}

Export-ModuleMember -Function Show-SkUpdaterBanner, Confirm-SkUpdaterStart, Show-SkUpdaterCompletionSummary, Write-SkUpdaterStep, Write-SkUpdaterMinBuildStatus, Write-SkUpdaterError, Confirm-SkUpdaterCatalogInstall, Show-CatalogInstallSummary, Confirm-SkUpdaterRestart, Show-SkUpdaterMenu
