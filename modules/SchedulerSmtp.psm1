#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-SkSmtpConfigPath {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    return (Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'config') -ChildPath 'smtp.json')
}

function Get-SkSmtpConfig {
    <#
    .SYNOPSIS
        Kayıtlı SMTP yapılandırmasını okur (şifre DPAPI ile mevcut kullanıcı bağlamında çözülür).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $cfgPath = Get-SkSmtpConfigPath -RootDir $RootDir
    if (-not (Test-Path -Path $cfgPath -PathType Leaf)) {
        return $null
    }

    try {
        $raw = [System.IO.File]::ReadAllText($cfgPath, [System.Text.Encoding]::UTF8)
        $obj = $raw | ConvertFrom-Json
        $secPass = $null
        if ($obj.PSObject.Properties['EncryptedPassword'] -and -not [string]::IsNullOrWhiteSpace($obj.EncryptedPassword)) {
            $secPass = ConvertTo-SecureString -String $obj.EncryptedPassword
        }
        return [PSCustomObject]@{
            Enabled        = [bool]$obj.Enabled
            Host           = [string]$obj.Host
            Port           = [int]$obj.Port
            UseSsl         = [bool]$obj.UseSsl
            Username       = [string]$obj.Username
            SecurePassword = $secPass
            From           = [string]$obj.From
            To             = [string]$obj.To
        }
    }
    catch {
        Write-Verbose "SMTP yapılandırması okunamadı: $($_.Exception.Message)"
        return $null
    }
}

function Save-SkSmtpConfig {
    <#
    .SYNOPSIS
        SMTP ayarlarını config\smtp.json dosyasına şifreyi DPAPI ile şifreleyerek kaydeder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][bool]$Enabled,
        [Parameter()][string]$HostName = '',
        [Parameter()][int]$Port = 587,
        [Parameter()][bool]$UseSsl = $true,
        [Parameter()][string]$Username = '',
        [Parameter()][SecureString]$SecurePassword,
        [Parameter()][string]$From = '',
        [Parameter()][string]$To = ''
    )

    $cfgDir = Join-Path -Path $RootDir -ChildPath 'config'
    if (-not (Test-Path -Path $cfgDir -PathType Container)) {
        [void](New-Item -Path $cfgDir -ItemType Directory -Force)
    }

    $encPass = ''
    if ($null -ne $SecurePassword -and $SecurePassword.Length -gt 0) {
        $encPass = ConvertFrom-SecureString -SecureString $SecurePassword
    }

    $payload = [PSCustomObject]@{
        Enabled           = $Enabled
        Host              = $HostName
        Port              = $Port
        UseSsl            = $UseSsl
        Username          = $Username
        EncryptedPassword = $encPass
        From              = $From
        To                = $To
        UpdatedAt         = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    }

    $cfgPath = Get-SkSmtpConfigPath -RootDir $RootDir
    $json = $payload | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($cfgPath, $json, [System.Text.Encoding]::UTF8)
}

function Send-SkSmtpMail {
    <#
    .SYNOPSIS
        .NET SmtpClient kullanarak UTF-8 e-posta ve isteğe bağlı .log eki gönderir.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$SmtpHost,
        [Parameter()][int]$Port = 587,
        [Parameter()][bool]$UseSsl = $true,
        [Parameter()][string]$Username = '',
        [Parameter()][SecureString]$SecurePassword,
        [Parameter()][string]$From = '',
        [Parameter(Mandatory = $true)][string]$To,
        [Parameter(Mandatory = $true)][string]$Subject,
        [Parameter(Mandatory = $true)][string]$Body,
        [Parameter()][string]$AttachmentPath = ''
    )

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    catch { }

    $fromAddr = if (-not [string]::IsNullOrWhiteSpace($From)) { $From } elseif (-not [string]::IsNullOrWhiteSpace($Username)) { $Username } else { "sk-checker@$($env:COMPUTERNAME).local" }
    $recipients = @($To -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($recipients.Count -eq 0) {
        throw 'En az bir geçerli alıcı e-posta adresi gereklidir.'
    }

    $mail = New-Object System.Net.Mail.MailMessage
    $smtp = New-Object System.Net.Mail.SmtpClient($SmtpHost, $Port)
    $att = $null
    try {
        $mail.From = $fromAddr
        foreach ($rcpt in $recipients) {
            [void]$mail.To.Add($rcpt)
        }
        $mail.Subject = $Subject
        $mail.SubjectEncoding = [System.Text.Encoding]::UTF8
        $mail.Body = $Body
        $mail.BodyEncoding = [System.Text.Encoding]::UTF8
        $mail.IsBodyHtml = $false

        if (-not [string]::IsNullOrWhiteSpace($AttachmentPath) -and (Test-Path -Path $AttachmentPath -PathType Leaf)) {
            $att = New-Object System.Net.Mail.Attachment($AttachmentPath)
            [void]$mail.Attachments.Add($att)
        }

        $smtp.EnableSsl = $UseSsl
        $smtp.Timeout = 20000
        $smtp.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::Network

        if (-not [string]::IsNullOrWhiteSpace($Username)) {
            $smtp.UseDefaultCredentials = $false
            $cred = if ($null -ne $SecurePassword) {
                New-Object System.Management.Automation.PSCredential($Username, $SecurePassword)
            }
            else {
                $emptySec = New-Object System.Security.SecureString
                New-Object System.Management.Automation.PSCredential($Username, $emptySec)
            }
            $smtp.Credentials = $cred.GetNetworkCredential()
        }

        $smtp.Send($mail)
        return $true
    }
    finally {
        if ($null -ne $att) { try { $att.Dispose() } catch { } }
        if ($null -ne $mail) { try { $mail.Dispose() } catch { } }
        if ($null -ne $smtp) { try { $smtp.Dispose() } catch { } }
    }
}

function Invoke-SmtpSetupWizard {
    <#
    .SYNOPSIS
        Kullanıcıdan SMTP bilgilerini ister, canlı test e-postası göndererek doğrular ve yalnızca doğrulandıysa kaydeder.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $wantsSmtp = $false
    while ($true) {
        Write-Host '  Tarama raporunu e-posta (SMTP) ile göndermek istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow
        $ans = Read-Host
        if ($null -eq $ans) { break }
        $up = $ans.Trim().ToUpperInvariant()
        if ($up -in @('E', 'EVET', 'Y', 'YES')) { $wantsSmtp = $true; Write-Host ''; break }
        if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
            Write-Host ''
            Write-Host '  [BİLGİ] SMTP eklenmedi; raporlar betik dizinindeki .log dosyasına yazılmaya devam edecek.' -ForegroundColor Yellow
            Write-Host ''
            Save-SkSmtpConfig -RootDir $RootDir -Enabled $false
            return [PSCustomObject]@{ Enabled = $false; Host = ''; Port = 0; To = '' }
        }
        Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red
    }

    if (-not $wantsSmtp) {
        return [PSCustomObject]@{ Enabled = $false; Host = ''; Port = 0; To = '' }
    }

    while ($true) {
        Write-Host '  --- SMTP E-Posta Ayarları ---' -ForegroundColor Cyan

        Write-Host '  SMTP Sunucusu (ör. smtp.gmail.com)       : ' -NoNewline -ForegroundColor Yellow
        $smtpHost = Read-Host
        if ($null -eq $smtpHost) { break }
        $smtpHost = $smtpHost.Trim()
        if ([string]::IsNullOrWhiteSpace($smtpHost)) {
            Write-Host '  [HATA] SMTP sunucusu boş bırakılamaz.' -ForegroundColor Red
            continue
        }

        Write-Host '  SMTP Portu [587]                         : ' -NoNewline -ForegroundColor Yellow
        $inPort = Read-Host
        if ($null -eq $inPort) { break }
        $inPort = $inPort.Trim()
        $portNum = 587
        if (-not [string]::IsNullOrWhiteSpace($inPort)) {
            if (-not ([int]::TryParse($inPort, [ref]$portNum) -and $portNum -ge 1 -and $portNum -le 65535)) {
                Write-Host '  [HATA] Geçersiz port numarası.' -ForegroundColor Red
                continue
            }
        }

        $useSsl = $true
        while ($true) {
            Write-Host '  SSL/TLS şifreleme kullanılsın mı? (587 için E önerilir) (E/H): ' -NoNewline -ForegroundColor Yellow
            $sslAns = Read-Host
            if ($null -eq $sslAns) { break }
            $up = $sslAns.Trim().ToUpperInvariant()
            if ($up -in @('E', 'EVET', 'Y', 'YES', '')) { $useSsl = $true; break }
            if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) { $useSsl = $false; break }
            Write-Host '  Lütfen E veya H girin.' -ForegroundColor Red
        }

        Write-Host '  SMTP Kullanıcı Adı (boş = kimliksiz)     : ' -NoNewline -ForegroundColor Yellow
        $smtpUser = Read-Host
        if ($null -eq $smtpUser) { break }
        $smtpUser = $smtpUser.Trim()

        $secPass = $null
        if (-not [string]::IsNullOrWhiteSpace($smtpUser)) {
            Write-Host '  SMTP Şifresi (maskeli)                   : ' -NoNewline -ForegroundColor Yellow
            $secPass = Read-Host -AsSecureString
        }

        $defaultFrom = if ($smtpUser) { $smtpUser } else { 'sk-checker' }
        Write-Host ("  Gönderici Adresi (From) [{0}] : " -f $defaultFrom) -NoNewline -ForegroundColor Yellow
        $inFrom = Read-Host
        if ($null -eq $inFrom) { break }
        $smtpFrom = if ([string]::IsNullOrWhiteSpace($inFrom)) { $smtpUser } else { $inFrom.Trim() }

        Write-Host '  Alıcı Adresi (To, çoklu için virgül)     : ' -NoNewline -ForegroundColor Yellow
        $smtpTo = Read-Host
        if ($null -eq $smtpTo) { break }
        $smtpTo = $smtpTo.Trim()
        if ([string]::IsNullOrWhiteSpace($smtpTo)) {
            Write-Host '  [HATA] En az bir alıcı e-posta adresi girilmelidir.' -ForegroundColor Red
            continue
        }

        Write-Host ''
        Write-Host ("  [*] SMTP bağlantısı ve kimlik bilgileri doğrulanıyor ({0}:{1})..." -f $smtpHost, $portNum) -ForegroundColor Cyan
        $testBody = @"
Sk-Checker (Windows) SMTP Doğrulama Testi

Ana Makine : $($env:COMPUTERNAME)
Tarih      : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Durum      : SMTP bağlantısı ve kimlik doğrulaması başarıyla tamamlandı.
"@
        try {
            $null = Send-SkSmtpMail `
                -SmtpHost $smtpHost `
                -Port $portNum `
                -UseSsl $useSsl `
                -Username $smtpUser `
                -SecurePassword $secPass `
                -From $smtpFrom `
                -To $smtpTo `
                -Subject ("[Sk-Checker] SMTP Doğrulama Testi ({0})" -f $env:COMPUTERNAME) `
                -Body $testBody

            Save-SkSmtpConfig `
                -RootDir $RootDir `
                -Enabled $true `
                -HostName $smtpHost `
                -Port $portNum `
                -UseSsl $useSsl `
                -Username $smtpUser `
                -SecurePassword $secPass `
                -From $smtpFrom `
                -To $smtpTo

            Write-Host '  [OK] SMTP doğrulaması başarılı! Test e-postası gönderildi ve ayarlar güvenle kaydedildi.' -ForegroundColor Green
            Write-Host ''
            return [PSCustomObject]@{ Enabled = $true; Host = $smtpHost; Port = $portNum; To = $smtpTo }
        }
        catch {
            Write-Host ("  [HATA] SMTP doğrulaması başarısız oldu: {0}" -f $_.Exception.Message) -ForegroundColor Red
            Write-Host ''
            $retry = $false
            while ($true) {
                Write-Host '  SMTP bilgilerini tekrar girmek ister misiniz? (E = Tekrar dene, H = Sadece .log ile devam et): ' -NoNewline -ForegroundColor Yellow
                $rAns = Read-Host
                if ($null -eq $rAns) { break }
                $up = $rAns.Trim().ToUpperInvariant()
                if ($up -in @('E', 'EVET', 'Y', 'YES')) { $retry = $true; Write-Host ''; break }
                if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) { $retry = $false; Write-Host ''; break }
                Write-Host '  Lütfen E veya H girin.' -ForegroundColor Red
            }
            if (-not $retry) {
                Save-SkSmtpConfig -RootDir $RootDir -Enabled $false
                return [PSCustomObject]@{ Enabled = $false; Host = ''; Port = 0; To = '' }
            }
        }
    }

    Save-SkSmtpConfig -RootDir $RootDir -Enabled $false
    return [PSCustomObject]@{ Enabled = $false; Host = ''; Port = 0; To = '' }
}

function Register-SkScheduledTask {
    <#
    .SYNOPSIS
        Windows Görev Zamanlayıcısı'nda (Task Scheduler) Günlük, Haftalık veya Aylık Sk-Checker görevi oluşturur.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][ValidateSet('Daily', 'Weekly', 'Monthly')][string]$Frequency,
        [Parameter(Mandatory = $true)][int]$Hour,
        [Parameter(Mandatory = $true)][int]$Minute,
        [Parameter()][int]$DayOfWeek = 1,
        [Parameter()][int]$DayOfMonth = 1,
        [Parameter()][bool]$WithMail = $false,
        [Parameter()][string]$TaskName = 'Sk-Checker-Scheduled-Scan'
    )

    $scriptPath = Join-Path -Path $RootDir -ChildPath 'sk-checker.ps1'
    $mailArg = if ($WithMail) { ' -SendMail' } else { '' }
    $psArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$scriptPath`" -Yes -SkipMenu -ScheduledRun$mailArg"

    $startDt = (Get-Date -Hour $Hour -Minute $Minute -Second 0).ToString('yyyy-MM-ddTHH:mm:ss')

    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $rootFolder = $svc.GetFolder('\')

        $taskDef = $svc.NewTask(0)
        $taskDef.RegistrationInfo.Description = 'Sk-Checker (Windows) Zamanlanmis CVE, Servis ve Konteyner Tarama Gorevi'
        $taskDef.RegistrationInfo.Author = $env:USERNAME

        $taskDef.Settings.Enabled = $true
        $taskDef.Settings.StartWhenAvailable = $true
        $taskDef.Settings.DisallowStartIfOnBatteries = $false
        $taskDef.Settings.StopIfGoingOnBatteries = $false
        $taskDef.Settings.ExecutionTimeLimit = 'PT2H'

        $taskDef.Principal.LogonType = 3 # TASK_LOGON_INTERACTIVE_TOKEN (DPAPI uyumlu, şifre istemez)

        if ($Frequency -eq 'Daily') {
            $trigger = $taskDef.Triggers.Create(2) # TASK_TRIGGER_DAILY
            $trigger.DaysInterval = 1
            $trigger.StartBoundary = $startDt
        }
        elseif ($Frequency -eq 'Weekly') {
            $trigger = $taskDef.Triggers.Create(3) # TASK_TRIGGER_WEEKLY
            $trigger.WeeksInterval = 1
            # Task Scheduler DaysOfWeek bitmask: Sun=1, Mon=2, Tue=4, Wed=8, Thu=16, Fri=32, Sat=64
            $dowMask = switch ($DayOfWeek) {
                1 { 2 }   # Pazartesi
                2 { 4 }   # Salı
                3 { 8 }   # Çarşamba
                4 { 16 }  # Perşembe
                5 { 32 }  # Cuma
                6 { 64 }  # Cumartesi
                7 { 1 }   # Pazar
                default { 2 }
            }
            $trigger.DaysOfWeek = $dowMask
            $trigger.StartBoundary = $startDt
        }
        else {
            $trigger = $taskDef.Triggers.Create(4) # TASK_TRIGGER_MONTHLY
            $trigger.MonthsOfYear = 4095 # Tüm 12 ay (0xFFF)
            $trigger.DaysOfMonth = [int][Math]::Pow(2, ($DayOfMonth - 1))
            $trigger.StartBoundary = $startDt
        }

        $action = $taskDef.Actions.Create(0) # TASK_ACTION_EXEC
        $action.Path = 'powershell.exe'
        $action.Arguments = $psArgs
        $action.WorkingDirectory = $RootDir

        # TASK_CREATE_OR_UPDATE = 6
        $null = $rootFolder.RegisterTaskDefinition($TaskName, $taskDef, 6, $null, $null, 3)

        return [PSCustomObject]@{
            Success  = $true
            TaskName = $TaskName
            Command  = "powershell.exe $psArgs"
            Error    = $null
        }
    }
    catch {
        return [PSCustomObject]@{
            Success  = $false
            TaskName = $TaskName
            Command  = "powershell.exe $psArgs"
            Error    = $_.Exception.Message
        }
    }
}

function Unregister-SkScheduledTask {
    [CmdletBinding()]
    param([Parameter()][string]$TaskName = 'Sk-Checker-Scheduled-Scan')

    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $rootFolder = $svc.GetFolder('\')
        $rootFolder.DeleteTask($TaskName, 0)
        Write-Host ("  [OK] Zamanlanmış görev kaldırıldı: {0}" -f $TaskName) -ForegroundColor Green
        Write-Host ''
        return $true
    }
    catch {
        Write-Host ("  [BİLGİ] Kaldırılacak görev bulunamadı veya yetki yetersiz ({0}): {1}" -f $TaskName, $_.Exception.Message) -ForegroundColor Yellow
        Write-Host ''
        return $false
    }
}

function Invoke-WindowsScheduleWizard {
    <#
    .SYNOPSIS
        Etkileşimli Windows Task Scheduler + SMTP kurulum sihirbazını çalıştırır.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $line = '=' * 72
    Write-Host $line -ForegroundColor Cyan
    Write-Host '         ZAMANLANMIŞ GÖREV KURULUMU (WINDOWS TASK SCHEDULER)           ' -ForegroundColor White
    Write-Host $line -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  ÇALIŞMA SIKLIĞI SEÇİN:' -ForegroundColor Yellow
    Write-Host '  [1] Günlük   (Her gün belirlenen saatte)' -ForegroundColor White
    Write-Host '  [2] Haftalık (Haftanın seçilen günü ve saatinde)' -ForegroundColor White
    Write-Host '  [3] Aylık    (Ayın seçilen günü ve saatinde)' -ForegroundColor White
    Write-Host '  [4] Mevcut Zamanlanmış Görevi Kaldır' -ForegroundColor Yellow
    Write-Host '  [0] İptal' -ForegroundColor DarkGray
    Write-Host ''

    $freq = ''
    $freqLabel = ''
    $dow = 1
    $dom = 1

    while ($true) {
        Write-Host '  Seçiminiz (0-4): ' -NoNewline -ForegroundColor Yellow
        $ch = Read-Host
        if ($null -eq $ch) { return }
        switch ($ch.Trim()) {
            '1' { $freq = 'Daily';   $freqLabel = 'Günlük';   break }
            '2' { $freq = 'Weekly';  $freqLabel = 'Haftalık'; break }
            '3' { $freq = 'Monthly'; $freqLabel = 'Aylık';    break }
            '4' { $null = Unregister-SkScheduledTask; return }
            '0' {
                Write-Host ''
                Write-Host '  [BİLGİ] Görev kurulumu iptal edildi.' -ForegroundColor Yellow
                Write-Host ''
                return
            }
            default { Write-Host '  Lütfen 0 ile 4 arasında bir değer girin.' -ForegroundColor Red }
        }
        if ($freq) { break }
    }

    if ($freq -eq 'Weekly') {
        Write-Host ''
        Write-Host '  Haftanın hangi günü çalışsın?' -ForegroundColor Yellow
        Write-Host '  1=Pazartesi  2=Salı  3=Çarşamba  4=Perşembe  5=Cuma  6=Cumartesi  7=Pazar' -ForegroundColor Gray
        while ($true) {
            Write-Host '  Gün seçimi [1]: ' -NoNewline -ForegroundColor Yellow
            $inDow = Read-Host
            if ($null -eq $inDow) { return }
            $inDow = $inDow.Trim()
            if ([string]::IsNullOrWhiteSpace($inDow)) { $dow = 1; break }
            $parsedDow = 0
            if ([int]::TryParse($inDow, [ref]$parsedDow) -and $parsedDow -ge 1 -and $parsedDow -le 7) {
                $dow = $parsedDow
                break
            }
            Write-Host '  Lütfen 1 ile 7 arasında bir gün girin.' -ForegroundColor Red
        }
    }
    elseif ($freq -eq 'Monthly') {
        Write-Host ''
        while ($true) {
            Write-Host '  Ayın kaçıncı günü çalışsın? (1-28) [1]: ' -NoNewline -ForegroundColor Yellow
            $inDom = Read-Host
            if ($null -eq $inDom) { return }
            $inDom = $inDom.Trim()
            if ([string]::IsNullOrWhiteSpace($inDom)) { $dom = 1; break }
            $parsedDom = 0
            if ([int]::TryParse($inDom, [ref]$parsedDom) -and $parsedDom -ge 1 -and $parsedDom -le 28) {
                $dom = $parsedDom
                break
            }
            Write-Host '  Lütfen 1 ile 28 arasında geçerli bir gün girin.' -ForegroundColor Red
        }
    }

    $hh = 0
    $mm = 0
    Write-Host ''
    while ($true) {
        Write-Host '  Saat kaçta çalışsın? (SS:DD, ör. 03:00 veya 22:30): ' -NoNewline -ForegroundColor Yellow
        $tStr = Read-Host
        if ($null -eq $tStr) { return }
        if ($tStr.Trim() -match '^([0-1][0-9]|2[0-3]):([0-5][0-9])$') {
            $hh = [int]$Matches[1]
            $mm = [int]$Matches[2]
            break
        }
        Write-Host '  Lütfen geçerli bir saat girin (SS:DD, 00:00 - 23:59).' -ForegroundColor Red
    }
    Write-Host ''

    $smtpRes = Invoke-SmtpSetupWizard -RootDir $RootDir
    $regRes = Register-SkScheduledTask `
        -RootDir $RootDir `
        -Frequency $freq `
        -Hour $hh `
        -Minute $mm `
        -DayOfWeek $dow `
        -DayOfMonth $dom `
        -WithMail ([bool]$smtpRes.Enabled)

    if ($regRes.Success) {
        $timeFmt = '{0:D2}:{1:D2}' -f $hh, $mm
        Write-Host $line -ForegroundColor Green
        Write-Host '         ZAMANLANMIŞ GÖREV BAŞARIYLA KURULDU (TASK SCHEDULER)          ' -ForegroundColor White
        Write-Host $line -ForegroundColor Green
        Write-Host ("  Görev Adı       : {0}" -f $regRes.TaskName) -ForegroundColor White
        Write-Host ("  Sıklık / Saat   : {0} - {1}" -f $freqLabel, $timeFmt) -ForegroundColor White
        Write-Host ("  Log Klasörü     : {0}" -f $RootDir) -ForegroundColor Cyan
        if ($smtpRes.Enabled) {
            Write-Host ("  E-Posta (SMTP)  : Aktif -> {0} ({1}:{2})" -f $smtpRes.To, $smtpRes.Host, $smtpRes.Port) -ForegroundColor Green
        }
        else {
            Write-Host '  E-Posta (SMTP)  : Kapalı (yalnızca .log dosyası oluşturulur)' -ForegroundColor Yellow
        }
        Write-Host $line -ForegroundColor Green
        Write-Host ''
    }
    else {
        Write-Host ("  [HATA] Windows Görev Zamanlayıcısı kaydı oluşturulamadı: {0}" -f $regRes.Error) -ForegroundColor Red
        Write-Host '  Yönetici PowerShell ile tekrar deneyebilirsiniz.' -ForegroundColor DarkGray
        Write-Host ''
    }
}

function Send-WindowsReportEmailIfEnabled {
    <#
    .SYNOPSIS
        Doğrulanmış SMTP yapılandırması varsa üretilen .log raporunu e-posta ile gönderir.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][string]$LogPath,
        [Parameter()][PSCustomObject]$VersionInfo,
        [Parameter()][PSCustomObject]$CveReport,
        [Parameter()][PSCustomObject]$ServiceReport,
        [Parameter()][PSCustomObject]$ContainerReport,
        [Parameter()][bool]$Silent = $false
    )

    if ([string]::IsNullOrWhiteSpace($LogPath) -or -not (Test-Path -Path $LogPath -PathType Leaf)) {
        return
    }

    $cfg = Get-SkSmtpConfig -RootDir $RootDir
    if (-not $cfg -or -not $cfg.Enabled) {
        return
    }

    $osCveCnt = if ($CveReport) { $CveReport.MissingCveCount } else { 0 }
    $svcCveCnt = if ($ServiceReport) { $ServiceReport.TotalMissingFindings } else { 0 }
    $ctrCveCnt = if ($ContainerReport) { $ContainerReport.TotalCves } else { 0 }
    $ctrTotal = if ($ContainerReport) { $ContainerReport.TotalContainers } else { 0 }
    $osTxt = if ($VersionInfo) { "$($VersionInfo.OSName) $($VersionInfo.DisplayVersion) ($($VersionInfo.FullBuild))" } else { 'Windows' }
    $tsNow = (Get-Date).ToString('yyyy-MM-dd HH:mm')

    $subject = "[Sk-Checker Windows] $($env:COMPUTERNAME) Raporu ($tsNow) | OS CVE: $osCveCnt, Konteyner CVE: $ctrCveCnt"
    $body = @"
Sk-Checker (Windows) v1.2 - Otomatik Güvenlik Tarama Raporu
====================================================================
Ana Makine         : $($env:COMPUTERNAME)
İşletim Sistemi    : $osTxt
Tarih / Saat       : $tsNow
Windows Eksik CVE  : $osCveCnt
Servis Eksik CVE   : $svcCveCnt
Konteyner / K8s    : $ctrTotal konteyner, $ctrCveCnt CVE
Rapor Dosyası      : $LogPath
====================================================================

Ayrıntılı rapor ekte ($(Split-Path -Leaf $LogPath)) yer almaktadır.
"@

    try {
        $null = Send-SkSmtpMail `
            -SmtpHost $cfg.Host `
            -Port $cfg.Port `
            -UseSsl $cfg.UseSsl `
            -Username $cfg.Username `
            -SecurePassword $cfg.SecurePassword `
            -From $cfg.From `
            -To $cfg.To `
            -Subject $subject `
            -Body $body `
            -AttachmentPath $LogPath

        if (-not $Silent) {
            Write-Host ("  [MAIL] Rapor e-posta ile gönderildi: {0}" -f $cfg.To) -ForegroundColor Green
            Write-Host ''
        }
    }
    catch {
        if (-not $Silent) {
            Write-Host ("  [UYARI] E-posta gönderilemedi ({0}); rapor .log dosyasında saklandı." -f $_.Exception.Message) -ForegroundColor Yellow
            Write-Host ''
        }
    }
}

Export-ModuleMember -Function Get-SkSmtpConfig, Save-SkSmtpConfig, Send-SkSmtpMail, Invoke-SmtpSetupWizard, Register-SkScheduledTask, Unregister-SkScheduledTask, Invoke-WindowsScheduleWizard, Send-WindowsReportEmailIfEnabled
