#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-SkSmtpConfigPath {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    return (Join-Path -Path (Join-Path -Path $RootDir -ChildPath 'config') -ChildPath 'smtp.json')
}

function Get-SkHostIpAddress {
    <#
    .SYNOPSIS
        Makinenin birincil IPv4 adresini (loopback/APIPA hariç) döndürür.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($env:COMPUTERNAME) |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
            ForEach-Object { $_.IPAddressToString } |
            Where-Object { $_ -and $_ -notlike '127.*' -and $_ -notlike '169.254.*' }
        $first = @($addrs | Select-Object -Unique | Select-Object -First 1)
        if ($first.Count -gt 0 -and $first[0]) {
            return [string]$first[0]
        }
    }
    catch { }
    if ($env:SK_LANG -eq 'en') { return 'Unknown' }
    return 'Bilinmiyor'
}

function Get-SkHostOsLabel {
    <#
    .SYNOPSIS
        Makinenin Windows sürüm/build bilgisini kısa özet olarak döndürür.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        $prod = if ($cv.PSObject.Properties['ProductName'] -and $cv.ProductName) { [string]$cv.ProductName } else { 'Windows' }
        $disp = if ($cv.PSObject.Properties['DisplayVersion'] -and $cv.DisplayVersion) { [string]$cv.DisplayVersion } elseif ($cv.PSObject.Properties['ReleaseId'] -and $cv.ReleaseId) { [string]$cv.ReleaseId } else { '' }
        $bld = if ($cv.PSObject.Properties['CurrentBuild'] -and $cv.CurrentBuild) { [string]$cv.CurrentBuild } else { '' }
        $ubr = if ($cv.PSObject.Properties['UBR'] -and $null -ne $cv.UBR) { [string]$cv.UBR } else { '' }
        $bStr = if ($bld -and $ubr) { "10.0.$bld.$ubr" } elseif ($bld) { $bld } else { '' }
        $parts = @($prod)
        if ($disp) { $parts += $disp }
        $out = ($parts -join ' ')
        if ($bStr) { $out = "$out ($bStr)" }
        return $out
    }
    catch {
        return 'Windows'
    }
}

function Protect-SkSecretValue {
    <#
    .SYNOPSIS
        SecureString gizli anahtarını LocalMachine DPAPI (LMDPAPI:) ile şifreler;
        böylece hem yönetici hem de NT AUTHORITY\SYSTEM zamanlanmış görevi aynı makinede çözebilir.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter()][SecureString]$SecureValue)

    if ($null -eq $SecureValue -or $SecureValue.Length -eq 0) {
        return ''
    }

    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureValue)
    $plainBytes = $null
    try {
        $plainText = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($plainText)
        $entropy = [System.Text.Encoding]::UTF8.GetBytes('SkChecker-LocalMachine-DPAPI-v1')
        $encBytes = [System.Security.Cryptography.ProtectedData]::Protect(
            $plainBytes,
            $entropy,
            [System.Security.Cryptography.DataProtectionScope]::LocalMachine
        )
        return ('LMDPAPI:' + [Convert]::ToBase64String($encBytes))
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        if ($null -ne $plainBytes) {
            [Array]::Clear($plainBytes, 0, $plainBytes.Length)
        }
    }
}

function Unprotect-SkSecretValue {
    <#
    .SYNOPSIS
        LMDPAPI: (LocalMachine DPAPI) veya eski CurrentUser DPAPI (ConvertFrom-SecureString) şifreli metni SecureString'e çözer.
    #>
    [CmdletBinding()]
    [OutputType([SecureString])]
    param([Parameter()][string]$CipherText)

    if ([string]::IsNullOrWhiteSpace($CipherText)) {
        return $null
    }

    if ($CipherText.StartsWith('LMDPAPI:', [System.StringComparison]::Ordinal)) {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $b64 = $CipherText.Substring(8)
        $encBytes = [Convert]::FromBase64String($b64)
        $entropy = [System.Text.Encoding]::UTF8.GetBytes('SkChecker-LocalMachine-DPAPI-v1')
        $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $encBytes,
            $entropy,
            [System.Security.Cryptography.DataProtectionScope]::LocalMachine
        )
        try {
            $plainText = [System.Text.Encoding]::UTF8.GetString($plainBytes)
            $sec = New-Object System.Security.SecureString
            foreach ($ch in $plainText.ToCharArray()) {
                $sec.AppendChar($ch)
            }
            $sec.MakeReadOnly()
            return $sec
        }
        finally {
            if ($null -ne $plainBytes) {
                [Array]::Clear($plainBytes, 0, $plainBytes.Length)
            }
        }
    }

    # Geriye dönük uyumluluk: eski CurrentUser ConvertFrom-SecureString formatı
    return (ConvertTo-SecureString -String $CipherText)
}

function Set-SkConfigFileAcl {
    <#
    .SYNOPSIS
        config\smtp.json dosyasına yalnızca NT AUTHORITY\SYSTEM ve BUILTIN\Administrators erişebilecek şekilde NTFS ACL uygular.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -Path $Path -PathType Leaf)) { return }
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { return }

        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)

        $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $admSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)

        $sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sysSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $admRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $admSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($sysRule)
        $acl.AddAccessRule($admRule)
        Set-Acl -Path $Path -AclObject $acl
    }
    catch {
        Write-Verbose "smtp.json NTFS ACL sıkılaştırması atlandı: $($_.Exception.Message)"
    }
}

function Get-SkSmtpConfig {
    <#
    .SYNOPSIS
        Kayıtlı SMTP veya Microsoft Graph yapılandırmasını okur (gizli anahtarlar LocalMachine/Legacy DPAPI ile çözülür).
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
            $secPass = Unprotect-SkSecretValue -CipherText ([string]$obj.EncryptedPassword)
        }
        $secGraphSecret = $null
        if ($obj.PSObject.Properties['EncryptedGraphSecret'] -and -not [string]::IsNullOrWhiteSpace($obj.EncryptedGraphSecret)) {
            $secGraphSecret = Unprotect-SkSecretValue -CipherText ([string]$obj.EncryptedGraphSecret)
        }
        $prov = if ($obj.PSObject.Properties['Provider'] -and -not [string]::IsNullOrWhiteSpace($obj.Provider)) { [string]$obj.Provider } else { 'smtp' }
        $gTen = if ($obj.PSObject.Properties['GraphTenantId']) { [string]$obj.GraphTenantId } else { '' }
        $gCid = if ($obj.PSObject.Properties['GraphClientId']) { [string]$obj.GraphClientId } else { '' }

        return [PSCustomObject]@{
            Enabled           = [bool]$obj.Enabled
            Provider          = $prov
            Host              = [string]$obj.Host
            Port              = [int]$obj.Port
            UseSsl            = [bool]$obj.UseSsl
            Username          = [string]$obj.Username
            SecurePassword    = $secPass
            From              = [string]$obj.From
            To                = [string]$obj.To
            GraphTenantId     = $gTen
            GraphClientId     = $gCid
            GraphSecureSecret = $secGraphSecret
        }
    }
    catch {
        Write-Verbose "E-posta yapılandırması okunamadı: $($_.Exception.Message)"
        return $null
    }
}

function Test-SkMailConfigActive {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter()][PSCustomObject]$Config)

    if (-not $Config -or -not $Config.Enabled) { return $false }
    if ($Config.Provider -eq 'graph') {
        return (-not [string]::IsNullOrWhiteSpace($Config.GraphTenantId)) -and `
               (-not [string]::IsNullOrWhiteSpace($Config.GraphClientId)) -and `
               ($null -ne $Config.GraphSecureSecret) -and `
               (-not [string]::IsNullOrWhiteSpace($Config.From)) -and `
               (-not [string]::IsNullOrWhiteSpace($Config.To))
    }
    return (-not [string]::IsNullOrWhiteSpace($Config.Host)) -and (-not [string]::IsNullOrWhiteSpace($Config.To))
}

function Save-SkSmtpConfig {
    <#
    .SYNOPSIS
        E-posta (SMTP / Microsoft Graph) ayarlarını config\smtp.json dosyasına gizli alanları DPAPI ile şifreleyerek kaydeder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][bool]$Enabled,
        [Parameter()][ValidateSet('smtp', 'graph')][string]$Provider = 'smtp',
        [Parameter()][string]$HostName = '',
        [Parameter()][int]$Port = 587,
        [Parameter()][bool]$UseSsl = $true,
        [Parameter()][string]$Username = '',
        [Parameter()][SecureString]$SecurePassword,
        [Parameter()][string]$From = '',
        [Parameter()][string]$To = '',
        [Parameter()][string]$GraphTenantId = '',
        [Parameter()][string]$GraphClientId = '',
        [Parameter()][SecureString]$GraphSecureSecret
    )

    $cfgDir = Join-Path -Path $RootDir -ChildPath 'config'
    if (-not (Test-Path -Path $cfgDir -PathType Container)) {
        [void](New-Item -Path $cfgDir -ItemType Directory -Force)
    }

    $encPass = Protect-SkSecretValue -SecureValue $SecurePassword
    $encGraphSecret = Protect-SkSecretValue -SecureValue $GraphSecureSecret

    $payload = [PSCustomObject]@{
        Enabled              = $Enabled
        Provider             = $Provider
        Host                 = $HostName
        Port                 = $Port
        UseSsl               = $UseSsl
        Username             = $Username
        EncryptedPassword    = $encPass
        From                 = $From
        To                   = $To
        GraphTenantId        = $GraphTenantId
        GraphClientId        = $GraphClientId
        EncryptedGraphSecret = $encGraphSecret
        UpdatedAt            = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    }

    $cfgPath = Get-SkSmtpConfigPath -RootDir $RootDir
    $json = $payload | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($cfgPath, $json, (New-Object System.Text.UTF8Encoding($false)))
    Set-SkConfigFileAcl -Path $cfgPath
}

function Send-SkGraphMail {
    <#
    .SYNOPSIS
        Microsoft Graph API (OAuth2 Client Credentials - Mail.Send) kullanarak UTF-8 e-posta ve isteğe bağlı .log eki gönderir.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TenantId,
        [Parameter(Mandatory = $true)][string]$ClientId,
        [Parameter(Mandatory = $true)][SecureString]$ClientSecret,
        [Parameter(Mandatory = $true)][string]$From,
        [Parameter(Mandatory = $true)][string]$To,
        [Parameter(Mandatory = $true)][string]$Subject,
        [Parameter(Mandatory = $true)][string]$Body,
        [Parameter()][string]$AttachmentPath = ''
    )

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    catch { }

    $isEn = ($env:SK_LANG -eq 'en')
    $recipients = @($To -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($recipients.Count -eq 0) {
        if ($isEn) { throw 'At least one valid recipient email address is required.' }
        else { throw 'En az bir geçerli alıcı e-posta adresi gereklidir.' }
    }

    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ClientSecret)
    $plainSecret = ''
    try {
        $plainSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }

    $encTenant = [System.Uri]::EscapeDataString($TenantId.Trim())
    $tokenUri = "https://login.microsoftonline.com/$encTenant/oauth2/v2.0/token"
    $tokenBody = @{
        client_id     = $ClientId.Trim()
        client_secret = $plainSecret
        scope         = 'https://graph.microsoft.com/.default'
        grant_type    = 'client_credentials'
    }

    $accessToken = ''
    try {
        $tokResp = Invoke-RestMethod -Method Post -Uri $tokenUri -ContentType 'application/x-www-form-urlencoded' -Body $tokenBody -TimeoutSec 20
        $accessToken = [string]$tokResp.access_token
    }
    catch {
        $errDetail = $_.Exception.Message
        if ($_.Exception.Response) {
            try {
                $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                $rawErr = $sr.ReadToEnd()
                $sr.Close()
                $ej = $rawErr | ConvertFrom-Json
                if ($ej.error_description) { $errDetail = ($ej.error_description -split "`r?`n")[0] }
                elseif ($ej.error) { $errDetail = [string]$ej.error }
            }
            catch { }
        }
        if ($isEn) { throw "Microsoft Graph token error: $errDetail" }
        else { throw "Microsoft Graph token hatası: $errDetail" }
    }
    finally {
        $plainSecret = ''
    }

    if ([string]::IsNullOrWhiteSpace($accessToken)) {
        if ($isEn) { throw 'Failed to acquire Microsoft Graph access_token.' }
        else { throw 'Microsoft Graph access_token alınamadı.' }
    }

    $toObjs = @($recipients | ForEach-Object { @{ emailAddress = @{ address = $_ } } })
    $htmlEsc = [System.Net.WebUtility]::HtmlEncode($Body)
    $htmlContent = "<!DOCTYPE html><html><body style=`"margin:0;padding:12px;`"><pre style=`"font-family:Consolas,'Courier New',monospace;font-size:13px;line-height:1.5;white-space:pre-wrap;margin:0;`">$htmlEsc</pre></body></html>"
    $msgObj = [ordered]@{
        subject      = $Subject
        body         = @{
            contentType = 'HTML'
            content     = $htmlContent
        }
        toRecipients = $toObjs
    }

    if (-not [string]::IsNullOrWhiteSpace($AttachmentPath) -and (Test-Path -Path $AttachmentPath -PathType Leaf)) {
        $fi = Get-Item -Path $AttachmentPath
        if ($fi.Length -le (3 * 1024 * 1024)) {
            $bytes = [System.IO.File]::ReadAllBytes($AttachmentPath)
            $b64 = [Convert]::ToBase64String($bytes)
            $msgObj['attachments'] = @(
                @{
                    '@odata.type' = '#microsoft.graph.fileAttachment'
                    name          = $fi.Name
                    contentType   = 'text/plain'
                    contentBytes  = $b64
                }
            )
        }
    }

    $payloadJson = (@{ message = $msgObj; saveToSentItems = $true } | ConvertTo-Json -Depth 8)
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($payloadJson)
    $encFrom = [System.Uri]::EscapeDataString($From.Trim())
    $sendUri = "https://graph.microsoft.com/v1.0/users/$encFrom/sendMail"
    $headers = @{
        Authorization = "Bearer $accessToken"
    }

    try {
        $null = Invoke-RestMethod -Method Post -Uri $sendUri -Headers $headers -ContentType 'application/json; charset=utf-8' -Body $payloadBytes -TimeoutSec 25
        return $true
    }
    catch {
        $errDetail = $_.Exception.Message
        if ($_.Exception.Response) {
            try {
                $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                $rawErr = $sr.ReadToEnd()
                $sr.Close()
                $ej = $rawErr | ConvertFrom-Json
                if ($ej.error -and $ej.error.message) {
                    $code = if ($ej.error.code) { "$($ej.error.code): " } else { '' }
                    $errDetail = "$code$($ej.error.message)"
                }
            }
            catch { }
        }
        if ($isEn) { throw "Microsoft Graph sendMail error: $errDetail" }
        else { throw "Microsoft Graph sendMail hatası: $errDetail" }
    }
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

    $isEn = ($env:SK_LANG -eq 'en')
    $fromAddr = if (-not [string]::IsNullOrWhiteSpace($From)) { $From } elseif (-not [string]::IsNullOrWhiteSpace($Username)) { $Username } else { "sk-checker@$($env:COMPUTERNAME).local" }
    $recipients = @($To -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($recipients.Count -eq 0) {
        if ($isEn) { throw 'At least one valid recipient email address is required.' }
        else { throw 'En az bir geçerli alıcı e-posta adresi gereklidir.' }
    }

    $mail = New-Object System.Net.Mail.MailMessage
    $smtp = New-Object System.Net.Mail.SmtpClient($SmtpHost, $Port)
    $att = $null
    $plainView = $null
    $htmlView = $null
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

        $plainView = [System.Net.Mail.AlternateView]::CreateAlternateViewFromString($Body, [System.Text.Encoding]::UTF8, 'text/plain')
        $htmlEsc = [System.Net.WebUtility]::HtmlEncode($Body)
        $htmlContent = "<!DOCTYPE html><html><body style=`"margin:0;padding:12px;`"><pre style=`"font-family:Consolas,'Courier New',monospace;font-size:13px;line-height:1.5;white-space:pre-wrap;margin:0;`">$htmlEsc</pre></body></html>"
        $htmlView = [System.Net.Mail.AlternateView]::CreateAlternateViewFromString($htmlContent, [System.Text.Encoding]::UTF8, 'text/html')
        [void]$mail.AlternateViews.Add($plainView)
        [void]$mail.AlternateViews.Add($htmlView)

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
        if ($null -ne $plainView) { try { $plainView.Dispose() } catch { } }
        if ($null -ne $htmlView) { try { $htmlView.Dispose() } catch { } }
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
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter()][switch]$SkipInitialPrompt
    )

    $prev = Get-SkSmtpConfig -RootDir $RootDir
    $prevProv = if ($prev -and $prev.Provider) { $prev.Provider } else { 'smtp' }
    $prevHost = if ($prev -and $prev.Host) { $prev.Host } else { '' }
    $prevPort = if ($prev -and $prev.Port -gt 0) { $prev.Port } else { 587 }
    $prevUser = if ($prev -and $prev.Username) { $prev.Username } else { '' }
    $prevFrom = if ($prev -and $prev.From) { $prev.From } else { '' }
    $prevTo = if ($prev -and $prev.To) { $prev.To } else { '' }
    $prevTenant = if ($prev -and $prev.GraphTenantId) { $prev.GraphTenantId } else { '' }
    $prevClientId = if ($prev -and $prev.GraphClientId) { $prev.GraphClientId } else { '' }

    $isEn = ($env:SK_LANG -eq 'en')
    $wantsSmtp = [bool]$SkipInitialPrompt
    if (-not $SkipInitialPrompt) {
        while ($true) {
            if ($isEn) {
                Write-Host '  Do you want to send scan reports by email (SMTP / Microsoft Graph)? (Y/N): ' -NoNewline -ForegroundColor Yellow
            }
            else {
                Write-Host '  Tarama raporunu e-posta (SMTP / Microsoft Graph) ile göndermek istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow
            }
            $ans = Read-Host
            if ($null -eq $ans) { break }
            $up = $ans.Trim().ToUpperInvariant()
            if ($up -in @('E', 'EVET', 'Y', 'YES')) { $wantsSmtp = $true; Write-Host ''; break }
            if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) {
                Write-Host ''
                if ($isEn) {
                    Write-Host '  [INFO] Email delivery was not configured; reports will continue to be written to .log files in the logs folder.' -ForegroundColor Yellow
                }
                else {
                    Write-Host '  [BİLGİ] E-posta gönderimi eklenmedi; raporlar betik dizinindeki .log dosyasına yazılmaya devam edecek.' -ForegroundColor Yellow
                }
                Write-Host ''
                Save-SkSmtpConfig -RootDir $RootDir -Enabled $false
                return [PSCustomObject]@{ Enabled = $false; Provider = 'smtp'; Host = ''; Port = 0; From = ''; To = '' }
            }
            if ($isEn) {
                Write-Host '  Please enter Y (Yes) or N (No).' -ForegroundColor Red
            }
            else {
                Write-Host '  Lütfen yalnızca E (Evet) veya H (Hayır) girin.' -ForegroundColor Red
            }
        }
    }

    if (-not $wantsSmtp) {
        return [PSCustomObject]@{ Enabled = $false; Provider = 'smtp'; Host = ''; Port = 0; From = ''; To = '' }
    }

    # E-posta sağlayıcı seçimi: Klasik SMTP veya Microsoft Graph API
    $selectedProvider = 'smtp'
    if ($isEn) {
        Write-Host '  SELECT EMAIL DELIVERY METHOD:' -ForegroundColor Yellow
        Write-Host '  [1] Classic SMTP         (Server / Port / TLS / Username-Password)' -ForegroundColor White
        Write-Host '  [2] Microsoft Graph API  (Entra ID / M365 - Tenant ID, Client ID, Secret)' -ForegroundColor Cyan
        Write-Host '  [0] Cancel' -ForegroundColor DarkGray
    }
    else {
        Write-Host '  E-POSTA GÖNDERİM YÖNTEMİ SEÇİN:' -ForegroundColor Yellow
        Write-Host '  [1] Klasik SMTP          (Sunucu / Port / TLS / Kullanıcı-Şifre)' -ForegroundColor White
        Write-Host '  [2] Microsoft Graph API  (Entra ID / M365 - Tenant ID, Client ID, Secret)' -ForegroundColor Cyan
        Write-Host '  [0] İptal' -ForegroundColor DarkGray
    }
    Write-Host ''
    $defP = if ($prevProv -eq 'graph') { '2' } else { '1' }
    while ($true) {
        if ($isEn) {
            Write-Host ("  Method choice (0-2) [{0}]: " -f $defP) -NoNewline -ForegroundColor Yellow
        }
        else {
            Write-Host ("  Yöntem seçiminiz (0-2) [{0}]: " -f $defP) -NoNewline -ForegroundColor Yellow
        }
        $pChoice = Read-Host
        if ($null -eq $pChoice) { return [PSCustomObject]@{ Enabled = $false; Provider = 'smtp'; Host = ''; Port = 0; From = ''; To = '' } }
        $pTrim = $pChoice.Trim()
        if ([string]::IsNullOrWhiteSpace($pTrim)) { $pTrim = $defP }
        switch ($pTrim) {
            '1' { $selectedProvider = 'smtp'; Write-Host ''; break }
            '2' { $selectedProvider = 'graph'; Write-Host ''; break }
            '0' { Write-Host ''; return [PSCustomObject]@{ Enabled = $false; Provider = 'smtp'; Host = ''; Port = 0; From = ''; To = '' } }
            default {
                if ($isEn) { Write-Host '  Please enter 0, 1, or 2.' -ForegroundColor Red }
                else { Write-Host '  Lütfen 0, 1 veya 2 girin.' -ForegroundColor Red }
            }
        }
        if ($pTrim -in @('1', '2')) { break }
    }

    if ($selectedProvider -eq 'graph') {
        while ($true) {
            if ($isEn) {
                Write-Host '  --- Microsoft Graph API (Mail.Send) Settings ---' -ForegroundColor Cyan
                Write-Host '  [i] The Entra ID app requires "Mail.Send" (Application) permission with Admin Consent.' -ForegroundColor DarkGray
            }
            else {
                Write-Host '  --- Microsoft Graph API (Mail.Send) Ayarları ---' -ForegroundColor Cyan
                Write-Host '  [i] Entra ID uygulamasında "Mail.Send" (Application) izni ve Admin Consent gereklidir.' -ForegroundColor DarkGray
            }
            Write-Host ''

            $tenHint = if ($prevTenant) { $prevTenant } elseif ($isEn) { 'required' } else { 'gerekli' }
            Write-Host ("  Tenant ID (Directory ID) [{0}] : " -f $tenHint) -NoNewline -ForegroundColor Yellow
            $inTen = Read-Host
            if ($null -eq $inTen) { break }
            $gTenant = if ([string]::IsNullOrWhiteSpace($inTen)) { $prevTenant } else { $inTen.Trim() }
            if ([string]::IsNullOrWhiteSpace($gTenant)) {
                if ($isEn) { Write-Host '  [ERROR] Tenant ID cannot be empty.' -ForegroundColor Red }
                else { Write-Host '  [HATA] Tenant ID boş bırakılamaz.' -ForegroundColor Red }
                continue
            }

            $cidHint = if ($prevClientId) { $prevClientId } elseif ($isEn) { 'required' } else { 'gerekli' }
            Write-Host ("  Client ID (Application ID) [{0}] : " -f $cidHint) -NoNewline -ForegroundColor Yellow
            $inCid = Read-Host
            if ($null -eq $inCid) { break }
            $gClientId = if ([string]::IsNullOrWhiteSpace($inCid)) { $prevClientId } else { $inCid.Trim() }
            if ([string]::IsNullOrWhiteSpace($gClientId)) {
                if ($isEn) { Write-Host '  [ERROR] Client ID cannot be empty.' -ForegroundColor Red }
                else { Write-Host '  [HATA] Client ID boş bırakılamaz.' -ForegroundColor Red }
                continue
            }

            if ($isEn) { Write-Host '  Client Secret (masked) : ' -NoNewline -ForegroundColor Yellow }
            else { Write-Host '  Client Secret (maskeli) : ' -NoNewline -ForegroundColor Yellow }
            $gSecret = Read-Host -AsSecureString
            if ($null -eq $gSecret -or $gSecret.Length -eq 0) {
                if ($isEn) { Write-Host '  [ERROR] Client Secret cannot be empty.' -ForegroundColor Red }
                else { Write-Host '  [HATA] Client Secret boş bırakılamaz.' -ForegroundColor Red }
                continue
            }

            $fromHint = if ($prevFrom) { $prevFrom } elseif ($isEn) { 'e.g. report@company.com' } else { 'ör. rapor@sirket.com' }
            if ($isEn) { Write-Host ("  Sender Mailbox (From / UPN) [{0}] : " -f $fromHint) -NoNewline -ForegroundColor Yellow }
            else { Write-Host ("  Gönderici Posta Kutusu (From / UPN) [{0}] : " -f $fromHint) -NoNewline -ForegroundColor Yellow }
            $inFrom = Read-Host
            if ($null -eq $inFrom) { break }
            $gFrom = if ([string]::IsNullOrWhiteSpace($inFrom)) { $prevFrom } else { $inFrom.Trim() }
            if ([string]::IsNullOrWhiteSpace($gFrom)) {
                if ($isEn) { Write-Host '  [ERROR] Sender mailbox (From) cannot be empty.' -ForegroundColor Red }
                else { Write-Host '  [HATA] Gönderici posta kutusu (From) boş bırakılamaz.' -ForegroundColor Red }
                continue
            }

            $toHint = if ($prevTo) { $prevTo } elseif ($isEn) { 'required' } else { 'gerekli' }
            if ($isEn) { Write-Host ("  Recipient Address (To, comma-separated for multiple) [{0}] : " -f $toHint) -NoNewline -ForegroundColor Yellow }
            else { Write-Host ("  Alıcı Adresi (To, çoklu için virgül) [{0}] : " -f $toHint) -NoNewline -ForegroundColor Yellow }
            $inTo = Read-Host
            if ($null -eq $inTo) { break }
            $gTo = if ([string]::IsNullOrWhiteSpace($inTo)) { $prevTo } else { $inTo.Trim() }
            if ([string]::IsNullOrWhiteSpace($gTo)) {
                if ($isEn) { Write-Host '  [ERROR] At least one recipient email address is required.' -ForegroundColor Red }
                else { Write-Host '  [HATA] En az bir alıcı e-posta adresi girilmelidir.' -ForegroundColor Red }
                continue
            }

            Write-Host ''
            if ($isEn) { Write-Host ("  [*] Verifying Microsoft Graph OAuth2 token and Mail.Send ({0})..." -f $gFrom) -ForegroundColor Cyan }
            else { Write-Host ("  [*] Microsoft Graph OAuth2 token ve Mail.Send bağlantısı doğrulanıyor ({0})..." -f $gFrom) -ForegroundColor Cyan }
            $hostIp = Get-SkHostIpAddress
            $hostOs = Get-SkHostOsLabel
            $isEnMail = ($env:SK_LANG -eq 'en')
            $gSubj = if ($isEnMail) { "[Sk-Checker] Microsoft Graph Verification Test ({0})" -f $env:COMPUTERNAME } else { "[Sk-Checker] Microsoft Graph Doğrulama Testi ({0})" -f $env:COMPUTERNAME }
            $testBody = if ($isEnMail) {
@"
Sk-Checker (Windows) Microsoft Graph API Verification Test

Hostname : $($env:COMPUTERNAME)
IP       : $hostIp
OS       : $hostOs
Date     : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Status   : OAuth2 authentication and email delivery succeeded.
"@
            }
            else {
@"
Sk-Checker (Windows) Microsoft Graph API Doğrulama Testi

Ana Makine : $($env:COMPUTERNAME)
IP         : $hostIp
OS         : $hostOs
Tarih      : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Durum      : OAuth2 kimlik doğrulaması ve e-posta gönderimi başarıyla tamamlandı.
"@
            }
            try {
                $null = Send-SkGraphMail `
                    -TenantId $gTenant `
                    -ClientId $gClientId `
                    -ClientSecret $gSecret `
                    -From $gFrom `
                    -To $gTo `
                    -Subject $gSubj `
                    -Body $testBody

                Save-SkSmtpConfig `
                    -RootDir $RootDir `
                    -Enabled $true `
                    -Provider 'graph' `
                    -From $gFrom `
                    -To $gTo `
                    -GraphTenantId $gTenant `
                    -GraphClientId $gClientId `
                    -GraphSecureSecret $gSecret

                if ($isEn) { Write-Host '  [OK] Microsoft Graph verification succeeded! Test email sent and settings saved encrypted with DPAPI.' -ForegroundColor Green }
                else { Write-Host '  [OK] Microsoft Graph doğrulaması başarılı! Test e-postası gönderildi ve ayarlar DPAPI ile şifrelenerek kaydedildi.' -ForegroundColor Green }
                Write-Host ''
                return [PSCustomObject]@{ Enabled = $true; Provider = 'graph'; Host = 'graph.microsoft.com'; Port = 443; From = $gFrom; To = $gTo }
            }
            catch {
                if ($isEn) { Write-Host ("  [ERROR] Microsoft Graph verification failed: {0}" -f $_.Exception.Message) -ForegroundColor Red }
                else { Write-Host ("  [HATA] Microsoft Graph doğrulaması başarısız oldu: {0}" -f $_.Exception.Message) -ForegroundColor Red }
                Write-Host ''
                $retry = $false
                while ($true) {
                    if ($isEn) { Write-Host '  Do you want to re-enter Microsoft Graph credentials? (Y = Retry, N = Cancel): ' -NoNewline -ForegroundColor Yellow }
                    else { Write-Host '  Microsoft Graph bilgilerini tekrar girmek ister misiniz? (E = Tekrar dene, H = Vazgeç): ' -NoNewline -ForegroundColor Yellow }
                    $rAns = Read-Host
                    if ($null -eq $rAns) { break }
                    $up = $rAns.Trim().ToUpperInvariant()
                    if ($up -in @('E', 'EVET', 'Y', 'YES')) { $retry = $true; Write-Host ''; break }
                    if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) { $retry = $false; Write-Host ''; break }
                    if ($isEn) { Write-Host '  Please enter Y or N.' -ForegroundColor Red }
                    else { Write-Host '  Lütfen E veya H girin.' -ForegroundColor Red }
                }
                if (-not $retry) {
                    return [PSCustomObject]@{ Enabled = $false; Provider = 'graph'; Host = ''; Port = 0; From = ''; To = '' }
                }
            }
        }
        return [PSCustomObject]@{ Enabled = $false; Provider = 'graph'; Host = ''; Port = 0; From = ''; To = '' }
    }

    while ($true) {
        if ($isEn) { Write-Host '  --- Classic SMTP Email Settings ---' -ForegroundColor Cyan }
        else { Write-Host '  --- Klasik SMTP E-Posta Ayarları ---' -ForegroundColor Cyan }

        $hostHint = if ($prevHost) { $prevHost } elseif ($isEn) { 'e.g. smtp.gmail.com' } else { 'ör. smtp.gmail.com' }
        if ($isEn) { Write-Host ("  SMTP Server [{0}] : " -f $hostHint) -NoNewline -ForegroundColor Yellow }
        else { Write-Host ("  SMTP Sunucusu [{0}] : " -f $hostHint) -NoNewline -ForegroundColor Yellow }
        $inHost = Read-Host
        if ($null -eq $inHost) { break }
        $smtpHost = if ([string]::IsNullOrWhiteSpace($inHost)) { $prevHost } else { $inHost.Trim() }
        if ([string]::IsNullOrWhiteSpace($smtpHost)) {
            if ($isEn) { Write-Host '  [ERROR] SMTP server cannot be empty.' -ForegroundColor Red }
            else { Write-Host '  [HATA] SMTP sunucusu boş bırakılamaz.' -ForegroundColor Red }
            continue
        }

        if ($isEn) { Write-Host ("  SMTP Port [{0}] : " -f $prevPort) -NoNewline -ForegroundColor Yellow }
        else { Write-Host ("  SMTP Portu [{0}] : " -f $prevPort) -NoNewline -ForegroundColor Yellow }
        $inPort = Read-Host
        if ($null -eq $inPort) { break }
        $inPort = $inPort.Trim()
        $portNum = $prevPort
        if (-not [string]::IsNullOrWhiteSpace($inPort)) {
            if (-not ([int]::TryParse($inPort, [ref]$portNum) -and $portNum -ge 1 -and $portNum -le 65535)) {
                if ($isEn) { Write-Host '  [ERROR] Invalid port number.' -ForegroundColor Red }
                else { Write-Host '  [HATA] Geçersiz port numarası.' -ForegroundColor Red }
                continue
            }
        }

        $useSsl = $true
        while ($true) {
            if ($isEn) { Write-Host '  Use SSL/TLS encryption? (Y recommended for 587) (Y/N): ' -NoNewline -ForegroundColor Yellow }
            else { Write-Host '  SSL/TLS şifreleme kullanılsın mı? (587 için E önerilir) (E/H): ' -NoNewline -ForegroundColor Yellow }
            $sslAns = Read-Host
            if ($null -eq $sslAns) { break }
            $up = $sslAns.Trim().ToUpperInvariant()
            if ($up -in @('E', 'EVET', 'Y', 'YES', '')) { $useSsl = $true; break }
            if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) { $useSsl = $false; break }
            if ($isEn) { Write-Host '  Please enter Y or N.' -ForegroundColor Red }
            else { Write-Host '  Lütfen E veya H girin.' -ForegroundColor Red }
        }

        $userHint = if ($prevUser) { $prevUser } elseif ($isEn) { 'empty = no auth' } else { 'boş = kimliksiz' }
        if ($isEn) { Write-Host ("  SMTP Username [{0}] : " -f $userHint) -NoNewline -ForegroundColor Yellow }
        else { Write-Host ("  SMTP Kullanıcı Adı [{0}] : " -f $userHint) -NoNewline -ForegroundColor Yellow }
        $inUser = Read-Host
        if ($null -eq $inUser) { break }
        $smtpUser = if ([string]::IsNullOrWhiteSpace($inUser)) { $prevUser } else { $inUser.Trim() }

        $secPass = $null
        if (-not [string]::IsNullOrWhiteSpace($smtpUser)) {
            if ($isEn) { Write-Host '  SMTP Password (masked) : ' -NoNewline -ForegroundColor Yellow }
            else { Write-Host '  SMTP Şifresi (maskeli) : ' -NoNewline -ForegroundColor Yellow }
            $secPass = Read-Host -AsSecureString
        }

        $defaultFrom = if ($prevFrom) { $prevFrom } elseif ($smtpUser) { $smtpUser } else { 'sk-checker' }
        if ($isEn) { Write-Host ("  Sender Address (From) [{0}] : " -f $defaultFrom) -NoNewline -ForegroundColor Yellow }
        else { Write-Host ("  Gönderici Adresi (From) [{0}] : " -f $defaultFrom) -NoNewline -ForegroundColor Yellow }
        $inFrom = Read-Host
        if ($null -eq $inFrom) { break }
        $smtpFrom = if ([string]::IsNullOrWhiteSpace($inFrom)) { $defaultFrom } else { $inFrom.Trim() }

        $toHint = if ($prevTo) { $prevTo } elseif ($isEn) { 'required' } else { 'gerekli' }
        if ($isEn) { Write-Host ("  Recipient Address (To, comma-separated for multiple) [{0}] : " -f $toHint) -NoNewline -ForegroundColor Yellow }
        else { Write-Host ("  Alıcı Adresi (To, çoklu için virgül) [{0}] : " -f $toHint) -NoNewline -ForegroundColor Yellow }
        $inTo = Read-Host
        if ($null -eq $inTo) { break }
        $smtpTo = if ([string]::IsNullOrWhiteSpace($inTo)) { $prevTo } else { $inTo.Trim() }
        if ([string]::IsNullOrWhiteSpace($smtpTo)) {
            if ($isEn) { Write-Host '  [ERROR] At least one recipient email address is required.' -ForegroundColor Red }
            else { Write-Host '  [HATA] En az bir alıcı e-posta adresi girilmelidir.' -ForegroundColor Red }
            continue
        }

        Write-Host ''
        if ($isEn) { Write-Host ("  [*] Verifying SMTP connection and credentials ({0}:{1})..." -f $smtpHost, $portNum) -ForegroundColor Cyan }
        else { Write-Host ("  [*] SMTP bağlantısı ve kimlik bilgileri doğrulanıyor ({0}:{1})..." -f $smtpHost, $portNum) -ForegroundColor Cyan }
        $hostIp = Get-SkHostIpAddress
        $hostOs = Get-SkHostOsLabel
        $isEnMail = ($env:SK_LANG -eq 'en')
        $sSubj = if ($isEnMail) { "[Sk-Checker] SMTP Verification Test ({0})" -f $env:COMPUTERNAME } else { "[Sk-Checker] SMTP Doğrulama Testi ({0})" -f $env:COMPUTERNAME }
        $testBody = if ($isEnMail) {
@"
Sk-Checker (Windows) SMTP Verification Test

Hostname : $($env:COMPUTERNAME)
IP       : $hostIp
OS       : $hostOs
Date     : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Status   : SMTP connection and authentication succeeded.
"@
        }
        else {
@"
Sk-Checker (Windows) SMTP Doğrulama Testi

Ana Makine : $($env:COMPUTERNAME)
IP         : $hostIp
OS         : $hostOs
Tarih      : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Durum      : SMTP bağlantısı ve kimlik doğrulaması başarıyla tamamlandı.
"@
        }
        try {
            $null = Send-SkSmtpMail `
                -SmtpHost $smtpHost `
                -Port $portNum `
                -UseSsl $useSsl `
                -Username $smtpUser `
                -SecurePassword $secPass `
                -From $smtpFrom `
                -To $smtpTo `
                -Subject $sSubj `
                -Body $testBody

            Save-SkSmtpConfig `
                -RootDir $RootDir `
                -Enabled $true `
                -Provider 'smtp' `
                -HostName $smtpHost `
                -Port $portNum `
                -UseSsl $useSsl `
                -Username $smtpUser `
                -SecurePassword $secPass `
                -From $smtpFrom `
                -To $smtpTo

            if ($isEn) { Write-Host '  [OK] SMTP verification succeeded! Test email sent and settings saved securely.' -ForegroundColor Green }
            else { Write-Host '  [OK] SMTP doğrulaması başarılı! Test e-postası gönderildi ve ayarlar güvenle kaydedildi.' -ForegroundColor Green }
            Write-Host ''
            return [PSCustomObject]@{ Enabled = $true; Provider = 'smtp'; Host = $smtpHost; Port = $portNum; From = $smtpFrom; To = $smtpTo }
        }
        catch {
            if ($isEn) { Write-Host ("  [ERROR] SMTP verification failed: {0}" -f $_.Exception.Message) -ForegroundColor Red }
            else { Write-Host ("  [HATA] SMTP doğrulaması başarısız oldu: {0}" -f $_.Exception.Message) -ForegroundColor Red }
            Write-Host ''
            $retry = $false
            while ($true) {
                if ($isEn) { Write-Host '  Do you want to re-enter SMTP credentials? (Y = Retry, N = Cancel): ' -NoNewline -ForegroundColor Yellow }
                else { Write-Host '  SMTP bilgilerini tekrar girmek ister misiniz? (E = Tekrar dene, H = Vazgeç): ' -NoNewline -ForegroundColor Yellow }
                $rAns = Read-Host
                if ($null -eq $rAns) { break }
                $up = $rAns.Trim().ToUpperInvariant()
                if ($up -in @('E', 'EVET', 'Y', 'YES')) { $retry = $true; Write-Host ''; break }
                if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) { $retry = $false; Write-Host ''; break }
                if ($isEn) { Write-Host '  Please enter Y or N.' -ForegroundColor Red }
                else { Write-Host '  Lütfen E veya H girin.' -ForegroundColor Red }
            }
            if (-not $retry) {
                return [PSCustomObject]@{ Enabled = $false; Host = ''; Port = 0; To = '' }
            }
        }
    }

    return [PSCustomObject]@{ Enabled = $false; Host = ''; Port = 0; To = '' }
}

function Update-SkMailRecipients {
    <#
    .SYNOPSIS
        Kayıtlı e-posta yapılandırmasına alıcı ekler veya çıkarır (mevcut SMTP/Graph gizli bilgilerini koruyarak).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][ValidateSet('Add', 'Remove')][string]$Action,
        [Parameter(Mandatory = $true)][string]$InputValue
    )

    $isEn = ($env:SK_LANG -eq 'en')
    $cfg = Get-SkSmtpConfig -RootDir $RootDir
    if (-not (Test-SkMailConfigActive -Config $cfg)) {
        if ($isEn) { Write-Host '  [WARN] No active SMTP / Microsoft Graph configuration found. Configure it first via [1].' -ForegroundColor Yellow }
        else { Write-Host '  [UYARI] Kayıtlı aktif SMTP / Microsoft Graph ayarı bulunamadı. Önce [1] ile ekleyin.' -ForegroundColor Yellow }
        return $false
    }

    $curList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($addr in @($cfg.To -split '[,;]+')) {
        $t = $addr.Trim()
        if ($t) { $curList.Add($t) }
    }

    if ($Action -eq 'Add') {
        $added = New-Object 'System.Collections.Generic.List[string]'
        $skipped = New-Object 'System.Collections.Generic.List[string]'
        $invalid = New-Object 'System.Collections.Generic.List[string]'

        foreach ($addr in @($InputValue -split '[,;]+')) {
            $t = $addr.Trim()
            if (-not $t) { continue }
            if ($t -notmatch '^[^\s@]+@[^\s@]+\.[^\s@]+$') {
                $invalid.Add($t)
                continue
            }
            $exists = $false
            foreach ($ex in $curList) {
                if ($ex.Equals($t, [System.StringComparison]::OrdinalIgnoreCase)) { $exists = $true; break }
            }
            if ($exists) { $skipped.Add($t) }
            else { $curList.Add($t); $added.Add($t) }
        }

        if ($invalid.Count -gt 0) {
            if ($isEn) { Write-Host ("  [WARN] Invalid email address skipped: {0}" -f ($invalid -join ', ')) -ForegroundColor Yellow }
            else { Write-Host ("  [UYARI] Geçersiz e-posta adresi atlandı: {0}" -f ($invalid -join ', ')) -ForegroundColor Yellow }
        }
        if ($skipped.Count -gt 0) {
            if ($isEn) { Write-Host ("  [INFO] Already in list: {0}" -f ($skipped -join ', ')) -ForegroundColor DarkGray }
            else { Write-Host ("  [BİLGİ] Zaten listede mevcut: {0}" -f ($skipped -join ', ')) -ForegroundColor DarkGray }
        }
        if ($added.Count -eq 0) {
            if ($isEn) { Write-Host '  [INFO] No new recipients added.' -ForegroundColor Yellow }
            else { Write-Host '  [BİLGİ] Yeni alıcı eklenmedi.' -ForegroundColor Yellow }
            return $false
        }

        $newTo = ($curList -join ',')
        Save-SkSmtpConfig `
            -RootDir $RootDir `
            -Enabled $true `
            -Provider $cfg.Provider `
            -HostName $cfg.Host `
            -Port $cfg.Port `
            -UseSsl $cfg.UseSsl `
            -Username $cfg.Username `
            -SecurePassword $cfg.SecurePassword `
            -From $cfg.From `
            -To $newTo `
            -GraphTenantId $cfg.GraphTenantId `
            -GraphClientId $cfg.GraphClientId `
            -GraphSecureSecret $cfg.GraphSecureSecret

        if ($isEn) { Write-Host ("  [OK] Recipient(s) added: {0}" -f ($added -join ', ')) -ForegroundColor Green }
        else { Write-Host ("  [OK] Alıcı(lar) eklendi: {0}" -f ($added -join ', ')) -ForegroundColor Green }
        return $true
    }
    else {
        $target = $InputValue.Trim()
        if (-not $target) { return $false }

        if ($curList.Count -le 1) {
            if ($isEn) { Write-Host '  [WARN] At least 1 recipient must remain. To disable email completely, use [4] Remove from the menu.' -ForegroundColor Yellow }
            else { Write-Host '  [UYARI] En az 1 alıcı kalmalıdır. E-postayı tamamen kapatmak için menüden [4] Kaldır seçeneğini kullanın.' -ForegroundColor Yellow }
            return $false
        }

        $removed = ''
        $newList = New-Object 'System.Collections.Generic.List[string]'
        $numIdx = 0
        if ([int]::TryParse($target, [ref]$numIdx) -and $numIdx -ge 1 -and $numIdx -le $curList.Count) {
            for ($i = 0; $i -lt $curList.Count; $i++) {
                if (($i + 1) -eq $numIdx) { $removed = $curList[$i] }
                else { $newList.Add($curList[$i]) }
            }
        }
        else {
            foreach ($ex in $curList) {
                if ($ex.Equals($target, [System.StringComparison]::OrdinalIgnoreCase)) { $removed = $ex }
                else { $newList.Add($ex) }
            }
        }

        if (-not $removed) {
            if ($isEn) { Write-Host ("  [WARN] Specified recipient was not found in the list: {0}" -f $target) -ForegroundColor Yellow }
            else { Write-Host ("  [UYARI] Belirtilen alıcı listede bulunamadı: {0}" -f $target) -ForegroundColor Yellow }
            return $false
        }

        $newTo = ($newList -join ',')
        Save-SkSmtpConfig `
            -RootDir $RootDir `
            -Enabled $true `
            -Provider $cfg.Provider `
            -HostName $cfg.Host `
            -Port $cfg.Port `
            -UseSsl $cfg.UseSsl `
            -Username $cfg.Username `
            -SecurePassword $cfg.SecurePassword `
            -From $cfg.From `
            -To $newTo `
            -GraphTenantId $cfg.GraphTenantId `
            -GraphClientId $cfg.GraphClientId `
            -GraphSecureSecret $cfg.GraphSecureSecret

        if ($isEn) { Write-Host ("  [OK] Recipient removed from list: {0}" -f $removed) -ForegroundColor Green }
        else { Write-Host ("  [OK] Alıcı listeden çıkarıldı: {0}" -f $removed) -ForegroundColor Green }
        return $true
    }
}

function Invoke-WindowsRecipientsMenu {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $line = '=' * 72
    while ($true) {
        $isEn = ($env:SK_LANG -eq 'en')
        $cfg = Get-SkSmtpConfig -RootDir $RootDir
        if (-not (Test-SkMailConfigActive -Config $cfg)) {
            Write-Host ''
            if ($isEn) { Write-Host '  [WARN] No active SMTP / Microsoft Graph configuration found. Configure it first via [1].' -ForegroundColor Yellow }
            else { Write-Host '  [UYARI] Kayıtlı aktif SMTP / Microsoft Graph ayarı bulunamadı. Önce [1] ile ekleyin.' -ForegroundColor Yellow }
            return
        }

        $curList = @($cfg.To -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
        Write-Host ''
        Write-Host $line -ForegroundColor Cyan
        Write-Host $(if ($isEn) { '                   EMAIL RECIPIENT LIST MANAGEMENT                      ' } else { '                    E-POSTA ALICI LİSTESİ YÖNETİMİ                      ' }) -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        Write-Host $(if ($isEn) { "  Saved Recipients ({0}):" -f $curList.Count } else { "  Kayıtlı Alıcılar ({0}):" -f $curList.Count }) -ForegroundColor Gray
        for ($i = 0; $i -lt $curList.Count; $i++) {
            Write-Host ("    {0}. " -f ($i + 1)) -NoNewline -ForegroundColor Green
            Write-Host $curList[$i] -ForegroundColor White
        }
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
        if ($isEn) {
            Write-Host '  [1] Add Recipient (single or comma-separated)' -ForegroundColor White
            Write-Host '  [2] Remove Recipient (by number or email address)' -ForegroundColor Yellow
            Write-Host '  [0] Back to Email Menu' -ForegroundColor DarkGray
        }
        else {
            Write-Host '  [1] Alıcı Ekle (tekli veya virgülle çoklu)' -ForegroundColor White
            Write-Host '  [2] Alıcı Çıkar (numara veya e-posta adresiyle)' -ForegroundColor Yellow
            Write-Host '  [0] E-Posta Menüsüne Dön' -ForegroundColor DarkGray
        }
        Write-Host ''

        Write-Host $(if ($isEn) { '  Your choice (0-2): ' } else { '  Seçiminiz (0-2): ' }) -NoNewline -ForegroundColor Yellow
        $rc = Read-Host
        if ($null -eq $rc) { return }
        switch ($rc.Trim()) {
            '1' {
                if ($isEn) { Write-Host '  Email address to add (comma-separated for multiple, blank to cancel): ' -NoNewline -ForegroundColor Yellow }
                else { Write-Host '  Eklenecek e-posta adresi (çoklu için virgül, iptal için boş): ' -NoNewline -ForegroundColor Yellow }
                $inAdd = Read-Host
                if ($inAdd -and $inAdd.Trim()) {
                    $null = Update-SkMailRecipients -RootDir $RootDir -Action 'Add' -InputValue $inAdd
                }
            }
            '2' {
                if ($isEn) { Write-Host '  Recipient number or email address to remove (blank to cancel): ' -NoNewline -ForegroundColor Yellow }
                else { Write-Host '  Çıkarılacak alıcı numarası veya e-posta adresi (iptal için boş): ' -NoNewline -ForegroundColor Yellow }
                $inRem = Read-Host
                if ($inRem -and $inRem.Trim()) {
                    $null = Update-SkMailRecipients -RootDir $RootDir -Action 'Remove' -InputValue $inRem
                }
            }
            '0' { return }
            default {
                if ($isEn) { Write-Host '  Please enter 0, 1, or 2.' -ForegroundColor Red }
                else { Write-Host '  Lütfen 0, 1 veya 2 girin.' -ForegroundColor Red }
            }
        }
    }
}

function Invoke-WindowsSmtpMenu {
    <#
    .SYNOPSIS
        Ayrı E-Posta (SMTP / Microsoft Graph) yönetim alt menüsü (Ekle / Değiştir / Alıcı Yönet / Test Et / Kaldır).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $line = '=' * 72
    $isEn = ($env:SK_LANG -eq 'en')
    while ($true) {
        $cfg = Get-SkSmtpConfig -RootDir $RootDir
        Write-Host ''
        Write-Host $line -ForegroundColor Cyan
        Write-Host $(if ($isEn) { '               EMAIL SETTINGS MENU (SMTP / MS GRAPH)                    ' } else { '              E-POSTA AYARLARI MENÜSÜ (SMTP / MS GRAPH)                 ' }) -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        if (Test-SkMailConfigActive -Config $cfg) {
            if ($cfg.Provider -eq 'graph') {
                Write-Host $(if ($isEn) { '  Status    : ' } else { '  Durum     : ' }) -NoNewline -ForegroundColor Gray
                Write-Host $(if ($isEn) { 'Active (Microsoft Graph API - Verified)' } else { 'Aktif (Microsoft Graph API - Doğrulanmış)' }) -ForegroundColor Green
                Write-Host ("  Tenant    : {0}  |  Client ID: {1}" -f $cfg.GraphTenantId, $cfg.GraphClientId) -ForegroundColor White
                Write-Host $(if ($isEn) { "  Sender    : {0}  |  To: {1}" -f $cfg.From, $cfg.To } else { "  Gönderici : {0}  |  Alıcı: {1}" -f $cfg.From, $cfg.To }) -ForegroundColor White
            }
            else {
                Write-Host $(if ($isEn) { '  Status    : ' } else { '  Durum     : ' }) -NoNewline -ForegroundColor Gray
                Write-Host $(if ($isEn) { 'Active (Classic SMTP - Verified)' } else { 'Aktif (Klasik SMTP - Doğrulanmış)' }) -ForegroundColor Green
                Write-Host $(if ($isEn) { "  Server    : {0}:{1} (TLS/SSL: {2})" -f $cfg.Host, $cfg.Port, $(if ($cfg.UseSsl) { 'On' } else { 'Off' }) } else { "  Sunucu    : {0}:{1} (TLS/SSL: {2})" -f $cfg.Host, $cfg.Port, $(if ($cfg.UseSsl) { 'Açık' } else { 'Kapalı' }) }) -ForegroundColor White
                Write-Host $(if ($isEn) { "  Sender    : {0}  |  To: {1}" -f $cfg.From, $cfg.To } else { "  Gönderici : {0}  |  Alıcı: {1}" -f $cfg.From, $cfg.To }) -ForegroundColor White
            }
        }
        else {
            Write-Host $(if ($isEn) { '  Status    : ' } else { '  Durum     : ' }) -NoNewline -ForegroundColor Gray
            Write-Host $(if ($isEn) { 'Disabled (Reports are written only to .log files)' } else { 'Kapalı (Raporlar yalnızca .log dosyasına yazılır)' }) -ForegroundColor Yellow
        }
        Write-Host ('  ' + ('-' * 68)) -ForegroundColor DarkGray
        if ($isEn) {
            Write-Host '  [1] Configure / Update Email Settings (SMTP or Microsoft Graph)' -ForegroundColor White
            Write-Host '  [2] Add / Remove Recipients (Manage Recipient List)' -ForegroundColor Green
            Write-Host '  [3] Send Test Email with Current Settings' -ForegroundColor Cyan
            Write-Host '  [4] Remove / Disable Email Settings' -ForegroundColor Yellow
            Write-Host '  [0] Back to Scheduled Task Menu' -ForegroundColor DarkGray
        }
        else {
            Write-Host '  [1] E-Posta Ayarı Gir / Değiştir (SMTP veya Microsoft Graph)' -ForegroundColor White
            Write-Host '  [2] Alıcı Ekle / Çıkar (Alıcı Listesini Yönet)' -ForegroundColor Green
            Write-Host '  [3] Mevcut Ayarlarla Test E-Postası Gönder' -ForegroundColor Cyan
            Write-Host '  [4] E-Posta Ayarlarını Kaldır / Devre Dışı Bırak' -ForegroundColor Yellow
            Write-Host '  [0] Zamanlanmış Görev Menüsüne Dön' -ForegroundColor DarkGray
        }
        Write-Host ''

        Write-Host $(if ($isEn) { '  Your choice (0-4): ' } else { '  Seçiminiz (0-4): ' }) -NoNewline -ForegroundColor Yellow
        $sc = Read-Host
        if ($null -eq $sc) { return }
        switch ($sc.Trim()) {
            '1' {
                Write-Host ''
                $null = Invoke-SmtpSetupWizard -RootDir $RootDir -SkipInitialPrompt
            }
            '2' {
                Invoke-WindowsRecipientsMenu -RootDir $RootDir
            }
            '3' {
                Write-Host ''
                if (-not (Test-SkMailConfigActive -Config $cfg)) {
                    if ($isEn) { Write-Host '  [WARN] No active SMTP / Microsoft Graph configuration found. Configure it first via [1].' -ForegroundColor Yellow }
                    else { Write-Host '  [UYARI] Kayıtlı aktif SMTP / Microsoft Graph ayarı bulunamadı. Önce [1] ile ekleyin.' -ForegroundColor Yellow }
                }
                else {
                    if ($cfg.Provider -eq 'graph') {
                        if ($isEn) { Write-Host ("  [*] Sending test email (Microsoft Graph: {0} -> {1})..." -f $cfg.From, $cfg.To) -ForegroundColor Cyan }
                        else { Write-Host ("  [*] Test e-postası gönderiliyor (Microsoft Graph: {0} -> {1})..." -f $cfg.From, $cfg.To) -ForegroundColor Cyan }
                    }
                    else {
                        if ($isEn) { Write-Host ("  [*] Sending test email (SMTP: {0}:{1} -> {2})..." -f $cfg.Host, $cfg.Port, $cfg.To) -ForegroundColor Cyan }
                        else { Write-Host ("  [*] Test e-postası gönderiliyor (SMTP: {0}:{1} -> {2})..." -f $cfg.Host, $cfg.Port, $cfg.To) -ForegroundColor Cyan }
                    }
                    $hostIp = Get-SkHostIpAddress
                    $hostOs = Get-SkHostOsLabel
                    $mSubj = if ($isEn) { "[Sk-Checker] Manual Email Test ({0})" -f $env:COMPUTERNAME } else { "[Sk-Checker] Manuel E-Posta Testi ({0})" -f $env:COMPUTERNAME }
                    $testBody = if ($isEn) {
@"
Sk-Checker (Windows) Manual Email Test

Hostname : $($env:COMPUTERNAME)
IP       : $hostIp
OS       : $hostOs
Date     : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Status   : Current email configuration is working properly.
"@
                    }
                    else {
@"
Sk-Checker (Windows) Manuel E-Posta Testi

Ana Makine : $($env:COMPUTERNAME)
IP         : $hostIp
OS         : $hostOs
Tarih      : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Durum      : Mevcut e-posta yapılandırması sorunsuz çalışıyor.
"@
                    }
                    try {
                        if ($cfg.Provider -eq 'graph') {
                            $null = Send-SkGraphMail `
                                -TenantId $cfg.GraphTenantId `
                                -ClientId $cfg.GraphClientId `
                                -ClientSecret $cfg.GraphSecureSecret `
                                -From $cfg.From `
                                -To $cfg.To `
                                -Subject $mSubj `
                                -Body $testBody
                        }
                        else {
                            $null = Send-SkSmtpMail `
                                -SmtpHost $cfg.Host `
                                -Port $cfg.Port `
                                -UseSsl $cfg.UseSsl `
                                -Username $cfg.Username `
                                -SecurePassword $cfg.SecurePassword `
                                -From $cfg.From `
                                -To $cfg.To `
                                -Subject $mSubj `
                                -Body $testBody
                        }
                        if ($isEn) { Write-Host ("  [OK] Test email sent successfully: {0}" -f $cfg.To) -ForegroundColor Green }
                        else { Write-Host ("  [OK] Test e-postası başarıyla gönderildi: {0}" -f $cfg.To) -ForegroundColor Green }
                    }
                    catch {
                        if ($isEn) { Write-Host ("  [ERROR] Failed to send test email: {0}" -f $_.Exception.Message) -ForegroundColor Red }
                        else { Write-Host ("  [HATA] Test e-postası gönderilemedi: {0}" -f $_.Exception.Message) -ForegroundColor Red }
                    }
                }
            }
            '4' {
                Write-Host ''
                Save-SkSmtpConfig -RootDir $RootDir -Enabled $false
                if ($isEn) { Write-Host '  [OK] Email (SMTP / Graph) settings removed. Scheduled tasks will only write .log files.' -ForegroundColor Green }
                else { Write-Host '  [OK] E-posta (SMTP / Graph) ayarları kaldırıldı. Düzenli görevler yalnızca .log dosyası yazacaktır.' -ForegroundColor Green }
            }
            '0' {
                Write-Host ''
                return
            }
            default {
                if ($isEn) { Write-Host '  Please enter a value between 0 and 4.' -ForegroundColor Red }
                else { Write-Host '  Lütfen 0 ile 4 arasında bir değer girin.' -ForegroundColor Red }
            }
        }
    }
}

function Register-SkScheduledTask {
    <#
    .SYNOPSIS
        Windows Görev Zamanlayıcısı'nda (Task Scheduler) NT AUTHORITY\SYSTEM (Yüksek Yetki) hesabı ile
        Günlük, Haftalık, Aylık veya 10 Dakikalık Sk-Checker görevi oluşturur.
        Yönetici yetkisi yoksa UAC (RunAs Administrator) ile yükseltme ister.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][ValidateSet('Daily', 'Weekly', 'Monthly', 'Every10Minutes')][string]$Frequency,
        [Parameter()][int]$Hour = 0,
        [Parameter()][int]$Minute = 0,
        [Parameter()][int]$DayOfWeek = 1,
        [Parameter()][int]$DayOfMonth = 1,
        [Parameter()][bool]$WithMail = $false,
        [Parameter()][ValidateSet('ScanAndUpdate', 'ScanOnly')][string]$TaskMode = 'ScanAndUpdate',
        [Parameter()][string]$DmzServer = '',
        [Parameter()][switch]$DirectInternet,
        [Parameter()][switch]$LocalCveDb,
        [Parameter()][string]$TaskName = 'Sk-Checker-Scheduled-Scan',
        [Parameter()][switch]$NoElevate
    )

    $psExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $scriptPath = Join-Path -Path $RootDir -ChildPath 'modules\sk-checker.ps1'
    $mailArg = if ($WithMail) { ' -SendMail' } else { '' }
    $netArg = if ($LocalCveDb) {
        ' -LocalCveDb'
    }
    elseif (-not [string]::IsNullOrWhiteSpace($DmzServer)) {
        " -DmzServer `"$DmzServer`""
    }
    elseif ($DirectInternet) {
        ' -DirectInternet'
    }
    else { '' }
    $modeArgs = if ($TaskMode -eq 'ScanOnly') {
        '-Yes -SkipMenu -ScheduledRun -SkipUpdatePrompt'
    }
    else {
        '-Yes -SkipMenu -ScheduledRun -AutoInstall -AutoUpdateContainers -NoRestart'
    }
    $psArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$scriptPath`" $modeArgs$netArg$mailArg"

    # Eski CurrentUser DPAPI ile kaydedilmiş smtp.json varsa LocalMachine DPAPI'ye (LMDPAPI:) otomatik yükselt
    # ki NT AUTHORITY\SYSTEM görevi şifreyi sorunsuz çözebilsin
    try {
        $existingCfg = Get-SkSmtpConfig -RootDir $RootDir
        if (Test-SkMailConfigActive -Config $existingCfg) {
            Save-SkSmtpConfig `
                -RootDir $RootDir `
                -Enabled $true `
                -Provider $existingCfg.Provider `
                -HostName $existingCfg.Host `
                -Port $existingCfg.Port `
                -UseSsl $existingCfg.UseSsl `
                -Username $existingCfg.Username `
                -SecurePassword $existingCfg.SecurePassword `
                -From $existingCfg.From `
                -To $existingCfg.To `
                -GraphTenantId $existingCfg.GraphTenantId `
                -GraphClientId $existingCfg.GraphClientId `
                -GraphSecureSecret $existingCfg.GraphSecureSecret
        }
    }
    catch { }

    $isAdminNow = $false
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        $isAdminNow = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { $isAdminNow = $false }

    # NT AUTHORITY\SYSTEM görevi kaydı Yönetici yetkisi gerektirir; değilse RunAs (UAC) ile yükselt
    if (-not $isAdminNow -and -not $NoElevate) {
        if ($env:SK_LANG -eq 'en') {
            Write-Host '  [INFO] Requesting Administrator (UAC) elevation to register the task as NT AUTHORITY\SYSTEM...' -ForegroundColor Yellow
        }
        else {
            Write-Host '  [BİLGİ] Görevin NT AUTHORITY\SYSTEM (Yüksek Yetki) ile kaydedilmesi için Yönetici (UAC) onayı isteniyor...' -ForegroundColor Yellow
        }
        $guid = [Guid]::NewGuid().ToString('N')
        $helperPs1 = Join-Path -Path $env:TEMP -ChildPath "sk_reg_task_$guid.ps1"
        $resultJson = Join-Path -Path $env:TEMP -ChildPath "sk_reg_res_$guid.json"
        $modPathEsc = (Join-Path -Path $RootDir -ChildPath 'modules\SchedulerSmtp.psm1').Replace("'", "''")
        $rootEsc = $RootDir.Replace("'", "''")
        $taskEsc = $TaskName.Replace("'", "''")
        $resEsc = $resultJson.Replace("'", "''")
        $dmzEsc = $DmzServer.Replace("'", "''")
        $directLit = if ($DirectInternet) { ' -DirectInternet' } else { '' }
        $localLit = if ($LocalCveDb) { ' -LocalCveDb' } else { '' }
        $withMailLit = if ($WithMail) { '$true' } else { '$false' }

        $langLit = if ($env:SK_LANG -eq 'en') { 'en' } else { 'tr' }
        $helperCode = @"
`$ErrorActionPreference = 'Stop'
`$env:SK_LANG = '$langLit'
try {
    `$raw = [System.IO.File]::ReadAllText('$modPathEsc', [System.Text.Encoding]::UTF8)
    `$mod = New-Module -Name 'SchedulerSmtp' -ScriptBlock ([scriptblock]::Create(`$raw))
    `$null = Import-Module -ModuleInfo `$mod -Force -Global -Verbose:`$false
    `$r = Register-SkScheduledTask -RootDir '$rootEsc' -Frequency '$Frequency' -Hour $Hour -Minute $Minute -DayOfWeek $DayOfWeek -DayOfMonth $DayOfMonth -WithMail $withMailLit -TaskMode '$TaskMode' -DmzServer '$dmzEsc'$directLit$localLit -TaskName '$taskEsc' -NoElevate
    `$json = `$r | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText('$resEsc', `$json, (New-Object System.Text.UTF8Encoding(`$false)))
}
catch {
    `$errObj = [PSCustomObject]@{ Success = `$false; TaskName = '$taskEsc'; RunAs = 'NT AUTHORITY\SYSTEM'; Command = ''; Error = `$_.Exception.Message }
    [System.IO.File]::WriteAllText('$resEsc', (`$errObj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding(`$false)))
}
"@
        try {
            $utf8Bom = New-Object System.Text.UTF8Encoding($true)
            [System.IO.File]::WriteAllText($helperPs1, $helperCode, $utf8Bom)
            $proc = Start-Process -FilePath $psExe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$helperPs1`"" -Verb RunAs -Wait -PassThru
            if (Test-Path -Path $resultJson -PathType Leaf) {
                $resObj = [System.IO.File]::ReadAllText($resultJson, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                return [PSCustomObject]@{
                    Success  = [bool]$resObj.Success
                    TaskName = [string]$resObj.TaskName
                    RunAs    = if ($resObj.PSObject.Properties['RunAs'] -and $resObj.RunAs) { [string]$resObj.RunAs } else { 'NT AUTHORITY\SYSTEM' }
                    Command  = [string]$resObj.Command
                    Error    = $resObj.Error
                }
            }
            return [PSCustomObject]@{
                Success  = $false
                TaskName = $TaskName
                RunAs    = 'NT AUTHORITY\SYSTEM'
                Command  = "`"$psExe`" $psArgs"
                Error    = if ($env:SK_LANG -eq 'en') { "Elevated helper process returned no result (Exit code: {0})." -f $proc.ExitCode } else { "Yönetici yardımcı işlemi sonuç döndürmedi (Çıkış kodu: {0})." -f $proc.ExitCode }
            }
        }
        catch {
            return [PSCustomObject]@{
                Success  = $false
                TaskName = $TaskName
                RunAs    = 'NT AUTHORITY\SYSTEM'
                Command  = "`"$psExe`" $psArgs"
                Error    = if ($env:SK_LANG -eq 'en') { "Administrator (UAC) elevation was cancelled or failed: {0}" -f $_.Exception.Message } else { "Yönetici (UAC) yükseltmesi iptal edildi veya başarısız oldu: {0}" -f $_.Exception.Message }
            }
        }
        finally {
            Remove-Item -Path $helperPs1 -Force -ErrorAction SilentlyContinue
            Remove-Item -Path $resultJson -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not $isAdminNow) {
        return [PSCustomObject]@{
            Success  = $false
            TaskName = $TaskName
            RunAs    = 'NT AUTHORITY\SYSTEM'
            Command  = "`"$psExe`" $psArgs"
            Error    = if ($env:SK_LANG -eq 'en') { 'Administrator privileges are required to register an NT AUTHORITY\SYSTEM scheduled task.' } else { 'NT AUTHORITY\SYSTEM zamanlanmış görevi oluşturmak için Yönetici (Administrator) yetkisi gereklidir.' }
        }
    }

    # Yönetici olarak smtp.json NTFS izinlerini SYSTEM + Administrators ile sınırla
    $cfgPath = Get-SkSmtpConfigPath -RootDir $RootDir
    if (Test-Path -Path $cfgPath -PathType Leaf) {
        Set-SkConfigFileAcl -Path $cfgPath
    }

    $startDtObj = Get-Date -Hour $Hour -Minute $Minute -Second 0
    if ($Frequency -ne 'Every10Minutes' -and $startDtObj -lt (Get-Date)) {
        $startDtObj = $startDtObj.AddDays(1)
    }
    $startDt = $startDtObj.ToString('yyyy-MM-ddTHH:mm:ss')

    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $rootFolder = $svc.GetFolder('\')

        # Eski görev (ör. InteractiveToken / 0x800710e0) varsa önce durdurup tamamen silerek temiz SYSTEM görevi oluştur
        try {
            $oldTask = $rootFolder.GetTask($TaskName)
            if ($null -ne $oldTask) {
                try { $oldTask.Stop(0) } catch { }
            }
            $rootFolder.DeleteTask($TaskName, 0)
        }
        catch { }

        $taskDef = $svc.NewTask(0)
        $taskDef.RegistrationInfo.Description = 'Sk-Checker (Windows) Tam Otomatik Zamanlanmis CVE, Guncelleme ve Konteyner Gorevi (NT AUTHORITY\SYSTEM)'
        $taskDef.RegistrationInfo.Author = 'NT AUTHORITY\SYSTEM'

        # 0x800710e0 (operator refused) önlemleri: tüm güç/boşta/ağ/çakışma kısıtlamalarını kapat
        $taskDef.Settings.Compatibility = 2 # TASK_COMPATIBILITY_V2 (Windows Vista/Server 2008/10/11/2022+)
        $taskDef.Settings.Enabled = $true
        $taskDef.Settings.Hidden = $false
        $taskDef.Settings.StartWhenAvailable = $true
        $taskDef.Settings.AllowDemandStart = $true
        $taskDef.Settings.AllowHardTerminate = $true
        $taskDef.Settings.MultipleInstances = 1 # TASK_INSTANCES_QUEUE (devam eden KB kurulumunu kesmez, 0x800710e0 veya 1618 çakışması yaratmaz)
        $taskDef.Settings.DisallowStartIfOnBatteries = $false
        $taskDef.Settings.StopIfGoingOnBatteries = $false
        $taskDef.Settings.RunOnlyIfIdle = $false
        $taskDef.Settings.IdleSettings.StopOnIdleEnd = $false
        $taskDef.Settings.IdleSettings.RestartOnIdle = $false
        $taskDef.Settings.RunOnlyIfNetworkAvailable = $false
        $taskDef.Settings.WakeToRun = $false
        $taskDef.Settings.ExecutionTimeLimit = 'PT1H'

        # NT AUTHORITY\SYSTEM + Yüksek Yetki (Oturum açılmadan da Session 0'da çalışır, parola gerektirmez)
        $taskDef.Principal.Id = 'Author'
        $taskDef.Principal.UserId = 'NT AUTHORITY\SYSTEM'
        $taskDef.Principal.LogonType = 5 # TASK_LOGON_SERVICE_ACCOUNT
        $taskDef.Principal.RunLevel = 1  # TASK_RUNLEVEL_HIGHEST

        if ($Frequency -eq 'Every10Minutes') {
            $trigger = $taskDef.Triggers.Create(2) # TASK_TRIGGER_DAILY + 10 dakikalık tekrar
            $trigger.Enabled = $true
            $trigger.DaysInterval = 1
            $trigger.StartBoundary = (Get-Date).AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:ss')
            $trigger.Repetition.Interval = 'PT10M'
            $trigger.Repetition.Duration = 'P1D'
            $trigger.Repetition.StopAtDurationEnd = $false
        }
        elseif ($Frequency -eq 'Daily') {
            $trigger = $taskDef.Triggers.Create(2) # TASK_TRIGGER_DAILY
            $trigger.Enabled = $true
            $trigger.DaysInterval = 1
            $trigger.StartBoundary = $startDt
        }
        elseif ($Frequency -eq 'Weekly') {
            $trigger = $taskDef.Triggers.Create(3) # TASK_TRIGGER_WEEKLY
            $trigger.Enabled = $true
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
            $trigger.Enabled = $true
            $trigger.MonthsOfYear = 4095 # Tüm 12 ay (0xFFF)
            $trigger.DaysOfMonth = [int][Math]::Pow(2, ($DayOfMonth - 1))
            $trigger.StartBoundary = $startDt
        }

        $workDir = $RootDir.TrimEnd('\')
        if ($workDir -match '^[A-Za-z]:$') { $workDir = "$workDir\" }
        $action = $taskDef.Actions.Create(0) # TASK_ACTION_EXEC
        $action.Path = $psExe
        $action.Arguments = $psArgs
        $action.WorkingDirectory = $workDir

        # TASK_CREATE_OR_UPDATE = 6, userId = 'NT AUTHORITY\SYSTEM', password = $null, logonType = 5 (TASK_LOGON_SERVICE_ACCOUNT)
        $null = $rootFolder.RegisterTaskDefinition($TaskName, $taskDef, 6, 'NT AUTHORITY\SYSTEM', $null, 5)

        return [PSCustomObject]@{
            Success  = $true
            TaskName = $TaskName
            RunAs    = 'NT AUTHORITY\SYSTEM (En Yüksek Yetki / Oturum Açılmadan Çalışır)'
            Command  = "`"$psExe`" $psArgs"
            Error    = $null
        }
    }
    catch {
        return [PSCustomObject]@{
            Success  = $false
            TaskName = $TaskName
            RunAs    = 'NT AUTHORITY\SYSTEM'
            Command  = "`"$psExe`" $psArgs"
            Error    = $_.Exception.Message
        }
    }
}

function Unregister-SkScheduledTask {
    [CmdletBinding()]
    param(
        [Parameter()][string]$TaskName = 'Sk-Checker-Scheduled-Scan',
        [Parameter()][switch]$NoElevate
    )

    $isEn = ($env:SK_LANG -eq 'en')
    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $rootFolder = $svc.GetFolder('\')
        $rootFolder.DeleteTask($TaskName, 0)
        if ($isEn) { Write-Host ("  [OK] Scheduled task removed: {0}" -f $TaskName) -ForegroundColor Green }
        else { Write-Host ("  [OK] Zamanlanmış görev kaldırıldı: {0}" -f $TaskName) -ForegroundColor Green }
        Write-Host ''
        return $true
    }
    catch {
        $isAdminNow = $false
        try {
            $id = [Security.Principal.WindowsIdentity]::GetCurrent()
            $pr = New-Object Security.Principal.WindowsPrincipal($id)
            $isAdminNow = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        catch { $isAdminNow = $false }

        if (-not $isAdminNow -and -not $NoElevate) {
            if ($isEn) { Write-Host '  [INFO] Requesting Administrator (UAC) elevation to remove the SYSTEM task...' -ForegroundColor Yellow }
            else { Write-Host '  [BİLGİ] SYSTEM görevini kaldırmak için Yönetici (UAC) onayı isteniyor...' -ForegroundColor Yellow }
            try {
                $psExe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $tEsc = $TaskName.Replace("'", "''")
                $cmd = "`$s = New-Object -ComObject 'Schedule.Service'; `$s.Connect(); `$s.GetFolder('\').DeleteTask('$tEsc', 0)"
                $proc = Start-Process -FilePath $psExe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"$cmd`"" -Verb RunAs -Wait -PassThru
                if ($proc.ExitCode -eq 0) {
                    if ($isEn) { Write-Host ("  [OK] Scheduled task removed: {0}" -f $TaskName) -ForegroundColor Green }
                    else { Write-Host ("  [OK] Zamanlanmış görev kaldırıldı: {0}" -f $TaskName) -ForegroundColor Green }
                    Write-Host ''
                    return $true
                }
            }
            catch { }
        }

        if ($isEn) { Write-Host ("  [INFO] Scheduled task not found or insufficient permissions ({0}): {1}" -f $TaskName, $_.Exception.Message) -ForegroundColor Yellow }
        else { Write-Host ("  [BİLGİ] Kaldırılacak görev bulunamadı veya yetki yetersiz ({0}): {1}" -f $TaskName, $_.Exception.Message) -ForegroundColor Yellow }
        Write-Host ''
        return $false
    }
}

function Get-SkScheduledTaskStatus {
    <#
    .SYNOPSIS
        Windows Görev Zamanlayıcısı'nda kayıtlı aktif Sk-Checker görevi olup olmadığını, sıklığını ve çalışma hesabını döndürür.
    #>
    [CmdletBinding()]
    param([Parameter()][string]$TaskName = 'Sk-Checker-Scheduled-Scan')

    try {
        $svc = New-Object -ComObject 'Schedule.Service'
        $svc.Connect()
        $rootFolder = $svc.GetFolder('\')
        $task = $rootFolder.GetTask($TaskName)
        if ($null -eq $task) {
            return [PSCustomObject]@{ Exists = $false; Enabled = $false; Summary = ''; RunAs = '' }
        }
        $isEnSt = ($env:SK_LANG -eq 'en')
        $summary = if ($isEnSt) { 'Scheduled Task' } else { 'Kayıtlı Görev' }
        $triggers = $task.Definition.Triggers
        if ($triggers -and $triggers.Count -gt 0) {
            $tr = $triggers.Item(1)
            $tStr = ''
            if ($tr.StartBoundary -match 'T(\d{2}:\d{2})') { $tStr = $Matches[1] }
            if ($tr.Repetition -and $tr.Repetition.Interval -eq 'PT10M') {
                $summary = if ($isEnSt) { 'Every 10 Minutes (Test)' } else { 'Her 10 Dakikada Bir (Test)' }
            }
            elseif ($tr.Type -eq 2) {
                $summary = if ($isEnSt) { "Daily - $tStr" } else { "Günlük - $tStr" }
            }
            elseif ($tr.Type -eq 3) {
                $summary = if ($isEnSt) { "Weekly - $tStr" } else { "Haftalık - $tStr" }
            }
            elseif ($tr.Type -eq 4) {
                $summary = if ($isEnSt) { "Monthly - $tStr" } else { "Aylık - $tStr" }
            }
        }
        $runAsLabel = ''
        try {
            $pUid = [string]$task.Definition.Principal.UserId
            $pLvl = [int]$task.Definition.Principal.RunLevel
            $pLogon = [int]$task.Definition.Principal.LogonType
            $lvlTxt = if ($isEnSt) {
                if ($pLvl -eq 1) { 'Highest Privileges' } else { 'Standard Privileges' }
            }
            else {
                if ($pLvl -eq 1) { 'Yüksek Yetki' } else { 'Standart Yetki' }
            }
            if ($pUid -in @('S-1-5-18', 'SYSTEM', 'NT AUTHORITY\SYSTEM')) {
                $runAsLabel = if ($isEnSt) { "NT AUTHORITY\SYSTEM | $lvlTxt | Runs Without Logon" } else { "NT AUTHORITY\SYSTEM | $lvlTxt | Oturum Kapalıyken Çalışır" }
            }
            elseif ($pLogon -eq 3) {
                $who = if (-not [string]::IsNullOrWhiteSpace($pUid)) { $pUid } elseif ($isEnSt) { 'User' } else { 'Kullanıcı' }
                $runAsLabel = if ($isEnSt) { "$who | $lvlTxt | WARN: Interactive Only (Please Update)" } else { "$who | $lvlTxt | UYARI: Sadece Oturum Açıkken (Güncelleyin)" }
            }
            elseif (-not [string]::IsNullOrWhiteSpace($pUid)) {
                $runAsLabel = "$pUid | $lvlTxt"
            }
            else {
                $runAsLabel = $lvlTxt
            }
        }
        catch { }

        $modeTag = if ($isEnSt) { 'Scan + Update' } else { 'Tarama + Güncelleme' }
        $dmzTag = ''
        try {
            $acts = $task.Definition.Actions
            if ($acts -and $acts.Count -gt 0) {
                $aArgs = [string]$acts.Item(1).Arguments
                if ($aArgs -match '-SkipUpdatePrompt') {
                    $modeTag = if ($isEnSt) { 'Scan Only' } else { 'Sadece Tarama' }
                }
                if ($aArgs -match '-LocalCveDb') {
                    $dmzTag = ' | Local CVE DB'
                }
                elseif ($aArgs -match '-DmzServer\s+"?([^\s"]+)"?') {
                    $dmzTag = " | DMZ: $($Matches[1])"
                }
            }
        }
        catch { }

        $modeLbl = if ($isEnSt) { 'Mode' } else { 'Mod' }
        return [PSCustomObject]@{
            Exists  = $true
            Enabled = [bool]$task.Enabled
            Summary = if ($runAsLabel) { "$summary | ${modeLbl}: $modeTag$dmzTag [$runAsLabel]" } else { "$summary | ${modeLbl}: $modeTag$dmzTag" }
            RunAs   = $runAsLabel
            Mode    = $modeTag
        }
    }
    catch {
        return [PSCustomObject]@{ Exists = $false; Enabled = $false; Summary = ''; RunAs = '' }
    }
}

function Invoke-WindowsScheduleWizard {
    <#
    .SYNOPSIS
        Etkileşimli Windows Task Scheduler + SMTP kurulum sihirbazını çalıştırır.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$RootDir)

    $isEn = ($env:SK_LANG -eq 'en')
    $line = '=' * 72
    $freq = ''
    $freqLabel = ''
    $dow = 1
    $dom = 1
    $isModify = $false

    while ($true) {
        $existingSmtp = Get-SkSmtpConfig -RootDir $RootDir
        $taskStatus = Get-SkScheduledTaskStatus
        $existingDmz = if (Get-Command -Name 'Get-SkDmzClientConfig' -ErrorAction SilentlyContinue) { Get-SkDmzClientConfig -RootDir $RootDir } else { $null }
        Write-Host $line -ForegroundColor Cyan
        Write-Host $(if ($isEn) { '            SCHEDULED TASK SETUP (WINDOWS TASK SCHEDULER)               ' } else { '         ZAMANLANMIŞ GÖREV KURULUMU (WINDOWS TASK SCHEDULER)           ' }) -ForegroundColor White
        Write-Host $line -ForegroundColor Cyan
        if ($taskStatus.Exists) {
            Write-Host $(if ($isEn) { '  Active Task : ' } else { '  Mevcut Görev: ' }) -NoNewline -ForegroundColor Gray
            Write-Host ("{0} -> {1}" -f $(if ($isEn) { 'Active' } else { 'Aktif' }), $taskStatus.Summary) -ForegroundColor Green
        }
        else {
            Write-Host $(if ($isEn) { '  Active Task : ' } else { '  Mevcut Görev: ' }) -NoNewline -ForegroundColor Gray
            Write-Host $(if ($isEn) { 'No scheduled task installed' } else { 'Kurulu zamanlanmış görev yok' }) -ForegroundColor DarkGray
        }
        if ($existingDmz -and $existingDmz.NetMode -eq 'local_manual') {
            Write-Host $(if ($isEn) { '  CVE Source  : ' } else { '  CVE Kaynağı : ' }) -NoNewline -ForegroundColor Gray
            Write-Host $(if ($isEn) { 'Local / Manual Offline Repo (dmz-data\)' } else { 'Yerel / Manuel Çevrimdışı Depo (dmz-data\)' }) -ForegroundColor Yellow
        }
        elseif ($existingDmz -and $existingDmz.NetMode -eq 'dmz' -and -not [string]::IsNullOrWhiteSpace($existingDmz.DmzUrl)) {
            Write-Host $(if ($isEn) { '  CVE Source  : ' } else { '  CVE Kaynağı : ' }) -NoNewline -ForegroundColor Gray
            Write-Host ("{0} -> {1}" -f $(if ($isEn) { 'Intranet / DMZ' } else { 'İntranet / DMZ' }), $existingDmz.DmzUrl) -ForegroundColor Cyan
        }
        else {
            Write-Host $(if ($isEn) { '  CVE Source  : ' } else { '  CVE Kaynağı : ' }) -NoNewline -ForegroundColor Gray
            Write-Host $(if ($isEn) { 'Direct Internet' } else { 'Doğrudan İnternet' }) -ForegroundColor Green
        }
        if (Test-SkMailConfigActive -Config $existingSmtp) {
            Write-Host $(if ($isEn) { '  Email       : ' } else { '  Mevcut Mail : ' }) -NoNewline -ForegroundColor Gray
            if ($existingSmtp.Provider -eq 'graph') {
                Write-Host ("{0} (Microsoft Graph) -> {1} ({2})" -f $(if ($isEn) { 'Active' } else { 'Aktif' }), $existingSmtp.To, $existingSmtp.From) -ForegroundColor Green
            }
            else {
                Write-Host ("{0} (SMTP) -> {1} ({2}:{3})" -f $(if ($isEn) { 'Active' } else { 'Aktif' }), $existingSmtp.To, $existingSmtp.Host, $existingSmtp.Port) -ForegroundColor Green
            }
        }
        else {
            Write-Host $(if ($isEn) { '  Email       : ' } else { '  Mevcut Mail : ' }) -NoNewline -ForegroundColor Gray
            Write-Host $(if ($isEn) { 'Disabled (logs only)' } else { 'Kapalı (yalnızca .log dosyası yazılır)' }) -ForegroundColor Yellow
        }
        Write-Host ''

        if ($taskStatus.Exists) {
            if ($isEn) {
                Write-Host '  SELECT ACTION:' -ForegroundColor Yellow
                Write-Host '  [1] Modify / Update Existing Scheduled Task' -ForegroundColor Green
                Write-Host '  [2] Manage Email / SMTP Settings (SMTP & Microsoft Graph)' -ForegroundColor Cyan
                Write-Host '  [3] Remove Existing Scheduled Task' -ForegroundColor Yellow
                Write-Host '  [0] Cancel / Exit' -ForegroundColor DarkGray
                Write-Host ''
                Write-Host '  Your choice (0-3): ' -NoNewline -ForegroundColor Yellow
            }
            else {
                Write-Host '  İŞLEM SEÇİN:' -ForegroundColor Yellow
                Write-Host '  [1] Mevcut Zamanlanmış Görevi Değiştir / Güncelle' -ForegroundColor Green
                Write-Host '  [2] E-Posta / SMTP Ayarlarını Yönet (SMTP & Microsoft Graph)' -ForegroundColor Cyan
                Write-Host '  [3] Mevcut Zamanlanmış Görevi Kaldır' -ForegroundColor Yellow
                Write-Host '  [0] İptal / Çıkış' -ForegroundColor DarkGray
                Write-Host ''
                Write-Host '  Seçiminiz (0-3): ' -NoNewline -ForegroundColor Yellow
            }
            $ch = Read-Host
            if ($null -eq $ch) { return }
            switch ($ch.Trim()) {
                '1' {
                    $isModify = $true
                    Write-Host ''
                    if ($isEn) {
                        Write-Host '  SELECT NEW SCHEDULE FREQUENCY:' -ForegroundColor Yellow
                        Write-Host '  [1] Daily Task               (Every day at specified time)' -ForegroundColor White
                        Write-Host '  [2] Weekly Task              (On selected weekday and time)' -ForegroundColor White
                        Write-Host '  [3] Monthly Task             (On selected day of month and time)' -ForegroundColor White
                        Write-Host '  [4] Every 10 Minutes (Test)  (Runs automatically every 10 minutes)' -ForegroundColor Green
                        Write-Host '  [0] Go Back' -ForegroundColor DarkGray
                    }
                    else {
                        Write-Host '  YENİ ÇALIŞMA SIKLIĞINI SEÇİN:' -ForegroundColor Yellow
                        Write-Host '  [1] Günlük Görev             (Her gün belirlenen saatte)' -ForegroundColor White
                        Write-Host '  [2] Haftalık Görev           (Haftanın seçilen günü ve saatinde)' -ForegroundColor White
                        Write-Host '  [3] Aylık Görev              (Ayın seçilen günü ve saatinde)' -ForegroundColor White
                        Write-Host '  [4] 10 Dakikada Bir (Test)   (Her 10 dakikada bir otomatik çalışır)' -ForegroundColor Green
                        Write-Host '  [0] Geri Dön' -ForegroundColor DarkGray
                    }
                    Write-Host ''
                    while ($true) {
                        Write-Host $(if ($isEn) { '  New frequency choice (0-4): ' } else { '  Yeni sıklık seçiminiz (0-4): ' }) -NoNewline -ForegroundColor Yellow
                        $mch = Read-Host
                        if ($null -eq $mch) { return }
                        switch ($mch.Trim()) {
                            '1' { $freq = 'Daily';          $freqLabel = if ($isEn) { 'Daily' } else { 'Günlük' }; break }
                            '2' { $freq = 'Weekly';         $freqLabel = if ($isEn) { 'Weekly' } else { 'Haftalık' }; break }
                            '3' { $freq = 'Monthly';        $freqLabel = if ($isEn) { 'Monthly' } else { 'Aylık' }; break }
                            '4' { $freq = 'Every10Minutes'; $freqLabel = if ($isEn) { 'Every 10 Minutes (Test)' } else { 'Her 10 Dakikada Bir (Test)' }; break }
                            '0' { $freq = ''; break }
                            default { Write-Host $(if ($isEn) { '  Please enter 0-4.' } else { '  Lütfen 0 ile 4 arasında bir değer girin.' }) -ForegroundColor Red }
                        }
                        if ($mch.Trim() -in @('0', '1', '2', '3', '4')) { break }
                    }
                    if ($freq) { break }
                    Write-Host ''
                    continue
                }
                '2' { Invoke-WindowsSmtpMenu -RootDir $RootDir; continue }
                '3' { $null = Unregister-SkScheduledTask; continue }
                '0' {
                    Write-Host ''
                    Write-Host $(if ($isEn) { '  [INFO] Exited scheduled task setup.' } else { '  [BİLGİ] Görev kurulumundan çıkıldı.' }) -ForegroundColor Yellow
                    Write-Host ''
                    return
                }
                default { Write-Host $(if ($isEn) { '  Please enter 0-3.' } else { '  Lütfen 0 ile 3 arasında bir değer girin.' }) -ForegroundColor Red; Write-Host '' }
            }
            if ($freq) { break }
        }
        else {
            if ($isEn) {
                Write-Host '  SELECT ACTION:' -ForegroundColor Yellow
                Write-Host '  [1] Setup Daily Task         (Every day at specified time)' -ForegroundColor White
                Write-Host '  [2] Setup Weekly Task        (On selected weekday and time)' -ForegroundColor White
                Write-Host '  [3] Setup Monthly Task       (On selected day of month and time)' -ForegroundColor White
                Write-Host '  [4] Every 10 Minutes (Test)  (Runs automatically every 10 minutes)' -ForegroundColor Green
                Write-Host '  [5] Manage Email / SMTP Settings (SMTP & Microsoft Graph)' -ForegroundColor Cyan
                Write-Host '  [0] Cancel / Exit' -ForegroundColor DarkGray
                Write-Host ''
                Write-Host '  Your choice (0-5): ' -NoNewline -ForegroundColor Yellow
            }
            else {
                Write-Host '  İŞLEM SEÇİN:' -ForegroundColor Yellow
                Write-Host '  [1] Günlük Görev Kur         (Her gün belirlenen saatte)' -ForegroundColor White
                Write-Host '  [2] Haftalık Görev Kur       (Haftanın seçilen günü ve saatinde)' -ForegroundColor White
                Write-Host '  [3] Aylık Görev Kur          (Ayın seçilen günü ve saatinde)' -ForegroundColor White
                Write-Host '  [4] 10 Dakikada Bir (Test)   (Her 10 dakikada bir otomatik çalışır)' -ForegroundColor Green
                Write-Host '  [5] E-Posta / SMTP Ayarlarını Yönet (SMTP & Microsoft Graph)' -ForegroundColor Cyan
                Write-Host '  [0] İptal / Çıkış' -ForegroundColor DarkGray
                Write-Host ''
                Write-Host '  Seçiminiz (0-5): ' -NoNewline -ForegroundColor Yellow
            }
            $ch = Read-Host
            if ($null -eq $ch) { return }
            switch ($ch.Trim()) {
                '1' { $freq = 'Daily';          $freqLabel = if ($isEn) { 'Daily' } else { 'Günlük' }; break }
                '2' { $freq = 'Weekly';         $freqLabel = if ($isEn) { 'Weekly' } else { 'Haftalık' }; break }
                '3' { $freq = 'Monthly';        $freqLabel = if ($isEn) { 'Monthly' } else { 'Aylık' }; break }
                '4' { $freq = 'Every10Minutes'; $freqLabel = if ($isEn) { 'Every 10 Minutes (Test)' } else { 'Her 10 Dakikada Bir (Test)' }; break }
                '5' { Invoke-WindowsSmtpMenu -RootDir $RootDir; continue }
                '0' {
                    Write-Host ''
                    Write-Host $(if ($isEn) { '  [INFO] Exited scheduled task setup.' } else { '  [BİLGİ] Görev kurulumundan çıkıldı.' }) -ForegroundColor Yellow
                    Write-Host ''
                    return
                }
                default { Write-Host $(if ($isEn) { '  Please enter 0-5.' } else { '  Lütfen 0 ile 5 arasında bir değer girin.' }) -ForegroundColor Red; Write-Host '' }
            }
            if ($freq) { break }
        }
    }

    if ($freq -eq 'Weekly') {
        Write-Host ''
        if ($isEn) {
            Write-Host '  Which day of the week should it run?' -ForegroundColor Yellow
            Write-Host '  1=Monday  2=Tuesday  3=Wednesday  4=Thursday  5=Friday  6=Saturday  7=Sunday' -ForegroundColor Gray
        }
        else {
            Write-Host '  Haftanın hangi günü çalışsın?' -ForegroundColor Yellow
            Write-Host '  1=Pazartesi  2=Salı  3=Çarşamba  4=Perşembe  5=Cuma  6=Cumartesi  7=Pazar' -ForegroundColor Gray
        }
        while ($true) {
            Write-Host $(if ($isEn) { '  Day choice [1]: ' } else { '  Gün seçimi [1]: ' }) -NoNewline -ForegroundColor Yellow
            $inDow = Read-Host
            if ($null -eq $inDow) { return }
            $inDow = $inDow.Trim()
            if ([string]::IsNullOrWhiteSpace($inDow)) { $dow = 1; break }
            $parsedDow = 0
            if ([int]::TryParse($inDow, [ref]$parsedDow) -and $parsedDow -ge 1 -and $parsedDow -le 7) {
                $dow = $parsedDow
                break
            }
            Write-Host $(if ($isEn) { '  Please enter a day between 1 and 7.' } else { '  Lütfen 1 ile 7 arasında bir gün girin.' }) -ForegroundColor Red
        }
    }
    elseif ($freq -eq 'Monthly') {
        Write-Host ''
        while ($true) {
            Write-Host $(if ($isEn) { '  Which day of the month should it run? (1-28) [1]: ' } else { '  Ayın kaçıncı günü çalışsın? (1-28) [1]: ' }) -NoNewline -ForegroundColor Yellow
            $inDom = Read-Host
            if ($null -eq $inDom) { return }
            $inDom = $inDom.Trim()
            if ([string]::IsNullOrWhiteSpace($inDom)) { $dom = 1; break }
            $parsedDom = 0
            if ([int]::TryParse($inDom, [ref]$parsedDom) -and $parsedDom -ge 1 -and $parsedDom -le 28) {
                $dom = $parsedDom
                break
            }
            Write-Host $(if ($isEn) { '  Please enter a valid day between 1 and 28.' } else { '  Lütfen 1 ile 28 arasında geçerli bir gün girin.' }) -ForegroundColor Red
        }
    }

    $hh = 0
    $mm = 0
    Write-Host ''
    if ($freq -ne 'Every10Minutes') {
        while ($true) {
            Write-Host $(if ($isEn) { '  What time should it run? (HH:MM, e.g. 03:00 or 22:30): ' } else { '  Saat kaçta çalışsın? (SS:DD, ör. 03:00 veya 22:30): ' }) -NoNewline -ForegroundColor Yellow
            $tStr = Read-Host
            if ($null -eq $tStr) { return }
            if ($tStr.Trim() -match '^([0-1][0-9]|2[0-3]):([0-5][0-9])$') {
                $hh = [int]$Matches[1]
                $mm = [int]$Matches[2]
                break
            }
            Write-Host $(if ($isEn) { '  Please enter a valid time (HH:MM, 00:00 - 23:59).' } else { '  Lütfen geçerli bir saat girin (SS:DD, 00:00 - 23:59).' }) -ForegroundColor Red
        }
        Write-Host ''
    }

    # Görev çalışma modu seçimi (Tarama + Güncelleme önerilen, veya Sadece Tarama)
    $taskMode = 'ScanAndUpdate'
    $taskModeLabel = if ($isEn) { 'Scan & Automatic Update (Recommended)' } else { 'Tarama ve Otomatik Güncelleme (Önerilen)' }
    if ($isEn) {
        Write-Host '  SELECT TASK MODE:' -ForegroundColor Yellow
        Write-Host '  [1] Scan & Automatic Update (Recommended)  (Scans CVEs, updates, verifies & reports)' -ForegroundColor Green
        Write-Host '  [2] Scan & Report Only                     (No updates applied, scans & reports only)' -ForegroundColor White
    }
    else {
        Write-Host '  GÖREV ÇALIŞMA MODUNU SEÇİN:' -ForegroundColor Yellow
        Write-Host '  [1] Tarama ve Otomatik Güncelleme (Önerilen)  (CVE tarar, günceller, doğrular ve raporlar)' -ForegroundColor Green
        Write-Host '  [2] Sadece Tarama ve Raporlama                (Güncelleme yapmaz, yalnızca tarar ve rapor/mail gönderir)' -ForegroundColor White
    }
    Write-Host ''
    while ($true) {
        Write-Host $(if ($isEn) { '  Mode choice (1-2) [1]: ' } else { '  Mod seçiminiz (1-2) [1]: ' }) -NoNewline -ForegroundColor Yellow
        $tmAns = Read-Host
        if ($null -eq $tmAns) { return }
        $tmTrim = $tmAns.Trim()
        if ([string]::IsNullOrWhiteSpace($tmTrim)) { $tmTrim = '1' }
        switch ($tmTrim) {
            '1' { $taskMode = 'ScanAndUpdate'; $taskModeLabel = if ($isEn) { 'Scan & Automatic Update (Recommended)' } else { 'Tarama ve Otomatik Güncelleme (Önerilen)' }; break }
            '2' { $taskMode = 'ScanOnly';      $taskModeLabel = if ($isEn) { 'Scan & Report Only' } else { 'Sadece Tarama ve Raporlama' }; break }
            default { Write-Host $(if ($isEn) { '  Please enter 1 or 2.' } else { '  Lütfen 1 veya 2 girin.' }) -ForegroundColor Red }
        }
        if ($tmTrim -in @('1', '2')) { Write-Host ''; break }
    }

    # Ağ erişimi / DMZ modu seçimi (doğrudan internet mi, DMZ sunucusu mu, yerel manuel depo mu?)
    $dmzServerArg = ''
    $directNetArg = $true
    $localCveArg = $false
    if (Get-Command -Name 'Select-SkNetworkMode' -ErrorAction SilentlyContinue) {
        $netChoice = Select-SkNetworkMode -RootDir $RootDir -Context 'Schedule'
        if ($null -eq $netChoice) { return }
        if ($netChoice.NetMode -eq 'local_manual') {
            $localCveArg = $true
            $directNetArg = $false
        }
        elseif ($netChoice.NetMode -eq 'dmz' -and -not [string]::IsNullOrWhiteSpace($netChoice.DmzUrl)) {
            $dmzServerArg = $netChoice.DmzUrl
            $directNetArg = $false
        }
    }

    $existingSmtp = Get-SkSmtpConfig -RootDir $RootDir
    $smtpRes = $null
    if (Test-SkMailConfigActive -Config $existingSmtp) {
        if ($existingSmtp.Provider -eq 'graph') {
            if ($isEn) { Write-Host ("  [i] Verified Microsoft Graph configuration found: {0} -> {1}" -f $existingSmtp.From, $existingSmtp.To) -ForegroundColor Cyan }
            else { Write-Host ("  [i] Kayıtlı doğrulanmış Microsoft Graph ayarı bulundu: {0} -> {1}" -f $existingSmtp.From, $existingSmtp.To) -ForegroundColor Cyan }
        }
        else {
            if ($isEn) { Write-Host ("  [i] Verified SMTP configuration found: {0} ({1}:{2})" -f $existingSmtp.To, $existingSmtp.Host, $existingSmtp.Port) -ForegroundColor Cyan }
            else { Write-Host ("  [i] Kayıtlı doğrulanmış SMTP ayarı bulundu: {0} ({1}:{2})" -f $existingSmtp.To, $existingSmtp.Host, $existingSmtp.Port) -ForegroundColor Cyan }
        }
        $useExisting = $true
        while ($true) {
            if ($isEn) { Write-Host '  Do you want to use this existing email configuration for the task? (Y/N): ' -NoNewline -ForegroundColor Yellow }
            else { Write-Host '  Bu mevcut e-posta ayarını görevde kullanmak istiyor musunuz? (E/H): ' -NoNewline -ForegroundColor Yellow }
            $uAns = Read-Host
            if ($null -eq $uAns) { break }
            $up = $uAns.Trim().ToUpperInvariant()
            if ($up -in @('E', 'EVET', 'Y', 'YES')) { $useExisting = $true; Write-Host ''; break }
            if ($up -in @('H', 'HAYIR', 'HAYİR', 'N', 'NO')) { $useExisting = $false; Write-Host ''; break }
            Write-Host $(if ($isEn) { '  Please enter Y or N.' } else { '  Lütfen E veya H girin.' }) -ForegroundColor Red
        }
        if ($useExisting) {
            $smtpRes = [PSCustomObject]@{ Enabled = $true; Provider = $existingSmtp.Provider; Host = $existingSmtp.Host; Port = $existingSmtp.Port; From = $existingSmtp.From; To = $existingSmtp.To }
        }
        else {
            $smtpRes = Invoke-SmtpSetupWizard -RootDir $RootDir
        }
    }
    else {
        $smtpRes = Invoke-SmtpSetupWizard -RootDir $RootDir
    }
    $regRes = Register-SkScheduledTask `
        -RootDir $RootDir `
        -Frequency $freq `
        -Hour $hh `
        -Minute $mm `
        -DayOfWeek $dow `
        -DayOfMonth $dom `
        -WithMail ([bool]$smtpRes.Enabled) `
        -TaskMode $taskMode `
        -DmzServer $dmzServerArg `
        -DirectInternet:$directNetArg `
        -LocalCveDb:$localCveArg

    if ($regRes.Success) {
        $timeFmt = '{0:D2}:{1:D2}' -f $hh, $mm
        Write-Host $line -ForegroundColor Green
        if ($isEn) {
            if ($isModify) {
                Write-Host '          SCHEDULED TASK UPDATED SUCCESSFULLY (TASK SCHEDULER)          ' -ForegroundColor White
            }
            else {
                Write-Host '         SCHEDULED TASK INSTALLED SUCCESSFULLY (TASK SCHEDULER)         ' -ForegroundColor White
            }
            Write-Host $line -ForegroundColor Green
            Write-Host ("  Task Name       : {0}" -f $regRes.TaskName) -ForegroundColor White
            Write-Host '  Run Account     : NT AUTHORITY\SYSTEM (Highest Privileges / Runs Whether Logged On Or Not)' -ForegroundColor Green
            if ($freq -eq 'Every10Minutes') {
                Write-Host ("  Schedule / Time : {0} (starts in 1 min, repeats every 10 min)" -f $freqLabel) -ForegroundColor White
            }
            else {
                Write-Host ("  Schedule / Time : {0} - {1}" -f $freqLabel, $timeFmt) -ForegroundColor White
            }
            if ($taskMode -eq 'ScanOnly') {
                Write-Host ("  Task Mode       : {0} (No KB/service/container updates applied)" -f $taskModeLabel) -ForegroundColor Cyan
            }
            else {
                Write-Host ("  Task Mode       : {0} (Scan + KB/Service/Container Update + Verify + Rescan)" -f $taskModeLabel) -ForegroundColor Green
            }
            if ($localCveArg) {
                Write-Host '  CVE Source      : Local / Manual Offline Repo (dmz-data\)' -ForegroundColor Yellow
            }
            elseif (-not [string]::IsNullOrWhiteSpace($dmzServerArg)) {
                Write-Host ("  CVE Source      : Intranet / DMZ -> {0}" -f $dmzServerArg) -ForegroundColor Cyan
            }
            else {
                Write-Host '  CVE Source      : Direct Internet' -ForegroundColor Green
            }
            Write-Host ("  Logs Directory  : {0}" -f (Join-Path -Path $RootDir -ChildPath 'logs')) -ForegroundColor Cyan
            if ($smtpRes.Enabled) {
                if ($smtpRes.Provider -eq 'graph') {
                    Write-Host ("  Email (Graph)   : Active -> {0} (Sender: {1})" -f $smtpRes.To, $smtpRes.From) -ForegroundColor Green
                }
                else {
                    Write-Host ("  Email (SMTP)    : Active -> {0} ({1}:{2})" -f $smtpRes.To, $smtpRes.Host, $smtpRes.Port) -ForegroundColor Green
                }
            }
            else {
                Write-Host '  Email           : Disabled (only .log files will be created)' -ForegroundColor Yellow
            }
        }
        else {
            if ($isModify) {
                Write-Host '        ZAMANLANMIŞ GÖREV BAŞARIYLA GÜNCELLENDİ (TASK SCHEDULER)        ' -ForegroundColor White
            }
            else {
                Write-Host '         ZAMANLANMIŞ GÖREV BAŞARIYLA KURULDU (TASK SCHEDULER)          ' -ForegroundColor White
            }
            Write-Host $line -ForegroundColor Green
            Write-Host ("  Görev Adı       : {0}" -f $regRes.TaskName) -ForegroundColor White
            Write-Host '  Çalışma Hesabı  : NT AUTHORITY\SYSTEM (En Yüksek Yetki / Oturum Kapalıyken de Çalışır)' -ForegroundColor Green
            if ($freq -eq 'Every10Minutes') {
                Write-Host ("  Sıklık / Saat   : {0} (1 dk sonra başlar, 10 dk aralıkla)" -f $freqLabel) -ForegroundColor White
            }
            else {
                Write-Host ("  Sıklık / Saat   : {0} - {1}" -f $freqLabel, $timeFmt) -ForegroundColor White
            }
            if ($taskMode -eq 'ScanOnly') {
                Write-Host ("  Görev Modu      : {0} (KB/servis/konteyner güncellemesi yapılmaz)" -f $taskModeLabel) -ForegroundColor Cyan
            }
            else {
                Write-Host ("  Görev Modu      : {0} (Tarama + KB/Servis/Konteyner Güncelleme + Doğrulama + Yeniden Tarama)" -f $taskModeLabel) -ForegroundColor Green
            }
            if ($localCveArg) {
                Write-Host '  CVE Kaynağı     : Yerel / Manuel Çevrimdışı Depo (dmz-data\)' -ForegroundColor Yellow
            }
            elseif (-not [string]::IsNullOrWhiteSpace($dmzServerArg)) {
                Write-Host ("  CVE Kaynağı     : İntranet / DMZ -> {0}" -f $dmzServerArg) -ForegroundColor Cyan
            }
            else {
                Write-Host '  CVE Kaynağı     : Doğrudan İnternet' -ForegroundColor Green
            }
            Write-Host ("  Log Klasörü     : {0}" -f (Join-Path -Path $RootDir -ChildPath 'logs')) -ForegroundColor Cyan
            if ($smtpRes.Enabled) {
                if ($smtpRes.Provider -eq 'graph') {
                    Write-Host ("  E-Posta (Graph) : Aktif -> {0} (Gönderici: {1})" -f $smtpRes.To, $smtpRes.From) -ForegroundColor Green
                }
                else {
                    Write-Host ("  E-Posta (SMTP)  : Aktif -> {0} ({1}:{2})" -f $smtpRes.To, $smtpRes.Host, $smtpRes.Port) -ForegroundColor Green
                }
            }
            else {
                Write-Host '  E-Posta         : Kapalı (yalnızca .log dosyası oluşturulur)' -ForegroundColor Yellow
            }
        }
        Write-Host $line -ForegroundColor Green
        Write-Host ''
    }
    else {
        if ($isEn) {
            Write-Host ("  [ERROR] Failed to register Windows Task Scheduler job: {0}" -f $regRes.Error) -ForegroundColor Red
            Write-Host '  Please retry from an elevated (Administrator) PowerShell session.' -ForegroundColor DarkGray
        }
        else {
            Write-Host ("  [HATA] Windows Görev Zamanlayıcısı kaydı oluşturulamadı: {0}" -f $regRes.Error) -ForegroundColor Red
            Write-Host '  Yönetici PowerShell ile tekrar deneyebilirsiniz.' -ForegroundColor DarkGray
        }
        Write-Host ''
    }
}

function Send-WindowsReportEmailIfEnabled {
    <#
    .SYNOPSIS
        Doğrulanmış SMTP / Microsoft Graph yapılandırması varsa akıllı durum raporu gönderir:
        - Güncelleme yapılmadıysa: tarih/saat ile kısa "Sisteminiz güncel" bildirimi.
        - Güncelleme yapıldıysa: güncellenen KB/servis/konteyner detayları, neden güncellendiği (CVE)
          ve restart gerekiyorsa MANUEL RESTART uyarısı (ek dosya gönderilmez).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][string]$LogPath,
        [Parameter()][PSCustomObject]$VersionInfo,
        [Parameter()][PSCustomObject]$CveReport,
        [Parameter()][PSCustomObject]$ServiceReport,
        [Parameter()][PSCustomObject]$ContainerReport,
        [Parameter()][PSCustomObject[]]$UpdateReports,
        [Parameter()][PSCustomObject[]]$ContainerUpdateReports,
        [Parameter()][bool]$PendingRebootRequired = $false,
        [Parameter()][string[]]$PendingRebootItems = @(),
        [Parameter()][hashtable]$UpdateReasons = @{},
        [Parameter()][hashtable]$ContainerReasons = @{},
        [Parameter()][bool]$ScanOnly = $false,
        [Parameter()][bool]$Silent = $false
    )

    if ([string]::IsNullOrWhiteSpace($LogPath) -or -not (Test-Path -Path $LogPath -PathType Leaf)) {
        return
    }

    $cfg = Get-SkSmtpConfig -RootDir $RootDir
    if (-not (Test-SkMailConfigActive -Config $cfg)) {
        try {
            $cfgFile = Get-SkSmtpConfigPath -RootDir $RootDir
            if ((Test-Path -Path $cfgFile -PathType Leaf) -and $null -eq $cfg) {
                [System.IO.File]::AppendAllText($LogPath, "`r`n[E-POSTA GÖNDERİMİ] HATA -> config\smtp.json şifresi çözülemedi (eski kullanıcı anahtarı). E-posta ayarlarını yeniden kaydedin veya zamanlanmış görevi güncelleyin.`r`n", [System.Text.Encoding]::UTF8)
            }
            else {
                [System.IO.File]::AppendAllText($LogPath, "`r`n[E-POSTA GÖNDERİMİ] Atlandı: Aktif SMTP / Microsoft Graph yapılandırması bulunamadı.`r`n", [System.Text.Encoding]::UTF8)
            }
        }
        catch { }
        return
    }

    $osCveCnt = if ($CveReport) { $CveReport.MissingCveCount } else { 0 }
    $svcCveCnt = if ($ServiceReport) { $ServiceReport.TotalMissingFindings } else { 0 }
    $ctrCveCnt = if ($ContainerReport) { $ContainerReport.TotalCves } else { 0 }
    $osTxt = if ($VersionInfo) { "$($VersionInfo.OSName) $($VersionInfo.DisplayVersion) ($($VersionInfo.FullBuild))" } else { Get-SkHostOsLabel }
    $hostIp = Get-SkHostIpAddress
    $tsNow = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    $tsFull = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')

    $uList = @($UpdateReports | Where-Object { $null -ne $_ })
    $cuList = @($ContainerUpdateReports | Where-Object { $null -ne $_ })

    $uInst = 0; $uFail = 0
    $rebootItemsList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($rk in @($PendingRebootItems)) {
        if ($rk -and -not $rebootItemsList.Contains($rk)) { $rebootItemsList.Add($rk) }
    }
    $anyReboot = [bool]$PendingRebootRequired

    foreach ($ur in $uList) {
        $uInst += [int]$ur.InstalledCount
        $uFail += [int]$ur.FailedCount
        if ($ur.PSObject.Properties['RebootRequired'] -and $ur.RebootRequired) {
            $anyReboot = $true
            foreach ($rk in @($ur.RebootRequiredKbs)) {
                if ($rk -and -not $rebootItemsList.Contains($rk)) { $rebootItemsList.Add($rk) }
            }
        }
    }

    $cOk = 0; $cFail = 0
    foreach ($cur in $cuList) {
        $cOk += [int]$cur.UpdatedCount
        $cFail += [int]$cur.FailedCount
    }

    $totalUpdated = $uInst + $cOk
    $totalFailed = $uFail + $cFail
    $remCves = $osCveCnt + $svcCveCnt + $ctrCveCnt

    $isEnMail = ($env:SK_LANG -eq 'en')
    $attachPath = ''
    $rstPrefix = if ($anyReboot) { if ($isEnMail) { '[RESTART REQUIRED] ' } else { '[RESTART GEREKLİ] ' } } else { '' }
    if ($totalUpdated -eq 0) {
        if ($totalFailed -eq 0 -and $remCves -eq 0 -and -not $anyReboot) {
            $subject = if ($isEnMail) {
                "[Sk-Checker Windows] $($env:COMPUTERNAME) - System Up to Date ($tsNow)"
            }
            else {
                "[Sk-Checker Windows] $($env:COMPUTERNAME) - Sisteminiz Güncel ($tsNow)"
            }
        }
        elseif ($ScanOnly) {
            $subject = if ($isEnMail) {
                "[Sk-Checker Windows] $rstPrefix$($env:COMPUTERNAME) - Scan Report ($remCves CVEs) | $tsNow"
            }
            else {
                "[Sk-Checker Windows] $rstPrefix$($env:COMPUTERNAME) - Tarama Raporu ($remCves CVE) | $tsNow"
            }
        }
        else {
            $subject = if ($isEnMail) {
                "[Sk-Checker Windows] $rstPrefix$($env:COMPUTERNAME) - No Updates Applied ($tsNow)"
            }
            else {
                "[Sk-Checker Windows] $rstPrefix$($env:COMPUTERNAME) - Güncelleme Yapılmadı ($tsNow)"
            }
        }
    }
    else {
        $subject = if ($isEnMail) {
            "[Sk-Checker Windows] $rstPrefix$($env:COMPUTERNAME) - Updates Applied ($uInst KB/Svc, $cOk Containers) | $tsNow"
        }
        else {
            "[Sk-Checker Windows] $rstPrefix$($env:COMPUTERNAME) - Güncelleme Yapıldı ($uInst KB/Servis, $cOk Konteyner) | $tsNow"
        }
    }

    # E-posta gövdesi doğrudan .log dosyasının içeriğidir ([E-POSTA GÖNDERİMİ] satırı dahil edilmez, dosya eki eklenmez)
    $rawLog = [System.IO.File]::ReadAllText($LogPath, [System.Text.Encoding]::UTF8)
    $cleanLogLines = @($rawLog -split "`r?`n" | Where-Object { $_ -notmatch '^\s*\[(E-POSTA GÖNDERİMİ|EMAIL DELIVERY)\]' })
    $cleanLogText = ($cleanLogLines -join "`r`n").TrimEnd()

    $sb = New-Object System.Text.StringBuilder
    if ($anyReboot) {
        if ($isEnMail) {
            [void]$sb.AppendLine('*** [WARNING] SYSTEM RESTART REQUIRED - MANUAL ACTION NEEDED ***')
            [void]$sb.AppendLine('For safety, automatic system reboot was not performed.')
            if ($rebootItemsList.Count -gt 0) {
                [void]$sb.AppendLine(("Updates requiring restart : {0}" -f ($rebootItemsList -join ', ')))
            }
            [void]$sb.AppendLine('Please restart the system manually during an appropriate maintenance window.')
            [void]$sb.AppendLine('')
        }
        else {
            [void]$sb.AppendLine('*** [UYARI] YENİDEN BAŞLATMA (RESTART) GEREKLİ - MANUEL YAPILMALIDIR ***')
            [void]$sb.AppendLine('Güvenlik gereği otomatik sistem yeniden başlatması yapılmamıştır.')
            if ($rebootItemsList.Count -gt 0) {
                [void]$sb.AppendLine(("Restart gerektiren güncellemeler : {0}" -f ($rebootItemsList -join ', ')))
            }
            [void]$sb.AppendLine('Lütfen uygun bakım penceresinde sistemi manuel olarak yeniden başlatın.')
            [void]$sb.AppendLine('')
        }
    }
    [void]$sb.AppendLine($cleanLogText)

    $body = $sb.ToString()

    try {
        if ($cfg.Provider -eq 'graph') {
            $null = Send-SkGraphMail `
                -TenantId $cfg.GraphTenantId `
                -ClientId $cfg.GraphClientId `
                -ClientSecret $cfg.GraphSecureSecret `
                -From $cfg.From `
                -To $cfg.To `
                -Subject $subject `
                -Body $body `
                -AttachmentPath $attachPath
        }
        else {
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
                -AttachmentPath $attachPath
        }

        try {
            if ($isEnMail) {
                [System.IO.File]::AppendAllText($LogPath, ("`r`n[EMAIL DELIVERY] Succeeded -> {0} (Subject: {1})`r`n" -f $cfg.To, $subject), [System.Text.Encoding]::UTF8)
            }
            else {
                [System.IO.File]::AppendAllText($LogPath, ("`r`n[E-POSTA GÖNDERİMİ] Başarılı -> {0} (Konu: {1})`r`n" -f $cfg.To, $subject), [System.Text.Encoding]::UTF8)
            }
        }
        catch { }
        if (-not $Silent) {
            if ($isEnMail) { Write-Host ("  [MAIL] Report sent by email: {0}" -f $cfg.To) -ForegroundColor Green }
            else { Write-Host ("  [MAIL] Rapor e-posta ile gönderildi: {0}" -f $cfg.To) -ForegroundColor Green }
            Write-Host ''
        }
    }
    catch {
        try {
            if ($isEnMail) {
                [System.IO.File]::AppendAllText($LogPath, ("`r`n[EMAIL DELIVERY] ERROR -> {0} (To: {1})`r`n" -f $_.Exception.Message, $cfg.To), [System.Text.Encoding]::UTF8)
            }
            else {
                [System.IO.File]::AppendAllText($LogPath, ("`r`n[E-POSTA GÖNDERİMİ] HATA -> {0} (Alıcı: {1})`r`n" -f $_.Exception.Message, $cfg.To), [System.Text.Encoding]::UTF8)
            }
        }
        catch { }
        if (-not $Silent) {
            if ($isEnMail) { Write-Host ("  [WARN] Failed to send email ({0}); report saved in .log file." -f $_.Exception.Message) -ForegroundColor Yellow }
            else { Write-Host ("  [UYARI] E-posta gönderilemedi ({0}); rapor .log dosyasında saklandı." -f $_.Exception.Message) -ForegroundColor Yellow }
            Write-Host ''
        }
    }
}

Export-ModuleMember -Function Get-SkSmtpConfig, Test-SkMailConfigActive, Save-SkSmtpConfig, Send-SkSmtpMail, Send-SkGraphMail, Update-SkMailRecipients, Invoke-SmtpSetupWizard, Invoke-WindowsSmtpMenu, Get-SkScheduledTaskStatus, Register-SkScheduledTask, Unregister-SkScheduledTask, Invoke-WindowsScheduleWizard, Send-WindowsReportEmailIfEnabled
