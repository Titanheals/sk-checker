#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
}
catch { }

$rootDir = Split-Path -Parent $PSScriptRoot
$uiPath = Join-Path -Path $PSScriptRoot -ChildPath 'ConsoleUI.psm1'
$rawCode = [System.IO.File]::ReadAllText($uiPath, [System.Text.Encoding]::UTF8)
$uiMod = New-Module -Name 'SkStartConsoleUI' -ScriptBlock ([scriptblock]::Create($rawCode))
$null = Import-Module -ModuleInfo $uiMod -Force -Verbose:$false

$choice = Show-StartPlatformMenu
if ($choice -eq 'Exit') {
    exit 0
}

if ($choice -eq 'Windows') {
    $winScript = Join-Path -Path $rootDir -ChildPath 'sk-checker.ps1'
    & $winScript @args
    exit $LASTEXITCODE
}

if ($choice -eq 'Linux') {
    $shScript = Join-Path -Path $rootDir -ChildPath 'sk-checker.sh'
    $wslCmd = Get-Command -Name 'wsl.exe' -ErrorAction SilentlyContinue
    if ($wslCmd) {
        $drive = $shScript.Substring(0, 1).ToLowerInvariant()
        $rest = ($shScript.Substring(2) -replace '\\', '/')
        $wslPath = "/mnt/$drive$rest"
        Write-StartLauncherMessage -Kind 'WslLaunch' -Detail $wslPath
        & wsl.exe bash "$wslPath" @args
        exit $LASTEXITCODE
    }

    Write-StartLauncherMessage -Kind 'NoLinuxRuntime'
    exit 1
}
