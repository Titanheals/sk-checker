#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
}
catch { }

$winScript = Join-Path -Path $PSScriptRoot -ChildPath 'sk-checker.ps1'
& $winScript @args
exit $LASTEXITCODE
