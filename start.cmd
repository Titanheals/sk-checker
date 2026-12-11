: '
@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0modules\StartLauncher.ps1" %*
exit /b %ERRORLEVEL%
'
exec sh "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/modules/start_launcher.sh" "$@"
