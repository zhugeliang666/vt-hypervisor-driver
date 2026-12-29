@echo off
setlocal

set "CONFIG=Release"
if /i "%~1"=="debug" set "CONFIG=Debug"
if /i "%~1"=="clean" goto do_clean

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "MSBUILD="
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\amd64\MSBuild.exe`) do set "MSBUILD=%%i"
)
if not defined MSBUILD if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe`) do set "MSBUILD=%%i"
)
if not defined MSBUILD (
    echo [x] MSBuild.exe not found!
    exit /b 1
)

echo [*] MSBuild: "%MSBUILD%"
echo [*] Config: %CONFIG% ^| x64
echo.

"%MSBUILD%" "%~dp0loader.sln" /p:Configuration=%CONFIG% /p:Platform=x64 /v:m /nologo
if errorlevel 1 (
    echo [x] Build failed!
    exit /b 1
)

echo [v] Build succeeded: "%~dp0..\bin\loader.exe"
exit /b 0

:do_clean
echo [*] Cleaning outputs...
if exist "%~dp0..\bin\loader.exe" del /f /q "%~dp0..\bin\loader.exe"
if exist "%~dp0build" rd /s /q "%~dp0build"
if exist "%~dp0.vs" rd /s /q "%~dp0.vs"
echo [v] Clean complete.
exit /b 0
