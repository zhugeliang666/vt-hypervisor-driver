@echo off
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "MSBUILD="
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\amd64\MSBuild.exe`) do set "MSBUILD=%%i"
)
if not defined MSBUILD if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe`) do set "MSBUILD=%%i"
)
if not defined MSBUILD (
    echo Error: MSBuild.exe not found!
    exit /b 1
)
"%MSBUILD%" "%~dp0VtHypervisor.vcxproj" /p:Configuration=Release /p:Platform=x64 /p:IntDir=x64\Release-cli\ /t:Build /nodeReuse:false > "%~dp0build.log" 2>&1
echo EXIT_CODE=%ERRORLEVEL%
exit /b %ERRORLEVEL%
