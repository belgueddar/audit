@echo off
setlocal

REM AuditCraft — Windows 10/11 jlink + jpackage Build Script (Java 25 LTS)
REM Usage: scripts\build-jpackage.bat [exe|msi|app-image]
REM Optional: set BUILD_MSI=1 to also build an .msi installer
REM Optional (preferred): set SIGNTOOL_SHA1=<cert-thumbprint> for certificate-store Authenticode signing
REM Optional (legacy): set SIGNTOOL_PFX=path\to\cert.pfx and SIGNTOOL_PASS=... for PFX signing

set "PKG_TYPE=%~1"
if "%PKG_TYPE%"=="" set "PKG_TYPE=exe"

set "APP_NAME=ormvaa-cyber-audit"
set "APP_DISPLAY_NAME=AuditCraft"
set "APP_VERSION=2.1.0"
set "WIN_UPGRADE_UUID=8f6e5c3a-4b2d-4e91-9a7c-21b0d4c8e512"
set "MAIN_CLASS=ma.ormvaa.cyberaudit.Main"
set "MAIN_JAR=%APP_NAME%-%APP_VERSION%.jar"

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "ROOT_DIR=%%~fI"
set "TARGET_DIR=%ROOT_DIR%\target"
set "INPUT_DIR=%TARGET_DIR%\jpackage-input"
set "RUNTIME_IMAGE=%TARGET_DIR%\jlink-runtime"
set "OUTPUT_DIR=%TARGET_DIR%\jpackage-output"
set "ICON_ICO=%ROOT_DIR%\scripts\icons\ormvaa-audit.ico"

if /I "%PKG_TYPE%"=="app-image" (
    set "APP_IMAGE_ROOT=%OUTPUT_DIR%"
) else (
    set "APP_IMAGE_ROOT=%TARGET_DIR%\jpackage-app-image"
)
set "APP_IMAGE_DIR=%APP_IMAGE_ROOT%\%APP_DISPLAY_NAME%"

REM Modular OpenJFX jmods are fetched separately; Maven JavaFX jars stay on the CLI classpath.
set "MODULES=java.base,java.desktop,java.logging,java.management,java.net.http,java.prefs,java.security.jgss,java.naming,java.xml,jdk.crypto.ec,jdk.charsets,jdk.localedata,jdk.unsupported,javafx.base,javafx.graphics,javafx.controls"
set "OPENJFX_VERSION=25.0.5"
set "JMODS_CACHE=%TARGET_DIR%\openjfx-jmods\%OPENJFX_VERSION%\windows-x64"
set "JMODS_ZIP=%TARGET_DIR%\openjfx-jmods\openjfx-%OPENJFX_VERSION%_windows-x64_bin-jmods.zip"
set "JPACKAGE_INPUT_STAGE=%TARGET_DIR%\jpackage-input-modular"

echo [1/5] Building Maven non-shaded jpackage-input assembly...
pushd "%ROOT_DIR%"
call mvn -B clean verify
if errorlevel 1 (popd & exit /b 1)

if not exist "%INPUT_DIR%\%MAIN_JAR%" (
    echo ERROR: Main JAR not found at "%INPUT_DIR%\%MAIN_JAR%"
    popd
    exit /b 1
)

echo [2/5] Generating custom Java 25 + OpenJFX runtime image via jlink...
if exist "%RUNTIME_IMAGE%" rmdir /s /q "%RUNTIME_IMAGE%"
if exist "%OUTPUT_DIR%" rmdir /s /q "%OUTPUT_DIR%"
if exist "%JPACKAGE_INPUT_STAGE%" rmdir /s /q "%JPACKAGE_INPUT_STAGE%"
if /I not "%PKG_TYPE%"=="app-image" if exist "%APP_IMAGE_ROOT%" rmdir /s /q "%APP_IMAGE_ROOT%"
mkdir "%OUTPUT_DIR%"
if not exist "%APP_IMAGE_ROOT%" mkdir "%APP_IMAGE_ROOT%"
if not exist "%JMODS_CACHE%" mkdir "%JMODS_CACHE%"
if not exist "%JMODS_CACHE%\javafx.controls.jmod" (
  echo Fetching OpenJFX jmods...
  powershell -NoProfile -Command "Invoke-WebRequest -Uri 'https://download2.gluonhq.com/openjfx/%OPENJFX_VERSION%/openjfx-%OPENJFX_VERSION%_windows-x64_bin-jmods.zip' -OutFile '%JMODS_ZIP%'"
  if errorlevel 1 (popd & exit /b 1)
  if exist "%TARGET_DIR%\openjfx-jmods\extract-windows" rmdir /s /q "%TARGET_DIR%\openjfx-jmods\extract-windows"
  powershell -NoProfile -Command "Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory('%JMODS_ZIP%', '%TARGET_DIR%\openjfx-jmods\extract-windows')"
  if errorlevel 1 (popd & exit /b 1)
  for /r "%TARGET_DIR%\openjfx-jmods\extract-windows" %%F in (javafx.controls.jmod) do copy /y "%%~dpF*.jmod" "%JMODS_CACHE%\" >nul
)
if not exist "%JMODS_CACHE%\javafx.controls.jmod" (
  echo ERROR: OpenJFX jmods were not extracted to "%JMODS_CACHE%"
  popd
  exit /b 1
)
xcopy /e /i /y "%INPUT_DIR%" "%JPACKAGE_INPUT_STAGE%" >nul
del /q "%JPACKAGE_INPUT_STAGE%\lib\javafx-*.jar" 2>nul
if exist "%ROOT_DIR%\scripts\python\opencyber_decision_host.py" (
  mkdir "%JPACKAGE_INPUT_STAGE%\scripts\python" >nul 2>nul
  copy /y "%ROOT_DIR%\scripts\python\opencyber_decision_host.py" "%JPACKAGE_INPUT_STAGE%\scripts\python\opencyber_decision_host.py" >nul
)

jlink ^
  --module-path "%JAVA_HOME%\jmods;%JMODS_CACHE%" ^
  --add-modules %MODULES% ^
  --strip-debug ^
  --no-man-pages ^
  --no-header-files ^
  --compress=zip-6 ^
  --output "%RUNTIME_IMAGE%"
if errorlevel 1 (popd & exit /b 1)

set "ICON_ARG="
if exist "%ICON_ICO%" set ICON_ARG=--icon "%ICON_ICO%"

echo [3/5] Building Windows app-image (AuditCraft + ormvaa-native-host + auditcraft-cli)...
jpackage ^
  --type app-image ^
  --name "%APP_DISPLAY_NAME%" ^
  --app-version %APP_VERSION% ^
  --vendor "AuditCraft" ^
  --description "Cross-platform endpoint cyber-hygiene auditor (CIS v8 / DGSSI)" ^
  --input "%JPACKAGE_INPUT_STAGE%" ^
  --main-jar "%MAIN_JAR%" ^
  --main-class %MAIN_CLASS% ^
  --runtime-image "%RUNTIME_IMAGE%" ^
  --dest "%APP_IMAGE_ROOT%" ^
  --java-options "--enable-native-access=ALL-UNNAMED,javafx.graphics" ^
  --java-options "-XX:+UseZGC" ^
  --add-launcher "ormvaa-native-host=%ROOT_DIR%\scripts\win-native-host.properties" ^
  --add-launcher "auditcraft-cli=%ROOT_DIR%\scripts\win-cli.properties" ^
  %ICON_ARG%
if errorlevel 1 (popd & exit /b 1)

echo [4/5] Authenticode signing app-image launcher executables and native libraries (WDAC / Smart App Control)...
call :sign_glob "%APP_IMAGE_DIR%\*.exe"
if errorlevel 1 (popd & exit /b 1)
call :sign_glob "%APP_IMAGE_DIR%\*.dll"
if errorlevel 1 (popd & exit /b 1)
call :sign_glob "%APP_IMAGE_DIR%\app\*.dll"
if errorlevel 1 (popd & exit /b 1)

if /I "%PKG_TYPE%"=="app-image" (
    echo [5/5] App-image packaging complete.
    popd
    echo Done. App-image created in "%APP_IMAGE_DIR%".
    endlocal
    exit /b 0
)

where candle.exe >nul 2>nul
if not errorlevel 1 goto :wix_ready
where wix.exe >nul 2>nul
if not errorlevel 1 goto :wix_ready
if defined WIX if exist "%WIX%bin\candle.exe" set "PATH=%WIX%bin;%PATH%"
if exist "C:\Program Files (x86)\WiX Toolset v3.14\bin\candle.exe" set "PATH=C:\Program Files (x86)\WiX Toolset v3.14\bin;%PATH%"
if exist "C:\Program Files (x86)\WiX Toolset v3.11\bin\candle.exe" set "PATH=C:\Program Files (x86)\WiX Toolset v3.11\bin;%PATH%"
:wix_ready

echo [5/5] Packaging Windows '%PKG_TYPE%' installer from signed app-image...
jpackage ^
  --type %PKG_TYPE% ^
  --name "%APP_DISPLAY_NAME%" ^
  --app-version %APP_VERSION% ^
  --vendor "AuditCraft" ^
  --description "Cross-platform endpoint cyber-hygiene auditor (CIS v8 / DGSSI)" ^
  --app-image "%APP_IMAGE_DIR%" ^
  --dest "%OUTPUT_DIR%" ^
  --win-upgrade-uuid %WIN_UPGRADE_UUID% ^
  --win-dir-chooser ^
  --win-menu ^
  --win-shortcut
if errorlevel 1 (popd & exit /b 1)

if not "%BUILD_MSI%"=="1" goto :after_msi
if /I "%PKG_TYPE%"=="msi" goto :after_msi
echo [5b/5] Packaging optional Windows MSI installer from signed app-image...
jpackage ^
  --type msi ^
  --name "%APP_DISPLAY_NAME%" ^
  --app-version %APP_VERSION% ^
  --vendor "AuditCraft" ^
  --description "Cross-platform endpoint cyber-hygiene auditor (CIS v8 / DGSSI)" ^
  --app-image "%APP_IMAGE_DIR%" ^
  --dest "%OUTPUT_DIR%" ^
  --win-upgrade-uuid %WIN_UPGRADE_UUID% ^
  --win-dir-chooser ^
  --win-menu ^
  --win-shortcut
if errorlevel 1 (popd & exit /b 1)
:after_msi

call :sign_glob "%OUTPUT_DIR%\*.exe"
if errorlevel 1 (popd & exit /b 1)
call :sign_glob "%OUTPUT_DIR%\*.msi"
if errorlevel 1 (popd & exit /b 1)

popd
echo Done. Installers created in "%OUTPUT_DIR%".
endlocal
exit /b 0

:sign_glob
REM Avoid parenthesised blocks here: an unescaped ')' in echo text or in %~1 (e.g. "Program Files (x86)")
REM would terminate the block early and raise ". was unexpected at this time."
if defined SIGNTOOL_SHA1 goto :sign_enabled
if defined SIGNTOOL_PFX goto :sign_enabled
echo Authenticode signing skipped for %~1 (set SIGNTOOL_SHA1 or SIGNTOOL_PFX to enable).
exit /b 0
:sign_enabled
if defined SIGNTOOL_SHA1 (
    for %%F in ("%~1") do (
        if exist "%%~fF" (
            signtool sign /fd SHA256 /sha1 "%SIGNTOOL_SHA1%" /tr https://timestamp.digicert.com /td SHA256 "%%~fF" || exit /b 1
        )
    )
    exit /b 0
)
echo WARNING: Using PFX password on command line; prefer SIGNTOOL_SHA1 certificate-store signing.
for %%F in ("%~1") do (
    if exist "%%~fF" (
        signtool sign /fd SHA256 /f "%SIGNTOOL_PFX%" /p "%SIGNTOOL_PASS%" /tr https://timestamp.digicert.com /td SHA256 "%%~fF" || exit /b 1
    )
)
exit /b 0
