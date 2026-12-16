@echo off
rem Vigia Windows - Autor: Kenny Waddell (https://github.com/KennyWaddell/)
rem Licencia: GNU General Public License v3.0 (GPLv3)
chcp 65001 > nul
setlocal EnableExtensions EnableDelayedExpansion

set "VIGIA_VER=0.1.0-beta"
set "MODE=INTERACTIVE"
set "PROFILE=basic"
set "DNS_PROV=none"
set "NEXTDNS_ID="
set "OPT_SPOOLER=0"
set "OPT_SRP_APPDATA=0"
set "OPT_PS_TRANSCRIPT=0"
set "NO_COLOR=0"

rem --- Deteccion WOW64 para acceso real al Registro 64-bit ---
set "REGVIEW="
set "IS_64=0"
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set "IS_64=1"
if defined PROCESSOR_ARCHITEW6432 set "IS_64=1"
if "%IS_64%"=="1" set "REGVIEW=/reg:64"

rem --- Parseo de argumentos CLI ---
:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--report" ( set "MODE=REPORT" & shift & goto parse_args )
if /i "%~1"=="-r" ( set "MODE=REPORT" & shift & goto parse_args )
if /i "%~1"=="--dry-run" ( set "MODE=DRYRUN" & shift & goto parse_args )
if /i "%~1"=="--apply" ( set "MODE=APPLY" & shift & goto parse_args )
if /i "%~1"=="--verificar" ( set "MODE=VERIFY" & shift & goto parse_args )
if /i "%~1"=="--verify" ( set "MODE=VERIFY" & shift & goto parse_args )
if /i "%~1"=="--help" ( set "MODE=HELP" & shift & goto parse_args )
if /i "%~1"=="-h" ( set "MODE=HELP" & shift & goto parse_args )
if /i "%~1"=="--version" ( set "MODE=VERSION" & shift & goto parse_args )
if /i "%~1"=="-v" ( set "MODE=VERSION" & shift & goto parse_args )
if /i "%~1"=="--profile" (
    if "%~2"=="" goto err_missing_arg
    set "PROFILE=%~2"
    shift & shift & goto parse_args
)
if /i "%~1"=="--dns" (
    if "%~2"=="" goto err_missing_arg
    set "DNS_PROV=%~2"
    shift & shift & goto parse_args
)
if /i "%~1"=="--nextdns-id" (
    if "%~2"=="" goto err_missing_arg
    set "NEXTDNS_ID=%~2"
    shift & shift & goto parse_args
)
if /i "%~1"=="--disable-spooler" ( set "OPT_SPOOLER=1" & shift & goto parse_args )
if /i "%~1"=="--srp-appdata" ( set "OPT_SRP_APPDATA=1" & shift & goto parse_args )
if /i "%~1"=="--ps-transcript" ( set "OPT_PS_TRANSCRIPT=1" & shift & goto parse_args )
if /i "%~1"=="--no-color" ( set "NO_COLOR=1" & shift & goto parse_args )
if /i "%~1"=="--plain" ( set "NO_COLOR=1" & shift & goto parse_args )
echo [RIESGO] Opcion desconocida: %~1
exit /b 1

:err_missing_arg
echo [RIESGO] Falta el valor para %~1
exit /b 1

:err_bad_nid
echo [RIESGO] --nextdns-id contiene caracteres no permitidos.
exit /b 1

:args_done
if /i "%PROFILE%"=="intermedio" set "PROFILE=intermediate"
if /i "%PROFILE%"=="zerotrust" set "PROFILE=intermediate"
if /i "%PROFILE%"=="basico" set "PROFILE=basic"
if /i not "%PROFILE%"=="basic" if /i not "%PROFILE%"=="intermediate" (
    echo [RIESGO] Perfil no valido: %PROFILE% ^(usa basic o intermediate^).
    exit /b 1
)
set "DNS_OK=0"
for %%D in (none quad9 adguard nextdns cloudflare mullvad) do (
    if /i "%DNS_PROV%"=="%%D" set "DNS_OK=1"
)
if "%DNS_OK%"=="0" (
    echo [RIESGO] Proveedor DNS no valido: %DNS_PROV%.
    exit /b 1
)
if defined NEXTDNS_ID (
    set "NID_CHK=!NEXTDNS_ID:"=!"
    if not "!NID_CHK!"=="!NEXTDNS_ID!" goto err_bad_nid
    for /f "delims=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" %%X in ("!NEXTDNS_ID!") do goto err_bad_nid
)

call :detect_env

if "%MODE%"=="VERSION" (
    echo vigia-windows.bat v%VIGIA_VER% ^(GPLv3^) · Kenny Waddell ^(https://github.com/KennyWaddell/^)
    exit /b 0
)
if "%MODE%"=="HELP" (
    call :show_help
    exit /b 0
)
if "%MODE%"=="REPORT" (
    call :run_audit 1
    exit /b %errorlevel%
)
if "%MODE%"=="DRYRUN" (
    call :run_dry_run
    exit /b %errorlevel%
)
if "%MODE%"=="APPLY" (
    call :run_apply
    exit /b %errorlevel%
)
if "%MODE%"=="VERIFY" (
    call :run_verify
    exit /b %errorlevel%
)
goto interactive_menu

rem ============================================================================
rem MODULO 0: ENTORNO, HARDWARE Y COLORES SEGUROS (W7-W11)
rem ============================================================================
:detect_env
set "OS_NAME=Windows"
set "OS_EDITION=Desconocida"
set "OS_BUILD=0"
set "IS_HOME=0"
set "IS_WIN11=0"
set "IS_ADMIN=0"
set "RAM_MB=0"
set "AV_INFO=No detectado"
set "DEFENDER_ACTIVE=0"

for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductName %REGVIEW% 2^>nul ^| findstr /i "ProductName"') do set "OS_NAME=%%B"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v EditionID %REGVIEW% 2^>nul ^| findstr /i "EditionID"') do set "OS_EDITION=%%B"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber %REGVIEW% 2^>nul ^| findstr /i "CurrentBuildNumber"') do set "OS_BUILD=%%B"

if %OS_BUILD% geq 22000 (
    set "IS_WIN11=1"
    set "OS_NAME=!OS_NAME:Windows 10=Windows 11!"
)
echo %OS_EDITION% | findstr /i "Core" > nul && set "IS_HOME=1"
echo %OS_NAME% | findstr /i "Home" > nul && set "IS_HOME=1"

reg query "HKU\S-1-5-19" > nul 2>&1 && set "IS_ADMIN=1"
if "%IS_ADMIN%"=="0" fltmc > nul 2>&1 && set "IS_ADMIN=1"

rem RAM fisica con fallback si wmic no existe (W11 24H2+)
where wmic > nul 2>&1
if %errorlevel% equ 0 (
    for /f "tokens=2 delims==" %%M in ('wmic computersystem get TotalPhysicalMemory /value 2^>nul ^| findstr "="') do (
        set "RAM_BYTES=%%M"
    )
    if defined RAM_BYTES (
        for /f "usebackq delims=" %%R in (`powershell -NoProfile -Command "[math]::Floor([double]'!RAM_BYTES!'/1048576)" 2^>nul`) do set "RAM_MB=%%R"
    )
    set "AV_TMP="
    for /f "tokens=2 delims==" %%V in ('wmic /namespace:\\root\SecurityCenter2 path AntiVirusProduct get displayName /value 2^>nul ^| findstr "="') do (
        if defined AV_TMP (set "AV_TMP=!AV_TMP!, %%V") else (set "AV_TMP=%%V")
    )
    if defined AV_TMP set "AV_INFO=!AV_TMP!"
) else (
    for /f "usebackq delims=" %%R in (`powershell -NoProfile -Command "[math]::Floor((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1MB)" 2^>nul`) do set "RAM_MB=%%R"
    for /f "usebackq delims=" %%V in (`powershell -NoProfile -Command "(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object {$_.displayName}) -join ', '" 2^>nul`) do (
        if not "%%V"=="" set "AV_INFO=%%V"
    )
)
echo !AV_INFO! | findstr /i "Defender" > nul && set "DEFENDER_ACTIVE=1"

rem Colores ANSI solo en Windows 10+ (build >= 10586)
set "C_RST=" & set "C_GRN=" & set "C_YLW=" & set "C_RED=" & set "C_CYN=" & set "C_GRY="
if "%NO_COLOR%"=="0" if %OS_BUILD% geq 10586 (
    for /f "tokens=1" %%E in ('echo prompt $E^| cmd') do set "ESC=%%E"
    set "C_RST=!ESC![0m"
    set "C_GRN=!ESC![32m"
    set "C_YLW=!ESC![33m"
    set "C_RED=!ESC![31m"
    set "C_CYN=!ESC![36m"
    set "C_GRY=!ESC![90m"
)
exit /b 0

:print_banner
echo.
echo %C_CYN%  +======================================================================%C_RST%
echo   ^|  VIGIA WINDOWS v%VIGIA_VER% ^(Camino A · Batch^) · Kenny Waddell
echo   ^|  %~1
echo %C_CYN%  +======================================================================%C_RST%
exit /b 0

:show_help
call :print_banner "Ayuda y Opciones CLI"
echo.
echo   Uso: vigia-windows.bat [modo] [opciones]
echo.
echo   Modos:
echo     (sin flags)           Menu interactivo
echo     -r, --report          Auditoria read-only y reporte Markdown
echo     --dry-run             Simula cambios sin escribir en el sistema
echo     --apply               Crea respaldo granular + revertir_vigia.bat y aplica
echo     --verificar           Pruebas Purple Team + baseline vigia_baseline.json
echo     -v, --version         Muestra la version
echo     -h, --help            Muestra esta ayuda
echo.
echo   Opciones:
echo     --profile basic^|intermediate
echo     --dns quad9^|adguard^|nextdns^|cloudflare^|mullvad
echo     --nextdns-id ^<id^>    ID de perfil NextDNS para DoH en Win11
echo     --disable-spooler     Deshabilita Spooler ^(bloquea impresoras y Print to PDF^)
echo     --srp-appdata         Bloquea ejecucion en AppData/LocalAppData ^(Pro+^)
echo     --ps-transcript       Activa transcripcion PowerShell en C:\PSTranscripts
echo     --no-color            Desactiva colores ANSI
echo.
exit /b 0

rem ============================================================================
rem MENU INTERACTIVO
rem ============================================================================
:interactive_menu
set "PROFILE=basic"
set "DNS_PROV=none"
set "OPT_SPOOLER=0"
set "OPT_SRP_APPDATA=0"
set "OPT_PS_TRANSCRIPT=0"
cls
call :print_banner "Menu Interactivo · Compatible W7 SP1 - W11"
echo   Sistema   : %OS_NAME% (Build %OS_BUILD%, %OS_EDITION%)
echo   RAM       : %RAM_MB% MB
if "%IS_ADMIN%"=="1" (echo   Permisos  : Administrador) else (echo   Permisos  : Usuario estandar)
echo   Antivirus : %AV_INFO%
echo.
echo     [1] Fase 1 · Auditoria Read-Only + Reporte (no modifica nada)
echo     [2] Fase 2 · Simulacion --dry-run (no modifica nada)
echo     [3] Fase 3 · Aplicar Perfil Basico (Cero friccion)
echo     [4] Fase 3 · Aplicar Perfil Intermedio (Zero Trust)
echo     [5] Fase 4 · Validacion Purple Team ^& Drift (--verificar)
echo     [0] Salir
echo.
set "MCHOICE="
set /p "MCHOICE=  Selecciona una opcion [0-5]: "
if "%MCHOICE%"=="0" exit /b 0
if "%MCHOICE%"=="1" ( call :run_audit 1 & pause & goto interactive_menu )
if "%MCHOICE%"=="2" ( set "PROFILE=intermediate" & call :run_dry_run & pause & goto interactive_menu )
if "%MCHOICE%"=="3" ( set "PROFILE=basic" & call :run_apply & pause & goto interactive_menu )
if "%MCHOICE%"=="4" ( set "PROFILE=intermediate" & call :run_apply & pause & goto interactive_menu )
if "%MCHOICE%"=="5" (
    set "VP="
    set /p "VP=  Perfil a validar (1=Basico [default], 2=Intermedio): "
    if "!VP!"=="2" (set "PROFILE=intermediate") else (set "PROFILE=basic")
    call :run_verify
    pause
    goto interactive_menu
)
echo   [AVISO] Opcion no valida.
pause
goto interactive_menu

rem ============================================================================
rem FASE 1: AUDITORIA READ-ONLY
rem ============================================================================
:log_ok
set /a CNT_OK+=1
set /a SCORE_EARN+=%~2
set /a SCORE_MAX+=%~2
echo   %C_GRN%[OK]%C_RST%      %~1
if defined RPT_FILE >>"%RPT_FILE%" echo - [x] **OK:** %~1
exit /b 0

:log_aviso
set /a CNT_AVISO+=1
set /a SCORE_MAX+=%~2
echo   %C_YLW%[AVISO]%C_RST%   %~1
if defined RPT_FILE >>"%RPT_FILE%" echo - [ ] **AVISO:** %~1
exit /b 0

:log_riesgo
set /a CNT_RIESGO+=1
set /a SCORE_MAX+=%~2
echo   %C_RED%[RIESGO]%C_RST%  %~1
if defined RPT_FILE >>"%RPT_FILE%" echo - [ ] **RIESGO:** %~1
exit /b 0

:log_info
set /a CNT_INFO+=1
echo   %C_CYN%[INFO]%C_RST%    %~1
if defined RPT_FILE >>"%RPT_FILE%" echo - **INFO:** %~1
exit /b 0

:log_omitido
set /a CNT_OMITIDO+=1
echo   %C_GRY%[OMITIDO]%C_RST% %~1
if defined RPT_FILE >>"%RPT_FILE%" echo - [ ] **OMITIDO:** %~1
exit /b 0

:check_reg_dword
set "CR_CUR="
for /f "tokens=3" %%V in ('reg query "%~1" /v "%~2" %REGVIEW% 2^>nul ^| findstr /i "REG_DWORD"') do set "CR_CUR=%%V"
set /a CR_DEC=0 2>nul
if defined CR_CUR set /a CR_DEC=%CR_CUR% 2>nul
if defined CR_CUR if "!CR_DEC!"=="%~3" (
    call :log_ok "%~4" %~6
) else (
    if "%~7"=="RIESGO" (call :log_riesgo "%~5" %~6) else (call :log_aviso "%~5" %~6)
)
if not defined CR_CUR (
    if "%~7"=="RIESGO" (call :log_riesgo "%~5" %~6) else (call :log_aviso "%~5" %~6)
)
exit /b 0

:run_audit
set "SAVE_MD=%~1"
set /a CNT_OK=0, CNT_INFO=0, CNT_AVISO=0, CNT_RIESGO=0, CNT_OMITIDO=0, SCORE_EARN=0, SCORE_MAX=0
set "RPT_FILE="
if not "%SAVE_MD%"=="1" goto audit_header_done
for /f "usebackq delims=" %%D in (`powershell -NoProfile -Command "Get-Date -Format yyyy-MM-dd" 2^>nul`) do set "TODAY=%%D"
if not defined TODAY set "TODAY=%DATE:/=-%"
set "RPT_FILE=auditoria_windows_!TODAY!.md"
> "!RPT_FILE!" echo # Auditoría de Seguridad - Vigía Windows v%VIGIA_VER% ^(Batch^)
>>"!RPT_FILE!" echo.
>>"!RPT_FILE!" echo - **Autor:** Kenny Waddell ^(https://github.com/KennyWaddell/^) · **Licencia:** GPLv3
>>"!RPT_FILE!" echo - **Sistema:** %OS_NAME% ^(Build %OS_BUILD%, %OS_EDITION%^)
>>"!RPT_FILE!" echo - **RAM:** %RAM_MB% MB · **Antivirus:** %AV_INFO%
>>"!RPT_FILE!" echo.
>>"!RPT_FILE!" echo ## Detalle de comprobaciones
>>"!RPT_FILE!" echo.
:audit_header_done

call :print_banner "Fase 1 · Auditoria Read-Only del Sistema"
echo   Sistema   : %OS_NAME% (Build %OS_BUILD%, %OS_EDITION%)
echo   Antivirus : %AV_INFO%
echo.

echo %C_CYN%  [1/6] Red Local, DNS y Micro-segmentacion%C_RST%
call :check_reg_dword "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast" 0 "LLMNR deshabilitado (EnableMulticast=0)" "LLMNR activo (riesgo Responder en LAN)" 7 "RIESGO"
call :check_reg_dword "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad" "DisableWpad" 1 "WPAD deshabilitado (DisableWpad=1)" "WPAD activo (posible secuestro de proxy)" 5 "AVISO"
set "SMB1_V="
for /f "tokens=3" %%V in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v "SMB1" %REGVIEW% 2^>nul ^| findstr /i "REG_DWORD"') do set "SMB1_V=%%V"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10" %REGVIEW% > nul 2>&1
set "HAS_MRX=!errorlevel!"
if "!SMB1_V!"=="0x0" (
    call :log_ok "SMBv1 deshabilitado (SMB1=0)" 8
) else if %OS_BUILD% geq 16299 if !HAS_MRX! neq 0 if not "!SMB1_V!"=="0x1" (
    call :log_ok "SMBv1 no instalado (mrxsmb10 ausente; --apply añade SMB1=0)" 8
) else (
    call :log_riesgo "SMBv1 sin deshabilitar explicitamente" 8
)
call :check_reg_dword "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" "RequireSecuritySignature" 1 "Firma SMB requerida en cliente" "Firma SMB en cliente no exigida" 5 "AVISO"

set /a NB_TOT=0, NB_BAD=0
for /f "tokens=*" %%K in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" /k /f "Tcpip_" %REGVIEW% 2^>nul ^| findstr /i "Tcpip_"') do (
    set /a NB_TOT+=1
    set "NBV="
    for /f "tokens=3" %%V in ('reg query "%%K" /v "NetbiosOptions" %REGVIEW% 2^>nul ^| findstr /i "REG_DWORD"') do set "NBV=%%V"
    if not "!NBV!"=="0x2" set /a NB_BAD+=1
)
if !NB_TOT! gtr 0 if !NB_BAD! equ 0 (
    call :log_ok "NetBIOS sobre TCP/IP deshabilitado en !NB_TOT! interfaces" 6
) else (
    call :log_aviso "NetBIOS activo en !NB_BAD! de !NB_TOT! interfaces" 6
)

echo.
echo %C_CYN%  [2/6] Identidad, Credenciales y Privilegios%C_RST%
call :check_reg_dword "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA" 1 "UAC activo (EnableLUA=1)" "UAC deshabilitado" 6 "RIESGO"
call :check_reg_dword "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "PromptOnSecureDesktop" 1 "UAC en Escritorio Seguro" "UAC fuera de Escritorio Seguro" 4 "AVISO"
set "WDIG_V="
for /f "tokens=3" %%V in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v "UseLogonCredential" %REGVIEW% 2^>nul ^| findstr /i "REG_DWORD"') do set "WDIG_V=%%V"
if "!WDIG_V!"=="0x0" (
    call :log_ok "WDigest desactivado (UseLogonCredential=0)" 8
) else if %OS_BUILD% geq 9600 if not "!WDIG_V!"=="0x1" (
    call :log_aviso "WDigest desactivado por defecto en W8.1+, sin refuerzo UseLogonCredential=0" 3
) else (
    call :log_riesgo "WDigest activo o sin desactivar en LSASS" 8
)
if %OS_BUILD% geq 9600 (
    call :check_reg_dword "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL" 1 "LSA Protection (RunAsPPL=1) activa" "RunAsPPL no habilitado (disponible en Perfil Intermedio)" 6 "AVISO"
) else (
    call :log_omitido "LSA Protection (RunAsPPL) requiere Windows 8.1 o superior"
)
call :check_reg_dword "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel" 5 "NTLM restringido a NTLMv2 (nivel 5)" "LmCompatibilityLevel menor a 5" 6 "RIESGO"
call :check_reg_dword "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymous" 1 "Acceso anonimo restringido" "Enumeracion anonima no restringida" 5 "AVISO"

echo.
echo %C_CYN%  [3/6] Control de Ejecucion, Medios Extraibles y MotW%C_RST%
call :check_reg_dword "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "HideFileExt" 0 "Extensiones de archivo visibles (HideFileExt=0)" "Extensiones ocultas (riesgo .pdf.exe)" 5 "AVISO"
call :check_reg_dword "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoDriveTypeAutoRun" 255 "AutoRun bloqueado (0xFF)" "AutoRun no bloqueado en todas las unidades" 5 "AVISO"
call :check_reg_dword "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" "Deny_Execute" 1 "Ejecucion desde USB bloqueada (Deny_Execute=1)" "Ejecucion directa desde USB permitida" 6 "RIESGO"
call :check_reg_dword "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments" "SaveZoneInformation" 2 "Mark-of-the-Web preservado (SaveZoneInformation=2)" "MotW no reforzado" 4 "AVISO"
call :check_reg_dword "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" "Enabled" 0 "Windows Script Host (WSH) deshabilitado" "Windows Script Host activo (.vbs/.js)" 7 "RIESGO"

echo.
echo %C_CYN%  [4/6] Mitigaciones de Memoria y Exploits%C_RST%
call :check_reg_dword "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" "DisableExceptionChainValidation" 0 "SEHOP habilitado" "SEHOP deshabilitado" 4 "AVISO"
call :check_reg_dword "HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance" "fAllowToGetHelp" 0 "Asistencia Remota deshabilitada" "Asistencia Remota habilitada" 4 "AVISO"
if %IS_ADMIN% equ 1 (
    bcdedit /enum {current} 2>nul | findstr /i "OptOut AlwaysOn" > nul
    if !errorlevel! equ 0 (call :log_ok "DEP configurado en OptOut/AlwaysOn" 5) else (call :log_aviso "DEP en modo OptIn (recomendado OptOut)" 5)
) else (
    call :log_omitido "Lectura DEP via bcdedit (requiere Administrador)"
)

echo.
echo %C_CYN%  [5/6] Superficie de Servicios de Red%C_RST%
for %%S in (RemoteRegistry WinRM SSDPSRV upnphost mrxsmb10) do (
    set "SVST="
    for /f "tokens=3" %%V in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%S" /v "Start" %REGVIEW% 2^>nul ^| findstr /i "REG_DWORD"') do set "SVST=%%V"
    if not defined SVST (
        call :log_omitido "Servicio %%S no presente"
    ) else if "!SVST!"=="0x4" (
        call :log_ok "Servicio %%S deshabilitado" 3
    ) else (
        call :log_aviso "Servicio %%S habilitado (Start=!SVST!)" 3
    )
)

echo.
echo %C_CYN%  [6/6] PowerShell y Auditoria Avanzada%C_RST%
call :check_reg_dword "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging" 1 "PowerShell Script Block Logging activo" "Script Block Logging desactivado" 5 "AVISO"
call :check_reg_dword "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled" 1 "Event ID 4688 incluye linea de comandos" "Event ID 4688 sin argumentos de comandos" 5 "AVISO"

set /a PCT=0
if %SCORE_MAX% gtr 0 set /a PCT=(SCORE_EARN*100 + SCORE_MAX/2)/SCORE_MAX
echo.
echo   ------------------------------------------------------------------------
echo   Postura: %PCT%/100 · Resumen: %CNT_OK% OK · %CNT_INFO% Info · %CNT_AVISO% Avisos · %CNT_RIESGO% Riesgos · %CNT_OMITIDO% Omitidos
echo   ------------------------------------------------------------------------

if not defined RPT_FILE goto audit_end
>>"!RPT_FILE!" echo.
>>"!RPT_FILE!" echo **Postura:** %PCT%/100 (%CNT_OK% OK, %CNT_AVISO% Avisos, %CNT_RIESGO% Riesgos)
>>"!RPT_FILE!" echo.
>>"!RPT_FILE!" echo ---
>>"!RPT_FILE!" echo.
>>"!RPT_FILE!" echo ## Limitaciones técnicas
>>"!RPT_FILE!" echo - Reduce la superficie de ataque, pero no sustituye a un antimalware actualizado.
>>"!RPT_FILE!" echo - No detiene binarios maliciosos ejecutados manualmente como Administrador.
>>"!RPT_FILE!" echo - No suple la ausencia de parches de kernel en sistemas sin soporte (W7/W8.1).
>>"!RPT_FILE!" echo.
>>"!RPT_FILE!" echo ## Guía de defensa en profundidad (OPSEC)
>>"!RPT_FILE!" echo - Usa **simplewall** para filtrado saliente ligero (whitelist).
>>"!RPT_FILE!" echo - Usa contraseñas aleatorias de **^>= 12 caracteres** en **KeePassXC**.
>>"!RPT_FILE!" echo - Inspecciona ejecutables `.exe`/`.zip` en **VirusTotal** y valida hashes **SHA-256**.
>>"!RPT_FILE!" echo - Evita activadores piratas (KMS, cracks, repacks) y mantén navegadores endurecidos.
echo   %C_GRN%[OK]%C_RST% Reporte guardado en !RPT_FILE!
:audit_end
exit /b 0

rem ============================================================================
rem FASE 2: DRY-RUN
rem ============================================================================
:show_diff
set "CURV=<no existe>"
for /f "tokens=3" %%V in ('reg query "%~1" /v "%~2" %REGVIEW% 2^>nul ^| findstr /i "REG_DWORD REG_SZ"') do set "CURV=%%V"
echo   [M%~5] %~2 : Actual=!CURV! -^> Propuesto=%~3 (%~4)
exit /b 0

:run_dry_run
call :print_banner "Fase 2 · Simulacion (--dry-run) · Perfil %PROFILE%"
echo   [INFO] Modo simulacion: no se realizara ningun cambio en el sistema.
echo.
call :show_diff "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast" "0" "Deshabilitar LLMNR" 1
call :show_diff "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad" "DisableWpad" "1" "Deshabilitar WPAD" 1
call :show_diff "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "SMB1" "0" "Deshabilitar SMBv1" 1
call :show_diff "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" "RequireSecuritySignature" "1" "Firma SMB cliente" 1
call :show_diff "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "PromptOnSecureDesktop" "1" "UAC Secure Desktop" 2
call :show_diff "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" "UseLogonCredential" "0" "Desactivar WDigest" 2
call :show_diff "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel" "5" "Solo NTLMv2" 2
call :show_diff "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "HideFileExt" "0" "Mostrar extensiones" 3
call :show_diff "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" "Deny_Execute" "1" "Bloquear ejecucion USB" 3
call :show_diff "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments" "SaveZoneInformation" "2" "Preservar MotW" 3
if /i "%PROFILE%"=="intermediate" (
    call :show_diff "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL" "1" "LSA Protection" 2
    call :show_diff "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" "Enabled" "0" "Bloquear WSH" 3
    if "%IS_HOME%"=="1" (
        call :show_diff "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mshta.exe" "Debugger" "systray.exe" "IFEO mshta.exe Home" 3
    )
)
call :show_diff "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" "DisableExceptionChainValidation" "0" "Activar SEHOP" 4
call :show_diff "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging" "1" "PS ScriptBlockLogging" 6
call :show_diff "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled" "1" "CmdLine 4688" 6
echo.
exit /b 0

rem ============================================================================
rem FASE 2 + 3: RESPALDO GRANULAR Y ENDURECIMIENTO
rem ============================================================================
:backup_reg_key_or_delete
set "BK_HIVE=%~1"
set "BK_VAL=%~2"
set "BK_FILE=%~3"
set "BK_DELSUB=%~4"
if not "%BK_FILE%"=="" if not exist "%BKDIR%\%BK_FILE%" (
    reg query "%BK_HIVE%" %REGVIEW% > nul 2>&1 && reg export "%BK_HIVE%" "%BKDIR%\%BK_FILE%" /y %REGVIEW% > nul 2>&1
)
set "BK_FOUND=0"
set "BK_TYPE="
set "BK_DATA="
for /f "tokens=1,2,*" %%A in ('reg query "%BK_HIVE%" /v "%BK_VAL%" %REGVIEW% 2^>nul ^| findstr /i /c:"REG_DWORD" /c:"REG_SZ" /c:"REG_EXPAND_SZ"') do (
    if /i "%%A"=="%BK_VAL%" (
        set "BK_FOUND=1"
        set "BK_TYPE=%%B"
        set "BK_DATA=%%C"
    )
)
if "!BK_FOUND!"=="1" (
    if /i "!BK_TYPE!"=="REG_DWORD" (
        set /a BK_DEC=!BK_DATA! 2>nul
        >>"%REV%" echo reg add "%BK_HIVE%" /v "%BK_VAL%" /t REG_DWORD /d !BK_DEC! /f %REGVIEW% ^> nul 2^>^&1
    ) else (
        >>"%REV%" echo reg add "%BK_HIVE%" /v "%BK_VAL%" /t REG_SZ /d "!BK_DATA!" /f %REGVIEW% ^> nul 2^>^&1
    )
) else (
    reg query "%BK_HIVE%" %REGVIEW% > nul 2>&1
    if !errorlevel! neq 0 if "%BK_DELSUB%"=="1" (
        >>"%REV%" echo reg delete "%BK_HIVE%" /f %REGVIEW% ^> nul 2^>^&1
        exit /b 0
    )
    >>"%REV%" echo reg delete "%BK_HIVE%" /v "%BK_VAL%" /f %REGVIEW% ^> nul 2^>^&1
)
exit /b 0

:harden_legacy_office_ver
set "OFF_V=%~1"
set "OFF_FOUND=0"
reg query "HKCU\Software\Microsoft\Office\%OFF_V%" %REGVIEW% > nul 2>&1 && set "OFF_FOUND=1"
reg query "HKLM\SOFTWARE\Microsoft\Office\%OFF_V%" %REGVIEW% > nul 2>&1 && set "OFF_FOUND=1"
if "%IS_64%"=="1" reg query "HKLM\SOFTWARE\Microsoft\Office\%OFF_V%" /reg:32 > nul 2>&1 && set "OFF_FOUND=1"
if "%OFF_FOUND%"=="0" exit /b 0
for %%A in (word excel powerpoint) do (
    call :backup_reg_key_or_delete "HKCU\Software\Policies\Microsoft\Office\%OFF_V%\%%A\security" "vbawarnings" "" 0
    reg add "HKCU\Software\Policies\Microsoft\Office\%OFF_V%\%%A\security" /v "vbawarnings" /t REG_DWORD /d 3 /f %REGVIEW% > nul
    if "%OFF_V%"=="15.0" (
        call :backup_reg_key_or_delete "HKCU\Software\Policies\Microsoft\Office\15.0\%%A\security" "blockcontentexecutionfrominternet" "" 0
        reg add "HKCU\Software\Policies\Microsoft\Office\15.0\%%A\security" /v "blockcontentexecutionfrominternet" /t REG_DWORD /d 1 /f %REGVIEW% > nul
    )
)
if "%OFF_V%"=="12.0" exit /b 0
for %%F in ("word|DocmFiles" "word|DotmFiles" "excel|XlsmFiles" "excel|XltmFiles" "powerpoint|PptmFiles") do (
    for /f "tokens=1,2 delims=|" %%P in (%%F) do (
        call :backup_reg_key_or_delete "HKCU\Software\Policies\Microsoft\Office\%OFF_V%\%%P\security\fileblock" "%%Q" "" 0
        reg add "HKCU\Software\Policies\Microsoft\Office\%OFF_V%\%%P\security\fileblock" /v "%%Q" /t REG_DWORD /d 2 /f %REGVIEW% > nul
    )
)
exit /b 0

:run_apply
if not "%IS_ADMIN%"=="1" (
    echo   %C_RED%[RIESGO]%C_RST% Ejecuta vigia-windows.bat como Administrador para aplicar endurecimiento.
    exit /b 1
)

for /f "usebackq delims=" %%T in (`powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss" 2^>nul`) do set "STAMP=%%T"
if not defined STAMP set "STAMP=%RANDOM%_%TIME:~0,2%%TIME:~3,2%"
set "STAMP=%STAMP: =0%"
set "BKDIR=backup_vigia_%PROFILE%_%STAMP%"
mkdir "%BKDIR%" > nul 2>&1
set "REV=%BKDIR%\revertir_vigia.bat"

> "%REV%" echo @echo off
>>"%REV%" echo chcp 65001 ^> nul
>>"%REV%" echo reg query "HKU\S-1-5-19" ^> nul 2^>^&1 ^|^| fltmc ^> nul 2^>^&1 ^|^| (echo Ejecuta como Administrador ^& pause ^& exit /b 1)
>>"%REV%" echo cd /d "%%~dp0"

call :print_banner "Fase 2 y 3 · Respaldo Granular y Endurecimiento (%PROFILE%)"
echo   %C_CYN%[INFO]%C_RST% Respaldo en %BKDIR%\ ...

call :backup_reg_key_or_delete "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast" "reg_dnsclient.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad" "DisableWpad" "reg_wpad.reg" 0
call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "SMB1" "reg_lanmansrv.reg" 0
call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" "RequireSecuritySignature" "reg_lanmanwks.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA" "reg_uac.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "PromptOnSecureDesktop" "reg_uac.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ConsentPromptBehaviorAdmin" "reg_uac.reg" 0
call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" "UseLogonCredential" "reg_wdigest.reg" 0
call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel" "reg_lsa.reg" 0
call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymous" "reg_lsa.reg" 0
call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymousSAM" "reg_lsa.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" "CachedLogonsCount" "reg_winlogon.reg" 0
call :backup_reg_key_or_delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "HideFileExt" "reg_explorer.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoDriveTypeAutoRun" "reg_autorun.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoAutorun" "reg_autorun.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" "Deny_Execute" "reg_usb.reg" 1
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments" "SaveZoneInformation" "reg_motw.reg" 0
call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" "DisableExceptionChainValidation" "reg_sehop.reg" 0
call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance" "fAllowToGetHelp" "reg_ra.reg" 0
if %OS_BUILD% geq 9600 call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" "SmartScreenEnabled" "reg_smartscreen.reg" 0
if %OS_BUILD% geq 10240 call :backup_reg_key_or_delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "EnableSmartScreen" "reg_polsys.reg" 0
if %OS_BUILD% geq 14393 call :backup_reg_key_or_delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "ShellSmartScreenLevel" "reg_polsys.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell" "ExecutionPolicy" "reg_ps_ep.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging" "reg_ps_sb.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" "EnableModuleLogging" "reg_ps_mod.reg" 0
call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled" "reg_audit.reg" 0

reg export "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" "%BKDIR%\netbt_backup.reg" /y %REGVIEW% > nul 2>&1
for /f "tokens=*" %%K in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" /k /f "Tcpip_" %REGVIEW% 2^>nul ^| findstr /i "Tcpip_"') do (
    call :backup_reg_key_or_delete "%%K" "NetbiosOptions" "" 0
)

netsh advfirewall export "%BKDIR%\firewall_backup.wfw" > nul 2>&1 && (
    echo if exist "firewall_backup.wfw" netsh advfirewall import "firewall_backup.wfw" ^> nul>>"%REV%"
)
echo for %%%%B in (mshta.exe wscript.exe cscript.exe regsvr32.exe hh.exe certutil.exe) do (>>"%REV%"
echo   netsh advfirewall firewall delete rule name="VigiaWindows_Block_%%%%B_64" ^> nul 2^>^&1>>"%REV%"
echo   netsh advfirewall firewall delete rule name="VigiaWindows_Block_%%%%B_32" ^> nul 2^>^&1>>"%REV%"
echo )>>"%REV%"

auditpol /backup /file:"%BKDIR%\auditpol_backup.csv" > nul 2>&1 && (
    echo if exist "auditpol_backup.csv" auditpol /restore /file:"auditpol_backup.csv" ^> nul>>"%REV%"
)
secedit /export /cfg "%BKDIR%\secedit_backup.inf" /quiet > nul 2>&1

set "ORIG_NX=OptIn"
for /f "tokens=2" %%N in ('bcdedit /enum {current} 2^>nul ^| findstr /b /i "nx "') do set "ORIG_NX=%%N"
echo bcdedit /set {current} nx %ORIG_NX% ^> nul 2^>^&1>>"%REV%"

set "SVC_LIST=RemoteRegistry WinRM SSDPSRV upnphost mrxsmb10"
if "%OPT_SPOOLER%"=="1" set "SVC_LIST=%SVC_LIST% Spooler"
for %%S in (%SVC_LIST%) do (
    for /f "tokens=3" %%V in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%S" /v "Start" %REGVIEW% 2^>nul ^| findstr /i "REG_DWORD"') do (
        set "SC_ST=demand"
        if "%%V"=="0x2" set "SC_ST=auto"
        if "%%V"=="0x4" set "SC_ST=disabled"
        echo sc config %%S start= !SC_ST! ^> nul 2^>^&1>>"%REV%"
    )
)

rem --- Aplicacion de cambios ---
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" /v "EnableMulticast" /t REG_DWORD /d 0 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad" /v "DisableWpad" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v "SMB1" /t REG_DWORD /d 0 /f %REGVIEW% > nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v "RequireSecuritySignature" /t REG_DWORD /d 1 /f %REGVIEW% > nul
for /f "tokens=*" %%K in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" /k /f "Tcpip_" %REGVIEW% 2^>nul ^| findstr /i "Tcpip_"') do (
    reg add "%%K" /v "NetbiosOptions" /t REG_DWORD /d 2 /f %REGVIEW% > nul
)

netsh advfirewall set allprofiles state on > nul
netsh advfirewall set allprofiles logging droppedconnections enable > nul

reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v "EnableLUA" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v "PromptOnSecureDesktop" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v "ConsentPromptBehaviorAdmin" /t REG_DWORD /d 2 /f %REGVIEW% > nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v "UseLogonCredential" /t REG_DWORD /d 0 /f %REGVIEW% > nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "LmCompatibilityLevel" /t REG_DWORD /d 5 /f %REGVIEW% > nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "RestrictAnonymous" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "RestrictAnonymousSAM" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "CachedLogonsCount" /t REG_SZ /d "1" /f %REGVIEW% > nul

reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v "HideFileExt" /t REG_DWORD /d 0 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "NoDriveTypeAutoRun" /t REG_DWORD /d 255 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "NoAutorun" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" /v "Deny_Execute" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments" /v "SaveZoneInformation" /t REG_DWORD /d 2 /f %REGVIEW% > nul

reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" /v "DisableExceptionChainValidation" /t REG_DWORD /d 0 /f %REGVIEW% > nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance" /v "fAllowToGetHelp" /t REG_DWORD /d 0 /f %REGVIEW% > nul
if %OS_BUILD% geq 9600 reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" /v "SmartScreenEnabled" /t REG_SZ /d "RequireAdmin" /f %REGVIEW% > nul
if %OS_BUILD% geq 10240 reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" /v "EnableSmartScreen" /t REG_DWORD /d 1 /f %REGVIEW% > nul
if %OS_BUILD% geq 14393 reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" /v "ShellSmartScreenLevel" /t REG_SZ /d "Block" /f %REGVIEW% > nul
bcdedit /set {current} nx OptOut > nul 2>&1

for %%S in (RemoteRegistry WinRM SSDPSRV upnphost mrxsmb10) do (
    sc stop %%S > nul 2>&1
    sc config %%S start= disabled > nul 2>&1
)
if "%OPT_SPOOLER%"=="1" (
    sc stop Spooler > nul 2>&1
    sc config Spooler start= disabled > nul 2>&1
)

reg add "HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell" /v "ExecutionPolicy" /t REG_SZ /d "RemoteSigned" /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v "EnableScriptBlockLogging" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" /v "EnableModuleLogging" /t REG_DWORD /d 1 /f %REGVIEW% > nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v "ProcessCreationIncludeCmdLine_Enabled" /t REG_DWORD /d 1 /f %REGVIEW% > nul

for %%G in ({0CCE9210-69AE-11D9-BED3-505054503030} {0CCE9215-69AE-11D9-BED3-505054503030} {0CCE9216-69AE-11D9-BED3-505054503030} {0CCE922B-69AE-11D9-BED3-505054503030} {0CCE922F-69AE-11D9-BED3-505054503030} {0CCE9245-69AE-11D9-BED3-505054503030}) do (
    auditpol /set /subcategory:"%%G" /success:enable /failure:enable > nul 2>&1
)
wevtutil sl Security /ms:67108864 > nul 2>&1
wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:67108864 > nul 2>&1

if "%OPT_PS_TRANSCRIPT%"=="1" (
    call :backup_reg_key_or_delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" "EnableTranscripting" "reg_ps_tr.reg" 0
    call :backup_reg_key_or_delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" "OutputDirectory" "reg_ps_tr.reg" 0
    if not exist "C:\PSTranscripts" mkdir "C:\PSTranscripts" > nul 2>&1
    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /v "EnableTranscripting" /t REG_DWORD /d 1 /f %REGVIEW% > nul
    reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /v "OutputDirectory" /t REG_SZ /d "C:\PSTranscripts" /f %REGVIEW% > nul
)

if /i not "%DNS_PROV%"=="none" call :apply_dns_batch

if /i "%PROFILE%"=="intermediate" (
    call :backup_reg_key_or_delete "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL" "reg_lsa.reg" 0
    reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "RunAsPPL" /t REG_DWORD /d 1 /f %REGVIEW% > nul
    call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" "Enabled" "reg_wsh.reg" 0
    reg add "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" /v "Enabled" /t REG_DWORD /d 0 /f %REGVIEW% > nul
    call :harden_legacy_office_ver "12.0"
    call :harden_legacy_office_ver "14.0"
    call :harden_legacy_office_ver "15.0"
    for %%A in (word excel powerpoint) do (
        call :backup_reg_key_or_delete "HKCU\Software\Policies\Microsoft\Office\16.0\%%A\security" "blockcontentexecutionfrominternet" "reg_off_%%A.reg" 0
        reg add "HKCU\Software\Policies\Microsoft\Office\16.0\%%A\security" /v "blockcontentexecutionfrominternet" /t REG_DWORD /d 1 /f %REGVIEW% > nul
    )
    for %%F in ("word|DocmFiles" "word|DotmFiles" "excel|XlsmFiles" "excel|XltmFiles" "powerpoint|PptmFiles") do (
        for /f "tokens=1,2 delims=|" %%P in (%%F) do (
            call :backup_reg_key_or_delete "HKCU\Software\Policies\Microsoft\Office\16.0\%%P\security\fileblock" "%%Q" "" 0
            reg add "HKCU\Software\Policies\Microsoft\Office\16.0\%%P\security\fileblock" /v "%%Q" /t REG_DWORD /d 2 /f %REGVIEW% > nul
        )
    )
    for %%B in (mshta.exe wscript.exe cscript.exe regsvr32.exe hh.exe certutil.exe) do (
        netsh advfirewall firewall add rule name="VigiaWindows_Block_%%B_64" dir=out action=block program="%SystemRoot%\System32\%%B" enable=yes profile=any > nul
        if exist "%SystemRoot%\SysWOW64\%%B" netsh advfirewall firewall add rule name="VigiaWindows_Block_%%B_32" dir=out action=block program="%SystemRoot%\SysWOW64\%%B" enable=yes profile=any > nul
    )
    if "%IS_HOME%"=="1" (
        for %%B in (mshta.exe wscript.exe cscript.exe) do (
            call :backup_reg_key_or_delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\%%B" "Debugger" "reg_ifeo_%%B.reg" 1
            reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\%%B" /v "Debugger" /t REG_SZ /d "systray.exe" /f %REGVIEW% > nul
        )
    ) else (
        set "SRP_KEY=HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"
        set "SRP_EX=0"
        reg query "!SRP_KEY!" %REGVIEW% > nul 2>&1 && set "SRP_EX=1"
        if "!SRP_EX!"=="1" (
            reg export "!SRP_KEY!" "%BKDIR%\srp_backup.reg" /y %REGVIEW% > nul 2>&1 && (
                >>"%REV%" echo if exist "srp_backup.reg" reg import "srp_backup.reg" %REGVIEW% ^> nul
            )
            for %%G in (0001 0002 0003 0004 0005) do (
                >>"%REV%" echo reg delete "!SRP_KEY!\0\Paths\{9A1B2C30-%%G-4000-8000-00000000%%G}" /f %REGVIEW% ^> nul 2^>^&1
            )
        ) else (
            >>"%REV%" echo reg delete "!SRP_KEY!" /f %REGVIEW% ^> nul 2^>^&1
        )
        reg add "!SRP_KEY!" /v "DefaultLevel" /t REG_DWORD /d 262144 /f %REGVIEW% > nul
        reg add "!SRP_KEY!" /v "TransparentEnabled" /t REG_DWORD /d 1 /f %REGVIEW% > nul
        reg add "!SRP_KEY!" /v "PolicyScope" /t REG_DWORD /d 0 /f %REGVIEW% > nul
        reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0001-4000-8000-000000000001}" /v "ItemData" /t REG_SZ /d "C:\Windows\Temp\*" /f %REGVIEW% > nul
        reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0001-4000-8000-000000000001}" /v "SaferFlags" /t REG_DWORD /d 0 /f %REGVIEW% > nul
        reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0002-4000-8000-000000000002}" /v "ItemData" /t REG_SZ /d "%%Temp%%\*" /f %REGVIEW% > nul
        reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0002-4000-8000-000000000002}" /v "SaferFlags" /t REG_DWORD /d 0 /f %REGVIEW% > nul
        reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0003-4000-8000-000000000003}" /v "ItemData" /t REG_SZ /d "C:\Windows\Tasks\*" /f %REGVIEW% > nul
        reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0003-4000-8000-000000000003}" /v "SaferFlags" /t REG_DWORD /d 0 /f %REGVIEW% > nul
        if "%OPT_SRP_APPDATA%"=="1" (
            reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0004-4000-8000-000000000004}" /v "ItemData" /t REG_SZ /d "%%AppData%%\*" /f %REGVIEW% > nul
            reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0004-4000-8000-000000000004}" /v "SaferFlags" /t REG_DWORD /d 0 /f %REGVIEW% > nul
            reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0005-4000-8000-000000000005}" /v "ItemData" /t REG_SZ /d "%%LocalAppData%%\*" /f %REGVIEW% > nul
            reg add "!SRP_KEY!\0\Paths\{9A1B2C30-0005-4000-8000-000000000005}" /v "SaferFlags" /t REG_DWORD /d 0 /f %REGVIEW% > nul
        )
    )
    if %OS_BUILD% geq 16299 if "%DEFENDER_ACTIVE%"=="1" (
        set "ASR_PREV="
        for /f "usebackq delims=" %%X in (`powershell -NoProfile -ExecutionPolicy Bypass -Command "(Get-MpPreference).AttackSurfaceReductionRules_Ids -join ','" 2^>nul`) do set "ASR_PREV=%%X"
        for %%R in (BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550 D4F940AB-401B-4EFC-AADC-AD5F3C50688A 3B576869-A4EC-4529-8536-B80A7769E899 75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84 D3E037E1-3EB8-44C8-A917-57927947596D 5BEB7EFE-FD9A-4556-801D-275E5FFC04CC 92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B 9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2) do (
            echo !ASR_PREV! | findstr /i "%%R" > nul 2>&1 || (
                echo powershell -NoProfile -ExecutionPolicy Bypass -Command "Remove-MpPreference -AttackSurfaceReductionRules_Ids %%R" ^> nul 2^>^&1>>"%REV%"
            )
            powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-MpPreference -AttackSurfaceReductionRules_Ids %%R -AttackSurfaceReductionRules_Actions Enabled" > nul 2>&1
        )
    )
)

echo echo [OK] Reversion completada.>>"%REV%"
echo pause>>"%REV%"

echo   %C_GRN%[OK]%C_RST% Endurecimiento aplicado. Reversion disponible en %REV%
exit /b 0

:emit_dns_rev
set "ER_PROTO=%~1"
set "ER_IF=%~2"
set "ER_LIST=%~3"
if not defined ER_LIST (
    >>"%REV%" echo netsh interface %ER_PROTO% set dnsservers name="%ER_IF%" source=dhcp ^> nul 2^>^&1
    exit /b 0
)
set "ER_LIST=%ER_LIST:,= %"
set /a ER_IDX=1
for %%I in (%ER_LIST%) do (
    if !ER_IDX! equ 1 (
        >>"%REV%" echo netsh interface %ER_PROTO% set dnsservers name="%ER_IF%" static %%I primary ^> nul 2^>^&1
    ) else (
        >>"%REV%" echo netsh interface %ER_PROTO% add dnsservers name="%ER_IF%" %%I index=!ER_IDX! ^> nul 2^>^&1
    )
    set /a ER_IDX+=1
)
exit /b 0

:apply_dns_batch
set "D4_1=" & set "D4_2=" & set "D6_1=" & set "DOH_U="
if /i "%DNS_PROV%"=="quad9"      ( set "D4_1=9.9.9.9" & set "D4_2=149.112.112.112" & set "D6_1=2620:fe::fe" & set "DOH_U=https://dns.quad9.net/dns-query" )
if /i "%DNS_PROV%"=="adguard"    ( set "D4_1=94.140.14.14" & set "D4_2=94.140.15.15" & set "D6_1=2a10:50c0::ad1:ff" & set "DOH_U=https://dns.adguard-dns.com/dns-query" )
if /i "%DNS_PROV%"=="cloudflare" ( set "D4_1=1.1.1.2" & set "D4_2=1.0.0.2" & set "D6_1=2606:4700:4700::1112" & set "DOH_U=https://security.cloudflare-dns.com/dns-query" )
if /i "%DNS_PROV%"=="mullvad"    ( set "D4_1=194.242.2.2" & set "D4_2=194.242.2.3" & set "D6_1=2a07:e340::2" & set "DOH_U=https://dns.mullvad.net/dns-query" )
if /i "%DNS_PROV%"=="nextdns"    ( set "D4_1=45.90.28.0" & set "D4_2=45.90.30.0" & set "D6_1=2a07:a8c0::" & set "DOH_U=https://dns.nextdns.io" )
if not defined D4_1 exit /b 0

set "IF_CMD=wmic nic where "NetConnectionStatus=2" get GUID,NetConnectionID /format:csv"
where wmic > nul 2>&1
if %errorlevel% equ 0 (
    for /f "skip=2 tokens=2,3 delims=," %%G in ('%IF_CMD% 2^>nul') do (
        set "IGUID=%%G"
        set "INAME=%%H"
        if defined IGUID if defined INAME (
            set "ORIG_D4="
            for /f "tokens=2,*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\!IGUID!" /v NameServer %REGVIEW% 2^>nul ^| findstr /i "NameServer"') do set "ORIG_D4=%%B"
            set "ORIG_D6="
            for /f "tokens=2,*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\!IGUID!" /v NameServer %REGVIEW% 2^>nul ^| findstr /i "NameServer"') do set "ORIG_D6=%%B"
            call :emit_dns_rev ipv4 "!INAME!" "!ORIG_D4!"
            call :emit_dns_rev ipv6 "!INAME!" "!ORIG_D6!"
            netsh interface ipv4 set dnsservers name="!INAME!" static !D4_1! primary > nul 2>&1
            netsh interface ipv4 add dnsservers name="!INAME!" !D4_2! index=2 > nul 2>&1
            if defined D6_1 netsh interface ipv6 set dnsservers name="!INAME!" static !D6_1! primary > nul 2>&1
        )
    )
) else (
    for /f "usebackq tokens=1,2 delims=|" %%G in (`powershell -NoProfile -Command "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object {\"$($_.InterfaceGuid)|$($_.Name)\"}" 2^>nul`) do (
        set "IGUID=%%G"
        set "INAME=%%H"
        set "ORIG_D4="
        for /f "tokens=2,*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\!IGUID!" /v NameServer %REGVIEW% 2^>nul ^| findstr /i "NameServer"') do set "ORIG_D4=%%B"
        call :emit_dns_rev ipv4 "!INAME!" "!ORIG_D4!"
        call :emit_dns_rev ipv6 "!INAME!" ""
        netsh interface ipv4 set dnsservers name="!INAME!" static !D4_1! primary > nul 2>&1
        netsh interface ipv4 add dnsservers name="!INAME!" !D4_2! index=2 > nul 2>&1
        if defined D6_1 netsh interface ipv6 set dnsservers name="!INAME!" static !D6_1! primary > nul 2>&1
    )
)
if "%IS_WIN11%"=="1" if defined DOH_U (
    if /i "%DNS_PROV%"=="nextdns" if defined NEXTDNS_ID set "DOH_U=!DOH_U!/!NEXTDNS_ID!"
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" /v "EnableAutoDoh" /t REG_DWORD /d 2 /f %REGVIEW% > nul
    netsh dns add encryption server=!D4_1! dohtemplate=!DOH_U! autoupgrade=yes udpfallback=no > nul 2>&1
    >>"%REV%" echo netsh dns delete encryption server=!D4_1! ^> nul 2^>^&1
)
echo   %C_GRN%[OK]%C_RST% DNS configurado (%DNS_PROV%: !D4_1!)
exit /b 0

rem ============================================================================
rem FASE 4: VALIDACION PURPLE TEAM & DRIFT
rem ============================================================================
:run_verify
call :print_banner "Fase 4 · Validacion Purple Team (Perfil %PROFILE%)"

echo   [1/4] Integridad de claves del perfil (%PROFILE%)...
set /a V_OK=0, V_PEND=0
for %%K in (
    "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast|0"
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad|DisableWpad|1"
    "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential|0"
    "HKLM\SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel|5"
    "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}|Deny_Execute|1"
    "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging|1"
) do (
    for /f "tokens=1,2,3 delims=|" %%A in (%%K) do (
        set "VV="
        for /f "tokens=3" %%R in ('reg query "%%A" /v "%%B" %REGVIEW% 2^>nul ^| findstr /i "REG_DWORD"') do set /a VV=%%R 2>nul
        if "!VV!"=="%%C" (set /a V_OK+=1) else (set /a V_PEND+=1)
    )
)
echo   %C_CYN%[INFO]%C_RST%   Claves base verificadas: !V_OK! coinciden, !V_PEND! sin aplicar/distintas.

echo   [2/4] Prueba benigna WSH (cscript.exe)...
set "PROBE=%TEMP%\vigia_probe_benigno.vbs"
> "%PROBE%" echo WScript.Quit 42
cscript.exe //B //T:2 "%PROBE%" > nul 2>&1
set "WEC=%errorlevel%"
del /f /q "%PROBE%" > nul 2>&1
if "%WEC%"=="42" (
    echo   %C_CYN%[INFO]%C_RST%   cscript.exe ejecuto script benigno ^(esperado si no activaste Perfil Intermedio^).
) else (
    echo   %C_GRN%[OK]%C_RST%     WSH bloqueado correctamente ^(cscript codigo %WEC%^).
)

echo   [3/4] Puertos UDP 5355 (LLMNR) y 137 (NBT-NS)...
netstat -ano -p udp | findstr /r ":5355 " > nul 2>&1
if %errorlevel% neq 0 (echo   %C_GRN%[OK]%C_RST%     Puerto UDP 5355 cerrado.) else (echo   %C_RED%[RIESGO]%C_RST%  Puerto UDP 5355 sigue escuchando.)
netstat -ano -p udp | findstr /r ":137 " > nul 2>&1
if %errorlevel% neq 0 (echo   %C_GRN%[OK]%C_RST%     Puerto UDP 137 cerrado.) else (echo   %C_YLW%[AVISO]%C_RST%   Puerto UDP 137 sigue escuchando.)

echo   [4/4] Calculando hash SHA-256 de baseline...
set "TMP_BASE=%TEMP%\vigia_reg_snap.txt"
> "%TMP_BASE%" (
    reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" /v EnableMulticast %REGVIEW% 2>nul
    reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential %REGVIEW% 2>nul
    reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LmCompatibilityLevel %REGVIEW% 2>nul
    reg query "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" /v Enabled %REGVIEW% 2>nul
    reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" /v Deny_Execute %REGVIEW% 2>nul
)
set "HASH_SHA="
for /f "skip=1 delims=" %%H in ('certutil -hashfile "%TMP_BASE%" SHA256 2^>nul ^| findstr /v "CertUtil"') do (
    if not defined HASH_SHA set "HASH_SHA=%%H"
)
del /f /q "%TMP_BASE%" > nul 2>&1
set "HASH_SHA=!HASH_SHA: =!"
echo   %C_CYN%[INFO]%C_RST%   SHA-256 Snapshot: !HASH_SHA!
if exist "vigia_baseline_batch.txt" (
    findstr /i "!HASH_SHA!" "vigia_baseline_batch.txt" > nul 2>&1
    if !errorlevel! equ 0 (
        echo   %C_GRN%[OK]%C_RST%     Hash coincide con vigia_baseline_batch.txt ^(sin deriva^).
    ) else (
        echo   %C_YLW%[AVISO]%C_RST%   Hash distinto al registrado previamente en vigia_baseline_batch.txt.
    )
) else (
    > "vigia_baseline_batch.txt" echo !HASH_SHA!
    echo   %C_GRN%[OK]%C_RST%     Baseline inicial guardado en vigia_baseline_batch.txt.
)
exit /b 0
