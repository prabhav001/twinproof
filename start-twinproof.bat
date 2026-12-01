@echo off
rem ---------------------------------------------------------------------------------------------
rem  TwinProof launcher for Windows.
rem
rem    start-twinproof.bat           menu (option 1 is picked after 15 s)
rem    start-twinproof.bat sim       backend + dashboard + phone app on this laptop, simulated RF
rem    start-twinproof.bat board     start TwinProof on the UNO Q (live RF) and open its dashboard
rem    start-twinproof.bat build     rebuild the dashboard (needs Node.js)
rem    start-twinproof.bat test      run the backend tests
rem    start-twinproof.bat stop      stop the backend started on this laptop
rem    start-twinproof.bat copy      setup: copy TwinProof onto the UNO Q (asks for its address)
rem
rem  Optional settings (set them before running, or edit the defaults below):
rem    TP_PORT=8080   TP_BOARD=192.168.50.20   TP_BOARD_USER=arduino   TP_LAPTOP_IP=192.168.50.5
rem ---------------------------------------------------------------------------------------------
setlocal EnableExtensions
title TwinProof launcher
cd /d "%~dp0"
set "ROOT=%~dp0"
if not defined TP_PORT set "TP_PORT=8080"
if not defined TP_BOARD set "TP_BOARD=192.168.50.20"
if not defined TP_LAPTOP_IP set "TP_LAPTOP_IP=192.168.50.5"
if not defined TP_BOARD_USER set "TP_BOARD_USER=arduino"
set "VENV=%ROOT%backend\.venv"
set "VPY=%VENV%\Scripts\python.exe"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

where curl >nul 2>&1
if errorlevel 1 (
  echo curl.exe was not found. It ships with Windows 10 1803 and later; please update Windows.
  goto :fail
)

if /i "%~1"=="sim" goto :sim
if /i "%~1"=="board" goto :board
if /i "%~1"=="build" goto :build_cmd
if /i "%~1"=="test" goto :test
if /i "%~1"=="stop" goto :stop
if /i "%~1"=="copy" goto :copy
if not "%~1"=="" (
  echo Unknown option "%~1". Use sim, board, build, test, stop or copy.
  goto :fail
)

:menu
echo.
echo   TwinProof, rogue AP and evil-twin detector
echo   ------------------------------------------
echo   1  Run everything on this laptop: backend, dashboard, phone app, simulated RF
echo   2  Start TwinProof on the UNO Q at %TP_BOARD% with live RF, then open its dashboard
echo   3  Rebuild the dashboard, needs Node.js
echo   4  Run the backend tests
echo   5  Stop the backend running on this laptop
echo   6  Setup: copy TwinProof onto the UNO Q
echo.
choice /c 123456 /n /t 15 /d 1 /m "Pick 1-6. Option 1 starts in 15 seconds: "
if errorlevel 6 goto :copy
if errorlevel 5 goto :stop
if errorlevel 4 goto :test
if errorlevel 3 goto :build_cmd
if errorlevel 2 goto :board
goto :sim


rem =============================================================================================
:sim
call :python_env || goto :fail
if not exist "%ROOT%frontend\dist\index.html" (
  echo The dashboard has not been built yet. Building it now.
  call :build || goto :fail
)

rem Already running? Then just open it.
curl -sf -m 2 -o nul "http://127.0.0.1:%TP_PORT%/api/health"
if not errorlevel 1 (
  echo TwinProof is already running on port %TP_PORT%.
  goto :sim_open
)
rem Something else on the port? Move to 8099.
curl -s -m 2 -o nul "http://127.0.0.1:%TP_PORT%/"
if not errorlevel 1 (
  echo Port %TP_PORT% is used by another program, so TwinProof will use port 8099.
  set "TP_PORT=8099"
)

call :firewall
set "TWINPROOF_SOURCE=simulated"
set "TWINPROOF_PORT=%TP_PORT%"
set "TWINPROOF_DATA=%ROOT%.data"
echo Starting the backend in its own window. Close that window to stop TwinProof.
start "TwinProof backend" cmd /k ""%VPY%" "%ROOT%backend\run.py""

call :wait_for "http://127.0.0.1:%TP_PORT%/api/health" 40
if errorlevel 1 (
  echo The backend did not answer within 40 seconds. Read the error in the "TwinProof backend" window.
  goto :fail
)

:sim_open
call :lan_ip
call :usb_phone
start "" "http://127.0.0.1:%TP_PORT%/"
echo.
echo   TwinProof is running in simulated RF mode.
echo.
echo   Dashboard     http://127.0.0.1:%TP_PORT%/
echo   Live demo     http://127.0.0.1:%TP_PORT%/#/demo
echo.
echo   Alarm phone   TwinProof Alarm app: on the same Wi-Fi it finds this laptop by itself.
if defined LANIP (
  echo                 Or tap Connect with  http://%LANIP%:%TP_PORT%
) else (
  echo                 Or enter this laptop's Wi-Fi address and port %TP_PORT% - run ipconfig to find it
)
if defined USBPHONE echo   USB phone     connected with adb reverse: in the app use  http://127.0.0.1:8080
echo.
echo   127.0.0.1 is this laptop only; on the phone it means the phone itself, so it needs the
echo   address above, or a USB cable. If Windows asks whether Python may use the network, click Allow.
echo   On a fresh start, run a scenario on the Live demo page; it learns the baseline first.
echo.
echo   To stop: close the "TwinProof backend" window, or run  start-twinproof.bat stop
echo.
pause
exit /b 0


rem =============================================================================================
:board
echo.
call :lab_ip
echo Checking TwinProof on the UNO Q at %TP_BOARD% ...
curl -sf -m 3 -o nul "http://%TP_BOARD%:8080/api/health"
if not errorlevel 1 goto :board_up

where ssh >nul 2>&1
if errorlevel 1 (
  echo The board is not answering and the Windows OpenSSH client is missing.
  echo Install it under Settings, Optional features, OpenSSH Client, or start TwinProof on the board itself.
  goto :fail
)
echo TwinProof is not answering. Starting it over SSH as %TP_BOARD_USER%@%TP_BOARD%.
echo You may be asked for the board password and then the sudo password.
ssh -t %TP_BOARD_USER%@%TP_BOARD% "sudo systemctl restart twinproof && systemctl is-active twinproof"
if errorlevel 1 (
  echo SSH or the service start failed. Check the laptop's Ethernet cable is in the lab switch,
  echo that the board is powered, and that deploy/unoq/install.sh has been run on it.
  goto :fail
)
call :wait_for "http://%TP_BOARD%:8080/api/health" 40
if errorlevel 1 (
  echo The service started but the dashboard did not answer within 40 seconds.
  echo See the log with:  ssh %TP_BOARD_USER%@%TP_BOARD% journalctl -u twinproof -n 80
  goto :fail
)

:board_up
echo.
echo   UNO Q              [ ok ] http://%TP_BOARD%:8080/
call :agent 192.168.50.11 "Pi 5 #1 Trusted AP 1"
call :agent 192.168.50.12 "Pi 5 #2 Impostor    "
call :agent 192.168.50.13 "Pi 5 #3 Trusted AP 2"
call :agent 192.168.50.14 "Pi 4    spare       "

rem  Link the laptop (and a USB phone) to the board: http://127.0.0.1:<relay port>
call :python_env || goto :fail
set "RELAY_PORT=8080"
curl -s -m 2 -o nul "http://127.0.0.1:8080/"
if not errorlevel 1 set "RELAY_PORT=8090"
start "TwinProof link to the UNO Q" "%VPY%" "%ROOT%deploy\laptop\relay.py" --board %TP_BOARD% --port %RELAY_PORT%
call :wait_for "http://127.0.0.1:%RELAY_PORT%/api/health" 10
set "TP_PORT=%RELAY_PORT%"
call :usb_phone
start "" "http://127.0.0.1:%RELAY_PORT%/"
echo.
echo   Dashboard     http://127.0.0.1:%RELAY_PORT%/          click Voice on, then click the page once
echo   Hardware      http://127.0.0.1:%RELAY_PORT%/#/hardware   every part, live
echo   Live demo     http://127.0.0.1:%RELAY_PORT%/#/demo
if defined USBPHONE (
  echo   Alarm phone   on USB: the TwinProof Alarm app connects to http://127.0.0.1:8080 by itself
) else (
  echo   Alarm phone   plug it in by USB with USB debugging on, then run this option again
)
echo.
echo   Keep the "TwinProof link" window open during the demo.
choice /c yn /n /t 10 /d n /m "Open a window with the board's live log? y/n, no in 10 s: "
if errorlevel 2 goto :board_done
start "UNO Q log" ssh -t %TP_BOARD_USER%@%TP_BOARD% "journalctl -u twinproof -f -n 50"
:board_done
echo.
pause
exit /b 0


rem =============================================================================================
:copy
rem  Pack backend, config, deploy, lab and the built dashboard (no .venv, no node_modules) and unpack
rem  it in ~/twinproof on the board. Then run the setup commands from the hardware runbook there.
set "HOSTQ=twinproof.local"
set /p "HOSTQ=UNO Q address [twinproof.local, or 192.168.50.20 once on the lab switch]: "
where tar >nul 2>&1 || ( echo tar.exe is missing; Windows 10 1803 or later has it. & goto :fail )
where scp >nul 2>&1 || ( echo The Windows OpenSSH client is missing: Settings, Optional features, OpenSSH Client. & goto :fail )
set "PKG=%TEMP%\twinproof-board.tgz"
echo Packing ...
tar -czf "%PKG%" --exclude=.venv --exclude=__pycache__ --exclude=node_modules --exclude=bundle --exclude=out -C "%ROOT%." backend config deploy lab frontend/dist
if errorlevel 1 goto :fail
echo Copying to %TP_BOARD_USER%@%HOSTQ% - enter the board password when asked ...
scp "%PKG%" %TP_BOARD_USER%@%HOSTQ%:twinproof-board.tgz
if errorlevel 1 goto :fail
ssh %TP_BOARD_USER%@%HOSTQ% "mkdir -p ~/twinproof && tar -xzf ~/twinproof-board.tgz -C ~/twinproof && rm ~/twinproof-board.tgz && echo unpacked in ~/twinproof"
if errorlevel 1 goto :fail
echo.
echo Done. Next, on the board:  ssh %TP_BOARD_USER%@%HOSTQ%   then follow the runbook's board setup.
pause
exit /b 0

rem =============================================================================================
:build_cmd
call :build || goto :fail
echo Dashboard rebuilt in frontend\dist.
pause
exit /b 0

:test
call :python_env || goto :fail
"%VPY%" -m pytest "%ROOT%backend\tests" -q
pause
exit /b 0

:stop
set "STOPPED=0"
for /f "usebackq delims=" %%n in (`powershell -NoProfile -Command "$p = (Get-CimInstance Win32_Process -Filter 'Name=''python.exe''').Where({ $_.CommandLine -like '*backend*run.py*' }); $p.ForEach({ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }); $p.Count"`) do set "STOPPED=%%n"
taskkill /fi "WINDOWTITLE eq TwinProof backend*" /t /f >nul 2>&1
if "%STOPPED%"=="0" (
  echo The TwinProof backend was not running on this laptop.
) else (
  echo TwinProof backend stopped.
)
if /i not "%~1"=="stop" pause
exit /b 0


rem =============================================================================================
rem  Helpers
rem =============================================================================================

:python_env
if exist "%VPY%" goto :deps
set "PY="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=py -3"
if defined PY goto :mkvenv
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=python"
if defined PY goto :mkvenv
echo Python 3.10 or newer was not found. Install it from python.org and tick "Add python.exe to PATH".
exit /b 1
:mkvenv
echo Creating the Python environment in backend\.venv, first run only ...
%PY% -m venv "%VENV%"
if errorlevel 1 exit /b 1
:deps
fc /b "%ROOT%backend\requirements.txt" "%VENV%\requirements.installed" >nul 2>&1
if not errorlevel 1 exit /b 0
echo Installing Python packages, first run only, needs internet ...
"%VPY%" -m pip install --disable-pip-version-check -q -r "%ROOT%backend\requirements.txt"
if errorlevel 1 (
  echo pip could not install the packages. Check the internet connection and try again.
  exit /b 1
)
copy /y "%ROOT%backend\requirements.txt" "%VENV%\requirements.installed" >nul
exit /b 0

:build
where npm >nul 2>&1
if errorlevel 1 (
  echo Node.js was not found. Install the LTS version from nodejs.org to build the dashboard.
  exit /b 1
)
pushd "%ROOT%frontend"
if not exist node_modules (
  echo Installing dashboard packages, first time only ...
  call npm install --no-fund --no-audit
  if errorlevel 1 (
    popd
    exit /b 1
  )
)
call npm run build
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%

:wait_for
rem  %1 = URL, %2 = seconds
set /a "LEFT=%~2"
:wait_loop
curl -sf -m 2 -o nul "%~1"
if not errorlevel 1 exit /b 0
set /a "LEFT-=1"
if %LEFT% leq 0 exit /b 1
timeout /t 1 /nobreak >nul
goto :wait_loop

:lab_ip
rem  The laptop needs an address on the lab Ethernet (192.168.50.x) to reach the board and the Pis.
set "HAVELAB="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-NetIPAddress -AddressFamily IPv4).Where({ $_.IPAddress -like '192.168.50.*' }).IPAddress"`) do (
  if not defined HAVELAB set "HAVELAB=%%i"
)
if defined HAVELAB (
  echo Laptop on the lab network as %HAVELAB%.
  exit /b 0
)
set "WIRED="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-NetAdapter -Physical).Where({ $_.Status -eq 'Up' -and $_.MediaType -eq '802.3' }).ifIndex"`) do (
  if not defined WIRED set "WIRED=%%i"
)
if not defined WIRED (
  echo The laptop has no wired network connection. Plug its Ethernet cable into the lab switch.
  exit /b 0
)
echo.
echo The laptop's Ethernet has no lab address. It needs %TP_LAPTOP_IP% to reach the board and the Pis.
choice /c yn /n /t 20 /d y /m "Set %TP_LAPTOP_IP% on the wired adapter now? Windows will ask for admin approval. y/n, yes in 20 s: "
if errorlevel 2 exit /b 0
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile -Command Set-NetIPInterface -InterfaceIndex %WIRED% -Dhcp Disabled; New-NetIPAddress -InterfaceIndex %WIRED% -IPAddress %TP_LAPTOP_IP% -PrefixLength 24'" >nul 2>&1
timeout /t 3 /nobreak >nul
echo Done. To give the adapter back to DHCP later: Set-NetIPInterface -InterfaceIndex %WIRED% -Dhcp Enabled
exit /b 0

:firewall
rem  One inbound rule so phones on the local network can reach the dashboard and event stream.
netsh advfirewall firewall show rule name=TwinProof-dashboard >nul 2>&1
if not errorlevel 1 exit /b 0
echo.
echo Phones need Windows Firewall to let them reach port %TP_PORT% on this laptop.
echo This adds one rule for TCP 8080 and 8099, limited to devices on your local network.
choice /c yn /n /t 20 /d y /m "Add the firewall rule now? Windows will ask for admin approval. y/n, yes in 20 s: "
if errorlevel 2 (
  echo Skipped. The phone may not be able to connect until the rule exists.
  exit /b 0
)
powershell -NoProfile -Command "Start-Process netsh -Verb RunAs -Wait -ArgumentList 'advfirewall firewall add rule name=TwinProof-dashboard dir=in action=allow protocol=TCP localport=8080,8099 remoteip=localsubnet profile=any'" >nul 2>&1
netsh advfirewall firewall show rule name=TwinProof-dashboard >nul 2>&1
if errorlevel 1 (
  echo The rule was not added. Run this file again and approve the Windows prompt.
) else (
  echo Firewall rule added.
)
exit /b 0

:usb_phone
rem  A phone on USB with USB debugging on: forward its 127.0.0.1:8080 to this laptop.
set "USBPHONE="
set "ADB="
where adb >nul 2>&1
if not errorlevel 1 set "ADB=adb"
if not defined ADB if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe" set "ADB=%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe"
if not defined ADB exit /b 0
"%ADB%" get-state >nul 2>&1
if errorlevel 1 exit /b 0
"%ADB%" reverse tcp:8080 tcp:%TP_PORT% >nul 2>&1
if not errorlevel 1 set "USBPHONE=1"
exit /b 0

:lan_ip
set "LANIP="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-NetIPConfiguration).Where({ $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' }).IPv4Address.IPAddress"`) do (
  if not defined LANIP set "LANIP=%%i"
)
exit /b 0

:agent
rem  %1 = Pi address, %2 = name. Any HTTP answer, even "unauthorised", means the lab agent is up.
set "CODE=000"
for /f %%c in ('curl -s -m 2 -o nul -w "%%{http_code}" http://%~1:8780/status') do set "CODE=%%c"
if "%CODE%"=="000" (
  echo   %~2   [ -- ] %~1 not reachable, its scenarios will fail
) else (
  echo   %~2   [ ok ] %~1
)
exit /b 0

:fail
echo.
echo TwinProof did not start. Fix the problem above and run this file again.
pause
exit /b 1
