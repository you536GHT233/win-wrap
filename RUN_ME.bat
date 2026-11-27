@echo off
setlocal EnableExtensions
chcp 65001 >nul
set "PYTHONDONTWRITEBYTECODE=1"
cd /d "%~dp0"

echo ====================================================================
echo   Win-wrap (wwrap) Smart Multi-Python Verification Runner
echo ====================================================================
echo Searching for Python 3.10+ (PATH, py launcher, Registry, C:\, User, System)...

set "PY_EXE="
set "EXTRA_ARGS="
set "NO_PAUSE=0"

rem 1) Strip leading --no-pause if passed before an optional python.exe path
:leading_flags
if /I "%~1"=="--no-pause" (
    set "NO_PAUSE=1"
    shift
    goto leading_flags
)

rem 2) Optional direct python.exe passed as first non-flag argument
if /I "%~x1"==".exe" if exist "%~1" (
    call :try_py "%~1"
    set "EXTRA_ARGS=--python "%~1""
    shift
)

rem 3) Collect remaining CLI arguments cleanly (stripping --no-pause)
:collect_args
if "%~1"=="" goto after_args
if /I "%~1"=="--no-pause" (
    set "NO_PAUSE=1"
    shift
    goto collect_args
)
set "EXTRA_ARGS=%EXTRA_ARGS% "%~1""
shift
goto collect_args
:after_args

rem 4) Search py.exe launcher (PATH and standard locations)
if not defined PY_EXE (
    for /f "delims=" %%L in ('where py 2^>nul') do call :try_py_launcher "%%L"
)
if not defined PY_EXE call :try_py_launcher "%SystemRoot%\py.exe"
if not defined PY_EXE call :try_py_launcher "%LocalAppData%\Python\bin\py.exe"
if not defined PY_EXE call :try_py_launcher "%LocalAppData%\Programs\Python\Launcher\py.exe"

rem 5) Search python executables in PATH and pymanager bin shims
if not defined PY_EXE (
    for /f "delims=" %%P in ('where python 2^>nul') do call :try_py "%%P"
)
if not defined PY_EXE (
    for /f "delims=" %%P in ('where python3 2^>nul') do call :try_py "%%P"
)
if not defined PY_EXE call :try_py "%LocalAppData%\Python\bin\python.exe"
if not defined PY_EXE call :try_py "%LocalAppData%\Python\bin\python3.15.exe"

rem 6) Search Windows Registry (PEP 514 HKCU / HKLM / WOW6432Node)
if not defined PY_EXE call :search_reg "HKCU\Software\Python"
if not defined PY_EXE call :search_reg "HKLM\Software\Python"
if not defined PY_EXE call :search_reg "HKLM\Software\WOW6432Node\Python"

rem 7) Search filesystem paths (isolated C:\ installs, AppData, Program Files)
if not defined PY_EXE call :search_dir "C:"
if not defined PY_EXE call :search_dir "%~d0"
if not defined PY_EXE call :search_dir "%LocalAppData%\Python"
if not defined PY_EXE call :search_dir "%LocalAppData%\Programs\Python"
if not defined PY_EXE call :search_dir "%ProgramFiles%"
if not defined PY_EXE call :search_dir "%ProgramFiles(x86)%"
if not defined PY_EXE call :search_dir "%UserProfile%"

if defined PY_EXE goto found_py

echo.
echo [ERROR] No compatible Python 3.10+ interpreter was found on this machine.
echo Checked: PATH, py launcher, PEP 514 Registry, C:\, LocalAppData\Python,
echo          LocalAppData\Programs\Python, and Program Files directories.
echo Note: Microsoft Store WindowsApps aliases are skipped because AppContainer blocks them.
echo.
echo Tip: You can drag-and-drop or pass a python.exe path directly:
echo      RUN_ME.bat "C:\Path\To\Python\python.exe"
echo.
if "%NO_PAUSE%"=="0" pause
exit /b 1

:found_py
echo.
echo Bootstrap interpreter: "%PY_EXE%"
echo Discovering all installed Python 3.10+ runtimes and running sequential checks...
echo.
"%PY_EXE%" -B -X utf8 run_win_sandbox_check.py --all-pythons %EXTRA_ARGS%
set "RC=%errorlevel%"

echo.
echo ====================================================================
echo   Finished with exit code %RC%.
echo   Versioned reports saved in this folder:
echo     win_sandbox_report_py^<ver^>.txt
echo     win_sandbox_field_report_py^<ver^>.txt
echo ====================================================================
if "%NO_PAUSE%"=="0" pause
exit /b %RC%

:try_py
if defined PY_EXE goto :eof
set "CAND=%~1"
if "%CAND%"=="" goto :eof
if not exist "%CAND%" goto :eof
echo "%CAND%" | findstr /I "\\WindowsApps\\" >nul 2>nul
if %errorlevel%==0 goto :eof
echo "%CAND%" | findstr /I "\\py_mirror\\" >nul 2>nul
if %errorlevel%==0 goto :eof
"%CAND%" -B -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if %errorlevel%==0 set "PY_EXE=%CAND%"
goto :eof

:try_py_launcher
if defined PY_EXE goto :eof
set "LCMD=%~1"
if "%LCMD%"=="" goto :eof
if not exist "%LCMD%" goto :eof
echo "%LCMD%" | findstr /I "\\WindowsApps\\" >nul 2>nul
if %errorlevel%==0 goto :eof
for /f "delims=" %%P in ('call "%LCMD%" -3 -B -c "import sys; print(sys.executable)" 2^>nul') do call :try_py "%%P"
if defined PY_EXE goto :eof
for %%V in (3.15 3.14 3.13 3.12 3.11 3.10) do (
    if not defined PY_EXE (
        for /f "delims=" %%P in ('call "%LCMD%" -%%V -B -c "import sys; print(sys.executable)" 2^>nul') do call :try_py "%%P"
    )
)
goto :eof

:search_reg
if defined PY_EXE goto :eof
set "REGKEY=%~1"
for /f "tokens=1,2,*" %%A in ('reg query "%REGKEY%" /s /v ExecutablePath 2^>nul ^| findstr /I "REG_SZ"') do (
    if not defined PY_EXE call :try_py "%%C"
)
if defined PY_EXE goto :eof
for /f "tokens=1,2,*" %%A in ('reg query "%REGKEY%" /s /ve 2^>nul ^| findstr /I "REG_SZ"') do (
    if not defined PY_EXE if exist "%%~C\python.exe" call :try_py "%%~C\python.exe"
)
goto :eof

:search_dir
if defined PY_EXE goto :eof
set "ROOT=%~1"
if "%ROOT%"=="" goto :eof
if not exist "%ROOT%\." goto :eof
if exist "%ROOT%\python.exe" call :try_py "%ROOT%\python.exe"
if defined PY_EXE goto :eof
for /d %%A in ("%ROOT%\Python*" "%ROOT%\Pythons" "%ROOT%\pythoncore*" "%ROOT%\PythonCore") do (
    if not defined PY_EXE (
        if exist "%%~A\python.exe" call :try_py "%%~A\python.exe"
        if not defined PY_EXE (
            for /d %%B in ("%%~A\*") do (
                if not defined PY_EXE (
                    if exist "%%~B\python.exe" call :try_py "%%~B\python.exe"
                    if not defined PY_EXE (
                        for /d %%C in ("%%~B\*") do (
                            if not defined PY_EXE (
                                if exist "%%~C\python.exe" call :try_py "%%~C\python.exe"
                            )
                        )
                    )
                )
            )
        )
    )
)
goto :eof
