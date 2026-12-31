@echo off
setlocal EnableExtensions

set "ROOT=%~dp0"
set "OBJDIR=%ROOT%obj_test"

set "VCVARS="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%I\VC\Auxiliary\Build\vcvars64.bat"
  )
)
if not defined VCVARS if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if defined VCTOOLS_INSTALL_DIR if exist "%VCTOOLS_INSTALL_DIR%\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%VCTOOLS_INSTALL_DIR%\VC\Auxiliary\Build\vcvars64.bat"

if not defined VCVARS (
  echo [ERROR] vcvars64.bat not found.
  exit /b 1
)

call "%VCVARS%" >nul
if errorlevel 1 exit /b 1

if not exist "%OBJDIR%" mkdir "%OBJDIR%"

echo [TEST] Compiling BistuLink unit and integration test suite...
cl /nologo /O2 /MT /std:c++17 /DUNICODE /D_UNICODE /utf-8 /EHsc /GS /W4 ^
  /Fo"%OBJDIR%\\" ^
  "%ROOT%src\common.cpp" "%ROOT%src\net_engine.cpp" "%ROOT%src\portal_drcom.cpp" "%ROOT%src\daemon.cpp" "%ROOT%src\updater.cpp" ^
  "%ROOT%tests\test_core.cpp" ^
  /Fe"%OBJDIR%\test_core.exe" ^
  /link /SUBSYSTEM:CONSOLE
if errorlevel 1 exit /b 1

echo [TEST] Running test_core.exe %*
"%OBJDIR%\test_core.exe" %*
exit /b %ERRORLEVEL%
