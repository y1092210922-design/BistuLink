@echo off
setlocal EnableExtensions

set "ROOT=%~dp0"
set "OBJDIR=%ROOT%obj"
set "DISTDIR=%ROOT%dist"
set "WV2INC=%ROOT%vendor\webview2\include\WebView2.h"
set "WV2LIB=%ROOT%vendor\webview2\x64\WebView2LoaderStatic.lib"

if not exist "%WV2INC%" (
  echo [ERROR] Missing WebView2 SDK headers: %WV2INC%
  echo         Run: python scripts\fetch_webview2_sdk.py
  exit /b 1
)
if not exist "%WV2LIB%" (
  echo [ERROR] Missing WebView2 static lib: %WV2LIB%
  echo         Run: python scripts\fetch_webview2_sdk.py
  exit /b 1
)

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
  echo [ERROR] vcvars64.bat not found. Install Visual Studio Build Tools with C++ x64 workload.
  exit /b 1
)

call "%VCVARS%" >nul
if errorlevel 1 exit /b 1

if not exist "%OBJDIR%" mkdir "%OBJDIR%"
if not exist "%DISTDIR%" mkdir "%DISTDIR%"

echo [1/2] Compiling resource (embedding ui\index.html + bistulink.manifest)...
rc /nologo /c 65001 /fo "%OBJDIR%\bistulink.res" "%ROOT%src\bistulink.rc"
if errorlevel 1 exit /b 1

echo [2/2] Compiling hardened single-file BistuLink.exe (v1.2.0)...
cl /nologo /O2 /Os /MT /std:c++17 /DUNICODE /D_UNICODE /utf-8 /EHsc /GL /GS /guard:cf /DNDEBUG /W4 ^
  /I "%ROOT%vendor\webview2\include" ^
  /Fo"%OBJDIR%\\" ^
  "%ROOT%src\common.cpp" "%ROOT%src\net_engine.cpp" "%ROOT%src\portal_drcom.cpp" "%ROOT%src\daemon.cpp" ^
  "%ROOT%src\updater.cpp" "%ROOT%src\webview_host.cpp" "%ROOT%src\tray_app.cpp" ^
  "%OBJDIR%\bistulink.res" ^
  /Fe"%DISTDIR%\BistuLink.exe" ^
  /link /SUBSYSTEM:WINDOWS /LTCG /OPT:REF /OPT:ICF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /CETCOMPAT /MANIFEST:NO ^
  /LIBPATH:"%ROOT%vendor\webview2\x64"
if errorlevel 1 exit /b 1

echo [OK] Built %DISTDIR%\BistuLink.exe
