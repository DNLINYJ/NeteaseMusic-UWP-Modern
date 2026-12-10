@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if not exist qr-test-build mkdir qr-test-build
if not exist qr-test-build\tmp mkdir qr-test-build\tmp
set TMP=%~dp0qr-test-build\tmp
set TEMP=%TMP%
cl /nologo /std:c++20 /EHsc /MD /O2 /utf-8 /D_DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" test_qr_bridge.cpp qr_bridge.cpp qr_render.cpp qr\qrcodegen.cpp /Fo"qr-test-build\\" /Fe"qr-test-build\test_qr_bridge.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
qr-test-build\test_qr_bridge.exe
