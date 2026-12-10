@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if not exist qr-cleanup-test mkdir qr-cleanup-test
if not exist qr-cleanup-test\tmp mkdir qr-cleanup-test\tmp
set TMP=%~dp0qr-cleanup-test\tmp
set TEMP=%TMP%
cl /nologo /std:c++20 /EHsc /MD /O2 /utf-8 /D_DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR /DWINRT_LEAN_AND_MEAN /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" test_qr_cleanup.cpp ..\api_research\native\refresh_core.cpp /Fo"qr-cleanup-test\\" /Fe"qr-cleanup-test\test_qr_cleanup.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
qr-cleanup-test\test_qr_cleanup.exe
