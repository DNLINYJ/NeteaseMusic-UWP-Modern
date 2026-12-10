@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b %errorlevel%
if not exist qr-test-build mkdir qr-test-build
cl /nologo /std:c++20 /EHsc /MD /O2 /utf-8 /D_DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR /DWINRT_LEAN_AND_MEAN /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" qr_protocol.cpp test_qr_protocol.cpp ..\api_research\native\refresh_core.cpp /Fo"qr-test-build\\" /Fe"qr-test-build\test_qr_protocol.exe" /link windowsapp.lib
if errorlevel 1 exit /b %errorlevel%
qr-test-build\test_qr_protocol.exe
exit /b %errorlevel%
