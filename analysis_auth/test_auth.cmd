@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist auth-test-build mkdir auth-test-build
cl /nologo /std:c++20 /EHsc /MD /O2 /utf-8 /DNCM_AUTH_STANDALONE_TEST /DWINRT_LEAN_AND_MEAN /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" test_auth.cpp /Fo"auth-test-build\\" /Fe"auth-test-build\test_auth.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
auth-test-build\test_auth.exe
exit /b %errorlevel%
