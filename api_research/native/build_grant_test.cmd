@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist grant-test-build mkdir grant-test-build
cl /nologo /MP2 /std:c++20 /EHsc /utf-8 /W4 /O2 /MD /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" refresh_core.cpp refresh_grant_test.cpp /Fo"grant-test-build\\" /Fe:"grant-test-build\refresh_grant_test.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
grant-test-build\refresh_grant_test.exe
