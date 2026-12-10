@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist web-test-build mkdir web-test-build
cl /nologo /std:c++20 /EHsc /utf-8 /O2 /MD /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" refresh_core.cpp web_refresh_test.cpp /Fo"web-test-build\\" /Fe"web-test-build\web_refresh_test.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
web-test-build\web_refresh_test.exe
exit /b %errorlevel%
