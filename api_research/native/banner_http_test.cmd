@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist banner-test-build mkdir banner-test-build
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /W4 /O2 /MD ^
    /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
    banner_http_test.cpp banner_http.cpp /Fo"banner-test-build\\" ^
    /Fe"banner-test-build\banner_http_test.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
banner-test-build\banner_http_test.exe
exit /b %errorlevel%
