@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b %errorlevel%
if not exist native-build mkdir native-build
cl /nologo /std:c++20 /EHsc /MD /O2 /utf-8 /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" launch_test.cpp /Fo"native-build\launch_test.obj" /Fe"native-build\launch_test.exe" /link windowsapp.lib
exit /b %errorlevel%
