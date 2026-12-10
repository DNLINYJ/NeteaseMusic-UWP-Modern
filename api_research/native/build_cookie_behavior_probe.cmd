@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
cl /nologo /std:c++20 /EHsc /utf-8 /W4 /O2 /MD probe_cookie_behavior.cpp /Fe:probe_cookie_behavior.exe /link windowsapp.lib
exit /b %errorlevel%
