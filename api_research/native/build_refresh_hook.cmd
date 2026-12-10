@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /W4 /O2 /MD refresh_core.cpp refresh_hook.cpp refresh_grant.cpp web_refresh.cpp refresh_hook_test.cpp /Fe:refresh_hook_test.exe /link windowsapp.lib bcrypt.lib
exit /b %errorlevel%
