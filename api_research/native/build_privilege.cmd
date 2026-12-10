@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
cl /nologo /std:c++20 /EHsc /utf-8 /W4 /O2 /MD privilege_content.cpp playlist_core.cpp refresh_core.cpp privilege_content_test.cpp /Fe:privilege_content_test.exe /link windowsapp.lib
exit /b %errorlevel%
