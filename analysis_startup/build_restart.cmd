@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist restart-build mkdir restart-build
cl /nologo /std:c++20 /EHsc /W4 /O2 /MT /utf-8 restart_music.cpp /Fo"restart-build\\" /Fe"restart-build\RestartNeteaseMusic.exe" /link ole32.lib user32.lib /SUBSYSTEM:WINDOWS /DYNAMICBASE /NXCOMPAT
exit /b %errorlevel%
