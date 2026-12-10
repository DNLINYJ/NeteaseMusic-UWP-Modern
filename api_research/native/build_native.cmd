@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
cl /nologo /std:c++20 /EHsc /utf-8 /W4 /O2 /MD playlist_core.cpp playlist_cli.cpp /Fe:playlist_cli.exe /link windowsapp.lib
if errorlevel 1 exit /b 1
cl /nologo /std:c++20 /EHsc /utf-8 /W4 /O2 /MD /LD playlist_core.cpp /Fe:NcmPlaylistCore.dll /link windowsapp.lib
if errorlevel 1 exit /b 1
cl /nologo /std:c++20 /EHsc /utf-8 /W4 /O2 /MD refresh_core.cpp refresh_cli.cpp /Fe:refresh_cli.exe /link windowsapp.lib
if errorlevel 1 exit /b 1
cl /nologo /std:c++20 /EHsc /utf-8 /W4 /O2 /MD /LD refresh_core.cpp /Fe:NcmRefreshCore.dll /link windowsapp.lib
exit /b %errorlevel%
