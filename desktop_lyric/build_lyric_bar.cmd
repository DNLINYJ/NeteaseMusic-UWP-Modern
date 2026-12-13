@echo off
setlocal
cd /d "%~dp0\.."
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul
if errorlevel 1 exit /b %errorlevel%
if not exist native-build mkdir native-build
cl /nologo /W4 /external:anglebrackets /external:W0 /std:c++20 /EHsc /MT /O2 /utf-8 /DUNICODE /D_UNICODE ^
 desktop_lyric\lrc_parser.cpp desktop_lyric\ncm_lyric_bar.cpp ^
 /Fo"native-build\\" /Fe"native-build\NcmLyricBar.exe" ^
 /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib d2d1.lib dwrite.lib dwmapi.lib shell32.lib ole32.lib /DYNAMICBASE /NXCOMPAT
exit /b %errorlevel%
