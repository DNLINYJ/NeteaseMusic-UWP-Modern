@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul
if errorlevel 1 exit /b %errorlevel%
if not exist play-mode-test-build mkdir play-mode-test-build
cl /nologo /std:c++20 /EHsc /MD /O2 /utf-8 /DWINRT_LEAN_AND_MEAN /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
 play_mode_test.cpp play_mode.cpp play_mode_ui_stub.cpp ^
 /Fo"play-mode-test-build\\" /Fe"play-mode-test-build\play_mode_test.exe" /link windowsapp.lib
if errorlevel 1 exit /b %errorlevel%
play-mode-test-build\play_mode_test.exe
exit /b %errorlevel%
