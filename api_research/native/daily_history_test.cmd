@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist daily-history-test-build mkdir daily-history-test-build
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /W4 /O2 /MD ^
    /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
    daily_history_test.cpp daily_history.cpp daily_history_ui_stub.cpp expired_request.cpp ^
    refresh_core.cpp web_refresh.cpp privilege_content.cpp playlist_core.cpp ^
    /Fo"daily-history-test-build\\" /Fe"daily-history-test-build\daily_history_test.exe" /link windowsapp.lib bcrypt.lib
if errorlevel 1 exit /b 1
daily-history-test-build\daily_history_test.exe
exit /b %errorlevel%
