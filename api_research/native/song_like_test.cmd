@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist song-like-test-build mkdir song-like-test-build
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /O2 /MD ^
    /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
    song_like_test.cpp song_like_http.cpp comment_verify_gate.cpp comment_verify.cpp banner_http.cpp comment_http.cpp login_http.cpp daily_history.cpp daily_history_ui_stub.cpp ^
    expiry_dispatch.cpp expired_request.cpp refresh_core.cpp privilege_content.cpp playlist_core.cpp ^
    /Fo"song-like-test-build\\" /Fe"song-like-test-build\song_like_test.exe" /link windowsapp.lib bcrypt.lib
if errorlevel 1 exit /b 1
song-like-test-build\song_like_test.exe
exit /b %errorlevel%
