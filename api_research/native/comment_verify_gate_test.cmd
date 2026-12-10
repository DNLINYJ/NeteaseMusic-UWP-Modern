@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist comment-verify-gate-test-build mkdir comment-verify-gate-test-build
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /O2 /MD ^
    /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
    comment_verify_gate_test.cpp comment_verify_gate.cpp comment_verify.cpp banner_http.cpp comment_http.cpp login_http.cpp song_like_http.cpp daily_history.cpp daily_history_ui_stub.cpp ^
    expiry_dispatch.cpp expired_request.cpp refresh_core.cpp web_refresh.cpp privilege_content.cpp playlist_core.cpp ^
    /Fo"comment-verify-gate-test-build\\" /Fe"comment-verify-gate-test-build\comment_verify_gate_test.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
comment-verify-gate-test-build\comment_verify_gate_test.exe
exit /b %errorlevel%
