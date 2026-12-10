@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
for %%P in (1 2 3) do (
    if not exist comment-profiles-test-build\p%%P mkdir comment-profiles-test-build\p%%P
    cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /O2 /MD /DNCM_COMMENT_PROFILE=%%P ^
        /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
        comment_profiles_test.cpp comment_verify_gate.cpp comment_verify.cpp banner_http.cpp comment_http.cpp login_http.cpp song_like_http.cpp daily_history.cpp daily_history_ui_stub.cpp ^
        expiry_dispatch.cpp expired_request.cpp refresh_core.cpp privilege_content.cpp playlist_core.cpp ^
        /Fo"comment-profiles-test-build\p%%P\\" /Fe"comment-profiles-test-build\p%%P\comment_profiles_test.exe" /link windowsapp.lib bcrypt.lib
    if errorlevel 1 exit /b 1
    python comment_profiles_test.py comment-profiles-test-build\p%%P\comment_profiles_test.exe %%P
    if errorlevel 1 exit /b 1
)
exit /b 0
