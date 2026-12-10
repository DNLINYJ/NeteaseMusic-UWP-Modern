@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist expiry-abi-fixture-build mkdir expiry-abi-fixture-build
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /W4 /O2 /MD ^
    /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
    expiry_abi_fixture.cpp expiry_dispatch.cpp banner_http.cpp comment_http.cpp login_http.cpp song_like_http.cpp daily_history.cpp daily_history_ui_stub.cpp expired_request.cpp refresh_core.cpp web_refresh.cpp ^
    privilege_content.cpp playlist_core.cpp /Fo"expiry-abi-fixture-build\\" ^
    /Fe"expiry-abi-fixture-build\expiry_abi_fixture.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
expiry-abi-fixture-build\expiry_abi_fixture.exe
exit /b %errorlevel%
