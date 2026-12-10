@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist login-http-test-build mkdir login-http-test-build
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /W4 /O2 /MD ^
    /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
    login_http_test.cpp login_http.cpp expired_request.cpp privilege_content.cpp playlist_core.cpp refresh_core.cpp web_refresh.cpp ^
    /Fo"login-http-test-build\\" /Fe"login-http-test-build\login_http_test.exe" /link windowsapp.lib bcrypt.lib
if errorlevel 1 exit /b 1
login-http-test-build\login_http_test.exe
exit /b %errorlevel%
