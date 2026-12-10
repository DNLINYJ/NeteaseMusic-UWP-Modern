@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist comment-test-build mkdir comment-test-build
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /O2 /MD /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" comment_http.cpp comment_http_test.cpp expired_request.cpp privilege_content.cpp refresh_core.cpp web_refresh.cpp playlist_core.cpp /Fo"comment-test-build\\" /Fe"comment-test-build\comment_http_test.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
comment-test-build\comment_http_test.exe
exit /b %errorlevel%
