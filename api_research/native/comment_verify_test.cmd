@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist comment-verify-test-build mkdir comment-verify-test-build
set "TEMP=%CD%\comment-verify-test-build"
set "TMP=%TEMP%"
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /O2 /MD /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" comment_verify.cpp comment_verify_test.cpp ..\..\analysis_auth\qr_render.cpp ..\..\analysis_auth\qr\qrcodegen.cpp /Fo"comment-verify-test-build\\" /Fe"comment-verify-test-build\comment_verify_test.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
comment-verify-test-build\comment_verify_test.exe
exit /b %errorlevel%
