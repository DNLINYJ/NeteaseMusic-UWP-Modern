@echo off
setlocal
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist expired-test-build mkdir expired-test-build
cl /nologo /MP4 /std:c++20 /EHsc /utf-8 /W4 /O2 /MD /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" expired_request.cpp expired_request_test.cpp refresh_core.cpp privilege_content.cpp playlist_core.cpp /Fo"expired-test-build\\" /Fe"expired-test-build\expired_request_test.exe" /link windowsapp.lib
if errorlevel 1 exit /b 1
expired-test-build\expired_request_test.exe
exit /b %errorlevel%
