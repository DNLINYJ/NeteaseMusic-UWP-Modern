@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b %errorlevel%
if not exist review-test-build mkdir review-test-build
cl /nologo /std:c++20 /EHsc /MD /O2 /utf-8 /D_DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR /DWINRT_LEAN_AND_MEAN /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" test_privilege_review.cpp ..\api_research\native\privilege_content.cpp ..\api_research\native\playlist_core.cpp ..\api_research\native\refresh_core.cpp /Fo"review-test-build\\" /Fe"review-test-build\test_privilege_review.exe" /link windowsapp.lib
if errorlevel 1 exit /b %errorlevel%
review-test-build\test_privilege_review.exe
exit /b %errorlevel%
