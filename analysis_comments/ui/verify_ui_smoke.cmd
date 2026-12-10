@echo off
setlocal
pushd "%~dp0..\.." || exit /b 1
set "verifyOut=analysis_comments\ui\verify-build"
if not exist "%verifyOut%\temp" mkdir "%verifyOut%\temp"
set "TEMP=%CD%\%verifyOut%\temp"
set "TMP=%TEMP%"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 uwp >nul
if errorlevel 1 exit /b %errorlevel%
cl /nologo /MP4 /std:c++20 /EHsc /MD /O2 /utf-8 /DWINAPI_FAMILY=WINAPI_FAMILY_APP /D_CRT_APP ^
 /D_DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR /DWINRT_LEAN_AND_MEAN /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
 api_research\native\comment_verify_ui.cpp api_research\native\comment_verify.cpp ^
 analysis_comments\ui\verify_ui_smoke.cpp analysis_auth\qr_render.cpp analysis_auth\qr\qrcodegen.cpp ^
 /Fo%verifyOut%\ /Fe:%verifyOut%\verify-ui-smoke.exe /link windowsapp.lib /SUBSYSTEM:CONSOLE
if errorlevel 1 exit /b %errorlevel%
for /f "delims=" %%I in ('powershell.exe -NoProfile -Command "(Get-AppxPackage -Name Microsoft.VCLibs.140.00 | Where-Object Architecture -eq X64 | Select-Object -First 1).InstallLocation"') do set "PATH=%%I;%PATH%"
"%verifyOut%\verify-ui-smoke.exe"
if errorlevel 1 exit /b %errorlevel%
link /nologo /DLL /OPT:NOREF /APPCONTAINER /DYNAMICBASE /NXCOMPAT ^
 %verifyOut%\comment_verify_ui.obj %verifyOut%\comment_verify.obj %verifyOut%\qr_render.obj ^
 %verifyOut%\qrcodegen.obj windowsapp.lib /OUT:%verifyOut%\comment-verify-ui.dll
exit /b %errorlevel%
