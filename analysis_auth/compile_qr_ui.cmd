@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 uwp >nul
if not exist qr-build mkdir qr-build
if not exist qr-build\tmp mkdir qr-build\tmp
set TMP=%~dp0qr-build\tmp
set TEMP=%TMP%
cl /nologo /c /std:c++20 /EHsc /MD /O2 /utf-8 /DWINAPI_FAMILY=WINAPI_FAMILY_APP /D_CRT_APP /D_DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR /DWINRT_LEAN_AND_MEAN /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" qr_login.cpp qr_bridge.cpp qr_render.cpp qr\qrcodegen.cpp /Fo"qr-build\\"
