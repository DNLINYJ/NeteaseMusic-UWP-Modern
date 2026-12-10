@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 uwp >nul
if errorlevel 1 exit /b %errorlevel%
if not exist native-build mkdir native-build
cl /nologo /MP4 /LD /W4 /external:anglebrackets /external:W0 /std:c++20 /EHsc /MD /O2 /utf-8 /DWINAPI_FAMILY=WINAPI_FAMILY_APP /D_CRT_APP /D_DISABLE_CONSTEXPR_MUTEX_CONSTRUCTOR /DWINRT_LEAN_AND_MEAN %NCM_NATIVE_DEFINES% /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" ^
 analysis_auth\auth_hook.cpp analysis_auth\login_ui.cpp ^
 analysis_auth\qr_protocol.cpp analysis_auth\qr_bridge.cpp analysis_auth\qr_login.cpp ^
 analysis_auth\qr_render.cpp analysis_auth\qr\qrcodegen.cpp ^
 api_research\native\refresh_core.cpp api_research\native\refresh_hook.cpp ^
 api_research\native\expired_request.cpp api_research\native\expiry_dispatch.cpp ^
 api_research\native\banner_http.cpp api_research\native\comment_http.cpp api_research\native\login_http.cpp api_research\native\song_like_http.cpp ^
 api_research\native\daily_history.cpp api_research\native\daily_history_ui.cpp ^
 api_research\native\play_mode.cpp api_research\native\play_mode_ui.cpp ^
 desktop_lyric\lyric_bridge.cpp desktop_lyric\lyric_ui.cpp ^
 api_research\native\startup_media_prime.cpp ^
 api_research\native\comment_verify.cpp api_research\native\comment_verify_gate.cpp api_research\native\comment_verify_ui.cpp ^
 api_research\native\refresh_grant.cpp api_research\native\web_refresh.cpp ^
 api_research\native\playlist_core.cpp api_research\native\privilege_content.cpp ^
 /Fo"native-build\\" /Fe"native-build\NcmModern.dll" /link windowsapp.lib bcrypt.lib /APPCONTAINER /DYNAMICBASE /NXCOMPAT /IMPLIB:"native-build\NcmModern.lib"
exit /b %errorlevel%
