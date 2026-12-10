@echo off
setlocal
cd /d "%~dp0"
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul
if errorlevel 1 exit /b %errorlevel%
if not exist lyric-core-test-build mkdir lyric-core-test-build
cl /nologo /W4 /external:anglebrackets /external:W0 /std:c++20 /EHsc /MD /O2 /utf-8 ^
 lrc_parser.cpp test_lyric_core.cpp ^
 /Fo"lyric-core-test-build\\" /Fe"lyric-core-test-build\test_lyric_core.exe"
if errorlevel 1 exit /b %errorlevel%
lyric-core-test-build\test_lyric_core.exe
exit /b %errorlevel%
