@echo off
call "D:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /c /std:c++20 /EHsc /MD /O2 /utf-8 /DWINAPI_FAMILY=WINAPI_FAMILY_APP /DWINRT_LEAN_AND_MEAN /I"D:\Windows Kits\10\Include\10.0.26100.0\cppwinrt" auth_hook.cpp /Foauth_hook.obj
