#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <appmodel.h>
#include <shobjidl.h>
#include <tlhelp32.h>
#include <wrl/client.h>
#include <cstdio>
#include <string>
#include <vector>

using Microsoft::WRL::ComPtr;

namespace {
constexpr wchar_t originalFamily[] = L"1F8B0F94.122165AE053F_yc15719j0dst8";
constexpr wchar_t testFamily[] = L"1F8B0F94.122165AE053F.RebuildTest_yc15719j0dst8";

struct Handle {
    HANDLE value{};
    explicit Handle(HANDLE handle = nullptr) : value(handle) {}
    Handle(Handle const&) = delete;
    Handle& operator=(Handle const&) = delete;
    ~Handle() {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
    }
};

std::wstring Family(HANDLE process) {
    UINT32 length{};
    auto result = GetPackageFamilyName(process, &length, nullptr);
    if (result == APPMODEL_ERROR_NO_PACKAGE) return {};
    if (result != ERROR_INSUFFICIENT_BUFFER) throw HRESULT_FROM_WIN32(result);
    std::vector<wchar_t> buffer(length);
    result = GetPackageFamilyName(process, &length, buffer.data());
    if (result != ERROR_SUCCESS) throw HRESULT_FROM_WIN32(result);
    return buffer.data();
}

void EndInstance(wchar_t const* family) {
    DWORD currentSession{};
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &currentSession)) throw HRESULT_FROM_WIN32(GetLastError());
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (snapshot.value == INVALID_HANDLE_VALUE) throw HRESULT_FROM_WIN32(GetLastError());
    PROCESSENTRY32W entry{sizeof(entry)};
    if (!Process32FirstW(snapshot.value, &entry)) throw HRESULT_FROM_WIN32(GetLastError());
    do {
        if (_wcsicmp(entry.szExeFile, L"NeteaseMusic.exe") != 0) continue;
        DWORD processSession{};
        if (!ProcessIdToSessionId(entry.th32ProcessID, &processSession) || processSession != currentSession) continue;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE,
                                   entry.th32ProcessID));
        if (!process.value) {
            auto error = GetLastError();
            if (error == ERROR_INVALID_PARAMETER) continue; // Exited during enumeration.
            throw HRESULT_FROM_WIN32(error);
        }
        if (WaitForSingleObject(process.value, 0) == WAIT_OBJECT_0) continue;
        if (Family(process.value) != family) continue;
        if (!TerminateProcess(process.value, 0)) {
            auto error = GetLastError();
            if (WaitForSingleObject(process.value, 0) != WAIT_OBJECT_0) throw HRESULT_FROM_WIN32(error);
        }
        if (WaitForSingleObject(process.value, 10000) != WAIT_OBJECT_0) throw HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    } while (Process32NextW(snapshot.value, &entry));
    if (GetLastError() != ERROR_NO_MORE_FILES) throw HRESULT_FROM_WIN32(GetLastError());
}

DWORD Activate(wchar_t const* family) {
    ComPtr<IApplicationActivationManager> manager;
    HRESULT result =
        CoCreateInstance(CLSID_ApplicationActivationManager, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&manager));
    if (FAILED(result)) throw result;
    CoAllowSetForegroundWindow(manager.Get(), nullptr);
    std::wstring application = std::wstring(family) + L"!App";
    DWORD process{};
    result = manager->ActivateApplication(application.c_str(), L"", AO_NONE, &process);
    if (FAILED(result)) throw result;
    return process;
}
} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR commandLine, int) {
    std::wstring arguments(commandLine);
    // The test option is a fixed, separately installed family. Arbitrary targets
    // cannot be supplied on the command line.
    const bool testing = arguments == L"--test";
    if (!arguments.empty() && !testing) return ERROR_BAD_ARGUMENTS;
    auto family = testing ? testFamily : originalFamily;
    auto mutexName = L"Local\\NcmRestart-" + std::wstring(family);
    Handle mutex(CreateMutexW(nullptr, TRUE, mutexName.c_str()));
    if (!mutex.value) return static_cast<int>(GetLastError());
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 0;
    HRESULT result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(result)) return static_cast<int>(result);
    int exitCode = 0;
    try {
        EndInstance(family);
        DWORD process = Activate(family);
        if (!process) throw E_UNEXPECTED;
    } catch (HRESULT error) {
        exitCode = static_cast<int>(error);
        wchar_t message[256]{};
        swprintf_s(message, L"网易云音乐重新启动失败（0x%08X）。\n请确认此版本仍已安装，并在当前 Windows 账号下运行。",
                   static_cast<unsigned>(error));
        if (!testing) MessageBoxW(nullptr, message, L"网易云音乐重新启动", MB_OK | MB_ICONERROR);
    } catch (...) {
        exitCode = static_cast<int>(E_FAIL);
    }
    CoUninitialize();
    return exitCode;
}
