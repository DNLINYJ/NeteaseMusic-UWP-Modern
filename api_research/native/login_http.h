#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include <atomic>
#include <cstdint>
#include <string>
#include <winrt/Windows.Web.Http.h>

// Non-secret login adapter diagnostics:
// 0 emailConverted, 1 phonePrepared, 2 smsLoginUsed, 3 responsesObserved,
// 4 lastHttpStatus, 5 lastBizCode, 6 loginSucceeded, 7 smsSentAttempts,
// 8 smsSentOk, 9 redundantDeletesCleaned, 10 errors.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmLoginCounters[16];

namespace ncm {
enum class LoginOperation : unsigned { None = 0, Email = 1, Phone = 2 };

struct SmsSendResult {
    int httpStatus{};
    int bizCode{};
    std::wstring message;
};

LoginOperation IdentifyLoginRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
winrt::Windows::Web::Http::HttpRequestMessage
PrepareLoginRequest(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
void ObserveLoginResponse(LoginOperation operation, winrt::Windows::Web::Http::HttpResponseMessage const& response,
                          winrt::Windows::Web::Http::HttpRequestMessage const& sourceRequest) noexcept;

// Memory-only SMS verification login state (wiped on clear/success/unload).
void SetPendingSmsLogin(std::wstring const& phone, std::wstring const& captcha) noexcept;
void ClearPendingSmsLogin() noexcept;
bool HasPendingSmsLogin(std::wstring const& phone) noexcept;

// Official NetEase SMS verification code request (/eapi/sms/captcha/sent).
// Isolated HttpClient (NoCookies/NoCache); never touches app session cookies.
SmsSendResult SendSmsCaptchaSync(std::wstring const& phone, std::wstring const& ctcode = L"86") noexcept;

// Unit-testable helper: removes redundant cross-domain deletion records from a
// Set-Cookie header when a live non-erased record for the same name is present.
std::wstring CleanRedundantLoginSetCookieDeletions(std::wstring const& rawHeader);
} // namespace ncm
