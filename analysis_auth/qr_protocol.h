#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <chrono>
#include <functional>
#include <map>
#include <string>
#include <vector>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>

namespace ncm {
using QrCancelled = std::function<bool()>;
using QrClock = std::function<std::chrono::steady_clock::time_point()>;
struct QrResponse {
    int httpStatus{};
    winrt::Windows::Data::Json::JsonObject body;
    std::vector<std::wstring> setCookies;
    bool bodyEncrypted{false};
};
using QrTransport =
    std::function<QrResponse(std::wstring const& internalPath, winrt::Windows::Data::Json::JsonObject const& data,
                             std::wstring const& explicitCookie, QrCancelled const& cancelled)>;

// Create/check on a background MTA, one Check call at a time per challenge.
// Credentials and QR keys are memory-only; never log or persist these structs.
struct QrChallenge {
    std::wstring key, url;
    std::wstring cookieHeader;
    std::map<std::wstring, std::wstring> latestSetCookies;
    std::vector<std::wstring> refreshGrantCookies;
    QrTransport transport;
    QrClock now;
    std::chrono::steady_clock::time_point expiresAt{}, nextPoll{};
    int lastCode{801};
    bool terminal{false};
};
struct QrCheckResult {
    // 800 expired; 801 waiting; 802 scanned; 803 fully validated login.
    // -1 cancelled; -2 failed; -3 network timeout. Only 803 has legacyJson.
    int code{};
    std::wstring legacyJson;
    std::vector<std::wstring> setCookies;
    std::wstring message;
    unsigned retryAfterMilliseconds{};
    bool polled{false};
    std::vector<std::wstring> refreshGrantCookies;
    int failStage{};
    int bizCode{};
    int httpStatus{};
    std::uint32_t rawCookieCount{};
    bool bodyEncrypted{false};
    HRESULT lastHresult{S_OK};
};
QrTransport MakeQrHttpsTransport();
QrChallenge BeginQrLogin();
QrChallenge BeginQrLogin(QrTransport transport, QrCancelled const& cancelled = {}, QrClock now = {},
                         std::chrono::seconds lifetime = std::chrono::seconds(180));
QrCheckResult CheckQrLogin(QrChallenge& challenge, QrCancelled const& cancelled = {});
// Owner-thread cleanup only. For an in-flight request, signal the thread-safe
// cancelled callback; do not concurrently mutate the challenge.
void CancelQrLogin(QrChallenge& challenge) noexcept;
} // namespace ncm
