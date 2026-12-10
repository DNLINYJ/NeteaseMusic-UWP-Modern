#pragma once
#include "refresh_core.h"
#include <optional>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Storage.Streams.h>

namespace ncm {
// The response remains readable, including unknown-length and oversized streams.
std::optional<winrt::Windows::Storage::Streams::IBuffer>
ReadBoundedBody(winrt::Windows::Web::Http::HttpResponseMessage const& response, std::uint32_t limit);
// Supplied only by the refresh coordinator after a successful response from
// the issuer using the grant bound to this login and this refresh path.
struct ExpiredReadRenewal {
    std::wstring storedBefore;
    std::wstring newCookieHeader;
    std::vector<std::wstring> acceptedSetCookies;
    // Only supplied by the coordinator for a recent, issuer-confirmed
    // rotation whose successor is now the old application's authority.
    std::wstring committedSourceHash, committedSuccessorHash;
};

enum class ExpiryReadEvent : unsigned {
    EligibleRead,
    ExpiredResponse,
    SessionMismatch,
    RefreshUnavailable,
    ReplayAttempt,
    ReplayRejected,
    Recovered,
    RecoveredWithRotatedToken,
    InspectionFailure
};

struct ExpiryRecoveryCallbacks {
    // Capture the login epoch at send time. This predicate must also return
    // false on cancellation, logout, account switch, or changed authority.
    std::function<bool(std::wstring const& oldAccessToken)> isCurrent;
    // Single-flight across requests in the same session is the responsibility
    // of the refresh coordinator. An absent/rejected grant returns nullopt.
    std::function<std::optional<ExpiredReadRenewal>(std::wstring const& oldAccessToken)> renewWithGrant;
    std::function<winrt::Windows::Web::Http::HttpResponseMessage(winrt::Windows::Web::Http::HttpRequestMessage const&)>
        replay;
    std::function<void(ExpiryReadEvent)> onEvent;
    // Production chooses one response to carry the replacement snapshot
    // after rechecking authoritative state. Standalone transports may use
    // the default immediate snapshot handoff.
    bool coordinatedDelivery{};
};

bool IsRecoverableRead(winrt::Windows::Web::Http::HttpRequestMessage const& request) noexcept;
// Call on a background MTA, before the managed response adapter consumes
// headers or content. A successful replay returns the genuine server response
// with the cookie snapshot for the original CookieService. All errors retain
// the original response object and its buffered body.
winrt::Windows::Web::Http::HttpResponseMessage
TryRecoverExpiredRead(winrt::Windows::Web::Http::HttpResponseMessage const& original,
                      ExpiryRecoveryCallbacks const& callbacks) noexcept;
} // namespace ncm
