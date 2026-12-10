#pragma once
#include "../api_research/native/refresh_core.h"
#include <winrt/Windows.Web.Http.h>
#include <functional>
#include <vector>
namespace ncm {
using QrCookie = winrt::Windows::Web::Http::HttpCookie;
enum class QrCleanupResult { Empty, Acknowledged, RolledBack, Failed };
// Injected readers make cleanup testable without the installed app or cookie jar.
// Call from the QR UI apartment. Credentials stay in the supplied in-memory vector.
inline QrCleanupResult CleanupQrCookies(std::vector<QrCookie>& owned,
                                        std::function<std::wstring()> const& readPersisted,
                                        std::function<std::vector<QrCookie>()> const& readCurrent,
                                        std::function<void(QrCookie const&)> const& erase) noexcept {
    if (owned.empty()) return QrCleanupResult::Empty;
    try {
        std::wstring expected;
        for (auto const& cookie : owned)
            if (cookie.Name() == L"MUSIC_U") expected = cookie.Value();
        try {
            auto pairs = ParseCookieHeader(NormalizeStoredCookieHeader(readPersisted()));
            if (auto user = pairs.find(L"MUSIC_U");
                !expected.empty() && user != pairs.end() && user->second == expected) {
                owned.clear();
                return QrCleanupResult::Acknowledged;
            }
        } catch (...) {} // Unconfirmed persistence never counts as a successful handoff.
        for (auto const& current : readCurrent())
            for (auto const& own : owned) {
                if (current.Name() == own.Name() && current.Domain() == own.Domain() && current.Path() == own.Path() &&
                    current.Value() == own.Value()) {
                    erase(current);
                    break;
                }
            }
        owned.clear();
        return QrCleanupResult::RolledBack;
    } catch (...) {
        return QrCleanupResult::Failed;
    }
}
} // namespace ncm
