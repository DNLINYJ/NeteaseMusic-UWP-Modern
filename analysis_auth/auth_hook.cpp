// Native-only hook entered after .NET Native establishes its P/Invoke frame.
// No managed pointers are dereferenced or retained here.
#include <windows.h>
#undef GetCurrentTime
#include <winrt/base.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.UI.Xaml.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
#include <mutex>
#include <atomic>
#include <optional>
#include <string_view>
#include <memory>
#ifndef NCM_AUTH_STANDALONE_TEST
#include "qr_login.h"
#include "login_ui.h"
#include "../api_research/native/refresh_hook.h"
#include "../api_research/native/refresh_grant.h"
#include "../api_research/native/privilege_content.h"
#include "../api_research/native/play_mode.h"
#include "../api_research/native/startup_media_prime.h"
#include "../desktop_lyric/lyric_bridge.h"
#endif

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Web::Http;
using namespace Windows::UI::Xaml::Controls;
using NativeCall2 = HRESULT(__stdcall*)(void*, void*);

namespace {
struct PendingLogin {
    WebView view{nullptr};
    Uri uri{nullptr};
    apartment_context apartment;
};
std::mutex login_mutex;
std::optional<PendingLogin> pending_login;
bool clearing = false;
std::atomic<uint64_t> auth_epoch{0};
// No identifiers, URLs, cookie names or cookie values are recorded.
std::atomic<uint64_t> counters[9]{};

void delete_music_cookies() {
    // Clear persistent and in-process session cookies explicitly. WebView's
    // ClearTemporaryWebDataAsync is documented for cache/IndexedDB, so it is
    // insufficient by itself as a cookie-deletion operation.
    Windows::Web::Http::Filters::HttpBaseProtocolFilter filter;
    auto manager = filter.CookieManager();
    for (auto url :
         {L"https://music.163.com/", L"https://music.163.com/api/sns/authorize", L"https://music.163.com/back/qq",
          L"https://music.163.com/back/weibo", L"https://music.163.com/back/weichat", L"https://music.163.com/back/sns",
          L"http://music.163.com/", L"http://music.163.com/back/weibo", L"http://music.163.com/back/weichat",
          L"http://music.163.com/back/sns"}) {
        for (auto const& cookie : manager.GetCookies(Uri(url))) {
            // The prior successful QQ experiment retained this non-session marker.
            // Clear all other music-domain cookies, including stale MUSIC_* variants.
            if (cookie.Name() == L"NMTID") continue;
            manager.DeleteCookie(cookie);
            counters[6].fetch_add(1, std::memory_order_relaxed);
        }
    }
}

bool is_login(Uri const& uri) {
    if (!uri) return false;
    if (uri.SchemeName() != L"https" && uri.SchemeName() != L"http") return false;
    if (uri.Host() != L"music.163.com") return false;
    if (uri.Path() != L"/api/sns/authorize") return false;
    // Binding an additional account requires the existing authenticated cookie.
    // Only an explicitly requested fresh login may discard the old web session.
    for (auto const& item : uri.QueryParsed()) {
        if (item.Name() == L"callbackType") return item.Value() == L"Login";
    }
    return false;
}

void login_failure(WebView const& view) noexcept {
    OutputDebugStringW(L"NcmModern: WebView login session reset failed.\n");
    try {
        view.NavigateToString(L"<!doctype html><meta charset=utf-8><body style='font:16px sans-serif;padding:24px'>"
                              L"<p>无法准备新的登录会话。请关闭并重新打开应用后重试。</p></body>");
    } catch (...) {}
}

#ifndef NCM_AUTH_STANDALONE_TEST
// Observe the real server callback on this login WebView. The original
// NavigationCompleted handler still owns authentication and account setup.
void observe_server_login(WebView const& view, uint64_t epoch) {
    struct Registration {
        weak_ref<WebView> view;
        event_token navigation{}, unload{};
        void close() noexcept {
            try {
                if (auto live = view.get()) {
                    live.NavigationCompleted(navigation);
                    live.Unloaded(unload);
                }
            } catch (...) {}
        }
    };
    auto listener = std::make_shared<Registration>();
    listener->view = make_weak(view);
    listener->navigation = view.NavigationCompleted([listener, epoch](auto const&, auto const& event) noexcept {
        try {
            if (epoch != auth_epoch.load()) {
                listener->close();
                return;
            }
            auto uri = event.Uri();
            const bool schemeOk = uri && ((uri.SchemeName() == L"https" && uri.Port() == 443) ||
                                          (uri.SchemeName() == L"http" && uri.Port() == 80));
            if (!event.IsSuccess() || !schemeOk || uri.Host() != L"music.163.com" || uri.Path() != L"/back/sns") return;
            bool success = false, login = false;
            for (auto const& field : uri.QueryParsed()) {
                if (field.Name() == L"code") success = field.Value() == L"200";
                if (field.Name() == L"callbackType") login = field.Value() == L"Login";
            }
            if (success && login) ncm::CaptureGrantAtVerifiedLogin(epoch);
            listener->close();
        } catch (...) {}
    });
    listener->unload = view.Unloaded([listener](auto const&, auto const&) noexcept { listener->close(); });
}
#endif

fire_and_forget reset_then_navigate() {
    // Serializes app-wide clearing. A second click replaces the pending target;
    // it cannot clear a session after a newer navigation has started.
    std::optional<PendingLogin> target;
    bool failed = false;
    try {
        counters[2].fetch_add(1, std::memory_order_relaxed);
        OutputDebugStringW(L"NcmModern: preparing a fresh WebView login session.\n");
        delete_music_cookies();
        co_await WebView::ClearTemporaryWebDataAsync();
        delete_music_cookies();
        counters[3].fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard lock(login_mutex);
            target = std::move(pending_login);
            pending_login.reset();
        }
        if (target) {
            co_await target->apartment;
#ifndef NCM_AUTH_STANDALONE_TEST
            observe_server_login(target->view, auth_epoch.load());
            const bool autoQr = NcmConsumeAutoQrLogin();
            NcmOfferQrLogin(target->view, target->uri, autoQr);
            if (autoQr) {
                counters[4].fetch_add(1, std::memory_order_relaxed);
                OutputDebugStringW(L"NcmModern: direct native QR login opened.\n");
            } else {
                // Navigate directly: the old UWP helper re-injects its cookie dictionary
                // in NavigateWithHttpRequestMessage. Reusing that request would undo reset.
                target->view.Navigate(target->uri);
                counters[4].fetch_add(1, std::memory_order_relaxed);
                OutputDebugStringW(L"NcmModern: fresh WebView login navigation started.\n");
            }
#else
            // Navigate directly: the old UWP helper re-injects its cookie dictionary
            // in NavigateWithHttpRequestMessage. Reusing that request would undo reset.
            target->view.Navigate(target->uri);
            counters[4].fetch_add(1, std::memory_order_relaxed);
            OutputDebugStringW(L"NcmModern: fresh WebView login navigation started.\n");
#endif
        }
    } catch (...) {
        counters[5].fetch_add(1, std::memory_order_relaxed);
        counters[7].store(static_cast<uint32_t>(to_hresult()), std::memory_order_relaxed);
        failed = true;
        {
            std::lock_guard lock(login_mutex);
            if (!target) {
                target = std::move(pending_login);
                pending_login.reset();
            }
        }
    }
    if (failed && target) {
        try {
            co_await target->apartment;
            login_failure(target->view);
        } catch (...) {}
    }
    bool again = false;
    {
        std::lock_guard lock(login_mutex);
        again = pending_login.has_value();
        clearing = again;
    }
    if (again) reset_then_navigate();
}
} // namespace

extern "C" __declspec(dllexport) HRESULT __stdcall NcmDispatch2(void* self, void* argument, NativeCall2 original,
                                                                uintptr_t slot) noexcept {
    counters[0].fetch_add(1, std::memory_order_relaxed);
#ifndef NCM_AUTH_STANDALONE_TEST
    ncm::EnsurePlayModeInitialized();
    ncm::TryPrimeBackgroundMediaPlayerOnUiThread(slot);
    ncm::lyric::NotifyDesktopLyricUiHeartbeat(slot);
    ncm::TryEnsureLoginUiHooked();
    if (const auto settingsGen = NcmPlayModeCounters[3].load(std::memory_order_relaxed)) {
        ncm::NotifySettingsViewOpened(settingsGen);
    }
    if (slot == 6 && self && argument && original) {
        bool bmpHandled = false;
        auto bmpResult = ncm::DispatchBackgroundMediaPlayerCurrent(self, argument, original, &bmpHandled);
        if (bmpHandled) return bmpResult;
        bool qrHandled = false;
        auto qrResult = NcmDispatchQrCompletedUri(self, argument, original, static_cast<unsigned>(slot), &qrHandled);
        if (qrHandled) return qrResult;
        bool handled = false;
        auto result = NcmDispatchPrivilegeContent(self, argument, original, static_cast<unsigned>(slot), &handled);
        if (handled) return result;
    }
    if (slot == 8 && self && argument && original) {
        bool handled = false;
        auto result = NcmDispatchResponseHeaders(self, argument, original, static_cast<unsigned>(slot), &handled);
        if (handled) return result;
    }
#endif
    if (!self || !argument || (slot != 18 && slot != 42)) return original(self, argument);
    try {
        // Query the precise interface first. Never interpret an arbitrary method
        // argument as a COM object: this dispatcher also handles primitive setters.
        auto unknown = static_cast<::IUnknown*>(self);
        WebView view{nullptr};
        Uri uri{nullptr};
        if (slot == 18) {
            auto iface = try_capture<IWebView>([&](auto iid, auto out) { return unknown->QueryInterface(iid, out); });
            if (!iface || get_abi(iface) != self) return original(self, argument);
            view = iface.as<WebView>();
            uri = try_capture<Uri>(
                [&](auto iid, auto out) { return static_cast<::IUnknown*>(argument)->QueryInterface(iid, out); });
        } else {
            auto iface = try_capture<IWebView2>([&](auto iid, auto out) { return unknown->QueryInterface(iid, out); });
            if (!iface || get_abi(iface) != self) return original(self, argument);
            view = iface.as<WebView>();
            auto request = try_capture<HttpRequestMessage>(
                [&](auto iid, auto out) { return static_cast<::IUnknown*>(argument)->QueryInterface(iid, out); });
            if (request) uri = request.RequestUri();
        }
        if (!is_login(uri)) return original(self, argument);
        counters[1].fetch_add(1, std::memory_order_relaxed);
        counters[8].store(static_cast<uint32_t>(view.ExecutionMode()) + 1u, std::memory_order_relaxed);
        auth_epoch.fetch_add(1, std::memory_order_relaxed);
#ifndef NCM_AUTH_STANDALONE_TEST
        NcmRefreshBeginLogin();
        ncm::BeginGrantLogin(auth_epoch.load());
#endif
        if (uri.SchemeName() != L"https") {
            std::wstring url(uri.AbsoluteUri());
            url.replace(0, url.find(L':'), L"https");
            uri = Uri(url);
        }
        bool launch = false;
        {
            std::lock_guard lock(login_mutex);
            pending_login.emplace(PendingLogin{view, uri, apartment_context{}});
            if (!clearing) {
                clearing = true;
                launch = true;
            }
        }
        if (launch) reset_then_navigate();
        return S_OK;
    } catch (...) {
        // Fail open only if interception itself was not established. Original
        // navigation still provides the existing app's normal error handling.
        return original(self, argument);
    }
}

// 0 dispatches, 1 fresh login matches, 2 resets started, 3 resets completed,
// 4 navigations started, 5 failures, 6 deleted cookies, 7 last failure HRESULT,
// 8 last WebView execution mode plus one (zero means not observed).
extern "C" __declspec(dllexport) uint64_t __stdcall NcmAuthCounter(uint32_t index) noexcept {
    return index < 9 ? counters[index].load(std::memory_order_relaxed) : 0;
}

// A refresh operation must discard its result if this value changed since launch:
// otherwise a late refresh can resurrect the previous session during a new login.
extern "C" __declspec(dllexport) uint64_t __stdcall NcmAuthEpoch() noexcept {
    return auth_epoch.load(std::memory_order_relaxed);
}

extern "C" std::uint64_t NcmBeginQrLoginEpoch() noexcept {
    try {
        auto epoch = auth_epoch.fetch_add(1, std::memory_order_relaxed) + 1;
#ifndef NCM_AUTH_STANDALONE_TEST
        NcmRefreshBeginLogin();
        ncm::BeginGrantLogin(epoch);
#endif
        delete_music_cookies();
        return epoch;
    } catch (...) {
        counters[5].fetch_add(1, std::memory_order_relaxed);
        counters[7].store(static_cast<uint32_t>(to_hresult()), std::memory_order_relaxed);
        return 0;
    }
}

extern "C" std::uint64_t NcmBeginNativeLoginEpoch() noexcept {
    try {
        auto epoch = auth_epoch.fetch_add(1, std::memory_order_relaxed) + 1;
#ifndef NCM_AUTH_STANDALONE_TEST
        NcmRefreshBeginLogin();
        ncm::BeginGrantLogin(epoch);
#endif
        delete_music_cookies();
        return epoch;
    } catch (...) {
        return auth_epoch.load(std::memory_order_relaxed);
    }
}
