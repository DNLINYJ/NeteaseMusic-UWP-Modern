#include "startup_media_prime.h"
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.ApplicationModel.ExtendedExecution.Foreground.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Media.Playback.h>
#include <winrt/Windows.UI.Core.h>
#include <mutex>
#include <string>
#include <string_view>

using namespace winrt;
using namespace winrt::Windows::ApplicationModel::Core;
using namespace winrt::Windows::ApplicationModel::ExtendedExecution::Foreground;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::Media::Playback;
using namespace winrt::Windows::UI::Core;

// [0] uiPrimed, [1] bgDeferredToUi, [2] primeSucceeded, [3] primeErrors,
// [4] lastPrimeHresult, [5] primeStage (0=init,1=ui_visible,2=calling,3=ok,4=err)
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmStartupMediaCounters[6]{};
// [0] attempts, [1] allowedUnconstrained, [2] allowedFallback, [3] denied, [4] revoked, [5] lastHresult
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmKeepAliveCounters[6]{};

namespace ncm {
namespace {

// 0 = unprimed, 1 = priming in progress, 2 = done (succeeded or gave up)
std::atomic<int> g_primeState{0};
std::atomic<bool> g_bgDispatchRequested{false};
std::once_flag g_eventOnce;
HANDLE g_primeDoneEvent = nullptr;

struct KeepAliveHolder {
    std::mutex mutex;
    ExtendedExecutionForegroundSession session{nullptr};
    winrt::event_token revokedToken{};
    bool active{false};
    bool closed{false};
};

std::atomic<bool> g_keepAliveHooked{false};
std::atomic<bool> g_keepAliveRequesting{false};
std::once_flag g_keepAliveHolderOnce;
KeepAliveHolder* g_keepAliveHolder = nullptr;

KeepAliveHolder& GetKeepAliveHolder() noexcept {
    std::call_once(g_keepAliveHolderOnce, [] { g_keepAliveHolder = new KeepAliveHolder(); });
    return *g_keepAliveHolder;
}

bool IsForegroundNeteaseProcess() noexcept {
    static const bool isMain = []() noexcept {
        wchar_t exePath[MAX_PATH]{};
        const DWORD n = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return false;
        std::wstring_view sv(exePath, n);
        const auto slash = sv.find_last_of(L"\\/");
        if (slash != std::wstring_view::npos) sv.remove_prefix(slash + 1);
        return _wcsicmp(std::wstring(sv).c_str(), L"NeteaseMusic.exe") == 0;
    }();
    return isMain;
}

void ReleaseKeepAliveSessionLocked(KeepAliveHolder& holder) noexcept {
    if (holder.session) {
        try {
            if (holder.revokedToken) {
                holder.session.Revoked(holder.revokedToken);
                holder.revokedToken = {};
            }
            holder.session.Close();
        } catch (...) {}
        holder.session = nullptr;
    }
    holder.active = false;
}

fire_and_forget RequestKeepAliveSessionAsync() {
    auto& holder = GetKeepAliveHolder();
    {
        std::lock_guard lock(holder.mutex);
        if (holder.closed || holder.active) co_return;
    }
    if (g_keepAliveRequesting.exchange(true, std::memory_order_acq_rel)) co_return;
    struct ClearRequesting {
        ~ClearRequesting() { g_keepAliveRequesting.store(false, std::memory_order_release); }
    } guard;

    NcmKeepAliveCounters[0].fetch_add(1, std::memory_order_relaxed);
    const ExtendedExecutionForegroundReason reasons[] = {
        ExtendedExecutionForegroundReason::Unconstrained,
        ExtendedExecutionForegroundReason::BackgroundAudio,
    };
    for (std::size_t i = 0; i < std::size(reasons); ++i) {
        ExtendedExecutionForegroundSession candidate{nullptr};
        winrt::event_token token{};
        try {
            candidate = ExtendedExecutionForegroundSession();
            candidate.Reason(reasons[i]);
            candidate.Description(L"Keep NetEase Cloud Music playback and desktop lyrics active while minimized");
            token = candidate.Revoked(
                [&holder, raw = get_abi(candidate)](IInspectable const&,
                                                    ExtendedExecutionForegroundRevokedEventArgs const&) noexcept {
                    NcmKeepAliveCounters[4].fetch_add(1, std::memory_order_relaxed);
                    std::lock_guard lock(holder.mutex);
                    if (holder.session && get_abi(holder.session) == raw) {
                        ReleaseKeepAliveSessionLocked(holder);
                    }
                });
            auto result = co_await candidate.RequestExtensionAsync();
            if (result == ExtendedExecutionForegroundResult::Allowed) {
                std::lock_guard lock(holder.mutex);
                if (holder.closed) {
                    try {
                        candidate.Revoked(token);
                        candidate.Close();
                    } catch (...) {}
                    co_return;
                }
                ReleaseKeepAliveSessionLocked(holder);
                holder.session = std::move(candidate);
                holder.revokedToken = token;
                holder.active = true;
                NcmKeepAliveCounters[i == 0 ? 1 : 2].fetch_add(1, std::memory_order_relaxed);
                NcmKeepAliveCounters[5].store(0, std::memory_order_relaxed);
                co_return;
            }
            try {
                candidate.Revoked(token);
                candidate.Close();
            } catch (...) {}
        } catch (...) {
            NcmKeepAliveCounters[5].store(static_cast<std::uint32_t>(to_hresult()), std::memory_order_relaxed);
            if (candidate) {
                try {
                    if (token) candidate.Revoked(token);
                    candidate.Close();
                } catch (...) {}
            }
        }
    }
    NcmKeepAliveCounters[3].fetch_add(1, std::memory_order_relaxed);
}

void TryEnsureKeepAliveOnUiThread(CoreWindow const& cw) noexcept {
    if (!IsForegroundNeteaseProcess()) return;
    bool expected = false;
    if (!g_keepAliveHooked.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return;
    try {
        (void)GetKeepAliveHolder();
        cw.VisibilityChanged([](CoreWindow const&, VisibilityChangedEventArgs const& args) noexcept {
            if (!args.Visible()) return;
            try {
                auto& holder = GetKeepAliveHolder();
                bool needAcquire = false;
                {
                    std::lock_guard lock(holder.mutex);
                    needAcquire = !holder.closed && !holder.active;
                }
                if (needAcquire) RequestKeepAliveSessionAsync();
            } catch (...) {}
        });
        cw.Closed([](CoreWindow const&, CoreWindowEventArgs const&) noexcept {
            try {
                auto& holder = GetKeepAliveHolder();
                std::lock_guard lock(holder.mutex);
                holder.closed = true;
                ReleaseKeepAliveSessionLocked(holder);
            } catch (...) {}
        });
        if (auto dispatcher = cw.Dispatcher()) {
            dispatcher.RunAsync(CoreDispatcherPriority::Normal, []() noexcept {
                try {
                    RequestKeepAliveSessionAsync();
                } catch (...) {}
            });
        }
    } catch (...) {
        g_keepAliveHooked.store(false, std::memory_order_release);
    }
}

HANDLE PrimeDoneEvent() noexcept {
    std::call_once(g_eventOnce, [] {
        g_primeDoneEvent = CreateEventExW(nullptr, nullptr, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
    });
    return g_primeDoneEvent;
}

void MarkPrimeDone(bool ok, HRESULT hr) noexcept {
    if (ok) {
        NcmStartupMediaCounters[2].fetch_add(1, std::memory_order_relaxed);
        NcmStartupMediaCounters[5].store(3, std::memory_order_relaxed);
    } else {
        NcmStartupMediaCounters[3].fetch_add(1, std::memory_order_relaxed);
        NcmStartupMediaCounters[4].store(static_cast<std::uint32_t>(hr), std::memory_order_relaxed);
        NcmStartupMediaCounters[5].store(4, std::memory_order_relaxed);
    }
    g_primeState.store(2, std::memory_order_release);
    if (auto ev = PrimeDoneEvent()) SetEvent(ev);
}

void PrimeCurrentOnUiThread() noexcept {
    NcmStartupMediaCounters[5].store(2, std::memory_order_relaxed);
    try {
        auto player = BackgroundMediaPlayer::Current();
        NcmStartupMediaCounters[0].fetch_add(1, std::memory_order_relaxed);
        MarkPrimeDone(player != nullptr, player ? S_OK : E_POINTER);
    } catch (...) {
        MarkPrimeDone(false, to_hresult());
    }
}

bool IsBackgroundMediaPlayerStatics(void* self) noexcept {
    if (!self) return false;
    void* queried = nullptr;
    constexpr winrt::guid iid = winrt::guid_of<IBackgroundMediaPlayerStatics>();
    auto hr = static_cast<::IUnknown*>(self)->QueryInterface(reinterpret_cast<GUID const&>(iid), &queried);
    if (FAILED(hr) || !queried) return false;
    static_cast<::IUnknown*>(queried)->Release();
    return queried == self;
}

} // namespace

void TryPrimeBackgroundMediaPlayerOnUiThread(uintptr_t slot) noexcept {
    const bool needPrime = g_primeState.load(std::memory_order_acquire) == 0;
    const bool needKeepAlive = !g_keepAliveHooked.load(std::memory_order_acquire);
    if (!needPrime && !needKeepAlive) return;
    if (slot != 6 && slot != 8 && slot != 11) return;
    try {
        auto cw = CoreWindow::GetForCurrentThread();
        if (!cw || !cw.Visible()) return;
        if (needKeepAlive) TryEnsureKeepAliveOnUiThread(cw);
        if (needPrime) {
            NcmStartupMediaCounters[5].store(1, std::memory_order_relaxed);
            int expected = 0;
            if (g_primeState.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
                PrimeCurrentOnUiThread();
            }
        }
    } catch (...) {
        // Non-fatal: leave unprimed if CoreWindow query wasn't ready yet.
    }
}

HRESULT DispatchBackgroundMediaPlayerCurrent(void* self, void* argument, NativeDispatch2Fn original,
                                             bool* handled) noexcept {
    if (handled) *handled = false;
    if (g_primeState.load(std::memory_order_acquire) >= 2) return S_OK;
    if (!self || !argument || !original) return S_OK;
    if (!IsBackgroundMediaPlayerStatics(self)) return S_OK;

    if (handled) *handled = true;

    // On UI thread: call original directly; once done, unblock any waiting worker.
    CoreWindow cw{nullptr};
    try {
        cw = CoreWindow::GetForCurrentThread();
    } catch (...) {}
    if (cw) {
        int expected = 0;
        const bool owner = g_primeState.compare_exchange_strong(expected, 1, std::memory_order_acq_rel);
        HRESULT hr = original(self, argument);
        if (owner) {
            NcmStartupMediaCounters[0].fetch_add(1, std::memory_order_relaxed);
            MarkPrimeDone(SUCCEEDED(hr), hr);
        } else if (g_primeState.load(std::memory_order_acquire) < 2 && SUCCEEDED(hr)) {
            MarkPrimeDone(true, hr);
        }
        return hr;
    }

    // Background thread before UI priming finished: dispatch priming onto UI
    // thread while NOT holding BackgroundMediaPlayer.dll's g_cs, then wait.
    NcmStartupMediaCounters[1].fetch_add(1, std::memory_order_relaxed);
    HANDLE ev = PrimeDoneEvent();
    if (!g_bgDispatchRequested.exchange(true, std::memory_order_acq_rel)) {
        try {
            auto dispatcher = CoreApplication::MainView().Dispatcher();
            if (dispatcher) {
                dispatcher.RunAsync(CoreDispatcherPriority::High, []() noexcept {
                    int expected = 0;
                    if (g_primeState.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
                        PrimeCurrentOnUiThread();
                    } else if (g_primeState.load(std::memory_order_acquire) >= 2) {
                        if (auto e = PrimeDoneEvent()) SetEvent(e);
                    }
                });
            } else {
                MarkPrimeDone(false, E_FAIL);
            }
        } catch (...) {
            MarkPrimeDone(false, to_hresult());
        }
    }
    if (ev && g_primeState.load(std::memory_order_acquire) < 2) {
        WaitForSingleObjectEx(ev, 10000, FALSE);
    }
    return original(self, argument);
}

} // namespace ncm
