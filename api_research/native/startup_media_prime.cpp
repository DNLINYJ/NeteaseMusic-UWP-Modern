#include "startup_media_prime.h"
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.Media.Playback.h>
#include <winrt/Windows.UI.Core.h>
#include <mutex>

using namespace winrt;
using namespace winrt::Windows::ApplicationModel::Core;
using namespace winrt::Windows::Media::Playback;
using namespace winrt::Windows::UI::Core;

// [0] uiPrimed, [1] bgDeferredToUi, [2] primeSucceeded, [3] primeErrors,
// [4] lastPrimeHresult, [5] primeStage (0=init,1=ui_visible,2=calling,3=ok,4=err)
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmStartupMediaCounters[6]{};

namespace ncm {
namespace {

// 0 = unprimed, 1 = priming in progress, 2 = done (succeeded or gave up)
std::atomic<int> g_primeState{0};
std::atomic<bool> g_bgDispatchRequested{false};
std::once_flag g_eventOnce;
HANDLE g_primeDoneEvent = nullptr;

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
    if (g_primeState.load(std::memory_order_acquire) != 0) return;
    if (slot != 6 && slot != 8 && slot != 11) return;
    try {
        auto cw = CoreWindow::GetForCurrentThread();
        if (!cw || !cw.Visible()) return;
        NcmStartupMediaCounters[5].store(1, std::memory_order_relaxed);
        int expected = 0;
        if (!g_primeState.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) return;
        PrimeCurrentOnUiThread();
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
