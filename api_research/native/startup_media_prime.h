#pragma once
#include <Windows.h>
#include <atomic>
#include <cstdint>

extern "C" {
extern __declspec(dllexport) std::atomic<std::uint64_t> NcmStartupMediaCounters[6];
// [0] attempts, [1] allowedUnconstrained, [2] allowedFallback, [3] denied, [4] revoked, [5] lastHresult
extern __declspec(dllexport) std::atomic<std::uint64_t> NcmKeepAliveCounters[6];
}

namespace ncm {

using NativeDispatch2Fn = HRESULT(__stdcall*)(void*, void*);

// Call on the UI thread (once CoreWindow is visible) to prime Windows's
// BackgroundMediaPlayer singleton before InitializeDelay touches it on a
// background thread, preventing the Windows g_cs <-> UI-ASTA AB-BA deadlock.
void TryPrimeBackgroundMediaPlayerOnUiThread(uintptr_t slot) noexcept;

// Fallback guard for slot==6 (IBackgroundMediaPlayerStatics::get_Current):
// if a background thread reaches get_Current() before priming finished,
// route first-time initialization onto the UI thread without holding g_cs.
HRESULT DispatchBackgroundMediaPlayerCurrent(void* self, void* argument, NativeDispatch2Fn original,
                                             bool* handled) noexcept;

} // namespace ncm
