#pragma once

#include "lyric_ipc.h"
#include <atomic>
#include <cstdint>

extern "C" {
__declspec(dllexport) extern ncm::lyric::TrackSnapshot NcmLyricTrackSnapshot;
// [0]=enabled, [1]=trackChangesObserved, [2]=lyricsFetchedOk, [3]=lyricsCacheHits,
// [4]=lyricsFetchErrors, [5]=fullTrustLaunchCalls, [6]=lastFullTrustHr, [7]=ipcReady,
// [8]=commandsHandled, [9]=bottomBtnAttached, [10]=settingsToggleAttached, [11]=errors
__declspec(dllexport) extern std::atomic<std::uint64_t> NcmDesktopLyricCounters[12];
}

namespace ncm::lyric {

void EnsureDesktopLyricInitialized() noexcept;
bool IsDesktopLyricEnabled() noexcept;
void SetDesktopLyricEnabled(bool enabled) noexcept;
void ToggleDesktopLyricEnabled() noexcept;
void NotifyDesktopLyricUiHeartbeat(std::uintptr_t slot) noexcept;

} // namespace ncm::lyric
