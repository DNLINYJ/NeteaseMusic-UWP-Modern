#pragma once

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>

// Exported scalar read directly by NeteaseMusic.dll .ncmc stubs (no native calls in GC cooperative mode).
// 1 = enabled (double-click inserts single track after current & plays, or jumps in-place if already queued)
// 0 = disabled (original UWP replace-entire-queue behavior)
extern "C" __declspec(dllexport) std::atomic<std::uint32_t> NcmSinglePlayMode;

// Exported diagnostics counters:
// [0] interceptedDoubleClicks  (PlaySongs -> PlaySong -> mode=2 upgrades)
// [1] jumpedExistingCount      (already in current play queue, jumped to existing position)
// [2] insertedNextCount        (not in queue, inserted after current track & played immediately)
// [3] settingsViewOpens        (AppSettingsView.InitializeComponent completions)
// [4] settingsTogglesAttached  (Settings UI ToggleSwitch injections)
// [5] settingsToggleChanges    (user toggles flipped in Settings)
// [6] lastSettingsAttachStage  (1=noWindow, 2=noAnchor, 3=noParentPanel, 4=attached, 5=alreadyAttached)
// [7] errors                   (unexpected exceptions in play-mode settings/UI)
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmPlayModeCounters[8];

namespace ncm {

inline constexpr wchar_t PlayModeSettingsContainer[] = L"ncm_modern_settings";
inline constexpr wchar_t DoubleClickSingleKey[] = L"double_click_single_play";

// Pure testable helpers
bool ResolveDoubleClickSingleSetting(std::optional<bool> storedValue) noexcept;
std::uint32_t EncodeDoubleClickSingleMode(bool enabled) noexcept;
bool ShouldDispatchSettingsGeneration(std::uint64_t currentGen, std::uint64_t& lastHandledGen) noexcept;

// Runtime state & persistence
void EnsurePlayModeInitialized() noexcept;
bool IsDoubleClickSingleEnabled() noexcept;
void SetDoubleClickSingleEnabled(bool enabled) noexcept;
void NotifySettingsViewOpened(std::uint64_t generation) noexcept;

// UI injection (implemented in play_mode_ui.cpp, stubbed in play_mode_ui_stub.cpp for console tests)
void SchedulePlayModeSettingsUi() noexcept;

} // namespace ncm
