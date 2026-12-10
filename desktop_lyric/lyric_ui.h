#pragma once

#include <winrt/Windows.UI.Xaml.Controls.h>
#include <cstdint>

namespace ncm::lyric {

// Attach the bottom-bar "词" toggle button to PlayerActionControl when ready.
void TryEnsureBottomBarButtonAttached() noexcept;

// Sync both bottom-bar "词" button and Settings toggle visual state with IsDesktopLyricEnabled().
void SyncDesktopLyricUiVisuals() noexcept;

// Invoke transport buttons in PlayerActionControl (0=Prev, 1=PlayPause, 2=Next).
// Returns true if dispatched/invoked.
void DispatchTransportButtonClick(int buttonIndex) noexcept;

// Attach a matching right-aligned "桌面歌词" ToggleSwitch row inside AppSettingsView.
void AttachDesktopLyricSettingsRow(winrt::Windows::UI::Xaml::Controls::StackPanel const& settingsPanel,
                                   std::uint32_t insertAt, winrt::Windows::UI::Xaml::FrameworkElement const& anchorRow,
                                   winrt::Windows::UI::Xaml::Controls::ToggleSwitch const& siblingToggle,
                                   winrt::Windows::UI::Xaml::Controls::TextBlock const& anchor,
                                   winrt::Windows::UI::Xaml::Controls::TextBlock const& siblingSub) noexcept;

} // namespace ncm::lyric
