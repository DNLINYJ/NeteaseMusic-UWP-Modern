#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include "lyric_ui.h"
#include "lyric_bridge.h"
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Media.Playback.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.UI.Xaml.h>
#include <winrt/Windows.UI.Xaml.Automation.Peers.h>
#include <winrt/Windows.UI.Xaml.Automation.Provider.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
#include <winrt/Windows.UI.Xaml.Controls.Primitives.h>
#include <winrt/Windows.UI.Xaml.Input.h>
#include <winrt/Windows.UI.Xaml.Markup.h>
#include <winrt/Windows.UI.Xaml.Media.h>
#include <atomic>
#include <chrono>
#include <cmath>
#include <memory>
#include <string_view>

namespace ncm::lyric {
namespace {

using namespace winrt;
using namespace winrt::Windows::ApplicationModel::Core;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::Media::Playback;
using namespace winrt::Windows::UI;
using namespace winrt::Windows::UI::Core;
using namespace winrt::Windows::UI::Xaml;
using namespace winrt::Windows::UI::Xaml::Automation::Peers;
using namespace winrt::Windows::UI::Xaml::Automation::Provider;
using namespace winrt::Windows::UI::Xaml::Controls;
using namespace winrt::Windows::UI::Xaml::Controls::Primitives;
using namespace winrt::Windows::UI::Xaml::Input;
using namespace winrt::Windows::UI::Xaml::Markup;
using namespace winrt::Windows::UI::Xaml::Media;

constexpr wchar_t kBottomBtnName[] = L"NcmDesktopLyricBtn";
constexpr wchar_t kSettingsToggleName[] = L"NcmDesktopLyricToggle";
constexpr wchar_t kSettingsRowName[] = L"NcmDesktopLyricRow";
constexpr int kMaxDepth = 64;

std::atomic<bool> g_attachScheduled{false};
std::atomic<bool> g_syncingToggle{false};

FrameworkElement FindByName(DependencyObject const& root, std::wstring_view name, int depth = 0) {
    if (!root || depth > kMaxDepth) return nullptr;
    if (auto fe = root.try_as<FrameworkElement>(); fe && fe.Name() == name) return fe;
    const int n = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < n; ++i) {
        if (auto found = FindByName(VisualTreeHelper::GetChild(root, i), name, depth + 1)) return found;
    }
    return nullptr;
}

Grid FindChildGridInColumn(Grid const& parent, int columnIndex) {
    if (!parent) return nullptr;
    for (auto const& child : parent.Children()) {
        if (auto fe = child.try_as<FrameworkElement>()) {
            if (Grid::GetColumn(fe) == columnIndex) {
                if (auto g = fe.try_as<Grid>()) return g;
            }
        }
    }
    return nullptr;
}

bool IsPlayerActionRootGrid(Grid const& g) {
    if (!g || g.ColumnDefinitions().Size() < 4) return false;
    auto transport = FindChildGridInColumn(g, 1);
    auto actions = FindChildGridInColumn(g, 3);
    return transport && transport.ColumnDefinitions().Size() >= 3 && actions && actions.ColumnDefinitions().Size() >= 4;
}

Grid FindPlayerRootContainerScan(DependencyObject const& root, int depth = 0) {
    if (!root || depth > kMaxDepth) return nullptr;
    if (auto g = root.try_as<Grid>(); g && IsPlayerActionRootGrid(g)) {
        return g;
    }
    const int n = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < n; ++i) {
        if (auto found = FindPlayerRootContainerScan(VisualTreeHelper::GetChild(root, i), depth + 1)) return found;
    }
    return nullptr;
}

Grid FindPlayerRootContainer(DependencyObject const& root) {
    if (!root) return nullptr;
    if (auto area = FindByName(root, L"PlayerActionArea")) {
        if (auto g = FindPlayerRootContainerScan(area)) return g;
    }
    if (auto rc = FindByName(root, L"RootContainer")) {
        if (auto g = FindPlayerRootContainerScan(rc)) return g;
    }
    return FindPlayerRootContainerScan(root);
}

ButtonBase FindButtonInColumn(Grid const& grid, int columnIndex) {
    if (!grid) return nullptr;
    for (auto const& child : grid.Children()) {
        if (auto fe = child.try_as<FrameworkElement>(); fe && Grid::GetColumn(fe) == columnIndex) {
            if (auto btn = fe.try_as<ButtonBase>()) return btn;
            const int n = VisualTreeHelper::GetChildrenCount(fe);
            for (int i = 0; i < n; ++i) {
                if (auto btn = VisualTreeHelper::GetChild(fe, i).try_as<ButtonBase>()) return btn;
            }
        }
    }
    return nullptr;
}

template <typename T> T TryAppResource(wchar_t const* key) {
    try {
        auto res = Application::Current().Resources();
        auto boxed = box_value(hstring(key));
        if (res.HasKey(boxed)) return res.Lookup(boxed).try_as<T>();
    } catch (...) {}
    return nullptr;
}

void UpdateBottomButtonStyle(Button const& btn, bool enabled, bool hovered = false) noexcept {
    if (!btn) return;
    try {
        auto activeBrush = SolidColorBrush(Color{255, 198, 47, 47}); // NetEase red #C62F2F
        Brush idleBrush = TryAppResource<Brush>(L"NMTertiaryForegroundThemeBrush");
        if (!idleBrush) idleBrush = SolidColorBrush(Color{255, 118, 118, 118});
        Brush hoverIdleBrush = TryAppResource<Brush>(L"NMPrimaryForegroundThemeBrush");
        if (!hoverIdleBrush) hoverIdleBrush = SolidColorBrush(Color{255, 51, 51, 51});

        Brush fg = enabled ? Brush(activeBrush) : (hovered ? hoverIdleBrush : idleBrush);
        if (auto border = btn.Content().try_as<Border>()) {
            border.BorderBrush(fg);
            border.Background(enabled ? SolidColorBrush(Color{static_cast<uint8_t>(hovered ? 38 : 24), 198, 47, 47})
                                      : SolidColorBrush(Color{0, 0, 0, 0}));
            if (auto tb = border.Child().try_as<TextBlock>()) {
                tb.Foreground(fg);
            }
        }
        ToolTipService::SetToolTip(btn, box_value(enabled ? L"关闭桌面歌词" : L"打开桌面歌词"));
    } catch (...) {}
}

bool TryAttachBottomButtonOnUiThread() noexcept {
    try {
        auto win = Window::Current();
        if (!win || !win.Content()) return false;
        if (auto existing = FindByName(win.Content(), kBottomBtnName)) {
            if (auto btn = existing.try_as<Button>()) {
                UpdateBottomButtonStyle(btn, IsDesktopLyricEnabled());
            }
            NcmDesktopLyricCounters[9].store(1, std::memory_order_relaxed);
            return true;
        }

        auto rootGrid = FindPlayerRootContainer(win.Content());
        if (!rootGrid) return false;

        auto rightGrid = FindChildGridInColumn(rootGrid, 3);
        if (!rightGrid || rightGrid.ColumnDefinitions().Size() < 4) return false;

        // Insert "词" at Column 3 (between Volume and Playlist), shifting Playlist from Col 3 -> Col 4.
        // Matching the native ~50.5px icon slot keeps every adjacent icon gap equal (~36-37px)
        // regardless of playlist badge digit count (0 vs 1155).
        constexpr int kInsertCol = 3;
        double slotWidth = 50.5;
        for (auto const& child : rightGrid.Children()) {
            if (auto fe = child.try_as<FrameworkElement>()) {
                const int col = Grid::GetColumn(fe);
                if (col == 1 || col == 2) {
                    const double aw = fe.ActualWidth();
                    if (aw >= 42.0 && aw <= 58.0 && !std::isnan(aw)) slotWidth = aw;
                }
            }
        }

        ColumnDefinition colDef;
        colDef.Width(GridLength{0.0, GridUnitType::Auto});
        rightGrid.ColumnDefinitions().Append(colDef);

        for (auto const& child : rightGrid.Children()) {
            if (auto fe = child.try_as<FrameworkElement>()) {
                const int col = Grid::GetColumn(fe);
                if (col >= kInsertCol) Grid::SetColumn(fe, col + 1);
            }
        }

        TextBlock glyph;
        glyph.Text(L"词");
        glyph.FontSize(10.5);
        glyph.Margin(Thickness{0.0, -0.5, 0.0, 0.0});
        glyph.HorizontalAlignment(HorizontalAlignment::Center);
        glyph.VerticalAlignment(VerticalAlignment::Center);

        Border badge;
        badge.Width(17.0);
        badge.Height(17.0);
        badge.CornerRadius(CornerRadius{2.5, 2.5, 2.5, 2.5});
        badge.BorderThickness(Thickness{1.0, 1.0, 1.0, 1.0});
        badge.Child(glyph);

        Button btn;
        btn.Name(kBottomBtnName);
        btn.Width(slotWidth);
        btn.Height(36.0);
        btn.Padding(Thickness{0, 0, 0, 0});
        btn.Margin(Thickness{0.0, 0.0, 0.0, 0.0});
        btn.Background(SolidColorBrush(Color{0, 0, 0, 0}));
        btn.BorderThickness(Thickness{0, 0, 0, 0});
        btn.UseSystemFocusVisuals(false);
        btn.HorizontalAlignment(HorizontalAlignment::Center);
        btn.VerticalAlignment(VerticalAlignment::Center);
        try {
            auto tmpl =
                XamlReader::Load(
                    LR"(<ControlTemplate xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button"><Grid Background="Transparent"><ContentPresenter Content="{TemplateBinding Content}" HorizontalAlignment="Center" VerticalAlignment="Center"/></Grid></ControlTemplate>)")
                    .try_as<ControlTemplate>();
            if (tmpl) btn.Template(tmpl);
        } catch (...) {}
        btn.Content(badge);
        UpdateBottomButtonStyle(btn, IsDesktopLyricEnabled(), false);

        auto hovered = std::make_shared<bool>(false);
        auto weakBtn = make_weak(btn);
        btn.PointerEntered([weakBtn, hovered](IInspectable const&, PointerRoutedEventArgs const&) noexcept {
            *hovered = true;
            if (auto live = weakBtn.get()) UpdateBottomButtonStyle(live, IsDesktopLyricEnabled(), true);
        });
        btn.PointerExited([weakBtn, hovered](IInspectable const&, PointerRoutedEventArgs const&) noexcept {
            *hovered = false;
            if (auto live = weakBtn.get()) UpdateBottomButtonStyle(live, IsDesktopLyricEnabled(), false);
        });
        btn.Click([weakBtn, hovered](IInspectable const&, RoutedEventArgs const&) {
            ToggleDesktopLyricEnabled();
            if (auto live = weakBtn.get()) UpdateBottomButtonStyle(live, IsDesktopLyricEnabled(), *hovered);
        });

        Grid::SetColumn(btn, kInsertCol);
        rightGrid.Children().Append(btn);
        NcmDesktopLyricCounters[9].store(1, std::memory_order_relaxed);
        return true;
    } catch (...) {
        NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
        return false;
    }
}

fire_and_forget ScheduleBottomButtonAttach() {
    try {
        auto dispatcher = CoreApplication::MainView().Dispatcher();
        co_await resume_foreground(dispatcher);
        if (TryAttachBottomButtonOnUiThread()) {
            g_attachScheduled.store(false, std::memory_order_relaxed);
            co_return;
        }
        auto attempts = std::make_shared<int>(0);
        auto timer = std::make_shared<DispatcherTimer>();
        timer->Interval(std::chrono::milliseconds(250));
        timer->Tick([attempts, timer](auto const&, auto const&) {
            if (++(*attempts) > 40 || TryAttachBottomButtonOnUiThread()) {
                timer->Stop();
                g_attachScheduled.store(false, std::memory_order_relaxed);
            }
        });
        timer->Start();
    } catch (...) {
        g_attachScheduled.store(false, std::memory_order_relaxed);
    }
}

bool InvokeButtonPeer(ButtonBase const& btn) noexcept {
    if (!btn) return false;
    try {
        auto peer = FrameworkElementAutomationPeer::CreatePeerForElement(btn);
        if (!peer) return false;
        auto pattern = peer.GetPattern(PatternInterface::Invoke);
        if (auto invoker = pattern.try_as<IInvokeProvider>()) {
            invoker.Invoke();
            return true;
        }
    } catch (...) {}
    return false;
}

} // namespace

void TryEnsureBottomBarButtonAttached() noexcept {
    if (NcmDesktopLyricCounters[9].load(std::memory_order_relaxed) != 0) return;
    bool expected = false;
    if (!g_attachScheduled.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return;
    try {
        ScheduleBottomButtonAttach();
    } catch (...) {
        g_attachScheduled.store(false, std::memory_order_relaxed);
    }
}

void SyncDesktopLyricUiVisuals() noexcept {
    try {
        auto dispatcher = CoreApplication::MainView().Dispatcher();
        if (!dispatcher) return;
        dispatcher.RunAsync(CoreDispatcherPriority::Normal, []() noexcept {
            try {
                auto win = Window::Current();
                if (!win || !win.Content()) return;
                const bool enabled = IsDesktopLyricEnabled();
                if (auto btnFe = FindByName(win.Content(), kBottomBtnName)) {
                    if (auto btn = btnFe.try_as<Button>()) UpdateBottomButtonStyle(btn, enabled);
                }
                auto updateToggleInRoot = [enabled](DependencyObject const& root) {
                    if (auto tFe = FindByName(root, kSettingsToggleName)) {
                        if (auto ts = tFe.try_as<ToggleSwitch>(); ts && ts.IsOn() != enabled) {
                            g_syncingToggle.store(true, std::memory_order_relaxed);
                            ts.IsOn(enabled);
                            g_syncingToggle.store(false, std::memory_order_relaxed);
                        }
                    }
                };
                updateToggleInRoot(win.Content());
                for (auto const& popup : VisualTreeHelper::GetOpenPopups(win)) {
                    if (popup && popup.Child()) updateToggleInRoot(popup.Child());
                }
            } catch (...) {}
        });
    } catch (...) {}
}

void DispatchTransportButtonClick(int buttonIndex) noexcept {
    if (buttonIndex < 0 || buttonIndex > 2) return;
    try {
        auto dispatcher = CoreApplication::MainView().Dispatcher();
        if (!dispatcher) return;
        dispatcher.RunAsync(CoreDispatcherPriority::Normal, [buttonIndex]() noexcept {
            try {
                bool invoked = false;
                if (auto win = Window::Current(); win && win.Content()) {
                    if (auto rootGrid = FindPlayerRootContainer(win.Content())) {
                        if (auto transportGrid = FindChildGridInColumn(rootGrid, 1)) {
                            if (auto btn = FindButtonInColumn(transportGrid, buttonIndex)) {
                                invoked = InvokeButtonPeer(btn);
                            }
                        }
                    }
                }
                // Fallback for Play/Pause directly via BackgroundMediaPlayer if UI invocation missed.
                if (!invoked && buttonIndex == 1) {
                    auto player = BackgroundMediaPlayer::Current();
                    if (player && player.PlaybackSession()) {
                        if (player.PlaybackSession().PlaybackState() == MediaPlaybackState::Playing) {
                            player.Pause();
                        } else {
                            player.Play();
                        }
                    }
                }
            } catch (...) {
                NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
            }
        });
    } catch (...) {}
}

void AttachDesktopLyricSettingsRow(StackPanel const& settingsPanel, std::uint32_t insertAt,
                                   FrameworkElement const& anchorRow, ToggleSwitch const& siblingToggle,
                                   TextBlock const& anchor, TextBlock const& siblingSub) noexcept {
    try {
        if (!settingsPanel) return;
        if (auto existing = FindByName(settingsPanel, kSettingsToggleName)) {
            if (auto ts = existing.try_as<ToggleSwitch>()) {
                const bool want = IsDesktopLyricEnabled();
                if (ts.IsOn() != want) {
                    g_syncingToggle.store(true, std::memory_order_relaxed);
                    ts.IsOn(want);
                    g_syncingToggle.store(false, std::memory_order_relaxed);
                }
            }
            NcmDesktopLyricCounters[10].store(1, std::memory_order_relaxed);
            return;
        }

        Style toggleStyle = siblingToggle ? siblingToggle.Style() : TryAppResource<Style>(L"AppToggleSwitchStyle");
        Brush fgBrush = TryAppResource<Brush>(L"NMForegroundThemeBrush");
        Brush subBrush = TryAppResource<Brush>(L"NMTertiaryForegroundThemeBrush");
        if (!fgBrush && anchor) fgBrush = anchor.Foreground();
        if (!subBrush && siblingSub) subBrush = siblingSub.Foreground();

        const double titleFontSize = anchor && anchor.FontSize() > 0 ? anchor.FontSize() : 15.0;
        const double subFontSize = siblingSub && siblingSub.FontSize() > 0 ? siblingSub.FontSize() : 12.0;

        Thickness rowMargin{0, 15, 0, 0};
        if (anchorRow) {
            auto m = anchorRow.Margin();
            rowMargin = Thickness{m.Left, m.Top > 0.0 ? m.Top : 15.0, m.Right, m.Bottom};
        }

        StackPanel row;
        row.Name(kSettingsRowName);
        row.Orientation(Orientation::Vertical);
        row.HorizontalAlignment(HorizontalAlignment::Stretch);
        if (anchorRow) {
            if (!std::isnan(anchorRow.Width()) && anchorRow.Width() > 0.0) {
                row.Width(anchorRow.Width());
                row.HorizontalAlignment(anchorRow.HorizontalAlignment());
            }
            if (std::isfinite(anchorRow.MaxWidth()) && anchorRow.MaxWidth() > 0.0) {
                row.MaxWidth(anchorRow.MaxWidth());
            }
        }
        row.Margin(rowMargin);

        ToggleSwitch toggle;
        toggle.Name(kSettingsToggleName);
        if (toggleStyle) {
            toggle.Style(toggleStyle);
        } else {
            toggle.MinWidth(0.0);
        }
        toggle.HorizontalAlignment(HorizontalAlignment::Right);
        if (siblingToggle) toggle.Margin(siblingToggle.Margin());
        toggle.OnContent(box_value(L"开"));
        toggle.OffContent(box_value(L"关"));
        toggle.IsOn(IsDesktopLyricEnabled());

        TextBlock title;
        title.Text(L"桌面歌词");
        title.FontSize(titleFontSize);
        if (fgBrush) title.Foreground(fgBrush);
        title.HorizontalAlignment(HorizontalAlignment::Left);
        title.VerticalAlignment(VerticalAlignment::Center);
        title.Margin(Thickness{0.0, 0.0, 12.0, 0.0});
        title.TextWrapping(TextWrapping::NoWrap);
        title.TextTrimming(TextTrimming::CharacterEllipsis);

        Grid headerRow;
        headerRow.HorizontalAlignment(HorizontalAlignment::Stretch);
        headerRow.VerticalAlignment(VerticalAlignment::Center);
        ColumnDefinition titleCol;
        titleCol.Width(GridLength{1.0, GridUnitType::Star});
        ColumnDefinition toggleCol;
        toggleCol.Width(GridLength{0.0, GridUnitType::Auto});
        headerRow.ColumnDefinitions().Append(titleCol);
        headerRow.ColumnDefinitions().Append(toggleCol);
        Grid::SetColumn(title, 0);
        Grid::SetColumn(toggle, 1);
        headerRow.Children().Append(title);
        headerRow.Children().Append(toggle);
        row.Children().Append(headerRow);

        TextBlock desc;
        desc.Text(L"在桌面悬浮透明歌词，支持锁定穿透");
        desc.FontSize(subFontSize);
        desc.TextWrapping(TextWrapping::Wrap);
        if (subBrush) desc.Foreground(subBrush);
        desc.Margin(siblingSub ? siblingSub.Margin() : Thickness{0.0, 0.0, 0.0, 0.0});
        row.Children().Append(desc);

        toggle.Toggled([](IInspectable const& sender, RoutedEventArgs const&) {
            if (g_syncingToggle.load(std::memory_order_relaxed)) return;
            try {
                if (auto ts = sender.try_as<ToggleSwitch>()) {
                    const bool on = ts.IsOn();
                    if (on != IsDesktopLyricEnabled()) {
                        SetDesktopLyricEnabled(on);
                    }
                }
            } catch (...) {
                NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
            }
        });

        if (insertAt <= settingsPanel.Children().Size()) {
            settingsPanel.Children().InsertAt(insertAt, row);
        } else {
            settingsPanel.Children().Append(row);
        }
        NcmDesktopLyricCounters[10].store(1, std::memory_order_relaxed);
    } catch (...) {
        NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
    }
}

} // namespace ncm::lyric
