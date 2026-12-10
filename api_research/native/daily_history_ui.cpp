#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include "daily_history.h"
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.UI.Xaml.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
#include <winrt/Windows.UI.Xaml.Controls.Primitives.h>
#include <winrt/Windows.UI.Xaml.Interop.h>
#include <winrt/Windows.UI.Xaml.Media.h>
#include <winrt/Windows.UI.Xaml.Navigation.h>
#include <atomic>
#include <chrono>
#include <cwctype>
#include <memory>

extern "C" std::uint64_t NcmAuthEpoch() noexcept;

namespace {
using namespace winrt;
using namespace winrt::Windows::ApplicationModel::Core;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::UI;
using namespace winrt::Windows::UI::Xaml;
using namespace winrt::Windows::UI::Xaml::Controls;
using namespace winrt::Windows::UI::Xaml::Controls::Primitives;
using namespace winrt::Windows::UI::Xaml::Media;

constexpr wchar_t DailyViewClassName[] = L"NeteaseMusic.Views.DailySongRecommendView";
constexpr wchar_t HistoryButtonName[] = L"NcmDailyHistoryButton";
constexpr int MaxTreeDepth = 64;

std::atomic<std::uint64_t> g_activePageGen{0};
std::atomic<std::uint64_t> g_attachReqGen{0};
std::atomic<bool> g_loadingDate{false};

bool IsDailyPageTypeName(std::wstring_view name) noexcept {
    // .NET Native marshals System.Type to WinRT TypeName with assembly-qualified suffix
    // (e.g. "NeteaseMusic.Views.DailySongRecommendView, NeteaseMusic, ...").
    return name.find(L"DailySongRecommendView") != std::wstring_view::npos;
}

Frame FindDailyRecommendFrame(DependencyObject const& root, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto frame = root.try_as<Frame>()) {
        try {
            auto pageType = frame.CurrentSourcePageType();
            if (IsDailyPageTypeName(std::wstring_view(pageType.Name))) return frame;
        } catch (...) {}
    }
    const int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (auto found = FindDailyRecommendFrame(VisualTreeHelper::GetChild(root, i), depth + 1)) return found;
    }
    return nullptr;
}

FrameworkElement FindByName(DependencyObject const& root, std::wstring_view name, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto fe = root.try_as<FrameworkElement>(); fe && fe.Name() == name) return fe;
    const int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (auto found = FindByName(VisualTreeHelper::GetChild(root, i), name, depth + 1)) return found;
    }
    return nullptr;
}

void FindAllTextBlocksContaining(DependencyObject const& root, std::wstring_view needle, std::vector<TextBlock>& out,
                                 int depth = 0) {
    if (!root || depth > MaxTreeDepth) return;
    if (auto tb = root.try_as<TextBlock>()) {
        std::wstring text(tb.Text());
        if (text.find(needle) != std::wstring::npos) out.push_back(tb);
    }
    const int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i)
        FindAllTextBlocksContaining(VisualTreeHelper::GetChild(root, i), needle, out, depth + 1);
}

bool HasNamedAncestor(DependencyObject node, std::wstring_view name) {
    for (int i = 0; node && i < MaxTreeDepth; ++i) {
        if (auto fe = node.try_as<FrameworkElement>(); fe && fe.Name() == name) return true;
        node = VisualTreeHelper::GetParent(node);
    }
    return false;
}

bool IsEffectivelyVisible(DependencyObject node, DependencyObject const& stopAt) {
    for (int i = 0; node && i < MaxTreeDepth; ++i) {
        if (auto ui = node.try_as<UIElement>(); ui && ui.Visibility() != Visibility::Visible) return false;
        if (stopAt && node == stopAt) break;
        node = VisualTreeHelper::GetParent(node);
    }
    return true;
}

bool ContainsTextMatching(DependencyObject const& root, std::wstring_view needle, int depth = 0) {
    if (!root || depth > 12) return false;
    if (auto tb = root.try_as<TextBlock>()) {
        if (std::wstring_view(tb.Text()).find(needle) != std::wstring_view::npos) return true;
    }
    const int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (ContainsTextMatching(VisualTreeHelper::GetChild(root, i), needle, depth + 1)) return true;
    }
    return false;
}

Frame FindAncestorFrame(DependencyObject node) {
    for (int i = 0; node && i < MaxTreeDepth; ++i) {
        if (auto frame = node.try_as<Frame>()) return frame;
        node = VisualTreeHelper::GetParent(node);
    }
    return nullptr;
}

ButtonBase FindAncestorButton(DependencyObject node) {
    for (int i = 0; node && i < 20; ++i) {
        if (auto btn = node.try_as<ButtonBase>()) return btn;
        node = VisualTreeHelper::GetParent(node);
    }
    return nullptr;
}

Brush TryAppBrush(wchar_t const* key) {
    try {
        auto resources = Application::Current().Resources();
        auto boxed = box_value(hstring(key));
        if (resources.HasKey(boxed)) return resources.Lookup(boxed).try_as<Brush>();
    } catch (...) {}
    return nullptr;
}

bool IsDayDigits(std::wstring_view s) {
    if (s.empty() || s.size() > 2) return false;
    for (wchar_t c : s)
        if (c < L'0' || c > L'9') return false;
    int val = std::stoi(std::wstring(s));
    return val >= 1 && val <= 31;
}

void UpdateHeaderForHistory(DependencyObject const& view, ncm::DailyHistorySnapshot const& snap) {
    if (snap.selectedDate.empty()) return;
    DependencyObject scope = FindByName(view, L"HeaderContainer");
    if (!scope) scope = view;
    int dayNum = 0;
    if (ncm::IsValidHistoryDate(snap.selectedDate))
        dayNum = (snap.selectedDate[8] - L'0') * 10 + (snap.selectedDate[9] - L'0');
    auto dayStr = dayNum > 0 ? std::to_wstring(dayNum) : L"";
    auto newTitle = L"历史每日推荐 · " + snap.selectedDate;
    auto newTip = L"正在查看 " + snap.selectedDate + (snap.selectedIsCloud ? L" 云端历史日推" : L" 本地归档历史日推") +
                  L"，点击「历史日推」可切换其他日期或返回今日推荐";

    bool updatedDay = false;
    std::function<void(DependencyObject const&, int)> walk = [&](DependencyObject const& node, int depth) {
        if (!node || depth > 24) return;
        if (auto tb = node.try_as<TextBlock>()) {
            std::wstring text(tb.Text());
            if (!updatedDay && !dayStr.empty() && IsDayDigits(text) && tb.FontSize() >= 24.0) {
                tb.Text(hstring(dayStr));
                updatedDay = true;
            } else if (text.find(L"每日歌曲推荐") != std::wstring::npos ||
                       text.find(L"生日快乐") != std::wstring::npos ||
                       text.find(L"历史每日推荐") != std::wstring::npos) {
                tb.Text(hstring(newTitle));
            } else if (text.find(L"根据你的音乐口味") != std::wstring::npos ||
                       text.find(L"6:00") != std::wstring::npos || text.find(L"6：00") != std::wstring::npos ||
                       text.find(L"正在查看") != std::wstring::npos) {
                tb.Text(hstring(newTip));
            }
        }
        const int n = VisualTreeHelper::GetChildrenCount(node);
        for (int i = 0; i < n; ++i)
            walk(VisualTreeHelper::GetChild(node, i), depth + 1);
    };
    walk(scope, 0);
}

void UpdateButtonLabel(Button const& button, std::wstring const& text) {
    if (auto sp = button.Content().try_as<StackPanel>()) {
        if (sp.Children().Size() >= 2) {
            if (auto tb = sp.Children().GetAt(1).try_as<TextBlock>()) {
                tb.Text(hstring(text));
                return;
            }
        }
    }
    button.Content(box_value(hstring(text)));
}

std::wstring IdleButtonText(ncm::DailyHistorySnapshot const& snap) {
    return snap.selectedDate.empty() ? L"历史日推" : (L"历史日推 · " + snap.selectedDate);
}

bool ReloadDailyView(Frame const& frame, std::wstring const& navTag) {
    if (!frame) {
        NcmDailyHistoryCounters[12].store(1, std::memory_order_relaxed);
        return false;
    }
    try {
        auto pageType = frame.CurrentSourcePageType();
        if (!IsDailyPageTypeName(std::wstring_view(pageType.Name))) {
            // Fallback: construct the explicit Custom TypeName if CurrentSourcePageType was empty/other.
            pageType.Name = DailyViewClassName;
            pageType.Kind = Windows::UI::Xaml::Interop::TypeKind::Custom;
        }
        // Pass a distinct boxed string parameter so Frame/NavigationService always treats this
        // as a fresh navigation; DailySongRecommendViewModel.OnNavigatedTo uses `as DailySongRecommendParameter`
        // (0x181457db7) and safely ignores non-matching parameter types.
        if (!frame.Navigate(pageType, box_value(hstring(navTag)))) {
            NcmDailyHistoryCounters[12].store(3, std::memory_order_relaxed);
            return false;
        }
        try {
            auto depth = frame.BackStackDepth();
            if (depth > 0 &&
                IsDailyPageTypeName(std::wstring_view(frame.BackStack().GetAt(depth - 1).SourcePageType().Name))) {
                frame.BackStack().RemoveAtEnd();
            }
        } catch (...) {}
        NcmDailyHistoryCounters[12].store(5, std::memory_order_relaxed);
        return true;
    } catch (...) {
        NcmDailyHistoryCounters[12].store(4, std::memory_order_relaxed);
        ++NcmDailyHistoryCounters[9];
        return false;
    }
}

fire_and_forget ShowErrorDialog(std::wstring message) {
    try {
        ContentDialog dlg;
        dlg.Title(box_value(L"历史日推"));
        dlg.Content(box_value(hstring(message)));
        dlg.SecondaryButtonText(L"知道了");
        co_await dlg.ShowAsync();
    } catch (...) {}
}

fire_and_forget SelectHistoryDateAsync(weak_ref<Button> weakBtn, weak_ref<Frame> weakFrame, std::wstring date,
                                       bool preferCloud, std::uint64_t epoch) {
    if (g_loadingDate.exchange(true)) co_return;
    struct Guard {
        ~Guard() { g_loadingDate.store(false); }
    } guard;
    try {
        auto btn = weakBtn.get();
        auto frame = weakFrame.get();
        if (!btn || !frame || epoch != NcmAuthEpoch()) co_return;
        if (date.empty()) {
            ncm::ClearDailyHistorySelection();
            const auto prevGen = g_activePageGen.load();
            g_activePageGen.store(prevGen + 1);
            if (!ReloadDailyView(frame, L"ncm_today:" + std::to_wstring(prevGen + 1))) g_activePageGen.store(prevGen);
            co_return;
        }
        btn.IsEnabled(false);
        UpdateButtonLabel(btn, L"正在加载 " + date + L"…");
        apartment_context ui;
        co_await resume_background();
        auto loaded = ncm::LoadDailyHistoryDateBlocking(date, preferCloud, epoch);
        co_await ui;
        btn = weakBtn.get();
        frame = weakFrame.get();
        if (!btn || !frame || epoch != NcmAuthEpoch()) co_return;
        if (!loaded.ok) {
            auto snap = ncm::GetDailyHistorySnapshot(epoch);
            UpdateButtonLabel(btn, IdleButtonText(snap));
            btn.IsEnabled(true);
            ShowErrorDialog(loaded.errorMessage);
            co_return;
        }
        ncm::ActivateDailyHistorySelection(date, loaded.isCloud, std::move(loaded.v1Json), epoch);
        const auto prevGen = g_activePageGen.load();
        g_activePageGen.store(prevGen + 1);
        if (!ReloadDailyView(frame, L"ncm_hist:" + date + L":" + std::to_wstring(prevGen + 1))) {
            g_activePageGen.store(prevGen);
            ncm::ClearDailyHistorySelection();
            auto snap = ncm::GetDailyHistorySnapshot(epoch);
            UpdateButtonLabel(btn, IdleButtonText(snap));
            btn.IsEnabled(true);
        }
    } catch (...) {
        try {
            if (auto btn = weakBtn.get()) {
                auto snap = ncm::GetDailyHistorySnapshot(epoch);
                UpdateButtonLabel(btn, IdleButtonText(snap));
                btn.IsEnabled(true);
            }
        } catch (...) {}
    }
}

void PopulateFlyout(MenuFlyout const& flyout, weak_ref<Button> weakBtn, weak_ref<Frame> weakFrame,
                    std::shared_ptr<std::atomic<bool>> flyoutOpen, std::uint64_t epoch) {
    flyout.Items().Clear();
    auto snap = ncm::GetDailyHistorySnapshot(epoch);
    auto weakFlyout = make_weak(flyout);
    auto scheduleRepopulate = [weakFlyout, weakBtn, weakFrame, flyoutOpen, epoch]() {
        try {
            auto dispatcher = CoreApplication::MainView().Dispatcher();
            dispatcher.RunAsync(Windows::UI::Core::CoreDispatcherPriority::Normal,
                                [weakFlyout, weakBtn, weakFrame, flyoutOpen, epoch]() {
                                    try {
                                        if (!flyoutOpen->load()) return;
                                        if (auto f = weakFlyout.get())
                                            PopulateFlyout(f, weakBtn, weakFrame, flyoutOpen, epoch);
                                    } catch (...) {}
                                });
        } catch (...) {}
    };
    if (!snap.cloudLoaded && !snap.cloudLoading) ncm::RefreshDailyHistoryListAsync(epoch, scheduleRepopulate);

    MenuFlyoutItem todayItem;
    auto todayLabel = snap.selectedDate.empty()
                          ? (L"✓ 今日推荐" + (snap.todayDate.empty() ? L"" : L" (" + snap.todayDate + L")"))
                          : (L"今日推荐" + (snap.todayDate.empty() ? L"" : L" (" + snap.todayDate + L")"));
    todayItem.Text(hstring(todayLabel));
    todayItem.Click([weakBtn, weakFrame, epoch](auto const&, auto const&) {
        SelectHistoryDateAsync(weakBtn, weakFrame, L"", false, epoch);
    });
    flyout.Items().Append(todayItem);
    flyout.Items().Append(MenuFlyoutSeparator{});

    if (snap.dates.empty()) {
        MenuFlyoutItem info;
        info.IsEnabled(false);
        if (snap.cloudLoading) {
            info.Text(L"正在获取云端历史日推列表…");
        } else if (!snap.noHistoryMessage.empty()) {
            info.Text(hstring(snap.noHistoryMessage + L"（本机已自动归档今日日推）"));
        } else {
            info.Text(L"暂无历史日推记录（本机已自动归档今日日推，次日起可回看）");
        }
        flyout.Items().Append(info);
    } else {
        for (auto const& entry : snap.dates) {
            MenuFlyoutItem item;
            std::wstring label = (snap.selectedDate == entry.date ? L"✓ " : L"");
            label += entry.date;
            if (entry.cloud && entry.local)
                label += L"（云端·已缓存）";
            else if (entry.cloud)
                label += L"（云端）";
            else
                label += L"（本地）";
            item.Text(hstring(label));
            const auto dateCopy = entry.date;
            const bool preferCloud = entry.cloud;
            item.Click([weakBtn, weakFrame, dateCopy, preferCloud, epoch](auto const&, auto const&) {
                SelectHistoryDateAsync(weakBtn, weakFrame, dateCopy, preferCloud, epoch);
            });
            flyout.Items().Append(item);
        }
    }

    flyout.Items().Append(MenuFlyoutSeparator{});
    MenuFlyoutItem refreshItem;
    refreshItem.Text(L"刷新历史日推列表");
    refreshItem.Click([epoch, scheduleRepopulate](auto const&, auto const&) {
        ncm::RefreshDailyHistoryListAsync(epoch, scheduleRepopulate);
    });
    flyout.Items().Append(refreshItem);
}

Button CreateHistoryButton(ncm::DailyHistorySnapshot const& snap, Frame const& frame, std::uint64_t epoch,
                           bool flatToolbarStyle) {
    Button btn;
    btn.Name(HistoryButtonName);
    btn.Padding(flatToolbarStyle ? Thickness{6, 2, 6, 2} : Thickness{12, 5, 12, 5});
    btn.MinHeight(flatToolbarStyle ? 0.0 : 28.0);
    btn.BorderThickness(flatToolbarStyle ? Thickness{0, 0, 0, 0} : Thickness{1, 1, 1, 1});
    if (flatToolbarStyle) {
        btn.Background(SolidColorBrush(Colors::Transparent()));
    } else {
        const bool isDark = Application::Current().RequestedTheme() == ApplicationTheme::Dark;
        btn.Background(SolidColorBrush(isDark ? ColorHelper::FromArgb(0x99, 0x20, 0x20, 0x20)
                                              : ColorHelper::FromArgb(0xD8, 0xFF, 0xFF, 0xFF)));
    }
    if (auto fg = TryAppBrush(L"NMForegroundThemeBrush")) btn.Foreground(fg);
    if (!flatToolbarStyle) {
        if (auto border = TryAppBrush(L"NMDividerThemeBrush")) btn.BorderBrush(border);
    }

    StackPanel content;
    content.Orientation(Orientation::Horizontal);
    content.VerticalAlignment(VerticalAlignment::Center);

    FontIcon historyIcon;
    historyIcon.FontFamily(FontFamily(L"Segoe MDL2 Assets"));
    historyIcon.Glyph(L"\uE81C");
    historyIcon.FontSize(14);
    historyIcon.Margin(Thickness{0, 0, 6, 0});
    historyIcon.VerticalAlignment(VerticalAlignment::Center);

    TextBlock label;
    label.Text(hstring(IdleButtonText(snap)));
    label.FontSize(14);
    label.VerticalAlignment(VerticalAlignment::Center);

    FontIcon chevron;
    chevron.FontFamily(FontFamily(L"Segoe MDL2 Assets"));
    chevron.Glyph(L"\uE70D");
    chevron.FontSize(10);
    chevron.Margin(Thickness{5, 1, 0, 0});
    chevron.VerticalAlignment(VerticalAlignment::Center);

    content.Children().Append(historyIcon);
    content.Children().Append(label);
    content.Children().Append(chevron);
    btn.Content(content);

    MenuFlyout flyout;
    auto weakBtn = make_weak(btn);
    auto weakFrame = make_weak(frame);
    auto flyoutOpen = std::make_shared<std::atomic<bool>>(false);
    flyout.Opening([weakBtn, weakFrame, flyoutOpen, epoch](IInspectable const& sender, IInspectable const&) {
        try {
            flyoutOpen->store(true);
            if (auto f = sender.try_as<MenuFlyout>()) PopulateFlyout(f, weakBtn, weakFrame, flyoutOpen, epoch);
        } catch (...) {}
    });
    flyout.Closed([flyoutOpen](auto const&, auto const&) { flyoutOpen->store(false); });
    btn.Flyout(flyout);
    return btn;
}

Border CreateToolbarDivider() {
    Border div;
    div.Width(1);
    div.Height(14);
    div.Margin(Thickness{10, 0, 6, 0});
    div.VerticalAlignment(VerticalAlignment::Center);
    if (auto brush = TryAppBrush(L"NMDividerThemeBrush"))
        div.Background(brush);
    else
        div.Background(SolidColorBrush(ColorHelper::FromArgb(0x40, 0x80, 0x80, 0x80)));
    return div;
}

StackPanel CreateInlineToolbarHost(Button const& btn) {
    StackPanel host;
    host.Orientation(Orientation::Horizontal);
    host.HorizontalAlignment(HorizontalAlignment::Left);
    host.VerticalAlignment(VerticalAlignment::Center);
    host.Children().Append(CreateToolbarDivider());
    btn.VerticalAlignment(VerticalAlignment::Center);
    host.Children().Append(btn);
    return host;
}

bool TryPlaceInlineInToolbarGrid(Grid const& grid, FrameworkElement const& playBtn, Button const& btn) {
    if (!grid || grid.Children().Size() < 2) return false;
    // Never treat HeaderContainer or a multi-row page container as the compact action row.
    if (grid.Name() == L"HeaderContainer" || grid.Name() == L"TopActionPanel") return false;
    const int playRow = Grid::GetRow(playBtn);
    const int cols = static_cast<int>(grid.ColumnDefinitions().Size());

    if (cols >= 2) {
        int maxCol = -1;
        for (std::uint32_t i = 0; i < grid.Children().Size(); ++i) {
            if (auto fe = grid.Children().GetAt(i).try_as<FrameworkElement>()) {
                if (Grid::GetRow(fe) != playRow) continue;
                const int c = Grid::GetColumn(fe);
                const int span = std::max(1, Grid::GetColumnSpan(fe));
                // Ignore full-row background/separator elements spanning all columns.
                if (c == 0 && span >= cols) continue;
                maxCol = std::max(maxCol, c + span - 1);
            }
        }
        auto host = CreateInlineToolbarHost(btn);
        Grid::SetRow(host, playRow);
        if (maxCol >= 0 && maxCol + 1 < cols) {
            // Trailing column on playRow is unoccupied (e.g., a '*' spacer column).
            Grid::SetColumn(host, maxCol + 1);
            grid.Children().Append(host);
            return true;
        }
        // All existing columns on playRow are occupied (e.g., Auto/Auto/Auto):
        // append a new Auto column strictly to the right so it can never overlap.
        ColumnDefinition newCol;
        newCol.Width(GridLengthHelper::Auto());
        grid.ColumnDefinitions().Append(newCol);
        // Keep any full-width row divider spanning the entire grid width.
        for (std::uint32_t i = 0; i < grid.Children().Size(); ++i) {
            if (auto fe = grid.Children().GetAt(i).try_as<FrameworkElement>()) {
                if (Grid::GetRow(fe) != playRow && Grid::GetColumn(fe) == 0 && Grid::GetColumnSpan(fe) == cols) {
                    Grid::SetColumnSpan(fe, cols + 1);
                }
            }
        }
        Grid::SetColumn(host, cols);
        grid.Children().Append(host);
        return true;
    }

    // Compact action-bar Grid with 0 or 1 ColumnDefinition holding both "播放全部" and "选择":
    // promote col 0 + append a new Auto column 1 so existing children stay untouched in col 0
    // and the history button sits strictly to their right in col 1 with zero overlap.
    if (!ContainsTextMatching(grid, L"选择")) return false;
    if (cols == 0) {
        ColumnDefinition col0;
        col0.Width(GridLengthHelper::Auto());
        grid.ColumnDefinitions().Append(col0);
        ColumnDefinition col1;
        col1.Width(GridLengthHelper::Auto());
        grid.ColumnDefinitions().Append(col1);
        auto host = CreateInlineToolbarHost(btn);
        Grid::SetRow(host, playRow);
        Grid::SetColumn(host, 1);
        grid.Children().Append(host);
        return true;
    }
    if (cols == 1) {
        const bool col0IsStar = grid.ColumnDefinitions().GetAt(0).Width().GridUnitType == GridUnitType::Star;
        ColumnDefinition col1;
        col1.Width(GridLengthHelper::Auto());
        grid.ColumnDefinitions().Append(col1);
        auto host = CreateInlineToolbarHost(btn);
        if (col0IsStar) {
            host.HorizontalAlignment(HorizontalAlignment::Right);
            host.Margin(Thickness{12, 0, 24, 0});
        }
        Grid::SetRow(host, playRow);
        Grid::SetColumn(host, 1);
        grid.Children().Append(host);
        return true;
    }
    return false;
}

bool AttachToDailyView(std::uint64_t epoch, bool allowHeaderFallback) {
    if (epoch != NcmAuthEpoch()) return true;
    auto win = Window::Current();
    if (!win || !win.Content()) {
        NcmDailyHistoryCounters[10].store(1, std::memory_order_relaxed);
        return false;
    }
    Frame frame = FindDailyRecommendFrame(win.Content());
    FrameworkElement viewFe{nullptr};
    if (frame) {
        viewFe = frame.Content().try_as<FrameworkElement>();
    }
    if (!viewFe) {
        if (auto header = FindByName(win.Content(), L"HeaderContainer")) {
            frame = FindAncestorFrame(header);
            if (frame) viewFe = frame.Content().try_as<FrameworkElement>();
        }
    }
    if (!viewFe || !frame) {
        NcmDailyHistoryCounters[10].store(2, std::memory_order_relaxed);
        return false;
    }

    auto snap = ncm::GetDailyHistorySnapshot(epoch);
    UpdateHeaderForHistory(viewFe, snap);

    if (auto existing = FindByName(viewFe, HistoryButtonName)) {
        if (auto btn = existing.try_as<Button>()) UpdateButtonLabel(btn, IdleButtonText(snap));
        NcmDailyHistoryCounters[10].store(7, std::memory_order_relaxed);
        return true;
    }

    std::uint64_t stage = 3;
    bool placed = false;

    // 1. Primary placement: inline next to "播放全部 | 选择" in the visible header action bar.
    //    NEVER attach to the collapsed sticky TopActionPanel (which hides at top and jumps on scroll).
    std::vector<TextBlock> playLabels;
    FindAllTextBlocksContaining(viewFe, L"播放全部", playLabels);
    TextBlock chosenPlay{nullptr};
    for (auto const& tb : playLabels) {
        if (HasNamedAncestor(tb, L"TopActionPanel")) continue;
        if (!IsEffectivelyVisible(tb, viewFe)) continue;
        chosenPlay = tb;
        break;
    }
    if (chosenPlay) {
        if (auto playBtn = FindAncestorButton(chosenPlay)) {
            DependencyObject cur = VisualTreeHelper::GetParent(playBtn);
            Grid fallbackSingleColGrid{nullptr};
            for (int up = 0; cur && up < 5 && !placed; ++up) {
                if (auto fe = cur.try_as<FrameworkElement>()) {
                    auto name = std::wstring(fe.Name());
                    if (name == L"HeaderContainer" || name == L"TopActionPanel") break;
                }
                if (cur.try_as<ListViewBase>() || cur.try_as<ScrollViewer>() || cur.try_as<Page>()) break;
                if (auto sp = cur.try_as<StackPanel>(); sp && sp.Orientation() == Orientation::Horizontal) {
                    auto btn = CreateHistoryButton(snap, frame, epoch, true);
                    btn.VerticalAlignment(VerticalAlignment::Center);
                    sp.Children().Append(CreateToolbarDivider());
                    sp.Children().Append(btn);
                    placed = true;
                    stage = 4;
                } else if (auto grid = cur.try_as<Grid>(); grid && grid.Children().Size() >= 2) {
                    if (grid.ColumnDefinitions().Size() >= 2) {
                        auto btn = CreateHistoryButton(snap, frame, epoch, true);
                        if (TryPlaceInlineInToolbarGrid(grid, playBtn, btn)) {
                            placed = true;
                            stage = 5;
                        }
                    } else if (!fallbackSingleColGrid && ContainsTextMatching(grid, L"选择")) {
                        fallbackSingleColGrid = grid;
                    }
                }
                cur = VisualTreeHelper::GetParent(cur);
            }
            if (!placed && fallbackSingleColGrid) {
                auto btn = CreateHistoryButton(snap, frame, epoch, true);
                if (TryPlaceInlineInToolbarGrid(fallbackSingleColGrid, playBtn, btn)) {
                    placed = true;
                    stage = 5;
                }
            }
        }
    }

    // 2. Fallback: only after retries exhaust (e.g., empty track list where "播放全部" stays collapsed),
    //    attach cleanly at the open top-right corner of HeaderContainer.
    if (!placed && allowHeaderFallback) {
        if (auto header = FindByName(viewFe, L"HeaderContainer")) {
            auto btn = CreateHistoryButton(snap, frame, epoch, false);
            if (auto grid = header.try_as<Grid>()) {
                btn.HorizontalAlignment(HorizontalAlignment::Right);
                btn.VerticalAlignment(VerticalAlignment::Top);
                btn.Margin(Thickness{0, 16, 24, 0});
                Grid::SetRow(btn, 0);
                const int cols = static_cast<int>(grid.ColumnDefinitions().Size());
                if (cols > 1) Grid::SetColumnSpan(btn, cols);
                grid.Children().Append(btn);
                placed = true;
                stage = 6;
            } else if (auto panel = header.try_as<Panel>()) {
                btn.HorizontalAlignment(HorizontalAlignment::Right);
                btn.VerticalAlignment(VerticalAlignment::Top);
                btn.Margin(Thickness{0, 12, 24, 0});
                panel.Children().Append(btn);
                placed = true;
                stage = 6;
            }
        }
    }

    NcmDailyHistoryCounters[10].store(stage, std::memory_order_relaxed);
    if (!placed) return false;

    const auto myGen = ++g_activePageGen;
    viewFe.Unloaded([myGen](auto const&, auto const&) {
        if (g_activePageGen.load() == myGen) ncm::ClearDailyHistorySelection();
    });
    if (!snap.selectedDate.empty()) {
        // Re-apply historical header text once after initial x:Bind layout settles.
        auto weakView = make_weak(viewFe);
        auto settle = std::make_shared<DispatcherTimer>();
        settle->Interval(std::chrono::milliseconds(180));
        settle->Tick([weakView, epoch, settle](auto const&, auto const&) {
            settle->Stop();
            try {
                if (auto v = weakView.get()) {
                    auto latest = ncm::GetDailyHistorySnapshot(epoch);
                    if (!latest.selectedDate.empty()) UpdateHeaderForHistory(v, latest);
                }
            } catch (...) {}
        });
        settle->Start();
    }
    ++NcmDailyHistoryCounters[7];
    return true;
}

fire_and_forget ScheduleAttachCoroutine(std::uint64_t epoch) {
    try {
        const auto reqGen = ++g_attachReqGen;
        auto dispatcher = CoreApplication::MainView().Dispatcher();
        co_await resume_foreground(dispatcher);
        if (g_attachReqGen.load() != reqGen) co_return;
        if (AttachToDailyView(epoch, false)) co_return;
        auto attempts = std::make_shared<int>(0);
        auto timer = std::make_shared<DispatcherTimer>();
        timer->Interval(std::chrono::milliseconds(100));
        timer->Tick([epoch, reqGen, attempts, timer](auto const&, auto const&) {
            try {
                if (g_attachReqGen.load() != reqGen) {
                    timer->Stop();
                    return;
                }
                const int n = ++(*attempts);
                const bool allowFallback = (n >= 15);
                if (AttachToDailyView(epoch, allowFallback) || n >= 16) timer->Stop();
            } catch (...) {
                timer->Stop();
            }
        });
        timer->Start();
    } catch (...) {}
}

} // namespace

namespace ncm {
void ScheduleDailyHistoryUi(std::uint64_t epoch) noexcept {
    try {
        ScheduleAttachCoroutine(epoch);
    } catch (...) {}
}
} // namespace ncm
