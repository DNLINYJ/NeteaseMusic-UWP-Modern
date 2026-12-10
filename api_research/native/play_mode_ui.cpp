#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include "play_mode.h"
#include "../../desktop_lyric/lyric_ui.h"
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.UI.Xaml.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
#include <winrt/Windows.UI.Xaml.Controls.Primitives.h>
#include <winrt/Windows.UI.Xaml.Media.h>
#include <chrono>
#include <cmath>
#include <memory>
#include <string_view>
#include <vector>

namespace {
using namespace winrt;
using namespace winrt::Windows::ApplicationModel::Core;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::UI::Xaml;
using namespace winrt::Windows::UI::Xaml::Controls;
using namespace winrt::Windows::UI::Xaml::Controls::Primitives;
using namespace winrt::Windows::UI::Xaml::Media;

constexpr wchar_t ToggleName[] = L"NcmDoubleClickSingleToggle";
constexpr wchar_t RowName[] = L"NcmDoubleClickSingleRow";
constexpr int MaxTreeDepth = 64;

FrameworkElement FindByName(DependencyObject const& root, std::wstring_view name, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto fe = root.try_as<FrameworkElement>(); fe && fe.Name() == name) return fe;
    const int n = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < n; ++i) {
        if (auto found = FindByName(VisualTreeHelper::GetChild(root, i), name, depth + 1)) return found;
    }
    return nullptr;
}

TextBlock FindTextBlockExact(DependencyObject const& root, std::wstring_view exact, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto tb = root.try_as<TextBlock>(); tb && tb.Text() == exact) return tb;
    const int n = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < n; ++i) {
        if (auto found = FindTextBlockExact(VisualTreeHelper::GetChild(root, i), exact, depth + 1)) return found;
    }
    return nullptr;
}

ToggleSwitch FindFirstToggleSwitch(DependencyObject const& root, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto ts = root.try_as<ToggleSwitch>()) return ts;
    const int n = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < n; ++i) {
        if (auto found = FindFirstToggleSwitch(VisualTreeHelper::GetChild(root, i), depth + 1)) return found;
    }
    return nullptr;
}

TextBlock FindSubtitleTextBlock(DependencyObject const& root, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto tb = root.try_as<TextBlock>()) {
        std::wstring text(tb.Text());
        if (text.find(L"外文歌词") != std::wstring::npos || text.find(L"减少部分资源") != std::wstring::npos) {
            return tb;
        }
    }
    const int n = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < n; ++i) {
        if (auto found = FindSubtitleTextBlock(VisualTreeHelper::GetChild(root, i), depth + 1)) return found;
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

std::optional<double> TryAppDoubleResource(wchar_t const* key) {
    try {
        auto res = Application::Current().Resources();
        auto boxed = box_value(hstring(key));
        if (res.HasKey(boxed)) {
            if (auto pv = res.Lookup(boxed).try_as<IPropertyValue>()) {
                if (pv.Type() == PropertyType::Double) return pv.GetDouble();
            }
        }
    } catch (...) {}
    return std::nullopt;
}

std::vector<DependencyObject> CollectVisualRoots(Window const& win) {
    std::vector<DependencyObject> roots;
    try {
        auto popups = VisualTreeHelper::GetOpenPopups(win);
        for (auto const& popup : popups) {
            if (popup && popup.Child()) roots.push_back(popup.Child());
        }
    } catch (...) {}
    if (win.Content()) roots.push_back(win.Content());
    return roots;
}

bool FindSettingsStackAndAnchor(DependencyObject const& anchor, StackPanel& outPanel, uint32_t& outAnchorIndex,
                                FrameworkElement& outAnchorRow) {
    DependencyObject cur = anchor;
    for (int up = 0; cur && up < 20; ++up) {
        DependencyObject parent = VisualTreeHelper::GetParent(cur);
        if (!parent) break;
        if (auto sp = parent.try_as<StackPanel>();
            sp && sp.Orientation() == Orientation::Vertical && sp.Children().Size() >= 4) {
            if (auto childElem = cur.try_as<UIElement>()) {
                uint32_t idx = 0;
                if (sp.Children().IndexOf(childElem, idx)) {
                    outPanel = sp;
                    outAnchorIndex = idx;
                    outAnchorRow = cur.try_as<FrameworkElement>();
                    return true;
                }
            }
        }
        cur = parent;
    }
    return false;
}

bool AttachToggleInRoot(DependencyObject const& root) {
    if (auto existing = FindByName(root, ToggleName)) {
        if (auto ts = existing.try_as<ToggleSwitch>()) {
            const bool want = ncm::IsDoubleClickSingleEnabled();
            if (ts.IsOn() != want) ts.IsOn(want);
        }
        ncm::lyric::SyncDesktopLyricUiVisuals();
        NcmPlayModeCounters[6].store(5, std::memory_order_relaxed);
        return true;
    }

    TextBlock anchor{nullptr};
    for (auto label : {L"歌词翻译", L"禁用动画效果", L"透明磁贴"}) {
        anchor = FindTextBlockExact(root, label);
        if (anchor) break;
    }
    if (!anchor) return false;

    StackPanel settingsPanel{nullptr};
    uint32_t anchorIdx = 0;
    FrameworkElement anchorRow{nullptr};
    if (!FindSettingsStackAndAnchor(anchor, settingsPanel, anchorIdx, anchorRow)) {
        NcmPlayModeCounters[6].store(3, std::memory_order_relaxed);
        return false;
    }

    // Borrow visual styling from sibling ToggleSwitch / TextBlocks in AppSettingsView.
    ToggleSwitch siblingToggle = anchorRow ? anchorRow.try_as<ToggleSwitch>() : nullptr;
    if (!siblingToggle && anchorRow) siblingToggle = FindFirstToggleSwitch(anchorRow);
    if (!siblingToggle) siblingToggle = FindFirstToggleSwitch(settingsPanel);

    // Check if the immediately following child in settingsPanel is the anchor's standalone subtitle TextBlock
    // (common XAML pattern: <ToggleSwitch Header="歌词翻译"/> followed by <TextBlock Text="外文歌词..."/>).
    uint32_t insertAt = anchorIdx + 1;
    TextBlock siblingSub = anchorRow ? FindSubtitleTextBlock(anchorRow) : nullptr;
    if (insertAt < settingsPanel.Children().Size()) {
        if (auto nextTb = settingsPanel.Children().GetAt(insertAt).try_as<TextBlock>()) {
            std::wstring nextText(nextTb.Text());
            if (nextText.find(L"外文歌词") != std::wstring::npos ||
                nextText.find(L"减少部分资源") != std::wstring::npos || nextText.size() >= 8) {
                if (!siblingSub) siblingSub = nextTb;
                ++insertAt;
            }
        }
    }
    if (!siblingSub) siblingSub = FindSubtitleTextBlock(settingsPanel);

    Style toggleStyle = siblingToggle ? siblingToggle.Style() : TryAppResource<Style>(L"AppToggleSwitchStyle");
    Brush fgBrush = TryAppResource<Brush>(L"NMForegroundThemeBrush");
    Brush subBrush = TryAppResource<Brush>(L"NMTertiaryForegroundThemeBrush");
    if (!fgBrush) fgBrush = anchor.Foreground();
    if (!subBrush && siblingSub) subBrush = siblingSub.Foreground();

    double titleFontSize = anchor.FontSize() > 0 ? anchor.FontSize() : 15.0;
    double subFontSize = siblingSub && siblingSub.FontSize() > 0
                             ? siblingSub.FontSize()
                             : TryAppDoubleResource(L"NMSmallTextStyleFontSize").value_or(12.0);

    Thickness rowMargin{0, 15, 0, 0};
    if (anchorRow) {
        auto m = anchorRow.Margin();
        rowMargin = Thickness{m.Left, m.Top > 0.0 ? m.Top : 15.0, m.Right, m.Bottom};
    }

    StackPanel row;
    row.Name(RowName);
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
    toggle.Name(ToggleName);
    if (toggleStyle) {
        toggle.Style(toggleStyle);
    } else {
        toggle.MinWidth(0.0);
    }
    toggle.HorizontalAlignment(HorizontalAlignment::Right);
    if (siblingToggle) toggle.Margin(siblingToggle.Margin());
    toggle.OnContent(box_value(L"开"));
    toggle.OffContent(box_value(L"关"));
    toggle.IsOn(ncm::IsDoubleClickSingleEnabled());

    TextBlock title;
    title.Text(L"双击单曲仅添加到播放列表");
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
    desc.Text(L"仅插入当前单曲，不替换原有播放列表");
    desc.FontSize(subFontSize);
    desc.TextWrapping(TextWrapping::Wrap);
    if (subBrush) desc.Foreground(subBrush);
    desc.Margin(siblingSub ? siblingSub.Margin() : Thickness{0.0, 0.0, 0.0, 0.0});
    row.Children().Append(desc);

    toggle.Toggled([](IInspectable const& sender, RoutedEventArgs const&) {
        try {
            if (auto ts = sender.try_as<ToggleSwitch>()) {
                const bool on = ts.IsOn();
                if (on != ncm::IsDoubleClickSingleEnabled()) {
                    ncm::SetDoubleClickSingleEnabled(on);
                }
            }
        } catch (...) {
            ++NcmPlayModeCounters[7];
        }
    });

    if (insertAt <= settingsPanel.Children().Size()) {
        settingsPanel.Children().InsertAt(insertAt, row);
        ncm::lyric::AttachDesktopLyricSettingsRow(settingsPanel, insertAt + 1, anchorRow, siblingToggle, anchor,
                                                  siblingSub);
    } else {
        settingsPanel.Children().Append(row);
        ncm::lyric::AttachDesktopLyricSettingsRow(settingsPanel, settingsPanel.Children().Size(), anchorRow,
                                                  siblingToggle, anchor, siblingSub);
    }
    NcmPlayModeCounters[6].store(4, std::memory_order_relaxed);
    NcmPlayModeCounters[4].fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool TryAttachSettingsToggle() {
    auto win = Window::Current();
    if (!win || !win.Content()) {
        NcmPlayModeCounters[6].store(1, std::memory_order_relaxed);
        return false;
    }
    auto roots = CollectVisualRoots(win);
    for (auto const& root : roots) {
        if (AttachToggleInRoot(root)) return true;
    }
    if (NcmPlayModeCounters[6].load(std::memory_order_relaxed) != 3) {
        NcmPlayModeCounters[6].store(2, std::memory_order_relaxed);
    }
    return false;
}

fire_and_forget ScheduleSettingsAttachCoroutine() {
    try {
        auto dispatcher = CoreApplication::MainView().Dispatcher();
        co_await resume_foreground(dispatcher);
        if (TryAttachSettingsToggle()) co_return;
        auto attempts = std::make_shared<int>(0);
        auto timer = std::make_shared<DispatcherTimer>();
        timer->Interval(std::chrono::milliseconds(100));
        timer->Tick([attempts, timer](auto const&, auto const&) {
            try {
                if (++(*attempts) > 20 || TryAttachSettingsToggle()) timer->Stop();
            } catch (...) {
                ++NcmPlayModeCounters[7];
                timer->Stop();
            }
        });
        timer->Start();
    } catch (...) {
        ++NcmPlayModeCounters[7];
    }
}

} // namespace

namespace ncm {
void SchedulePlayModeSettingsUi() noexcept {
    try {
        ScheduleSettingsAttachCoroutine();
    } catch (...) {
        ++NcmPlayModeCounters[7];
    }
}
} // namespace ncm
