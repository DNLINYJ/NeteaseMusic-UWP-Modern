#include "login_ui.h"
#include "qr_login.h"
#include "../api_research/native/login_http.h"
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Xaml.h>
#include <winrt/Windows.UI.Xaml.Automation.Peers.h>
#include <winrt/Windows.UI.Xaml.Automation.Provider.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
#include <winrt/Windows.UI.Xaml.Controls.Primitives.h>
#include <winrt/Windows.UI.Xaml.Input.h>
#include <winrt/Windows.UI.Xaml.Media.h>
#include <winrt/Windows.UI.Xaml.Shapes.h>
#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmLoginUiCounters[8]{};

namespace {
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::UI;
using namespace Windows::UI::Core;
using namespace Windows::UI::Xaml;
using namespace Windows::UI::Xaml::Automation::Peers;
using namespace Windows::UI::Xaml::Automation::Provider;
using namespace Windows::UI::Xaml::Controls;
using namespace Windows::UI::Xaml::Controls::Primitives;
using namespace Windows::UI::Xaml::Input;
using namespace Windows::UI::Xaml::Media;
using namespace Windows::UI::Xaml::Shapes;

constexpr int MaxTreeDepth = 64;
constexpr wchar_t QrButtonName[] = L"NcmQrLoginButton";
constexpr wchar_t SmsToggleName[] = L"NcmSmsToggleButton";
constexpr wchar_t SmsRowName[] = L"NcmSmsInputRow";
constexpr wchar_t SmsStatusName[] = L"NcmSmsStatusText";

std::atomic<bool> g_hookInstalled{false};
std::atomic<std::uint64_t> g_lastCheckTick{0};
std::uint64_t g_lastFingerprint{0};
int g_retriesLeft{0};

FrameworkElement FindByName(DependencyObject const& root, std::wstring_view name, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto fe = root.try_as<FrameworkElement>(); fe && fe.Name() == name) return fe;
    int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (auto found = FindByName(VisualTreeHelper::GetChild(root, i), name, depth + 1)) return found;
    }
    return nullptr;
}

TextBlock FindTextBlockExact(DependencyObject const& root, std::wstring_view exact, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto tb = root.try_as<TextBlock>(); tb && tb.Text() == exact) return tb;
    int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (auto found = FindTextBlockExact(VisualTreeHelper::GetChild(root, i), exact, depth + 1)) return found;
    }
    return nullptr;
}

TextBox FindTextBoxByPlaceholder(DependencyObject const& root, std::wstring_view placeholder, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto tb = root.try_as<TextBox>(); tb && tb.PlaceholderText() == placeholder) return tb;
    int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (auto found = FindTextBoxByPlaceholder(VisualTreeHelper::GetChild(root, i), placeholder, depth + 1))
            return found;
    }
    return nullptr;
}

PasswordBox FindFirstPasswordBox(DependencyObject const& root, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto pb = root.try_as<PasswordBox>()) return pb;
    int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (auto found = FindFirstPasswordBox(VisualTreeHelper::GetChild(root, i), depth + 1)) return found;
    }
    return nullptr;
}

bool ButtonHasLabel(ButtonBase const& btn, std::wstring_view label) {
    if (!btn) return false;
    try {
        if (auto content = btn.Content()) {
            auto text = unbox_value_or<hstring>(content, L"");
            if (text == label) return true;
        }
    } catch (...) {}
    return FindTextBlockExact(btn, label, 0) != nullptr;
}

ButtonBase FindButtonByLabel(DependencyObject const& root, std::wstring_view label, int depth = 0) {
    if (!root || depth > MaxTreeDepth) return nullptr;
    if (auto btn = root.try_as<ButtonBase>(); btn && ButtonHasLabel(btn, label)) return btn;
    int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (auto found = FindButtonByLabel(VisualTreeHelper::GetChild(root, i), label, depth + 1)) return found;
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

bool InvokeButton(ButtonBase const& btn) noexcept {
    if (!btn) return false;
    try {
        if (auto peer = FrameworkElementAutomationPeer::CreatePeerForElement(btn)) {
            if (auto inv = peer.GetPattern(PatternInterface::Invoke).try_as<IInvokeProvider>()) {
                inv.Invoke();
                return true;
            }
        }
    } catch (...) {}
    return false;
}

// Build a crisp 18x18 resolution-independent QR icon (3 finder squares + data modules).
UIElement BuildQrIconElement(Brush const& brush) {
    Grid g;
    g.Width(18);
    g.Height(18);
    g.HorizontalAlignment(HorizontalAlignment::Center);
    g.VerticalAlignment(VerticalAlignment::Center);
    for (int i = 0; i < 9; ++i) {
        ColumnDefinition c;
        c.Width(GridLength{2, GridUnitType::Pixel});
        g.ColumnDefinitions().Append(c);
        RowDefinition r;
        r.Height(GridLength{2, GridUnitType::Pixel});
        g.RowDefinitions().Append(r);
    }
    auto addCell = [&](int r, int c, int rs = 1, int cs = 1) {
        Rectangle rect;
        rect.Fill(brush);
        Grid::SetRow(rect, r);
        Grid::SetColumn(rect, c);
        if (rs > 1) Grid::SetRowSpan(rect, rs);
        if (cs > 1) Grid::SetColumnSpan(rect, cs);
        g.Children().Append(rect);
    };
    auto addFinder = [&](int top, int left) {
        addCell(top, left, 1, 3);
        addCell(top + 2, left, 1, 3);
        addCell(top + 1, left, 1, 1);
        addCell(top + 1, left + 2, 1, 1);
    };
    addFinder(0, 0);
    addFinder(0, 6);
    addFinder(6, 0);
    // Data dots in center & bottom-right
    addCell(4, 0);
    addCell(4, 2);
    addCell(4, 4);
    addCell(4, 6);
    addCell(4, 8);
    addCell(0, 4);
    addCell(2, 4);
    addCell(6, 4);
    addCell(8, 4);
    addCell(6, 6);
    addCell(6, 8);
    addCell(7, 7);
    addCell(8, 6);
    addCell(8, 8);
    return g;
}

Button BuildQrLoginButton(ButtonBase const& msBtn, ButtonBase const& qqBtn) {
    Brush labelBrush = TryAppResource<Brush>(L"NMTertiaryForegroundThemeBrush");
    if (!labelBrush) labelBrush = SolidColorBrush(ColorHelper::FromArgb(255, 102, 102, 102));
    Brush borderBrush = TryAppResource<Brush>(L"NMSecondaryDividerThemeBrush");
    if (!borderBrush) borderBrush = SolidColorBrush(ColorHelper::FromArgb(255, 204, 204, 204));
    Brush iconBrush = TryAppResource<Brush>(L"NMHighlightThemeBrush");
    if (!iconBrush) iconBrush = SolidColorBrush(ColorHelper::FromArgb(255, 198, 47, 47));

    double fontSize = 12.0;
    if (auto qqText = FindTextBlockExact(qqBtn, L"QQ")) {
        if (qqText.FontSize() > 0) fontSize = qqText.FontSize();
        if (auto fg = qqText.Foreground()) labelBrush = fg;
    }

    Border circle;
    circle.Width(40);
    circle.Height(40);
    circle.CornerRadius(CornerRadius{20, 20, 20, 20});
    circle.BorderThickness(Thickness{1, 1, 1, 1});
    circle.BorderBrush(borderBrush);
    circle.Background(SolidColorBrush(Colors::Transparent()));
    circle.HorizontalAlignment(HorizontalAlignment::Center);
    circle.Child(BuildQrIconElement(iconBrush));

    TextBlock caption;
    caption.Text(L"扫码登录");
    caption.FontSize(fontSize);
    caption.Foreground(labelBrush);
    caption.HorizontalAlignment(HorizontalAlignment::Center);
    caption.Margin(Thickness{0, 6, 0, 0});

    StackPanel stack;
    stack.Orientation(Orientation::Vertical);
    stack.HorizontalAlignment(HorizontalAlignment::Center);
    stack.Children().Append(circle);
    stack.Children().Append(caption);

    Button qrBtn;
    qrBtn.Name(QrButtonName);
    qrBtn.Content(stack);
    qrBtn.Background(SolidColorBrush(Colors::Transparent()));
    qrBtn.BorderThickness(Thickness{0, 0, 0, 0});
    qrBtn.Padding(Thickness{4, 2, 4, 2});
    qrBtn.HorizontalAlignment(msBtn.HorizontalAlignment());
    qrBtn.VerticalAlignment(msBtn.VerticalAlignment());
    qrBtn.Margin(msBtn.Margin());
    if (msBtn.MinWidth() > 0) qrBtn.MinWidth(msBtn.MinWidth());

    auto weakQq = make_weak(qqBtn);
    qrBtn.Click([weakQq](auto const&, auto const&) noexcept {
        try {
            if (auto liveQq = weakQq.get()) {
                NcmLoginUiCounters[3].fetch_add(1, std::memory_order_relaxed);
                NcmRequestAutoQrLogin();
                InvokeButton(liveQq);
            }
        } catch (...) {
            NcmLoginUiCounters[7].fetch_add(1, std::memory_order_relaxed);
        }
    });
    return qrBtn;
}

void CustomizeOthersLoginPanel(DependencyObject const& root) {
    ButtonBase msBtn = FindButtonByLabel(root, L"微软");
    if (!msBtn) msBtn = FindButtonByLabel(root, L"微软帐号");
    if (!msBtn) return;

    if (msBtn.Visibility() != Visibility::Collapsed || msBtn.IsEnabled()) {
        msBtn.Visibility(Visibility::Collapsed);
        msBtn.IsEnabled(false);
        msBtn.IsHitTestVisible(false);
        NcmLoginUiCounters[1].fetch_add(1, std::memory_order_relaxed);
    }

    // Walk up to find the ancestor containing the sibling QQ button.
    DependencyObject panelRoot = msBtn;
    ButtonBase qqBtn{nullptr};
    for (int up = 0; panelRoot && up < 8; ++up) {
        panelRoot = VisualTreeHelper::GetParent(panelRoot);
        if (!panelRoot) break;
        qqBtn = FindButtonByLabel(panelRoot, L"QQ");
        if (qqBtn) break;
    }
    if (!panelRoot || !qqBtn) return;
    if (FindByName(panelRoot, QrButtonName)) return;

    auto parent = VisualTreeHelper::GetParent(msBtn);
    if (!parent) return;

    auto qrBtn = BuildQrLoginButton(msBtn, qqBtn);
    if (auto grid = parent.try_as<Grid>()) {
        Grid::SetRow(qrBtn, Grid::GetRow(msBtn));
        Grid::SetColumn(qrBtn, Grid::GetColumn(msBtn));
        Grid::SetRowSpan(qrBtn, Grid::GetRowSpan(msBtn));
        Grid::SetColumnSpan(qrBtn, Grid::GetColumnSpan(msBtn));
        grid.Children().Append(qrBtn);
        NcmLoginUiCounters[2].fetch_add(1, std::memory_order_relaxed);
    } else if (auto sp = parent.try_as<StackPanel>()) {
        uint32_t idx{};
        if (sp.Children().IndexOf(msBtn, idx)) {
            sp.Children().InsertAt(idx + 1, qrBtn);
        } else {
            sp.Children().Append(qrBtn);
        }
        NcmLoginUiCounters[2].fetch_add(1, std::memory_order_relaxed);
    }
}

struct SmsUiState {
    // Native XAML controls are RCW-pegged by PhoneLoginView (safe as weak_ref).
    weak_ref<TextBox> phoneBox;
    weak_ref<PasswordBox> passwordBox;
    weak_ref<FrameworkElement> resetFe;
    // Injected native-created controls (especially sealed leaf types like Border/TextBlock)
    // must keep a strong ref so DXaml does not unpeg their COM peers while the view is open.
    // Owned only by toggleBtn's Click/Unloaded delegates and cleared in Unloaded (zero cycles).
    Border smsRow{nullptr};
    TextBox smsCodeBox{nullptr};
    Button sendBtn{nullptr};
    TextBlock toggleText{nullptr};
    TextBlock statusText{nullptr};
    bool smsMode{false};
    std::atomic<bool> unloaded{false};
    std::atomic<std::uint64_t> sendGen{0};
    event_token phoneChangedToken{};
};

void SyncSmsCodeToPasswordBox(std::shared_ptr<SmsUiState> const& st) noexcept {
    try {
        if (!st || st->unloaded.load() || !st->smsMode) return;
        auto phoneBox = st->phoneBox.get();
        auto pwdBox = st->passwordBox.get();
        auto const& smsBox = st->smsCodeBox;
        if (!phoneBox || !pwdBox || !smsBox) return;
        std::wstring codeDigits;
        for (wchar_t c : std::wstring(smsBox.Text())) {
            if (c >= L'0' && c <= L'9') codeDigits.push_back(c);
        }
        if (codeDigits.size() >= 4) {
            ncm::SetPendingSmsLogin(std::wstring(phoneBox.Text()), codeDigits);
            if (pwdBox.Password() != L"000000") pwdBox.Password(L"000000");
        } else {
            ncm::ClearPendingSmsLogin();
            if (!pwdBox.Password().empty()) pwdBox.Password(L"");
        }
    } catch (...) {}
}

fire_and_forget SendSmsAndCountdown(std::shared_ptr<SmsUiState> st, std::uint64_t gen, std::wstring phone) {
    apartment_context ui;
    co_await resume_background();
    auto result = ncm::SendSmsCaptchaSync(phone, L"86");
    co_await ui;
    if (st->unloaded.load() || st->sendGen.load() != gen) co_return;
    if (st->statusText) {
        st->statusText.Text(hstring(result.message));
        const bool ok = result.httpStatus >= 200 && result.httpStatus < 300 && result.bizCode == 200;
        st->statusText.Foreground(
            SolidColorBrush(ok ? ColorHelper::FromArgb(255, 46, 139, 87) : ColorHelper::FromArgb(255, 198, 47, 47)));
        st->statusText.Visibility(Visibility::Visible);
    }
    if (result.httpStatus >= 200 && result.httpStatus < 300 && result.bizCode == 200) {
        for (int sec = 60; sec > 0; --sec) {
            if (st->unloaded.load() || st->sendGen.load() != gen) co_return;
            if (st->sendBtn) {
                st->sendBtn.Content(box_value(hstring(std::to_wstring(sec) + L"s后重发")));
            }
            co_await resume_after(std::chrono::seconds(1));
            co_await ui;
        }
    }
    if (st->unloaded.load() || st->sendGen.load() != gen) co_return;
    if (st->sendBtn) {
        st->sendBtn.Content(box_value(L"获取验证码"));
        st->sendBtn.IsEnabled(true);
    }
}

void CustomizePhoneLoginView(DependencyObject const& root) {
    // Only attach on PhoneLoginView (has "重设密码", "请输入手机号", PasswordBox; NOT PhoneRegistView).
    if (FindByName(root, SmsToggleName)) return;
    auto resetLabel = FindTextBlockExact(root, L"重设密码");
    if (!resetLabel) return;
    auto phoneBox = FindTextBoxByPlaceholder(root, L"请输入手机号");
    auto pwdBox = FindFirstPasswordBox(root);
    if (!phoneBox || !pwdBox) return;
    if (FindTextBoxByPlaceholder(root, L"设置登录密码，不少于6位")) return;

    auto pwdParent = VisualTreeHelper::GetParent(pwdBox);
    if (!pwdParent) return;

    // Locate the container holding the "重设密码" button/text so we can place our toggle beside it cleanly.
    DependencyObject resetElem = resetLabel;
    for (int up = 0; resetElem && up < 6; ++up) {
        if (resetElem.try_as<ButtonBase>()) break;
        auto p = VisualTreeHelper::GetParent(resetElem);
        if (!p) break;
        resetElem = p;
    }
    auto resetHost = VisualTreeHelper::GetParent(resetElem);
    auto resetFe = resetElem.try_as<FrameworkElement>();
    if (!resetHost || !resetFe) return;

    auto st = std::make_shared<SmsUiState>();
    st->phoneBox = make_weak(phoneBox);
    st->passwordBox = make_weak(pwdBox);
    st->resetFe = make_weak(resetFe);

    // Build SMS verification row matching the native phone/password card border & height.
    Brush borderBrush = TryAppResource<Brush>(L"NMSecondaryDividerThemeBrush");
    if (!borderBrush) borderBrush = SolidColorBrush(ColorHelper::FromArgb(255, 229, 229, 229));
    Brush accentBrush = TryAppResource<Brush>(L"NMHighlightThemeBrush");
    if (!accentBrush) accentBrush = SolidColorBrush(ColorHelper::FromArgb(255, 198, 47, 47));

    const double pwdHeight = pwdBox.ActualHeight();
    const double rowHeight = (pwdHeight > 28.0 && pwdHeight < 64.0 && !std::isnan(pwdHeight)) ? pwdHeight : 40.0;
    const double inputFontSize =
        (phoneBox.FontSize() > 10.0 && phoneBox.FontSize() < 24.0) ? phoneBox.FontSize() : 14.0;

    Grid smsGrid;
    smsGrid.HorizontalAlignment(HorizontalAlignment::Stretch);
    smsGrid.VerticalAlignment(VerticalAlignment::Stretch);
    ColumnDefinition colInput;
    colInput.Width(GridLength{1, GridUnitType::Star});
    ColumnDefinition colSep;
    colSep.Width(GridLength{1, GridUnitType::Auto});
    ColumnDefinition colBtn;
    colBtn.Width(GridLength{1, GridUnitType::Auto});
    smsGrid.ColumnDefinitions().Append(colInput);
    smsGrid.ColumnDefinitions().Append(colSep);
    smsGrid.ColumnDefinitions().Append(colBtn);

    TextBox smsBox;
    smsBox.PlaceholderText(L"请输入短信验证码");
    smsBox.MaxLength(8);
    smsBox.FontSize(inputFontSize);
    smsBox.MinHeight(0.0);
    smsBox.BorderThickness(Thickness{0, 0, 0, 0});
    smsBox.Background(SolidColorBrush(Colors::Transparent()));
    smsBox.Padding(Thickness{12, 9, 8, 6});
    smsBox.VerticalAlignment(VerticalAlignment::Stretch);
    smsBox.VerticalContentAlignment(VerticalAlignment::Center);
    InputScope scope;
    InputScopeName scopeName;
    scopeName.NameValue(InputScopeNameValue::Number);
    scope.Names().Append(scopeName);
    smsBox.InputScope(scope);
    Grid::SetColumn(smsBox, 0);

    Rectangle sep;
    sep.Width(1.0);
    sep.Height(18.0);
    sep.Fill(borderBrush);
    sep.VerticalAlignment(VerticalAlignment::Center);
    Grid::SetColumn(sep, 1);

    Button sendBtn;
    sendBtn.Content(box_value(L"获取验证码"));
    sendBtn.FontSize(13.0);
    sendBtn.Foreground(accentBrush);
    sendBtn.Background(SolidColorBrush(Colors::Transparent()));
    sendBtn.BorderThickness(Thickness{0, 0, 0, 0});
    sendBtn.Padding(Thickness{12, 0, 12, 0});
    sendBtn.MinWidth(90.0);
    sendBtn.VerticalAlignment(VerticalAlignment::Stretch);
    sendBtn.VerticalContentAlignment(VerticalAlignment::Center);
    Grid::SetColumn(sendBtn, 2);

    smsGrid.Children().Append(smsBox);
    smsGrid.Children().Append(sep);
    smsGrid.Children().Append(sendBtn);

    Border smsRow;
    smsRow.Name(SmsRowName);
    smsRow.Visibility(Visibility::Collapsed);
    smsRow.Background(SolidColorBrush(Colors::White()));
    smsRow.BorderBrush(borderBrush);
    smsRow.BorderThickness(Thickness{1, 0, 1, 1});
    smsRow.Margin(pwdBox.Margin());
    smsRow.HorizontalAlignment(pwdBox.HorizontalAlignment());
    smsRow.VerticalAlignment(pwdBox.VerticalAlignment());
    smsRow.Height(rowHeight);
    if (pwdBox.Width() > 0 && !std::isnan(pwdBox.Width())) smsRow.Width(pwdBox.Width());
    if (pwdBox.MaxWidth() > 0 && !std::isnan(pwdBox.MaxWidth())) smsRow.MaxWidth(pwdBox.MaxWidth());
    smsRow.Child(smsGrid);

    TextBlock statusText;
    statusText.Name(SmsStatusName);
    statusText.Visibility(Visibility::Collapsed);
    statusText.FontSize(12.0);
    statusText.TextWrapping(TextWrapping::Wrap);
    statusText.TextAlignment(TextAlignment::Center);
    statusText.HorizontalAlignment(HorizontalAlignment::Center);
    statusText.Margin(Thickness{0, 0, 0, 8});

    // Insert smsRow right beside PasswordBox.
    bool insertedRow = false;
    if (auto grid = pwdParent.try_as<Grid>()) {
        Grid::SetRow(smsRow, Grid::GetRow(pwdBox));
        Grid::SetColumn(smsRow, Grid::GetColumn(pwdBox));
        Grid::SetRowSpan(smsRow, Grid::GetRowSpan(pwdBox));
        Grid::SetColumnSpan(smsRow, Grid::GetColumnSpan(pwdBox));
        grid.Children().Append(smsRow);
        insertedRow = true;
    } else if (auto sp = pwdParent.try_as<StackPanel>()) {
        uint32_t idx{};
        if (sp.Children().IndexOf(pwdBox, idx)) {
            sp.Children().InsertAt(idx + 1, smsRow);
            insertedRow = true;
        }
    }
    if (!insertedRow) return;

    // Build mode toggle styled to match native "重设密码", placed on its own row below "登录"
    // so it never overlaps either "重设密码" or ErrorMsgTextBlock.
    Brush toggleFg = resetLabel.Foreground();
    if (!toggleFg) toggleFg = TryAppResource<Brush>(L"NMTertiaryForegroundThemeBrush");
    if (!toggleFg) toggleFg = SolidColorBrush(ColorHelper::FromArgb(255, 102, 102, 102));

    TextBlock toggleText;
    toggleText.Text(L"短信验证码登录");
    toggleText.FontSize(resetLabel.FontSize() > 0 ? resetLabel.FontSize() : 13.0);
    toggleText.Foreground(toggleFg);

    Border toggleUnderline;
    toggleUnderline.BorderThickness(Thickness{0, 0, 0, 1});
    toggleUnderline.BorderBrush(toggleFg);
    toggleUnderline.Padding(Thickness{0, 0, 0, 1});
    toggleUnderline.Child(toggleText);

    Button toggleBtn;
    toggleBtn.Name(SmsToggleName);
    toggleBtn.Content(toggleUnderline);
    toggleBtn.Background(SolidColorBrush(Colors::Transparent()));
    toggleBtn.BorderThickness(Thickness{0, 0, 0, 0});
    toggleBtn.Padding(Thickness{6, 4, 6, 4});
    toggleBtn.HorizontalAlignment(HorizontalAlignment::Center);
    toggleBtn.VerticalAlignment(VerticalAlignment::Center);

    StackPanel footerPanel;
    footerPanel.Orientation(Orientation::Vertical);
    footerPanel.HorizontalAlignment(HorizontalAlignment::Stretch);
    footerPanel.Margin(Thickness{0, 12, 0, 0});
    footerPanel.Children().Append(statusText);
    footerPanel.Children().Append(toggleBtn);

    bool insertedToggle = false;
    auto resetHostParent = VisualTreeHelper::GetParent(resetHost);
    if (auto formGrid = resetHostParent ? resetHostParent.try_as<Grid>() : Grid{nullptr};
        formGrid && formGrid.RowDefinitions().Size() >= 3) {
        RowDefinition footerRow;
        footerRow.Height(GridLength{1, GridUnitType::Auto});
        formGrid.RowDefinitions().Append(footerRow);
        Grid::SetRow(footerPanel, static_cast<int32_t>(formGrid.RowDefinitions().Size() - 1));
        Grid::SetColumn(footerPanel, 0);
        if (formGrid.ColumnDefinitions().Size() > 1) {
            Grid::SetColumnSpan(footerPanel, static_cast<int32_t>(formGrid.ColumnDefinitions().Size()));
        }
        formGrid.Children().Append(footerPanel);
        insertedToggle = true;
    } else if (auto grid = resetHost.try_as<Grid>()) {
        // Fallback: append a dedicated row inside resetHost instead of sharing resetFe's cell.
        if (grid.RowDefinitions().Size() == 0) {
            RowDefinition existingRow;
            existingRow.Height(GridLength{1, GridUnitType::Auto});
            grid.RowDefinitions().Append(existingRow);
        }
        RowDefinition extraRow;
        extraRow.Height(GridLength{1, GridUnitType::Auto});
        grid.RowDefinitions().Append(extraRow);
        footerPanel.Margin(Thickness{0, 8, 0, 0});
        Grid::SetRow(footerPanel, static_cast<int32_t>(grid.RowDefinitions().Size() - 1));
        Grid::SetColumn(footerPanel, 0);
        if (grid.ColumnDefinitions().Size() > 1) {
            Grid::SetColumnSpan(footerPanel, static_cast<int32_t>(grid.ColumnDefinitions().Size()));
        }
        grid.Children().Append(footerPanel);
        insertedToggle = true;
    } else if (auto sp = resetHost.try_as<StackPanel>()) {
        uint32_t idx{};
        if (sp.Children().IndexOf(resetFe, idx)) {
            if (sp.Orientation() == Orientation::Horizontal) {
                footerPanel.Margin(Thickness{12, resetFe.Margin().Top, 0, resetFe.Margin().Bottom});
            }
            sp.Children().InsertAt(idx + 1, footerPanel);
            insertedToggle = true;
        }
    }
    if (!insertedToggle) return;

    st->smsRow = smsRow;
    st->smsCodeBox = smsBox;
    st->sendBtn = sendBtn;
    st->toggleText = toggleText;
    st->statusText = statusText;

    // toggleBtn's Click/Unloaded delegates own st; child controls (smsBox/sendBtn/phoneBox)
    // capture weak_ptr so there is no reference cycle, and Unloaded releases all UI refs.
    std::weak_ptr<SmsUiState> weak = st;
    toggleBtn.Click([st, weak](auto const&, auto const&) noexcept {
        try {
            if (st->unloaded.load()) return;
            st->smsMode = !st->smsMode;
            NcmLoginUiCounters[5].fetch_add(1, std::memory_order_relaxed);
            ncm::ClearPendingSmsLogin();
            if (st->toggleText) {
                st->toggleText.Text(st->smsMode ? L"改用密码登录" : L"短信验证码登录");
            }
            if (auto reset = st->resetFe.get()) {
                reset.Visibility(st->smsMode ? Visibility::Collapsed : Visibility::Visible);
            }
            if (auto pwd = st->passwordBox.get()) {
                pwd.Password(L"");
                pwd.Visibility(st->smsMode ? Visibility::Collapsed : Visibility::Visible);
            }
            if (st->smsRow) {
                st->smsRow.Visibility(st->smsMode ? Visibility::Visible : Visibility::Collapsed);
            }
            if (st->statusText) {
                st->statusText.Visibility(Visibility::Collapsed);
                st->statusText.Text(L"");
            }
            if (st->smsCodeBox) {
                st->smsCodeBox.Text(L"");
                if (st->smsMode) {
                    try {
                        st->smsCodeBox.Dispatcher().RunAsync(CoreDispatcherPriority::Low, [weak]() noexcept {
                            try {
                                if (auto live = weak.lock();
                                    live && !live->unloaded.load() && live->smsMode && live->smsCodeBox) {
                                    live->smsCodeBox.Focus(FocusState::Programmatic);
                                }
                            } catch (...) {}
                        });
                    } catch (...) {}
                }
            }
        } catch (...) {
            NcmLoginUiCounters[7].fetch_add(1, std::memory_order_relaxed);
        }
    });

    smsBox.TextChanged([weak](auto const&, auto const&) noexcept {
        if (auto live = weak.lock()) SyncSmsCodeToPasswordBox(live);
    });

    st->phoneChangedToken = phoneBox.TextChanged([weak](auto const&, auto const&) noexcept {
        if (auto live = weak.lock()) SyncSmsCodeToPasswordBox(live);
    });

    sendBtn.Click([weak](auto const&, auto const&) noexcept {
        auto live = weak.lock();
        if (!live || live->unloaded.load()) return;
        try {
            auto phoneBox = live->phoneBox.get();
            if (!phoneBox || !live->sendBtn) return;
            auto phone = std::wstring(phoneBox.Text());
            NcmLoginUiCounters[6].fetch_add(1, std::memory_order_relaxed);
            live->sendBtn.IsEnabled(false);
            live->sendBtn.Content(box_value(L"发送中…"));
            auto gen = live->sendGen.fetch_add(1, std::memory_order_relaxed) + 1;
            SendSmsAndCountdown(live, gen, std::move(phone));
        } catch (...) {
            NcmLoginUiCounters[7].fetch_add(1, std::memory_order_relaxed);
        }
    });

    toggleBtn.Unloaded([st](auto const&, auto const&) noexcept {
        st->unloaded.store(true, std::memory_order_release);
        st->sendGen.fetch_add(1, std::memory_order_relaxed);
        ncm::ClearPendingSmsLogin();
        try {
            if (auto pb = st->phoneBox.get()) pb.TextChanged(st->phoneChangedToken);
        } catch (...) {}
        st->smsRow = nullptr;
        st->smsCodeBox = nullptr;
        st->sendBtn = nullptr;
        st->toggleText = nullptr;
        st->statusText = nullptr;
    });

    NcmLoginUiCounters[4].fetch_add(1, std::memory_order_relaxed);
}

void HashShallowFrames(DependencyObject const& root, std::uint64_t& fp, int depth = 0) {
    if (!root || depth > 8) return;
    if (auto frame = root.try_as<Frame>(); frame && frame.Content()) {
        fp ^= reinterpret_cast<std::uintptr_t>(winrt::get_unknown(frame.Content())) * (depth + 17ULL);
    }
    int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        HashShallowFrames(VisualTreeHelper::GetChild(root, i), fp, depth + 1);
    }
}

void ScanLoginViews() noexcept {
    try {
        auto win = Window::Current();
        if (!win) return;
        std::vector<DependencyObject> roots;
        std::uint64_t fp = 0;
        try {
            for (auto const& popup : VisualTreeHelper::GetOpenPopups(win)) {
                if (popup && popup.Child()) {
                    auto child = popup.Child();
                    fp ^= reinterpret_cast<std::uintptr_t>(winrt::get_unknown(child)) + 0x9e3779b97f4a7c15ULL;
                    HashShallowFrames(child, fp, 0);
                    roots.push_back(std::move(child));
                }
            }
        } catch (...) {}
        if (auto content = win.Content()) {
            fp ^= reinterpret_cast<std::uintptr_t>(winrt::get_unknown(content));
            HashShallowFrames(content, fp, 0);
            roots.push_back(std::move(content));
        }
        if (fp != g_lastFingerprint) {
            g_lastFingerprint = fp;
            g_retriesLeft = 4;
        } else if (g_retriesLeft <= 0) {
            return;
        } else {
            --g_retriesLeft;
        }
        NcmLoginUiCounters[0].fetch_add(1, std::memory_order_relaxed);
        for (auto const& root : roots) {
            CustomizeOthersLoginPanel(root);
            CustomizePhoneLoginView(root);
        }
    } catch (...) {
        NcmLoginUiCounters[7].fetch_add(1, std::memory_order_relaxed);
    }
}
} // namespace

namespace ncm {
void TryEnsureLoginUiHooked() noexcept {
    if (g_hookInstalled.load(std::memory_order_acquire)) return;
    try {
        auto win = Window::Current();
        if (!win) return;
        auto content = win.Content().try_as<FrameworkElement>();
        if (!content) return;
        bool expected = false;
        if (!g_hookInstalled.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return;
        content.LayoutUpdated([](auto const&, auto const&) noexcept {
            auto now = GetTickCount64();
            auto prev = g_lastCheckTick.load(std::memory_order_relaxed);
            if (now - prev < 180) return;
            g_lastCheckTick.store(now, std::memory_order_relaxed);
            ScanLoginViews();
        });
        ScanLoginViews();
    } catch (...) {
        NcmLoginUiCounters[7].fetch_add(1, std::memory_order_relaxed);
    }
}
} // namespace ncm
