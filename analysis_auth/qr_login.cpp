#include "qr_login.h"
#include "qr_bridge.h"
#include "qr_render.h"
#include "qr_protocol.h"
#include "qr_cookie_cleanup.h"
#include "../api_research/native/refresh_core.h"
#ifndef NCM_AUTH_STANDALONE_TEST
#include "../api_research/native/refresh_grant.h"
#endif
#undef GetCurrentTime
#include <robuffer.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Xaml.h>
#include <winrt/Windows.UI.Xaml.Automation.Peers.h>
#include <winrt/Windows.UI.Xaml.Automation.Provider.h>
#include <winrt/Windows.UI.Xaml.Controls.Primitives.h>
#include <winrt/Windows.UI.Xaml.Media.h>
#include <winrt/Windows.UI.Xaml.Media.Imaging.h>
#include <winrt/Windows.Web.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>
#include <atomic>
#include <memory>
#include <map>
#include <mutex>
#include <chrono>
#include <cstring>

extern "C" std::uint64_t NcmAuthEpoch() noexcept;
extern "C" std::uint64_t NcmBeginQrLoginEpoch() noexcept;
extern "C" std::atomic<std::uint64_t> NcmQrDetailCounters[8];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmQrCounters[16]{};
extern "C" __declspec(dllexport) std::uint64_t __stdcall NcmQrCounter(unsigned i) noexcept {
    return i < 16 ? NcmQrCounters[i].load(std::memory_order_relaxed) : 0;
}
using namespace winrt;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::Storage::Streams;
using namespace winrt::Windows::Security::Cryptography;
using namespace winrt::Windows::UI;
using namespace winrt::Windows::UI::Xaml;
using namespace winrt::Windows::UI::Xaml::Automation::Peers;
using namespace winrt::Windows::UI::Xaml::Automation::Provider;
using namespace winrt::Windows::UI::Xaml::Controls;
using namespace winrt::Windows::UI::Xaml::Controls::Primitives;
using namespace winrt::Windows::UI::Xaml::Media;
using namespace winrt::Windows::UI::Xaml::Media::Imaging;
using namespace winrt::Windows::Web;
using namespace winrt::Windows::Web::Http;
using namespace winrt::Windows::Web::Http::Filters;

namespace {
std::atomic<std::int64_t> autoQrDeadlineMs{0};
std::int64_t SteadyNowMs() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}
struct Session {
    weak_ref<WebView> view;
    weak_ref<Grid> parent;
    weak_ref<Button> offer;
    weak_ref<Border> overlay;
    weak_ref<TextBlock> status;
    weak_ref<Image> image;
    weak_ref<Button> retry;
    weak_ref<Button> back;
    Uri authorize{nullptr};
    std::atomic<std::uint64_t> generation{};
    std::atomic<bool> unloaded{};
    bool directQrMode{false};
    std::wstring bridgeUri;
    std::vector<HttpCookie> installedCookies; // Memory-only until managed persistence is acknowledged.
    event_token unloadToken{}, completedToken{};
    void* identity{};
};
std::mutex sessionsMutex;
std::map<void*, std::shared_ptr<Session>> sessions;

struct MemoryPage : implements<MemoryPage, IUriToStreamResolver> {
    std::wstring uri_, html_;
    MemoryPage(std::wstring uri, std::wstring html) : uri_(std::move(uri)), html_(std::move(html)) {}
    IAsyncOperation<IInputStream> UriToStreamAsync(Uri const& uri) {
        auto strong = get_strong();
        if (!uri || uri.AbsoluteUri() != uri_) throw hresult_access_denied();
        InMemoryRandomAccessStream stream;
        DataWriter writer(stream);
        auto bytes = to_string(html_);
        writer.WriteBytes(
            array_view<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(bytes.data()),
                                           reinterpret_cast<std::uint8_t const*>(bytes.data() + bytes.size())));
        co_await writer.StoreAsync();
        writer.DetachStream();
        co_return stream.GetInputStreamAt(0);
    }
};

void SetStatus(std::shared_ptr<Session> const& s, wchar_t const* text, bool retry = false) {
    if (auto status = s->status.get()) status.Text(text);
    if (auto button = s->retry.get()) button.Visibility(retry ? Visibility::Visible : Visibility::Collapsed);
}
void RemoveChild(Grid const& parent, UIElement const& child) {
    if (!parent || !child) return;
    std::uint32_t index{};
    if (parent.Children().IndexOf(child, index)) parent.Children().RemoveAt(index);
}
void DiscardUncommitted(std::shared_ptr<Session> const& s) noexcept {
    auto result = ncm::CleanupQrCookies(
        s->installedCookies,
        [] {
            auto containers = winrt::Windows::Storage::ApplicationData::Current().LocalSettings().Containers();
            if (!containers.HasKey(L"usersettings")) return std::wstring{};
            auto values = containers.Lookup(L"usersettings").Values();
            return values.HasKey(L"cookies") ? std::wstring(unbox_value<hstring>(values.Lookup(L"cookies")))
                                             : std::wstring{};
        },
        [] {
            HttpBaseProtocolFilter filter;
            std::vector<HttpCookie> cookies;
            for (auto const& c : filter.CookieManager().GetCookies(Uri(L"https://music.163.com/")))
                cookies.push_back(c);
            return cookies;
        },
        [](HttpCookie const& cookie) {
            HttpBaseProtocolFilter filter;
            filter.CookieManager().DeleteCookie(cookie);
        });
    if (result == ncm::QrCleanupResult::Acknowledged)
        ++NcmQrCounters[13];
    else if (result == ncm::QrCleanupResult::RolledBack)
        ++NcmQrCounters[12];
    else if (result == ncm::QrCleanupResult::Failed)
        ++NcmQrCounters[14];
}
void Invalidate(std::shared_ptr<Session> const& s) {
    s->generation.fetch_add(1, std::memory_order_relaxed);
    DiscardUncommitted(s);
    if (!s->bridgeUri.empty()) {
        ncm::ForgetQrBridge(s->bridgeUri);
        s->bridgeUri.clear();
    }
}
void ShowPixels(std::shared_ptr<Session> const& s, ncm::QrPixels const& pixels) {
    auto image = s->image.get();
    if (!image) return;
    WriteableBitmap bitmap(pixels.width, pixels.width);
    auto access = bitmap.PixelBuffer().as<::Windows::Storage::Streams::IBufferByteAccess>();
    BYTE* target{};
    check_hresult(access->Buffer(&target));
    std::memcpy(target, pixels.bgra.data(), pixels.bgra.size() * sizeof(std::uint32_t));
    bitmap.Invalidate();
    image.Width(pixels.width);
    image.Height(pixels.width);
    image.Source(bitmap);
}
std::wstring Trim(std::wstring value) {
    auto a = value.find_first_not_of(L" \t"), b = value.find_last_not_of(L" \t");
    return a == value.npos ? L"" : value.substr(a, b - a + 1);
}
std::wstring Lower(std::wstring value) {
    for (auto& c : value)
        c = static_cast<wchar_t>(towlower(c));
    return value;
}
std::vector<HttpCookie> ImportVerifiedCookies(std::vector<std::wstring> const& updates,
                                              std::function<bool()> const& cancelled) {
    if (cancelled()) throw hresult_canceled();
    auto merged = ncm::MergeSetCookies(L"", updates);
    auto pairs = ncm::ParseCookieHeader(merged);
    auto auth = pairs.find(L"MUSIC_U");
    if (auth == pairs.end() || auth->second.empty()) throw hresult_invalid_argument(L"Verified QR cookies missing");
    HttpBaseProtocolFilter filter;
    auto manager = filter.CookieManager();
    std::vector<HttpCookie> installed;
    try {
        // Preserve original expiry and HttpOnly attributes. The protocol core has
        // already restricted Domain to music.163.com and Path to '/'.
        for (auto const& [name, value] : pairs) {
            if (cancelled()) throw hresult_canceled();
            // Remove any prior cookie with the same name across host-only and
            // .music.163.com scopes so SnsWebView's Dictionary<string,string>.Add
            // never throws ArgumentException on duplicate keys (e.g., NMTID).
            for (auto const& existing : manager.GetCookies(Uri(L"https://music.163.com/"))) {
                if (existing.Name() == hstring(name)) manager.DeleteCookie(existing);
            }
            HttpCookie cookie(hstring(name), L".music.163.com", L"/");
            cookie.Value(hstring(value));
            cookie.Secure(true);
            bool maxAge = false;
            IReference<DateTime> expiry{nullptr};
            for (auto const& line : updates) {
                try {
                    bool quoted = false;
                    std::size_t semi = line.npos;
                    for (std::size_t idx = 0; idx < line.size(); ++idx) {
                        if (line[idx] == L'"')
                            quoted = !quoted;
                        else if (line[idx] == L';' && !quoted) {
                            semi = idx;
                            break;
                        }
                    }
                    auto first = ncm::ParseCookieHeader(line.substr(0, semi));
                    auto found = first.find(name);
                    if (found == first.end() || found->second.empty()) continue;
                    // Skip deletion/unaccepted lines so a cross-domain Max-Age=0 line never overrides live attributes.
                    if (ncm::MergeSetCookies(L"", {line}).empty()) continue;
                    std::size_t start = semi == line.npos ? line.size() : semi + 1;
                    while (start < line.size()) {
                        auto end = line.find(L';', start);
                        if (end == line.npos) end = line.size();
                        auto part = Trim(line.substr(start, end - start));
                        auto eq = part.find(L'=');
                        auto key = Lower(Trim(part.substr(0, eq)));
                        auto val = eq == part.npos ? L"" : Trim(part.substr(eq + 1));
                        if (key == L"httponly")
                            cookie.HttpOnly(true);
                        else if (key == L"max-age") {
                            try {
                                auto seconds = std::stoll(val);
                                if (seconds > 0 && seconds < 3153600000LL) {
                                    expiry = clock::now() + std::chrono::seconds(seconds);
                                    maxAge = true;
                                }
                            } catch (...) {}
                        } else if (key == L"expires" && !maxAge) {
                            winrt::Windows::Web::Http::Headers::HttpDateOrDeltaHeaderValue parsed{nullptr};
                            if (winrt::Windows::Web::Http::Headers::HttpDateOrDeltaHeaderValue::TryParse(hstring(val),
                                                                                                         parsed) &&
                                parsed.Date())
                                expiry = parsed.Date();
                        }
                        start = end + 1;
                    }
                } catch (...) {}
            }
            if (expiry) cookie.Expires(expiry);
            if (cancelled()) throw hresult_canceled();
            // HttpCookieManager::SetCookie returns true ONLY when replacing an
            // existing cookie, and false when adding a brand-new cookie! Verify
            // persistence by reading back from the jar instead of checking the bool.
            (void)manager.SetCookie(cookie);
            bool stored = false;
            for (auto const& verify : manager.GetCookies(Uri(L"https://music.163.com/"))) {
                if (verify.Name() == hstring(name) && verify.Value() == hstring(value)) {
                    stored = true;
                    break;
                }
            }
            if (!stored) throw hresult_error(E_FAIL, L"Cookie store rejected verified login");
            installed.push_back(cookie);
            if (cancelled()) throw hresult_canceled();
        }
    } catch (...) {
        // Roll back only values installed by this attempt, never a newer account.
        try {
            for (auto const& current : manager.GetCookies(Uri(L"https://music.163.com/")))
                for (auto const& own : installed)
                    if (current.Name() == own.Name() && current.Value() == own.Value()) manager.DeleteCookie(current);
        } catch (...) {}
        throw;
    }
    return installed;
}

fire_and_forget Run(std::shared_ptr<Session> s, std::uint64_t generation, std::uint64_t epoch) {
    apartment_context ui;
    auto cancelled = [s, generation, epoch] {
        return s->unloaded.load() || s->generation.load() != generation || NcmAuthEpoch() != epoch;
    };
    bool failure = false;
    try {
        co_await WebView::ClearTemporaryWebDataAsync();
        if (cancelled()) co_return;
        co_await resume_background();
        auto challenge = ncm::BeginQrLogin(ncm::MakeQrHttpsTransport(), cancelled);
        if (cancelled()) {
            ncm::CancelQrLogin(challenge);
            co_return;
        }
        auto pixels = ncm::RenderQr(challenge.url);
        co_await ui;
        if (cancelled()) co_return;
        ShowPixels(s, pixels);
        SetStatus(s, L"请用网易云音乐 App 扫一扫");
        ++NcmQrCounters[4];
        for (;;) {
            co_await resume_after(std::chrono::seconds(3));
            if (cancelled()) {
                ncm::CancelQrLogin(challenge);
                co_return;
            }
            co_await resume_background();
            auto result = ncm::CheckQrLogin(challenge, cancelled);
            if (result.polled) ++NcmQrCounters[5];
            if (cancelled()) co_return;
            if (result.code == 803) {
                auto html = ncm::LegacyCallbackHtml(result.legacyJson);
                co_await ui;
                if (cancelled()) co_return;
                auto view = s->view.get();
                if (!view) co_return;
                // Only confirmed QR login + matching account/profile reaches here.
                // These are genuine cookies returned by the official API.
                s->installedCookies = ImportVerifiedCookies(result.setCookies, cancelled);
                if (cancelled()) {
                    if (s->generation.load() == generation) DiscardUncommitted(s);
                    co_return;
                }
#ifndef NCM_AUTH_STANDALONE_TEST
                if (!result.refreshGrantCookies.empty()) ncm::CaptureQrLoginGrant(result.refreshGrantCookies, epoch);
#endif
                auto nonce = CryptographicBuffer::EncodeToHexString(CryptographicBuffer::GenerateRandom(24));
                auto local =
                    view.BuildLocalStreamUri(L"ncmqr", hstring(L"/complete-" + std::wstring(nonce) + L".html"));
                s->bridgeUri = std::wstring(local.AbsoluteUri());
                ncm::ArmQrBridge(local, epoch, [weak = std::weak_ptr<Session>(s), generation] {
                    auto active = weak.lock();
                    return active && !active->unloaded.load() && active->generation.load() == generation;
                });
                auto resolver = make<MemoryPage>(s->bridgeUri, std::move(html));
                ++NcmQrCounters[6];
                SetStatus(s, L"正在完成登录…");
                view.NavigateToLocalStreamUri(local, resolver);
                ++NcmQrCounters[11];
                co_return;
            }
            co_await ui;
            if (cancelled()) co_return;
            if (result.code == 800) {
                ++NcmQrCounters[9];
                SetStatus(s, L"二维码已过期，请重试", true);
                co_return;
            }
            if (result.code == 802)
                SetStatus(s, L"已扫码，请在手机上确认登录");
            else if (result.code == 801)
                SetStatus(s, L"请用网易云音乐 App 扫一扫");
            else if (result.code == -1)
                co_return;
            else {
                NcmQrDetailCounters[1].store(static_cast<std::uint64_t>(result.failStage), std::memory_order_relaxed);
                NcmQrDetailCounters[2].store(static_cast<std::uint64_t>(static_cast<std::uint32_t>(result.bizCode)),
                                             std::memory_order_relaxed);
                NcmQrDetailCounters[4].store(static_cast<std::uint64_t>(result.httpStatus), std::memory_order_relaxed);
                NcmQrDetailCounters[5].store(static_cast<std::uint64_t>(result.rawCookieCount),
                                             std::memory_order_relaxed);
                NcmQrDetailCounters[6].store(result.bodyEncrypted ? 1u : 0u, std::memory_order_relaxed);
                NcmQrDetailCounters[7].store(static_cast<std::uint32_t>(result.lastHresult), std::memory_order_relaxed);
                if (result.lastHresult != S_OK)
                    NcmQrCounters[15].store(static_cast<std::uint32_t>(result.lastHresult), std::memory_order_relaxed);
                SetStatus(s, result.message.empty() ? L"暂时无法完成登录，请重试" : result.message.c_str(), true);
                ++NcmQrCounters[10];
                co_return;
            }
        }
    } catch (...) {
        ++NcmQrCounters[10];
        NcmQrCounters[15].store(static_cast<std::uint32_t>(to_hresult()));
        failure = true;
    }
    if (failure) try {
            co_await ui;
            if (s->generation.load() == generation) DiscardUncommitted(s);
            if (!cancelled()) SetStatus(s, L"连接失败，请重试", true);
        } catch (...) {}
}
void Start(std::shared_ptr<Session> const& s) noexcept {
    try {
        auto view = s->view.get();
        if (!view) return;
        Invalidate(s);
        view.Stop();
        if (auto overlay = s->overlay.get()) overlay.Visibility(Visibility::Visible);
        if (auto offer = s->offer.get()) offer.Visibility(Visibility::Collapsed);
        if (auto image = s->image.get()) image.Source(nullptr);
        SetStatus(s, L"正在获取二维码…");
        ++NcmQrCounters[3];
        auto epoch = NcmBeginQrLoginEpoch();
        if (!epoch) {
            SetStatus(s, L"无法准备登录会话，请重试", true);
            ++NcmQrCounters[10];
            return;
        }
        Run(s, s->generation.load(), epoch);
    } catch (...) {
        ++NcmQrCounters[10];
        NcmQrCounters[15].store(static_cast<std::uint32_t>(to_hresult()));
    }
}
ButtonBase FindDialogCloseButton(DependencyObject const& root, DependencyObject const& overlay,
                                 DependencyObject const& offer, int depth = 0) {
    if (!root || depth > 20) return nullptr;
    if (overlay && winrt::get_unknown(root) == winrt::get_unknown(overlay)) return nullptr;
    if (offer && winrt::get_unknown(root) == winrt::get_unknown(offer)) return nullptr;
    if (auto btn = root.try_as<ButtonBase>()) return btn;
    int count = VisualTreeHelper::GetChildrenCount(root);
    for (int i = 0; i < count; ++i) {
        if (auto found = FindDialogCloseButton(VisualTreeHelper::GetChild(root, i), overlay, offer, depth + 1))
            return found;
    }
    return nullptr;
}
bool TryCloseHostingDialogOrPage(std::shared_ptr<Session> const& s) noexcept {
    try {
        auto view = s->view.get();
        if (!view) return false;
        auto overlay = s->overlay.get();
        auto offer = s->offer.get();
        DependencyObject cur = view;
        Page page{nullptr};
        Frame frame{nullptr};
        for (int up = 0; cur && up < 20; ++up) {
            if (!page) page = cur.try_as<Page>();
            if (!frame) frame = cur.try_as<Frame>();
            cur = VisualTreeHelper::GetParent(cur);
        }
        if (page) {
            if (auto closeBtn = FindDialogCloseButton(page, overlay, offer)) {
                if (auto peer = FrameworkElementAutomationPeer::CreatePeerForElement(closeBtn)) {
                    if (auto inv = peer.GetPattern(PatternInterface::Invoke).try_as<IInvokeProvider>()) {
                        inv.Invoke();
                        return true;
                    }
                }
            }
        }
        if (frame && frame.CanGoBack()) {
            frame.GoBack();
            return true;
        }
    } catch (...) {}
    return false;
}
void ReturnToLogin(std::shared_ptr<Session> const& s) noexcept {
    try {
        Invalidate(s);
        ++NcmQrCounters[8];
        if (!NcmBeginQrLoginEpoch()) {
            SetStatus(s, L"无法准备登录会话，请重试", true);
            ++NcmQrCounters[10];
            return;
        } // Cancels late QR/refresh results and drops partial cookies.
        if (s->directQrMode && TryCloseHostingDialogOrPage(s)) return;
        s->directQrMode = false;
        if (auto back = s->back.get()) back.Content(box_value(L"返回登录页"));
        if (auto overlay = s->overlay.get()) overlay.Visibility(Visibility::Collapsed);
        if (auto offer = s->offer.get()) offer.Visibility(Visibility::Visible);
        if (auto view = s->view.get()) {
            view.Stop();
            view.Navigate(s->authorize);
        }
    } catch (...) {
        ++NcmQrCounters[10];
    }
}
void SameCell(FrameworkElement const& source, FrameworkElement const& target) {
    Grid::SetRow(target, Grid::GetRow(source));
    Grid::SetColumn(target, Grid::GetColumn(source));
    Grid::SetRowSpan(target, Grid::GetRowSpan(source));
    Grid::SetColumnSpan(target, Grid::GetColumnSpan(source));
}
} // namespace

void NcmRequestAutoQrLogin() noexcept {
    autoQrDeadlineMs.store(SteadyNowMs() + 15000, std::memory_order_release);
}
bool NcmConsumeAutoQrLogin() noexcept {
    auto deadline = autoQrDeadlineMs.exchange(0, std::memory_order_acq_rel);
    return deadline > SteadyNowMs();
}

void NcmOfferQrLogin(WebView const& view, Uri const& authorize, bool autoStart) noexcept {
    ++NcmQrCounters[0];
    try {
        if (!view || !authorize) return;
        void* identity = get_abi(view);
        std::shared_ptr<Session> previous;
        {
            std::lock_guard lock(sessionsMutex);
            if (auto existing = sessions.find(identity); existing != sessions.end()) {
                previous = existing->second;
            }
        }
        if (previous) {
            // A cached WebView can be reused without an Unloaded event. This
            // function is called only after an explicit fresh authorize navigation.
            Invalidate(previous);
            previous->authorize = authorize;
            previous->directQrMode = autoStart;
            if (auto back = previous->back.get()) back.Content(box_value(autoStart ? L"关闭" : L"返回登录页"));
            if (autoStart) {
                NcmQrDetailCounters[3].fetch_add(1, std::memory_order_relaxed);
                Start(previous);
                return;
            }
            if (auto overlay = previous->overlay.get()) overlay.Visibility(Visibility::Collapsed);
            if (auto offer = previous->offer.get()) offer.Visibility(Visibility::Visible);
            if (auto image = previous->image.get()) image.Source(nullptr);
            return;
        }
        auto parent = view.Parent().try_as<Grid>();
        if (!parent) {
            ++NcmQrCounters[1];
            return;
        }
        auto s = std::make_shared<Session>();
        s->view = make_weak(view);
        s->parent = make_weak(parent);
        s->authorize = authorize;
        s->identity = identity;
        s->directQrMode = autoStart;
        Button offer;
        offer.Content(box_value(L"网易云扫码登录"));
        offer.HorizontalAlignment(HorizontalAlignment::Right);
        offer.VerticalAlignment(VerticalAlignment::Top);
        offer.Margin(Thickness{8, 8, 12, 0});
        offer.MinHeight(32);
        SameCell(view, offer);
        Canvas::SetZIndex(offer, 100);
        Border overlay;
        overlay.Background(SolidColorBrush(Colors::White()));
        overlay.Visibility(Visibility::Collapsed);
        overlay.Padding(Thickness{24, 20, 24, 20});
        SameCell(view, overlay);
        Canvas::SetZIndex(overlay, 101);
        StackPanel content;
        content.HorizontalAlignment(HorizontalAlignment::Center);
        content.VerticalAlignment(VerticalAlignment::Center);
        content.MaxWidth(400);
        TextBlock title;
        title.Text(L"扫码登录");
        title.Foreground(SolidColorBrush(ColorHelper::FromArgb(255, 51, 51, 51)));
        title.FontSize(22);
        title.HorizontalAlignment(HorizontalAlignment::Center);
        title.Margin(Thickness{0, 0, 0, 14});
        content.Children().Append(title);
        Border qrFrame;
        qrFrame.BorderBrush(SolidColorBrush(ColorHelper::FromArgb(255, 230, 230, 230)));
        qrFrame.BorderThickness(Thickness{1, 1, 1, 1});
        qrFrame.CornerRadius(CornerRadius{6, 6, 6, 6});
        qrFrame.Padding(Thickness{8, 8, 8, 8});
        qrFrame.HorizontalAlignment(HorizontalAlignment::Center);
        Image image;
        image.Width(224);
        image.Height(224);
        image.Stretch(Stretch::Uniform);
        qrFrame.Child(image);
        content.Children().Append(qrFrame);
        TextBlock status;
        status.Text(L"正在获取二维码…");
        status.Foreground(SolidColorBrush(ColorHelper::FromArgb(255, 51, 51, 51)));
        status.FontSize(14);
        status.TextWrapping(TextWrapping::Wrap);
        status.HorizontalAlignment(HorizontalAlignment::Center);
        status.Margin(Thickness{0, 14, 0, 4});
        content.Children().Append(status);
        TextBlock hint;
        hint.Text(L"使用网易云音乐手机端「扫一扫」确认登录");
        hint.Foreground(SolidColorBrush(ColorHelper::FromArgb(255, 136, 136, 136)));
        hint.FontSize(12);
        hint.HorizontalAlignment(HorizontalAlignment::Center);
        hint.Margin(Thickness{0, 0, 0, 14});
        content.Children().Append(hint);
        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.HorizontalAlignment(HorizontalAlignment::Center);
        Button retry;
        retry.Content(box_value(L"刷新二维码"));
        retry.Margin(Thickness{0, 0, 10, 0});
        retry.Visibility(Visibility::Collapsed);
        Button back;
        back.Content(box_value(autoStart ? L"关闭" : L"返回登录页"));
        buttons.Children().Append(retry);
        buttons.Children().Append(back);
        content.Children().Append(buttons);
        overlay.Child(content);
        s->offer = make_weak(offer);
        s->overlay = make_weak(overlay);
        s->status = make_weak(status);
        s->image = make_weak(image);
        s->retry = make_weak(retry);
        s->back = make_weak(back);
        std::weak_ptr<Session> weak = s;
        offer.Click([weak](auto const&, auto const&) {
            if (auto active = weak.lock()) {
                active->directQrMode = false;
                if (auto b = active->back.get()) b.Content(box_value(L"返回登录页"));
                Start(active);
            }
        });
        retry.Click([weak](auto const&, auto const&) {
            if (auto active = weak.lock()) Start(active);
        });
        back.Click([weak](auto const&, auto const&) {
            if (auto active = weak.lock()) ReturnToLogin(active);
        });
        s->completedToken = view.NavigationCompleted([weak](auto const&, WebViewNavigationCompletedEventArgs const& e) {
            auto active = weak.lock();
            if (!active) return;
            try {
                if (!active->bridgeUri.empty() && e.Uri() && e.Uri().AbsoluteUri() == active->bridgeUri &&
                    !e.IsSuccess()) {
                    Invalidate(active);
                    SetStatus(active, L"无法完成登录，请重试", true);
                    ++NcmQrCounters[10];
                }
            } catch (...) {}
        });
        s->unloadToken = view.Unloaded([weak](auto const&, auto const&) {
            auto active = weak.lock();
            if (!active) return;
            active->unloaded = true;
            Invalidate(active);
            try {
                if (auto grid = active->parent.get()) {
                    if (auto button = active->offer.get()) RemoveChild(grid, button);
                    if (auto overlay = active->overlay.get()) RemoveChild(grid, overlay);
                }
                if (auto view = active->view.get()) {
                    view.Unloaded(active->unloadToken);
                    view.NavigationCompleted(active->completedToken);
                }
            } catch (...) {}
            std::lock_guard lock(sessionsMutex);
            sessions.erase(active->identity);
        });
        parent.Children().Append(overlay);
        parent.Children().Append(offer);
        {
            std::lock_guard lock(sessionsMutex);
            sessions.emplace(identity, s);
        }
        ++NcmQrCounters[2];
        if (autoStart) {
            NcmQrDetailCounters[3].fetch_add(1, std::memory_order_relaxed);
            Start(s);
        }
    } catch (...) {
        ++NcmQrCounters[10];
        NcmQrCounters[15].store(static_cast<std::uint32_t>(to_hresult()));
    }
}
