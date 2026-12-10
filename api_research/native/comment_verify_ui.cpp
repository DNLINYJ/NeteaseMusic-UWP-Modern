#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include <robuffer.h>
#include "comment_verify_ui.h"
#include "../../analysis_auth/qr_render.h"
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
#include <winrt/Windows.UI.Xaml.Media.Imaging.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>

namespace {
using namespace winrt;
using namespace winrt::Windows::ApplicationModel::Core;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::UI::Xaml;
using namespace winrt::Windows::UI::Xaml::Controls;
using namespace winrt::Windows::UI::Xaml::Media::Imaging;
using ncm::CommentChallenge;
using ncm::CommentVerificationPost;
using ncm::CommentVerificationQr;
using ncm::CommentVerifyStatus;

// Only open and the two session callbacks are read on worker threads.
struct Prompt {
    CommentChallenge challenge;
    std::function<bool()> current;
    CommentVerificationPost post;
    std::atomic<bool> open{true};
    ContentDialog dialog;
    TextBlock description;
    Image image;
    DispatcherTimer timer;
    CommentVerificationQr qr;
    bool busy = false;
    std::function<void()> nextOffer;
};

// All accesses are dispatched to the main window's UI thread.
std::weak_ptr<Prompt> active;

bool Current(Prompt const& p) noexcept {
    try {
        return p.open.load() && p.current();
    } catch (...) {
        return false;
    }
}

void HideIfStale(Prompt& p) {
    if (!Current(p) && p.open.exchange(false)) p.dialog.Hide();
}

void DrawQr(Prompt& p, ncm::QrPixels const& pixels) {
    WriteableBitmap bitmap(pixels.width, pixels.width);
    auto access = bitmap.PixelBuffer().as<::Windows::Storage::Streams::IBufferByteAccess>();
    BYTE* target{};
    check_hresult(access->Buffer(&target));
    std::memcpy(target, pixels.bgra.data(), pixels.bgra.size() * sizeof(pixels.bgra[0]));
    bitmap.Invalidate();
    p.image.Width(pixels.width);
    p.image.Height(pixels.width);
    p.image.Source(bitmap);
    p.image.Visibility(Visibility::Visible);
}

void Finish(Prompt& p, wchar_t const* message) {
    p.description.Text(message);
    p.dialog.PrimaryButtonText(L"");
    p.dialog.IsPrimaryButtonEnabled(false);
    p.image.Source(nullptr);
    p.image.Visibility(Visibility::Collapsed);
    p.qr = {};
}

void ShowResult(Prompt& p, CommentVerifyStatus status) {
    switch (status) {
    case CommentVerifyStatus::Verified:
        Finish(p, L"网易云音乐已确认验证通过。关闭后，你可以回到评论页手动重试。");
        return;
    case CommentVerifyStatus::Expired: Finish(p, L"验证二维码已过期。请关闭窗口，回到评论页重新操作。"); return;
    case CommentVerifyStatus::AccountMismatch:
        Finish(p, L"扫码账号与此次操作的账号不一致。请关闭窗口并确认账号。");
        return;
    case CommentVerifyStatus::Waiting:
        p.description.Text(L"等待扫码。请使用当前账号的网易云音乐 App 扫描下方二维码。");
        break;
    case CommentVerifyStatus::Scanned: p.description.Text(L"已扫码。请在手机上确认验证，再点击“查询结果”。"); break;
    default: p.description.Text(L"暂时无法确认验证结果。你可以稍后再查询。"); break;
    }
    p.dialog.IsPrimaryButtonEnabled(true);
}

fire_and_forget RunAction(std::shared_ptr<Prompt> p) {
    try {
        if (!Current(*p)) {
            HideIfStale(*p);
            co_return;
        }
        if (p->busy || !p->dialog.IsPrimaryButtonEnabled()) co_return;
        p->busy = true;
        p->dialog.IsPrimaryButtonEnabled(false);
        auto qr = p->qr;
        bool checking = !qr.qrCode.empty();
        p->description.Text(checking ? L"正在查询验证结果…" : L"正在准备官方安全验证…");
        apartment_context ui;
        ncm::QrPixels pixels;
        auto status = CommentVerifyStatus::Unknown;
        bool failed = false;
        co_await resume_background();
        try {
            if (!Current(*p)) throw hresult_canceled();
            auto post = [&p](std::wstring const& path, winrt::Windows::Data::Json::JsonObject const& data) {
                if (!Current(*p)) throw hresult_canceled();
                return p->post(path, data);
            };
            if (checking) {
                status = ncm::CheckCommentVerification(qr, post);
            } else {
                qr = ncm::BeginCommentVerification(p->challenge, post);
                if (qr.url.empty()) throw hresult_invalid_argument();
                if (!qr.qrCode.empty() && Current(*p)) pixels = ncm::RenderQr(qr.url);
            }
        } catch (...) {
            failed = true;
        }
        co_await ui;
        if (!Current(*p)) {
            HideIfStale(*p);
            co_return;
        }
        p->busy = false;
        if (failed) {
            p->description.Text(checking ? L"暂时无法查询结果，你可以稍后再试。"
                                         : L"暂时无法打开这次验证，你可以稍后再试。");
            p->dialog.IsPrimaryButtonEnabled(true);
        } else if (checking) {
            ShowResult(*p, status);
        } else if (!qr.qrCode.empty()) {
            DrawQr(*p, pixels);
            p->qr = std::move(qr);
            p->description.Text(L"请使用当前账号的网易云音乐 App 扫码并确认，然后点击“查询结果”。");
            p->dialog.PrimaryButtonText(L"查询结果");
            p->dialog.IsPrimaryButtonEnabled(true);
        } else {
            // Begin validated the first-party URL. Shell activation carries no UWP cookies.
            auto launched = co_await winrt::Windows::System::Launcher::LaunchUriAsync(Uri(qr.url));
            if (!Current(*p)) {
                HideIfStale(*p);
                co_return;
            }
            if (launched)
                Finish(*p, L"请在官方页面完成验证，再回到评论页手动重试。");
            else {
                p->description.Text(L"无法打开官方验证页，请检查默认浏览器后再试。");
                p->dialog.IsPrimaryButtonEnabled(true);
            }
        }
    } catch (...) {
        try {
            if (p->dialog.Dispatcher().HasThreadAccess() && Current(*p)) {
                p->busy = false;
                Finish(*p, L"暂时无法显示这次验证，请关闭窗口后再试。");
            }
        } catch (...) {}
    }
}

fire_and_forget Show(CommentChallenge challenge, std::function<bool()> stillCurrent,
                     CommentVerificationPost boundPost) {
    try {
        // Offers may originate in the HTTP response hook on a background thread.
        auto dispatcher = CoreApplication::MainView().Dispatcher();
        co_await resume_foreground(dispatcher);
        if (!stillCurrent() || !Window::Current() || !Window::Current().Visible()) co_return;
        if (auto other = active.lock()) {
            if (Current(*other)) co_return;
            // Finish dismissing the previous account's dialog before showing the
            // latest offer. XAML only allows one ContentDialog per window.
            other->nextOffer = [challenge = std::move(challenge), gate = std::move(stillCurrent),
                                post = std::move(boundPost)]() mutable {
                Show(std::move(challenge), std::move(gate), std::move(post));
            };
            HideIfStale(*other);
            co_return;
        }
        auto p = std::make_shared<Prompt>();
        p->challenge = std::move(challenge);
        p->current = std::move(stillCurrent);
        p->post = std::move(boundPost);
        bool direct = !p->challenge.verifyUrl.empty();
        p->dialog.Title(box_value(L"网易云音乐安全验证"));
        p->dialog.PrimaryButtonText(direct ? L"打开官方验证页" : L"获取验证二维码");
        p->dialog.SecondaryButtonText(L"关闭");
        p->description.TextWrapping(TextWrapping::Wrap);
        p->description.Text(direct
                                ? L"网易云音乐要求验证这次评论操作。你可以在浏览器中打开官方验证页。"
                                : L"网易云音乐要求验证这次评论操作。你可以获取二维码，用手机上的网易云音乐 App 确认。");
        p->image.Margin(Thickness{0, 12, 0, 0});
        p->image.Visibility(Visibility::Collapsed);
        StackPanel content;
        content.Children().Append(p->description);
        content.Children().Append(p->image);
        p->dialog.Content(content);
        auto weak = std::weak_ptr<Prompt>(p);
        p->dialog.PrimaryButtonClick([weak](auto const&, ContentDialogButtonClickEventArgs const& args) {
            args.Cancel(true);
            if (auto p = weak.lock()) RunAction(std::move(p));
        });
        p->dialog.Closing([weak](auto const&, auto const&) {
            if (auto p = weak.lock()) p->open.store(false);
        });
        p->timer.Interval(std::chrono::milliseconds(500));
        p->timer.Tick([weak](auto const&, auto const&) {
            try {
                if (auto p = weak.lock()) HideIfStale(*p);
            } catch (...) {}
        });
        active = p;
        try {
            p->timer.Start();
            co_await p->dialog.ShowAsync();
        } catch (...) {} // Another modal may already own the window.
        p->open.store(false);
        p->timer.Stop();
        active.reset();
        if (p->nextOffer) p->nextOffer();
    } catch (...) {} // The main view may already have been torn down.
}
} // namespace

void ncm::OfferCommentVerification(CommentChallenge challenge, std::function<bool()> stillCurrent,
                                   CommentVerificationPost boundPost) noexcept {
    try {
        if (challenge.verifyUrl.empty() && (challenge.verifyId.empty() || challenge.verifyType.empty() ||
                                            challenge.verifyToken.empty() || challenge.paramsJson.empty()))
            return;
        if (stillCurrent && boundPost && stillCurrent())
            Show(std::move(challenge), std::move(stillCurrent), std::move(boundPost));
    } catch (...) {}
}
