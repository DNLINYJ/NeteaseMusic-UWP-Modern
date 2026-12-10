#include "qr_bridge.h"
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
#include <winrt/Windows.Web.h>
#include <mutex>
#include <map>
#include <atomic>

extern "C" std::uint64_t NcmAuthEpoch() noexcept;
extern "C" std::atomic<std::uint64_t> NcmQrCounters[16];
// 0: WeChat/Weibo http->https callback upgrades, 1: last QR fail stage,
// 2: last QR fail bizCode, 3: direct auto-start QR launches,
// 4: last QR HTTP status, 5: last QR raw Set-Cookie count,
// 6: last QR body encrypted flag, 7: last QR protocol HRESULT.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmQrDetailCounters[8]{};
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::UI::Xaml::Controls;
namespace {
struct Bridge {
    std::uint64_t epoch{};
    std::function<bool()> valid;
};
std::mutex bridgeMutex;
std::map<std::wstring, Bridge> bridges;

bool IsHttpSnsCallback(Uri const& uri) {
    if (!uri || uri.SchemeName() != L"http" || uri.Host() != L"music.163.com" || uri.Port() != 80 ||
        !uri.UserName().empty() || !uri.Password().empty())
        return false;
    auto path = uri.Path();
    return path == L"/back/sns" || path == L"/back/weibo" || path == L"/back/weichat" || path == L"/back/qq";
}
} // namespace
void ncm::ArmQrBridge(Uri const& uri, std::uint64_t epoch, std::function<bool()> valid) {
    if (!uri || uri.SchemeName() != L"ms-local-stream" || !valid)
        throw hresult_invalid_argument(L"QR bridge requires a local stream URI");
    std::lock_guard lock(bridgeMutex);
    bridges.insert_or_assign(std::wstring(uri.AbsoluteUri()), Bridge{epoch, std::move(valid)});
}
void ncm::ForgetQrBridge(std::wstring const& uri) noexcept {
    std::lock_guard lock(bridgeMutex);
    bridges.erase(uri);
}
HRESULT NcmDispatchQrCompletedUri(void* self, void* output, NcmQrComCall2 original, unsigned slot,
                                  bool* handled) noexcept {
    if (!handled) return E_POINTER;
    *handled = false;
    if (slot != 6 || !self || !output || !original) return S_OK;
    try {
        com_ptr<::IUnknown> object;
        object.copy_from(static_cast<::IUnknown*>(self));
        auto event = object.try_as<WebViewNavigationCompletedEventArgs>();
        if (!event || get_abi(event) != self) return S_OK;
        *handled = true;
        auto hr = original(self, output);
        if (FAILED(hr) || !*static_cast<void**>(output)) return hr;
        try {
            Uri actual{nullptr};
            copy_from_abi(actual, *static_cast<void**>(output));
            if (!event.IsSuccess()) return hr;
            // WeChat (/back/weichat) and Weibo (/back/weibo) OAuth redirect to
            // http://music.163.com/back/sns?..., while NeteaseMusic.dll checks
            // for https://music.163.com and reads cookies from the https URI.
            if (IsHttpSnsCallback(actual)) {
                std::wstring upgraded(actual.AbsoluteUri());
                upgraded.replace(0, 4, L"https");
                Uri legacy(upgraded);
                auto old = static_cast<::IUnknown*>(*static_cast<void**>(output));
                *static_cast<void**>(output) = detach_abi(legacy);
                old->Release();
                NcmQrDetailCounters[0].fetch_add(1, std::memory_order_relaxed);
                return S_OK;
            }
            if (actual.SchemeName() != L"ms-local-stream") return hr;
            bool match = false;
            {
                std::lock_guard lock(bridgeMutex);
                auto i = bridges.find(std::wstring(actual.AbsoluteUri()));
                match = i != bridges.end() && i->second.epoch == NcmAuthEpoch() && i->second.valid();
            }
            if (!match) return hr;
            // Local adapter metadata only. No request is sent to this address.
            // The old callback then reads real local HTML and verified music cookies.
            Uri legacy(L"https://music.163.com/ncm-qr-complete?code=200");
            auto old = static_cast<::IUnknown*>(*static_cast<void**>(output));
            *static_cast<void**>(output) = detach_abi(legacy);
            old->Release();
            NcmQrCounters[7].fetch_add(1, std::memory_order_relaxed);
            return S_OK;
        } catch (...) {
            NcmQrCounters[15].store(static_cast<std::uint32_t>(to_hresult()), std::memory_order_relaxed);
            return hr; // Original getter output remains owned and valid.
        }
    } catch (...) {
        return S_OK;
    }
}
