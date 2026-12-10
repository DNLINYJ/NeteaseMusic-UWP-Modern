#include "qr_bridge.h"
#include "qr_render.h"
#undef GetCurrentTime
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Web.h>
#include <winrt/Windows.UI.Xaml.Controls.h>
#include <atomic>
#include <cassert>
#include <fstream>
#include <iostream>
#include <regex>
using namespace winrt;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::UI::Xaml::Controls;
using namespace winrt::Windows::Web;
using namespace winrt::Windows::Data::Json;
extern "C" std::atomic<std::uint64_t> NcmQrCounters[16]{};
std::uint64_t epoch = 7;
extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return epoch;
}
struct FakeCompleted : implements<FakeCompleted, IWebViewNavigationCompletedEventArgs> {
    winrt::Windows::Foundation::Uri uri_;
    bool success_;
    FakeCompleted(winrt::Windows::Foundation::Uri uri, bool success = true) : uri_(std::move(uri)), success_(success) {}
    winrt::Windows::Foundation::Uri Uri() { return uri_; }
    bool IsSuccess() { return success_; }
    winrt::Windows::Web::WebErrorStatus WebErrorStatus() { return winrt::Windows::Web::WebErrorStatus::Unknown; }
};
Uri Read(IWebViewNavigationCompletedEventArgs const& args) {
    auto self = get_abi(args);
    auto table = *reinterpret_cast<void***>(self);
    auto original = reinterpret_cast<NcmQrComCall2>(table[6]);
    void* output{};
    bool handled{};
    check_hresult(NcmDispatchQrCompletedUri(self, &output, original, 6, &handled));
    assert(handled);
    return Uri(output, take_ownership_from_abi);
}
int main() {
    init_apartment(apartment_type::multi_threaded);
    auto local = Uri(L"ms-local-stream://isolated-ncmqr/complete-testnonce.html");
    auto args = make<FakeCompleted>(local);
    assert(Read(args).AbsoluteUri() == local.AbsoluteUri());
    bool valid = true;
    ncm::ArmQrBridge(local, 7, [&] { return valid; });
    assert(Read(args).AbsoluteUri() == L"https://music.163.com/ncm-qr-complete?code=200");
    auto failed = make<FakeCompleted>(local, false);
    assert(Read(failed).AbsoluteUri() == local.AbsoluteUri());
    epoch = 8;
    assert(Read(args).AbsoluteUri() == local.AbsoluteUri());
    epoch = 7;
    valid = false;
    assert(Read(args).AbsoluteUri() == local.AbsoluteUri());
    valid = true;
    auto other = make<FakeCompleted>(Uri(L"ms-local-stream://isolated-ncmqr/other.html"));
    assert(Read(other).Path() == L"/other.html");
    ncm::ForgetQrBridge(std::wstring(local.AbsoluteUri()));
    assert(Read(args).AbsoluteUri() == local.AbsoluteUri());
    // Verify WeChat/Weibo http://music.163.com/back/* -> https:// scheme upgrade
    auto httpSns = make<FakeCompleted>(Uri(L"http://music.163.com/back/sns?key=k1&callbackType=Login&code=200"));
    assert(Read(httpSns).AbsoluteUri() == L"https://music.163.com/back/sns?key=k1&callbackType=Login&code=200");
    auto httpWeiboErr = make<FakeCompleted>(Uri(L"http://music.163.com/back/weibo?error=access_denied"));
    assert(Read(httpWeiboErr).AbsoluteUri() == L"https://music.163.com/back/weibo?error=access_denied");
    auto httpOtherHost = make<FakeCompleted>(Uri(L"http://evil.example/back/sns?code=200"));
    assert(Read(httpOtherHost).AbsoluteUri() == L"http://evil.example/back/sns?code=200");
    auto httpOtherPath = make<FakeCompleted>(Uri(L"http://music.163.com/other?code=200"));
    assert(Read(httpOtherPath).AbsoluteUri() == L"http://music.163.com/other?code=200");
    auto html = ncm::LegacyCallbackHtml(
        LR"({"code":200,"callbackType":"Login","account":{"id":123},"profile":{"userId":123,"nickname":"</body><script>bad</script>&test"},"bindings":[]})");
    assert(html.find(L"<script>") == std::wstring::npos);
    std::wregex body(L"<BODY>(.*)</BODY>", std::regex_constants::icase);
    std::wsmatch match;
    assert(std::regex_search(html, match, body));
    auto parsed = JsonObject::Parse(hstring(match[1].str()));
    assert(parsed.GetNamedObject(L"profile").GetNamedString(L"nickname") == L"</body><script>bad</script>&test");
    bool rejected = false;
    try {
        ncm::LegacyCallbackHtml(
            LR"({"code":200,"callbackType":"Login","account":{"id":123},"profile":{"userId":456},"bindings":[]})");
    } catch (...) {
        rejected = true;
    }
    assert(rejected);
    auto pixels = ncm::RenderQr(L"https://music.163.com/login?codekey=local-fixture-no-account");
    std::ofstream f("qr-fixture.ppm", std::ios::binary);
    f << "P6\n" << pixels.width << " " << pixels.width << "\n255\n";
    for (auto c : pixels.bgra) {
        unsigned char rgb[3]{static_cast<unsigned char>((c >> 16) & 255), static_cast<unsigned char>((c >> 8) & 255),
                             static_cast<unsigned char>(c & 255)};
        f.write(reinterpret_cast<char*>(rgb), 3);
    }
    std::cout << "PASS: exact native event IID/slot 6; nonce, epoch and cancellation gating; COM ownership; legacy "
                 "case-insensitive BODY extraction; hostile profile escaping; account mismatch rejection; local QR "
                 "render. No account cookies or network used.\n";
}
