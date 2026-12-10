#include "qr_protocol.h"
#include "../api_research/native/json_int64.h"
#include <winrt/base.h>
#include <cassert>
#include <iostream>
#include <memory>
#include <stdexcept>
using namespace winrt;
using namespace Windows::Data::Json;
using namespace std::chrono_literals;
namespace {
int tests = 0;
void require(bool condition) {
    if (!condition) throw std::runtime_error("assertion failed");
}
struct Step {
    std::wstring path;
    ncm::QrResponse response;
};
ncm::QrResponse R(wchar_t const* text, std::vector<std::wstring> cookies = {}, int status = 200) {
    return {status, ncm::ParseJsonPreservingInt64(text), std::move(cookies)};
}
Step Key(wchar_t const* key = L"test-key-1") {
    JsonObject b;
    b.Insert(L"code", JsonValue::CreateNumberValue(200));
    b.Insert(L"unikey", JsonValue::CreateStringValue(key));
    return {L"/api/login/qrcode/unikey", {200, b, {L"NMTID=test-marker; Path=/; Domain=.music.163.com"}}};
}
Step Poll(int code, std::vector<std::wstring> cookies = {}) {
    JsonObject b;
    b.Insert(L"code", JsonValue::CreateNumberValue(code));
    return {L"/api/login/qrcode/client/login", {200, b, std::move(cookies)}};
}
Step Account(wchar_t const* json = L"{\"code\":200,\"account\":{\"id\":42},\"profile\":{\"userId\":42}}") {
    return {L"/api/nuser/account/get", R(json)};
}
Step Bind(wchar_t const* json = L"{\"code\":200,\"bindings\":[{\"userId\":42,\"type\":1}]}") {
    return {L"/api/v1/user/bindings/42", R(json)};
}
std::vector<std::wstring> GoodCookie() {
    return {L"MUSIC_U=synthetic-user-session; Path=/; Domain=.music.163.com; Max-Age=3600; HttpOnly; Secure"};
}
struct Fixture {
    std::vector<Step> steps;
    std::size_t position{};
    std::chrono::steady_clock::time_point now{};
    bool cancel{};
    int cancelAfter{-1};
    ncm::QrTransport transport() {
        return [this](std::wstring const& path, JsonObject const& data, std::wstring const& cookie,
                      ncm::QrCancelled const&) {
            require(position < steps.size());
            auto const& s = steps[position];
            require(path == s.path);
            if (path.find(L"qrcode") != path.npos) require(data.GetNamedNumber(L"type") == 3);
            if (path == L"/api/nuser/account/get" || path.starts_with(L"/api/v1/user/bindings/"))
                require(cookie.find(L"MUSIC_U=synthetic-user-session") != cookie.npos);
            ++position;
            if (static_cast<int>(position) == cancelAfter) cancel = true;
            return s.response;
        };
    }
    ncm::QrChallenge begin() {
        return ncm::BeginQrLogin(transport(), [this] { return cancel; }, [this] { return now; });
    }
    ncm::QrCheckResult poll(ncm::QrChallenge& c) {
        return ncm::CheckQrLogin(c, [this] { return cancel; });
    }
};
void success_and_throttle() {
    Fixture f{{Key(), Poll(801), Poll(802), Poll(803, GoodCookie()), Account(), Bind()}};
    auto c = f.begin();
    require(c.url == L"https://music.163.com/login?codekey=test-key-1");
    auto r = f.poll(c);
    require(!r.polled && r.code == 801 && f.position == 1 && r.retryAfterMilliseconds >= 3000);
    f.now += 3s;
    r = f.poll(c);
    require(r.polled && r.code == 801 && f.position == 2);
    f.now += 1s;
    r = f.poll(c);
    require(!r.polled && f.position == 2);
    f.now += 2s;
    r = f.poll(c);
    require(r.code == 802 && f.position == 3);
    f.now += 3s;
    r = f.poll(c);
    require(r.code == 803 && !r.legacyJson.empty() && f.position == 6);
    auto b = JsonObject::Parse(r.legacyJson);
    require(b.GetNamedString(L"callbackType") == L"Login");
    require(b.GetNamedNumber(L"code") == 200 && b.GetNamedObject(L"account").GetNamedNumber(L"id") == 42);
    require(b.GetNamedArray(L"bindings").Size() == 1 && r.setCookies.size() == 2);
    require(c.terminal && c.key.empty() && c.cookieHeader.empty());
    ++tests;
}
void expired_and_rebuild() {
    Fixture f{{Key(), Poll(800), Key(L"test-key-2")}};
    auto c = f.begin();
    f.now += 3s;
    auto r = f.poll(c);
    require(r.code == 800 && c.key.empty() && c.cookieHeader.empty());
    require(f.poll(c).code == 800 && f.position == 2);
    c = f.begin();
    require(c.key == L"test-key-2" && !c.terminal);
    ++tests;
}
void local_timeout_and_cancel() {
    Fixture f{{Key()}};
    auto c = f.begin();
    f.now += 181s;
    require(f.poll(c).code == 800 && f.position == 1);
    Fixture g{{Key()}};
    c = g.begin();
    g.cancel = true;
    require(g.poll(c).code == -1 && g.position == 1 && c.key.empty());
    ++tests;
}
void invalid_803_cookies() {
    std::vector<std::vector<std::wstring>> cases = {{},
                                                    {L"MUSIC_U=; Path=/"},
                                                    {L"MUSIC_U=bad; Domain=evil.example; Path=/"},
                                                    {L"MUSIC_U=gone; Max-Age=0; Path=/"},
                                                    {L"MUSIC_U=wrong-scope; Path=/qq"}};
    for (auto const& cookie : cases) {
        Fixture f{{Key(), Poll(803, cookie)}};
        auto c = f.begin();
        f.now += 3s;
        auto r = f.poll(c);
        require(r.code == -2 && r.legacyJson.empty() && r.setCookies.empty() && f.position == 2);
    }
    ++tests;
}
void incomplete_account() {
    for (auto json : {L"{\"code\":301}", L"{\"code\":200,\"account\":null,\"profile\":null}",
                      L"{\"code\":200,\"account\":{\"id\":42},\"profile\":{\"userId\":43}}"}) {
        Fixture f{{Key(), Poll(803, GoodCookie()), Account(json)}};
        auto c = f.begin();
        f.now += 3s;
        auto r = f.poll(c);
        require(r.code == -2 && r.legacyJson.empty() && f.position == 3 && c.cookieHeader.empty());
    }
    ++tests;
}
void invalid_binding() {
    for (auto json :
         {L"{\"code\":403}", L"{\"code\":200,\"bindings\":null}", L"{\"code\":200,\"bindings\":[{\"userId\":43}]}"}) {
        Fixture f{{Key(), Poll(803, GoodCookie()), Account(), Bind(json)}};
        auto c = f.begin();
        f.now += 3s;
        auto r = f.poll(c);
        require(r.code == -2 && r.legacyJson.empty() && f.position == 4);
    }
    ++tests;
}
void cancelled_after_account() {
    Fixture f{{Key(), Poll(803, GoodCookie()), Account(), Bind()}};
    f.cancelAfter = 3;
    auto c = f.begin();
    f.now += 3s;
    auto r = f.poll(c);
    require(r.code == -1 && r.legacyJson.empty() && r.setCookies.empty() && f.position == 3 && c.cookieHeader.empty());
    ++tests;
}
void invalid_http_and_business() {
    auto bad = Key();
    bad.response.httpStatus = 302;
    Fixture f{{bad}};
    bool rejected = false;
    try {
        auto c = f.begin();
    } catch (...) {
        rejected = true;
    }
    require(rejected);
    Fixture g{{Key(), Poll(403)}};
    auto c = g.begin();
    g.now += 3s;
    require(g.poll(c).code == -2);
    ++tests;
}
void malformed_key_and_network_timeout() {
    auto k = Key(L"unsafe/?token");
    Fixture f{{k}};
    bool rejected = false;
    try {
        auto c = f.begin();
    } catch (...) {
        rejected = true;
    }
    require(rejected);
    Fixture g{{Key()}};
    auto c = g.begin();
    g.now += 3s;
    c.transport = [](auto const&, auto const&, auto const&, auto const&) -> ncm::QrResponse {
        throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    };
    require(g.poll(c).code == -3 && c.cookieHeader.empty());
    ++tests;
}
void cross_domain_deletion_and_int64() {
    std::vector<std::wstring> cookies = {
        L"MUSIC_U=synthetic-user-session; Path=/; Domain=.music.163.com; Max-Age=3600; HttpOnly; Secure",
        L"MUSIC_U=; Path=/; Domain=.163.com; Max-Age=0", L"MUSIC_SNS=\"a;b\"; Path=/; Domain=.music.163.com",
        L"BAD_TELEMETRY=1; Max-Age=notanumber; Path=/",
        L"MUSIC_R_U=synthetic-refresh; Path=/eapi/login/token/refresh; Domain=.music.163.com; Max-Age=86400; HttpOnly; "
        L"Secure"};
    Fixture f{
        {Key(), Poll(803, cookies),
         Account(
             L"{\"code\":200,\"account\":{\"id\":42},\"profile\":{\"userId\":42,\"avatarImgId\":109951174102570642}}"),
         Bind()}};
    auto c = f.begin();
    f.now += 3s;
    auto r = f.poll(c);
    require(r.code == 803 && r.setCookies.size() >= 2 && r.refreshGrantCookies.size() == 1);
    require(r.legacyJson.find(L"109951174102570642") != std::wstring::npos);
    ++tests;
}
} // namespace
int main() {
    init_apartment(apartment_type::multi_threaded);
    try {
        success_and_throttle();
        expired_and_rebuild();
        local_timeout_and_cancel();
        invalid_803_cookies();
        incomplete_account();
        invalid_binding();
        cancelled_after_account();
        invalid_http_and_business();
        malformed_key_and_network_timeout();
        cross_domain_deletion_and_int64();
        std::cout << tests << " QR protocol test groups passed; no live credentials or network used\n";
        return 0;
    } catch (...) {
        std::cerr << "QR protocol test failed (details suppressed)\n";
        return 1;
    }
}
