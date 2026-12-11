// Standalone host: fixtures and value objects only. Never opens a real cookie jar.
#include "refresh_grant.cpp"
#include <iostream>
extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return 7;
}
static void Check(bool ok) {
    if (!ok) throw std::runtime_error("Scoped refresh cookie fixture failed");
}
int main() {
    try {
        init_apartment(apartment_type::multi_threaded);
        Check(FindEndpoint(L"https://music.163.com/eapi/login/token/refresh") == 0);
        Check(!FindEndpoint(L"http://music.163.com/eapi/login/token/refresh"));
        Check(!FindEndpoint(L"https://music.163.com/eapi/login/token/refresh?other=1"));
        Check(!FindEndpoint(L"https://interfacepc.music.163.com/eapi/login/token/refresh"));
        auto scoped = ParseUpdate(L"MUSIC_R_U=fixture; Domain=.music.163.com; Path=/eapi/login/token/refresh; Secure; "
                                  L"HttpOnly; Max-Age=3600");
        Check(scoped && scoped->domain == L"music.163.com" && scoped->secure && scoped->httpOnly && scoped->expires &&
              !scoped->remove);
        Check(!ParseUpdate(L"MUSIC_R_U=fixture; Domain=.music.163.com; Path=/"));
        Check(!ParseUpdate(L"MUSIC_U=fixture; Domain=.music.163.com; Path=/eapi/login/token/refresh"));
        Check(!ParseUpdate(L"MUSIC_R_U=fixture; Domain=elsewhere.invalid; Path=/eapi/login/token/refresh"));
        Check(!ParseUpdate(L"MUSIC_R_U=fixture; Path=/eapi/login/token/refresh"));
        Check(!ParseUpdate(L"MUSIC_R_U=fixture; Domain=.music.163.com; Path=/eapi/login/token/refresh; Partitioned"));
        auto deleted =
            ParseUpdate(L"MUSIC_R_U=fixture; Domain=.music.163.com; Path=/api/login/token/refresh; Max-Age=0");
        Check(deleted && deleted->remove && deleted->path == L"/api/login/token/refresh");
        HttpCookie eapi(L"MUSIC_R_U", L".music.163.com", L"/eapi/login/token/refresh");
        eapi.Value(L"fixture");
        HttpCookie api(L"MUSIC_R_U", L".music.163.com", L"/api/login/token/refresh");
        api.Value(L"fixture");
        Check(Scoped(eapi, 0) && !Scoped(eapi, 1) && !Scoped(eapi, 2));
        auto a = Digest(L"synthetic-A"), b = Digest(L"synthetic-B");
        Check(Binding(a, eapi) != Binding(b, eapi) && Binding(a, eapi) != Binding(a, api));
        eapi.Expires(clock::now() - std::chrono::minutes(1));
        Check(!Live(eapi));
        auto req = [](wchar_t const* url) { return HttpRequestMessage(HttpMethod::Post(), Uri(url)); };
        Check(IsNativeLoginRequest(req(L"https://music.163.com/eapi/login")));
        Check(IsNativeLoginRequest(req(L"https://music.163.com/weapi/login")));
        Check(IsNativeLoginRequest(req(L"https://music.163.com/eapi/login/cellphone?test=1")));
        Check(IsNativeLoginRequest(req(L"https://music.163.com/weapi/w/login/cellphone")));
        Check(!IsNativeLoginRequest(req(L"https://music.163.com:444/eapi/login")));
        Check(!IsNativeLoginRequest(req(L"https://example.org/eapi/login")));
        Check(!IsNativeLoginRequest(req(L"https://music.163.com/eapi/register/anonimous")));
        Check(!IsNativeLoginRequest(HttpRequestMessage(HttpMethod::Get(), Uri(L"https://music.163.com/eapi/login"))));
        std::wstring root = L"MUSIC_U=new; Domain=.music.163.com; Path=/; Secure; HttpOnly";
        std::wstring token =
            L"MUSIC_R_U=fixture; Domain=.music.163.com; Path=/eapi/login/token/refresh; Secure; HttpOnly";
        auto receipt = ReceiptFromLoginHeaders(root + L", " + token, L"previous", 7, 3);
        Check(receipt && receipt->scoped[0] && !receipt->scoped[1] && !receipt->scoped[2]);
        auto crossDelReceipt = ReceiptFromLoginHeaders(
            root + L", MUSIC_U=; Domain=.163.com; Path=/; Max-Age=0, " + token, L"previous", 7, 3);
        Check(crossDelReceipt && crossDelReceipt->scoped[0]);
        auto now = std::chrono::steady_clock::now();
        Check(MayCommit(*receipt, L"new", 7, 3, now));
        Check(!MayCommit(*receipt, L"previous", 7, 3, now)); // failed business response never committed
        Check(!MayCommit(*receipt, L"other", 7, 3, now));    // another account won the race
        Check(!MayCommit(*receipt, L"new", 8, 3, now));      // web login changed epoch
        Check(!MayCommit(*receipt, L"new", 7, 4, now));      // logout/new native sign-in invalidated request
        Check(!MayCommit(*receipt, L"new", 7, 3, now + std::chrono::minutes(3)));
        Check(!ReceiptFromLoginHeaders(root, L"previous", 7, 3));
        Check(!ReceiptFromLoginHeaders(token, L"previous", 7, 3));
        Check(!ReceiptFromLoginHeaders(root + L", " + token, L"new", 7, 3)); // already authoritative
        Check(!ReceiptFromLoginHeaders(L"MUSIC_U=a; Path=/wrong, " + token, L"", 7, 3));
        Check(!ReceiptFromLoginHeaders(L"MUSIC_U=a; Domain=elsewhere.invalid; Path=/, " + token, L"", 7, 3));
        Check(!ReceiptFromLoginHeaders(root + L", " + token + L"; Max-Age=0", L"", 7, 3));
        Check(!ReceiptFromLoginHeaders(root + L", " + token + L", " + token, L"", 7, 3)); // ambiguous duplicate
        auto testRequest = req(L"https://music.163.com/eapi/login");
        ncm::MarkNativeLoginRequest(testRequest, 7);
        Check(NcmNativeLoginGrantCounters[0] == 1);
        ncm::MarkNativeLoginRequest(testRequest, 7);
        Check(NcmNativeLoginGrantCounters[0] == 1);
        // Exercise the actual WinRT header collection and its Set-Cookie
        // replacement behavior. Expiry dates contain commas and must survive.
        std::wstring ordinary = root + L", __csrf=safe; Expires=Wed, 01 Dec 2038 12:00:00 GMT; Path=/";
        std::wstring ordinaryDelete = L"legacy=; Max-Age=0; Path=/";
        HttpResponseMessage error(HttpStatusCode::Unauthorized);
        error.RequestMessage(testRequest);
        error.Headers().TryAppendWithoutValidation(L"Set-Cookie",
                                                   hstring(token + L", " + ordinary + L", " + ordinaryDelete));
        error.Headers().TryAppendWithoutValidation(L"X-Test", L"keep");
        Check(SUCCEEDED(ncm::CaptureNativeLoginGrant(error, 7)));
        Check(NcmNativeLoginGrantCounters[1] == 0);
        Check(error.Headers().Lookup(L"Set-Cookie") == ordinary + L", " + ordinaryDelete &&
              error.Headers().Lookup(L"X-Test") == L"keep");
        Check(SUCCEEDED(ncm::CaptureNativeLoginGrant(error, 7)) &&
              error.Headers().Lookup(L"Set-Cookie") == ordinary + L", " + ordinaryDelete);
        HttpResponseMessage onlyGrant(HttpStatusCode::BadRequest);
        onlyGrant.RequestMessage(testRequest);
        onlyGrant.Headers().TryAppendWithoutValidation(L"Set-Cookie", hstring(token));
        Check(SUCCEEDED(ncm::CaptureNativeLoginGrant(onlyGrant, 7)) && !onlyGrant.Headers().HasKey(L"Set-Cookie"));
        HttpResponseMessage unrelated(HttpStatusCode::Ok);
        unrelated.RequestMessage(req(L"https://music.163.com/eapi/register/anonimous"));
        unrelated.Headers().TryAppendWithoutValidation(L"Set-Cookie", hstring(token));
        Check(SUCCEEDED(ncm::CaptureNativeLoginGrant(unrelated, 7)) &&
              unrelated.Headers().Lookup(L"Set-Cookie") == token);
        CancelNativeLoginReceipt(); // same invalidation primitive used on explicit logout
        HttpResponseMessage delayed(HttpStatusCode::Ok);
        delayed.RequestMessage(testRequest);
        delayed.Headers().TryAppendWithoutValidation(L"Set-Cookie", hstring(ordinary + L", " + token));
        Check(SUCCEEDED(ncm::CaptureNativeLoginGrant(delayed, 7)) &&
              delayed.Headers().Lookup(L"Set-Cookie") == ordinary);
        Check(NcmNativeLoginGrantCounters[4] == 1 && !nativeReceipt);
        std::cout << "PASS native login origin/response binding, expired/deleted credentials, failed account commit, "
                     "stale request/logout, ignored anonymous endpoint and scoped refresh records; no network or user "
                     "data accessed\n";
        return 0;
    } catch (...) {
        std::cerr << "FAIL scoped grant fixture\n";
        return 1;
    }
}
