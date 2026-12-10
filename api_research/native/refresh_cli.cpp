#include "refresh_core.h"
#include <iostream>
#include <stdexcept>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
using namespace winrt;
using namespace Windows::Data::Json;
void Require(bool value) {
    if (!value) throw std::runtime_error("self-test failed");
}
JsonObject Parse(std::wstring const& value) {
    return JsonObject::Parse(hstring(value));
}
void SelfTest() {
    auto eapi = ncm::ExtractEapiCookieHeader(
        L"params="
        L"4DC723619A991588865191FD2F319BAD335C5DD459366FEBD55A5896719ADF9339D46139423ED2621754752ED1B742CB219BB0E14D101"
        L"F144102AAA2FE27ED0C6B246A8E34F38ADB01F9A16F4D9824EC0F9D25E7AF20AC9FA41D36ACA1BC273EFDEF559FB549F5F8D8CF86C25F"
        L"ED27E67A7EA56959EA1256ABA9E5C50217F1A140DE94C7CB4F84E21E1883CB2367CC50",
        L"/api/test");
    Require(ncm::ParseCookieHeader(eapi).at(L"MUSIC_U") == L"fake-test-token");
    auto split = ncm::SplitSetCookieHeader(
        L"MUSIC_U=new; Expires=Tue, 01 Dec 2037 00:00:00 GMT; Path=/; Secure, __csrf=csrf; Path=/; HttpOnly");
    Require(split.size() == 2);
    Require(ncm::ContainsSetCookieUpdates(
        L"MUSIC_U=new; Path=/; Max-Age=1",
        {L"MUSIC_U=new; Path=/; Max-Age=3600"})); // same desired value; not a claim of new disk write
    Require(
        ncm::ContainsSetCookieUpdates(L"MUSIC_U=new; Max-Age=3600; Path=/", {L"MUSIC_U=new; Path=/; Max-Age=3600"}));
    Require(ncm::ParseCookieHeader(
                ncm::NormalizeStoredCookieHeader(L"NMTID=x; MUSIC_U=flat; __csrf=c; Path=/; Domain=.music.163.com;"))
                .at(L"MUSIC_U") == L"flat");
    auto both = ncm::ParseCookieHeader(ncm::NormalizeStoredCookieHeader(
        L"NMTID=x; Path=/, MUSIC_U=records; Expires=Tue, 01 Dec 2037 00:00:00 GMT; Path=/; HttpOnly"));
    Require(both.at(L"MUSIC_U") == L"records" && !both.contains(L"Path") && !both.contains(L"Expires"));
    Require(!ncm::ContainsSetCookieUpdates(L"MUSIC_U=old;", {L"MUSIC_U=new; Path=/"}));
    auto merged =
        ncm::ParseCookieHeader(ncm::MergeSetCookies(L"MUSIC_U=old; MUSIC_A=anonymous; deviceId=stable", split));
    Require(merged.at(L"MUSIC_U") == L"new" && merged.at(L"deviceId") == L"stable");
    auto removed =
        ncm::ParseCookieHeader(ncm::MergeSetCookies(L"MUSIC_U=old; MUSIC_A=anon", {L"MUSIC_A=; Path=/; Max-Age=0"}));
    Require(!removed.contains(L"MUSIC_A") && removed.contains(L"MUSIC_U"));
    auto expiry = ncm::ParseCookieHeader(
        ncm::MergeSetCookies(L"MUSIC_U=old", {L"MUSIC_U=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"}));
    Require(!expiry.contains(L"MUSIC_U"));
    auto precedence = ncm::ParseCookieHeader(
        ncm::MergeSetCookies(L"", {L"MUSIC_U=new; Path=/; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT"}));
    Require(precedence.at(L"MUSIC_U") == L"new");
    Require(ncm::MergeSetCookies(L"MUSIC_U=old", {L"MUSIC_U=bad; Domain=example.com; Path=/"}) == L"MUSIC_U=old");
    int calls = 0;
    auto success = [&](std::wstring const&) {
        ++calls;
        return ncm::RefreshResponse{200, Parse(L"{\"code\":200}"), split};
    };
    auto anonymous = Parse(ncm::RefreshLogin(L"MUSIC_A=anonymous", success));
    Require(calls == 0 && !anonymous.GetNamedBoolean(L"attempted") && anonymous.GetNamedBoolean(L"requiresLogin"));
    auto renewed = Parse(ncm::RefreshLogin(L"MUSIC_U=old; deviceId=stable", success));
    Require(calls == 1 && renewed.GetNamedBoolean(L"renewed") && renewed.GetNamedArray(L"setCookie").Size() == 2);
    auto invalid = Parse(ncm::RefreshLogin(L"MUSIC_U=expired", [&](auto const&) {
        ++calls;
        return ncm::RefreshResponse{200, Parse(L"{\"code\":301}"), {}};
    }));
    Require(calls == 2 && !invalid.GetNamedBoolean(L"renewed") && invalid.GetNamedBoolean(L"requiresLogin"));
    auto noUpdate = Parse(ncm::RefreshLogin(
        L"MUSIC_U=old", [](auto const&) { return ncm::RefreshResponse{200, Parse(L"{\"code\":200}"), {}}; }));
    Require(!noUpdate.GetNamedBoolean(L"renewed"));
    Require(noUpdate.GetNamedNumber(L"identityFlags") == 1 && noUpdate.GetNamedNumber(L"receivedSetCookieCount") == 0);
    auto filtered = Parse(ncm::RefreshLogin(L"MUSIC_U=old", [](auto const&) {
        return ncm::RefreshResponse{200, Parse(L"{\"code\":200}"), {L"MUSIC_U=foreign; Domain=example.com; Path=/"}};
    }));
    Require(filtered.GetNamedNumber(L"receivedSetCookieCount") == 1 &&
            filtered.GetNamedNumber(L"unacceptedSetCookieCount") == 1 &&
            filtered.GetNamedArray(L"setCookie").Size() == 0);
    auto refreshWith = [](std::vector<std::wstring> lines) {
        return Parse(ncm::RefreshLogin(L"MUSIC_U=old", [&](auto const&) {
            return ncm::RefreshResponse{200, Parse(L"{\"code\":200}"), std::move(lines)};
        }));
    };
    auto scoped =
        refreshWith({L"MUSIC_U=parent; Domain=.163.com; Path=/", L"MUSIC_U=api; Domain=music.163.com; Path=/eapi",
                     L"MUSIC_U=otherhost; Domain=interfacepc.music.163.com; Path=/",
                     L"MUSIC_U=defaultpath; Domain=.music.163.com", L"__csrf=site; Domain=.MUSIC.163.COM; Path=/",
                     L"MUSIC_U=publicsuffix; Domain=com; Path=/", L"MUSIC_U=malformed; Domain=..163.com; Path=/"});
    auto selected = ncm::ParseCookieHeader(std::wstring(scoped.GetNamedString(L"cookieHeader")));
    Require(selected.at(L"MUSIC_U") == L"parent" && selected.at(L"__csrf") == L"site");
    Require(scoped.GetNamedArray(L"setCookie").Size() == 2);
    auto stats = scoped.GetNamedArray(L"cookieScopeCounts");
    Require(scoped.GetNamedNumber(L"musicUDomainFlags") == 23 && scoped.GetNamedNumber(L"musicUPathFlags") == 37);
    Require(stats.Size() == 16 && stats.GetNumberAt(0) == 6 && stats.GetNumberAt(1) == 1 && stats.GetNumberAt(3) == 3 &&
            stats.GetNumberAt(4) == 1 && stats.GetNumberAt(5) == 1 && stats.GetNumberAt(7) == 2 &&
            stats.GetNumberAt(12) == 3 && stats.GetNumberAt(13) == 2);
    auto duplicate =
        refreshWith({L"MUSIC_U=site; Domain=music.163.com; Path=/", L"MUSIC_U=; Domain=.163.com; Path=/; Max-Age=0"});
    Require(duplicate.GetNamedBoolean(L"renewed") && duplicate.GetNamedString(L"cookieHeader") == L"MUSIC_U=site" &&
            duplicate.GetNamedArray(L"cookieScopeCounts").GetNumberAt(15) == 1);
    auto moreSpecificDeleted =
        refreshWith({L"MUSIC_U=old-site; Domain=.music.163.com; Path=/", L"MUSIC_U=parent; Domain=.163.com; Path=/",
                     L"MUSIC_U=; Path=/; Max-Age=0"});
    Require(moreSpecificDeleted.GetNamedString(L"cookieHeader") == L"MUSIC_U=parent");
    auto invalidPath = refreshWith(
        {L"MUSIC_U=wrongpath; Domain=music.163.com; Path=relative", L"MUSIC_U=empty; Domain=music.163.com; Path="});
    Require(invalidPath.GetNamedArray(L"setCookie").Size() == 0 && !invalidPath.GetNamedBoolean(L"renewed"));
    const std::wstring flat = L"MUSIC_U=old; MUSIC_R_U=stale";
    const std::wstring scopedPair = L"MUSIC_R_U=dummy-route-credential";
    const std::wstring eapiPath = L"; Domain=.music.163.com; Path=/eapi/login/token/refresh; HttpOnly; Secure";
    auto actualWire = ncm::ParseCookieHeader(ncm::RefreshRequestCookieHeader(flat, scopedPair));
    Require(actualWire.at(L"MUSIC_R_U") == L"dummy-route-credential" && actualWire.at(L"MUSIC_U") == L"old");
    Require(!ncm::ParseCookieHeader(ncm::RefreshRequestCookieHeader(flat, L"")).contains(L"MUSIC_R_U"));
    Require(!ncm::ParseCookieHeader(ncm::NormalizeStoredCookieHeader(flat)).contains(L"MUSIC_R_U"));
    Require(!ncm::ParseCookieHeader(ncm::MergeSetCookies(flat, {scopedPair + eapiPath})).contains(L"MUSIC_R_U"));
    Require(!ncm::ContainsSetCookieUpdates(flat, {scopedPair + eapiPath}));
    auto withGrant = Parse(ncm::RefreshLogin(flat, [&](auto const& regularHeader) {
        Require(!ncm::ParseCookieHeader(regularHeader).contains(L"MUSIC_R_U"));
        return ncm::RefreshResponse{
            200,
            Parse(L"{\"code\":200}"),
            {scopedPair + eapiPath,
             L"MUSIC_R_U=delete; Domain=.music.163.com; Path=/api/login/token/refresh; Max-Age=0",
             L"MUSIC_R_U=web-only; Path=/weapi/login/token/refresh",
             L"MUSIC_R_U=wrongdomain; Domain=music.163.com.example.com; Path=/api/login/token/refresh",
             L"MUSIC_R_U=global; Path=/", L"MUSIC_R_T=stat; Path=/eapi/clientlog",
             L"MUSIC_A_T=stat; Path=/api/feedback", L"MUSIC_U=new-token; Domain=music.163.com; Path=/"},
            ncm::RefreshRoute::Eapi,
            true};
    }));
    auto endpointUpdates = withGrant.GetNamedArray(L"refreshCookieUpdates");
    Require(endpointUpdates.Size() == 3 && endpointUpdates.GetStringAt(0) == scopedPair + eapiPath);
    Require(withGrant.GetNamedNumber(L"webRefreshOnlyReceived") == 1 &&
            withGrant.GetNamedNumber(L"webRefreshOnlySent") == 0);
    auto webResult = Parse(ncm::RefreshLogin(flat, [&](auto const&) {
        return ncm::RefreshResponse{200, Parse(L"{\"code\":200}"), {}, ncm::RefreshRoute::Web, true};
    }));
    Require(webResult.GetNamedNumber(L"refreshRoute") == 2 && webResult.GetNamedNumber(L"webRefreshOnlySent") == 1 &&
            webResult.GetNamedArray(L"refreshOnlyCounts").GetNumberAt(0) == 0 &&
            webResult.GetNamedArray(L"refreshOnlyCounts").GetNumberAt(1) == 0);
    Require(withGrant.GetNamedArray(L"setCookie").Size() == 1 &&
            withGrant.GetNamedString(L"cookieHeader") == L"MUSIC_U=new-token");
    auto endpointStats = withGrant.GetNamedArray(L"refreshOnlyCounts");
    Require(endpointStats.Size() == 8 && endpointStats.GetNumberAt(0) == 1 && endpointStats.GetNumberAt(1) == 0 &&
            endpointStats.GetNumberAt(2) == 5 && endpointStats.GetNumberAt(3) == 1 &&
            endpointStats.GetNumberAt(4) == 1 && endpointStats.GetNumberAt(5) == 1 &&
            endpointStats.GetNumberAt(6) == 1 && endpointStats.GetNumberAt(7) == 1);
    auto innerError = Parse(ncm::RefreshLogin(flat, [&](auto const&) {
        return ncm::RefreshResponse{200,
                                    Parse(L"{\"code\":200,\"data\":{\"bizCode\":\"504\"}}"),
                                    {scopedPair + eapiPath, L"MUSIC_U=bad; Path=/"}};
    }));
    Require(withGrant.GetNamedNumber(L"innerBizCode") == -1 && innerError.GetNamedNumber(L"innerBizCode") == 504);
    Require(!innerError.GetNamedBoolean(L"renewed") && innerError.GetNamedArray(L"setCookie").Size() == 0 &&
            innerError.GetNamedArray(L"refreshCookieUpdates").Size() == 0 &&
            innerError.GetNamedArray(L"refreshOnlyCounts").GetNumberAt(2) == 1);
    auto innerSuccess = Parse(ncm::RefreshLogin(flat, [&](auto const&) {
        return ncm::RefreshResponse{200, Parse(L"{\"code\":200,\"bizCode\":201}"), {L"MUSIC_U=next; Path=/"}};
    }));
    Require(innerSuccess.GetNamedNumber(L"innerBizCode") == 201 && innerSuccess.GetNamedBoolean(L"renewed"));
    bool badGrantRejected = false;
    try {
        ncm::RefreshRequestCookieHeader(flat, scopedPair + L"; MUSIC_U=another");
    } catch (hresult_error const&) {
        badGrantRejected = true;
    }
    Require(badGrantRejected);
    bool rejected = false;
    try {
        ncm::ParseCookieHeader(L"MUSIC_U=value\r\nInjected: true");
    } catch (hresult_error const&) {
        rejected = true;
    }
    Require(rejected);
    // Modern iPhone and PC EAPI profile formatting + subdomain issuer Set-Cookie isolation.
    auto iphoneCookies =
        ncm::BuildEapiRefreshCookies(L"MUSIC_U=tok1; __csrf=csrf1; os=uwp; appver=3.1.0; MUSIC_R_U=unscoped",
                                     ncm::RefreshEapiProfile::ModernIphone, L"dev-abc");
    auto iphonePairs = ncm::ParseCookieHeader(iphoneCookies);
    Require(iphonePairs.at(L"os") == L"iPhone OS" && iphonePairs.at(L"appver") == L"9.6.20" &&
            iphonePairs.at(L"osver") == L"27.0" && iphonePairs.at(L"channel") == L"distribution" &&
            iphonePairs.at(L"deviceId") == L"dev-abc" && iphonePairs.at(L"MUSIC_U") == L"tok1" &&
            iphonePairs.at(L"__csrf") == L"csrf1" && !iphonePairs.contains(L"MUSIC_R_U") &&
            iphonePairs.at(L"requestId").find(L'_') != std::wstring::npos);
    auto iphoneWire =
        ncm::FormatEapiWireCookieHeader(iphoneCookies, L"MUSIC_R_U=grant1", ncm::RefreshEapiProfile::ModernIphone);
    Require(iphoneWire.find(L"os=iPhone%20OS") != std::wstring::npos &&
            iphoneWire.find(L"MUSIC_R_U=grant1") != std::wstring::npos &&
            iphoneWire.find(L"unscoped") == std::wstring::npos);
    auto pcCookies = ncm::BuildEapiRefreshCookies(L"MUSIC_U=tok1; __csrf=csrf1; os=uwp; appver=3.1.0",
                                                  ncm::RefreshEapiProfile::ModernPc, L"dev-pc");
    auto pcPairs = ncm::ParseCookieHeader(pcCookies);
    Require(pcPairs.at(L"os") == L"pc" && pcPairs.at(L"appver") == L"3.1.17.204416" &&
            pcPairs.at(L"channel") == L"netease" && pcPairs.at(L"deviceId") == L"dev-pc");
    auto subRejectHostOnly = Parse(ncm::RefreshLogin(L"MUSIC_U=old", [](auto const&) {
        return ncm::RefreshResponse{
            200,
            Parse(L"{\"code\":200,\"bizCode\":\"200\"}"),
            {L"MUSIC_U=hostonly; Path=/; HttpOnly", L"MUSIC_U=subdomain; Domain=interface.music.163.com; Path=/"},
            ncm::RefreshRoute::Eapi,
            false,
            true};
    }));
    Require(!subRejectHostOnly.GetNamedBoolean(L"renewed") &&
            subRejectHostOnly.GetNamedArray(L"setCookie").Size() == 0);
    auto subAcceptDomain = Parse(ncm::RefreshLogin(L"MUSIC_U=old", [](auto const&) {
        return ncm::RefreshResponse{
            200,
            Parse(L"{\"code\":200,\"bizCode\":\"200\"}"),
            {L"MUSIC_U=renewed-iphone; Max-Age=15552000; Path=/; Domain=.music.163.com; HttpOnly",
             L"__csrf=renewed-csrf; Max-Age=1296010; Path=/; Domain=.music.163.com"},
            ncm::RefreshRoute::Eapi,
            false,
            true};
    }));
    Require(subAcceptDomain.GetNamedBoolean(L"renewed") && subAcceptDomain.GetNamedNumber(L"innerBizCode") == 200 &&
            subAcceptDomain.GetNamedArray(L"setCookie").Size() == 2 &&
            ncm::ParseCookieHeader(std::wstring(subAcceptDomain.GetNamedString(L"cookieHeader"))).at(L"MUSIC_U") ==
                L"renewed-iphone");
    std::cout << "PASS: EAPI identity, modern iPhone/PC profiles, subdomain Set-Cookie isolation, expiry/comma "
                 "parsing, Max-Age precedence, deletion, domain isolation, token update, anonymous skip, 301 no retry, "
                 "200 without update, header validation\n";
}
int wmain(int argc, wchar_t** argv) {
    init_apartment(apartment_type::multi_threaded);
    try {
        if (argc == 2 && std::wstring_view(argv[1]) == L"--self-test") {
            SelfTest();
            return 0;
        }
        if (argc == 2 && std::wstring_view(argv[1]) == L"--probe-anonymous") {
            auto rLegacy = ncm::MakeRefreshHttpsTransport()(L"");
            auto rIphone = ncm::MakeRefreshHttpsTransport({}, {}, ncm::RefreshRoute::Eapi,
                                                          ncm::RefreshEapiProfile::ModernIphone)(L"");
            auto rPc =
                ncm::MakeRefreshHttpsTransport({}, {}, ncm::RefreshRoute::Eapi, ncm::RefreshEapiProfile::ModernPc)(L"");
            std::cout << "legacy http=" << rLegacy.httpStatus << " code=" << rLegacy.body.GetNamedNumber(L"code", 0)
                      << " | iphone http=" << rIphone.httpStatus << " code=" << rIphone.body.GetNamedNumber(L"code", 0)
                      << " | pc http=" << rPc.httpStatus << " code=" << rPc.body.GetNamedNumber(L"code", 0)
                      << " (no authenticated session supplied)\n";
            return rLegacy.body.GetNamedNumber(L"code", 0) == 301 && rIphone.body.GetNamedNumber(L"code", 0) == 301 &&
                           rPc.body.GetNamedNumber(L"code", 0) == 301
                       ? 0
                       : 1;
        }
        std::cerr << "Usage: refresh_cli --self-test | --probe-anonymous\n";
        return 2;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT=" << std::hex << static_cast<unsigned>(e.code()) << " " << to_string(e.message()) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
