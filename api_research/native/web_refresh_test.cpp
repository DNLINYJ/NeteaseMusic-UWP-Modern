// The test compiles the production implementation in this translation unit so
// wire-format internals need not be exported by the release DLL.
#include "web_refresh.cpp"
#include <iostream>

int wmain(int argc, wchar_t** argv) {
    try {
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        if (argc == 2 && std::wstring_view(argv[1]) == L"--probe-anonymous") {
            auto response = ncm::MakeWebRefreshTransport({}, {})(L"");
            const auto code = static_cast<int>(response.body.GetNamedNumber(L"code", 0));
            std::cout << "http=" << response.httpStatus << " code=" << code
                      << " responseCookies=" << response.setCookies.size() << "\n";
            return response.httpStatus == 200 && code == 301 && !response.sentRefreshOnlyCookie ? 0 : 1;
        }
        if (argc != 1) return 2;
        // Independent AES-CBC/PKCS7 + integer modular exponentiation vectors.
        auto form = formFields(L"demo-test", L"abcdefghijklmnop");
        const hstring expectedParams = L"EDAP886EAwVpg8hi892DMzqJRBuy7Y+vi8kzzQlE5Azc/xsW+bd49lr+zSx1ZRlN";
        const hstring expectedKey = L"d15a1683c992095d0c234c19966605c5c5964911268bbeda8cb8d08d834913e5"
                                    L"9d53b32358903a121b5fca784c1f5ae44951fd02524df58ecc98e52cc7cf868"
                                    L"9b42c2e93ddf05b0592512d87f5960467e2f086c018849d76014d323500e30f13"
                                    L"ef4cafbb0cf5a66731a3f1776c75ca35d0062dac70a3e33245afabcf47938487";
        if (!Uri(refreshUri).Query().empty() || form.Size() != 2 || form.Lookup(L"params") != expectedParams ||
            form.Lookup(L"encSecKey") != expectedKey)
            throw std::runtime_error("WEAPI public-key or AES fixture did not match");
        auto wire = ncm::RefreshRequestCookieHeader(L"MUSIC_U=fixture; MUSIC_R_U=unscoped", L"MUSIC_R_U=web-only");
        if (wire.find(L"unscoped") != wire.npos || ncm::ParseCookieHeader(wire).at(L"MUSIC_R_U") != L"web-only")
            throw std::runtime_error("Scoped cookie selection did not match");
        auto webWire =
            ncm::WebRefreshCookieHeader(L"MUSIC_U=fixture; __csrf=abc123; NMTID=keep; os=uwp; appver=3.1.0; "
                                        L"osver=10.0; deviceId=dev1; requestId=req1; channel=uwp; MUSIC_R_U=unscoped",
                                        L"MUSIC_R_U=web-grant");
        auto webPairs = ncm::ParseCookieHeader(webWire);
        if (webPairs.at(L"os") != L"pc" || webPairs.at(L"MUSIC_U") != L"fixture" ||
            webPairs.at(L"__csrf") != L"abc123" || webPairs.at(L"NMTID") != L"keep" ||
            webPairs.at(L"MUSIC_R_U") != L"web-grant" || webPairs.contains(L"appver") || webPairs.contains(L"osver") ||
            webPairs.contains(L"deviceId") || webPairs.contains(L"requestId") || webPairs.contains(L"channel"))
            throw std::runtime_error("Web refresh cookie normalization did not match");
        auto webNoGrant = ncm::ParseCookieHeader(ncm::WebRefreshCookieHeader(L"MUSIC_U=fixture; os=uwp", L""));
        if (webNoGrant.at(L"os") != L"pc" || webNoGrant.contains(L"MUSIC_R_U"))
            throw std::runtime_error("Web refresh cookie without grant did not match");
        std::cout << "PASS: website refresh wire format, independent AES and RSA fixtures, scoped cookie selection, "
                     "os=pc normalization\n";
        return 0;
    } catch (winrt::hresult_error const& e) {
        std::cerr << "web-refresh HRESULT 0x" << std::hex << static_cast<unsigned>(e.code()) << "\n";
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
    }
    return 1;
}
