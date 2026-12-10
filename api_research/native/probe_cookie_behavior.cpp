#define NOMINMAX
#include <Windows.h>
#include <iostream>
#include <stdexcept>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
void Clean() {
    HttpBaseProtocolFilter filter;
    filter.UseProxy(false);
    HttpClient client(filter);
    client.GetAsync(Uri(L"http://localhost:18885/clear")).get();
}
void Probe(HttpCookieUsageBehavior behavior) {
    Clean();
    HttpBaseProtocolFilter filter;
    filter.UseProxy(false);
    filter.CookieUsageBehavior(behavior);
    filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::NoCache);
    filter.CacheControl().WriteBehavior(HttpCacheWriteBehavior::NoCache);
    HttpClient client(filter);
    auto response = client.GetAsync(Uri(L"http://localhost:18885/set")).get();
    auto hasHeader = response.Headers().HasKey(L"Set-Cookie");
    unsigned names = 0;
    if (hasHeader) {
        auto raw = std::wstring(response.Headers().Lookup(L"Set-Cookie"));
        for (auto name : {L"NCM_AUTOMATIC_PROBE=", L"NCM_SECOND_PROBE="})
            if (raw.find(name) != raw.npos) ++names;
    }
    bool automaticStored = false;
    for (auto const& cookie : filter.CookieManager().GetCookies(Uri(L"http://localhost:18885/")))
        if (cookie.Name() == L"NCM_AUTOMATIC_PROBE") automaticStored = true;
    HttpRequestMessage request(HttpMethod::Post(), Uri(L"http://localhost:18885/probe"));
    request.Headers().TryAppendWithoutValidation(L"Cookie", L"NCM_MANUAL_PROBE=manual-test-value");
    request.Content(HttpStringContent(L"only-fake-local-data"));
    auto echo = client.SendRequestAsync(request).get();
    std::cout << (behavior == HttpCookieUsageBehavior::NoCookies ? "NoCookies" : "Default")
              << " response_has_set_cookie=" << hasHeader << " fake_set_cookie_names=" << names
              << " fake_automatic_cookie_stored=" << automaticStored
              << " echo=" << to_string(echo.Content().ReadAsStringAsync().get()) << "\n";
    if (!hasHeader || names != 2) throw std::runtime_error("Set-Cookie header missing");
    Clean();
}
int main() {
    init_apartment(apartment_type::multi_threaded);
    try {
        Probe(HttpCookieUsageBehavior::Default);
        Probe(HttpCookieUsageBehavior::NoCookies);
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT=" << std::hex << static_cast<unsigned>(e.code()) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
