#define NOMINMAX
#include <Windows.h>
#include <iostream>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
int main() {
    init_apartment(apartment_type::multi_threaded);
    HttpBaseProtocolFilter filter;
    filter.UseProxy(false);
    auto manager = filter.CookieManager();
    HttpCookie cookie(L"NCM_VISIBILITY_PROBE", L"localhost", L"/");
    cookie.Value(L"local-test-value");
    try {
        HttpClient client(filter);
        client.GetAsync(Uri(L"http://localhost:18885/set")).get();
        HttpRequestMessage request(HttpMethod::Post(), Uri(L"http://localhost:18885/probe"));
        request.Content(HttpStringContent(L"params=fake-test-body"));
        auto response = client.SendRequestAsync(request).get();
        auto actualRequest = response.RequestMessage();
        auto read = actualRequest.Content().ReadAsStringAsync();
        auto initial = read.Status();
        auto sameContent = read.get() == L"params=fake-test-body";
        std::cout << "wire_probe_cookie=" << to_string(response.Content().ReadAsStringAsync().get())
                  << " request_has_cookie_header=" << actualRequest.Headers().HasKey(L"Cookie")
                  << " content_initial_status=" << static_cast<int>(initial) << " content_read_matches=" << sameContent
                  << "\n";
        manager.DeleteCookie(cookie);
        client.GetAsync(Uri(L"http://localhost:18885/clear")).get();
        return 0;
    } catch (hresult_error const& e) {
        manager.DeleteCookie(cookie);
        std::cerr << "HRESULT=" << std::hex << static_cast<unsigned>(e.code()) << " " << to_string(e.message()) << "\n";
        return 1;
    }
}
