#include "qr_cookie_cleanup.h"
#include <cassert>
#include <iostream>
using namespace winrt;
using namespace winrt::Windows::Web::Http;
HttpCookie Cookie(wchar_t const* name, wchar_t const* value, wchar_t const* domain = L".music.163.com",
                  wchar_t const* path = L"/") {
    HttpCookie c(name, domain, path);
    c.Value(value);
    return c;
}
int main() {
    init_apartment(apartment_type::multi_threaded);
    std::vector<HttpCookie> owned, current;
    std::wstring stored;
    unsigned erased = 0;
    bool throwRead = false, throwErase = false;
    auto run = [&] {
        return ncm::CleanupQrCookies(
            owned,
            [&]() -> std::wstring {
                if (throwRead) throw std::runtime_error("fixture");
                return stored;
            },
            [&] { return current; },
            [&](auto const&) {
                if (throwErase) throw std::runtime_error("fixture");
                ++erased;
            });
    };
    assert(run() == ncm::QrCleanupResult::Empty && erased == 0);
    owned = {Cookie(L"MUSIC_U", L"owned-fixture")};
    current = owned;
    assert(run() == ncm::QrCleanupResult::RolledBack && erased == 1 && owned.empty());
    owned = {Cookie(L"MUSIC_U", L"owned-fixture")};
    current = owned;
    stored = L"NMTID=marker; MUSIC_U=owned-fixture; __csrf=fixture";
    assert(run() == ncm::QrCleanupResult::Acknowledged && erased == 1 && owned.empty());
    owned = {Cookie(L"MUSIC_U", L"owned-fixture")};
    stored = L"MUSIC_U=owned-fixture; Path=/; Domain=.music.163.com; Max-Age=3600";
    assert(run() == ncm::QrCleanupResult::Acknowledged && erased == 1);
    owned = {Cookie(L"MUSIC_U", L"owned-fixture")};
    current = {Cookie(L"MUSIC_U", L"newer-account-fixture")};
    stored = L"MUSIC_U=newer-account-fixture";
    assert(run() == ncm::QrCleanupResult::RolledBack && erased == 1);
    owned = {Cookie(L"MUSIC_U", L"owned-fixture")};
    current = {Cookie(L"MUSIC_U", L"owned-fixture", L".music.163.com", L"/different")};
    stored = L"";
    assert(run() == ncm::QrCleanupResult::RolledBack && erased == 1);
    owned = {Cookie(L"MUSIC_U", L"owned-fixture")};
    current = owned;
    throwRead = true;
    assert(run() == ncm::QrCleanupResult::RolledBack && erased == 2);
    throwRead = false;
    owned = {Cookie(L"MUSIC_U", L"owned-fixture")};
    current = owned;
    throwErase = true;
    assert(run() == ncm::QrCleanupResult::Failed && !owned.empty() && erased == 2);
    throwErase = false;
    assert(run() == ncm::QrCleanupResult::RolledBack && owned.empty() && erased == 3);
    std::cout << "PASS: QR cookie rollback, flat/full persistence acknowledgement, newer account protection, path "
                 "isolation, unavailable authority and retryable cleanup failure. Fake cookie jar only; no application "
                 "settings or real cookies accessed.\n";
}
