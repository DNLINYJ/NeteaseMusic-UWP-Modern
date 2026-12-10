#include "auth_hook.cpp"
#include <cassert>
#include <iostream>
struct FakeUnknown final : ::IUnknown {
    unsigned queries = 0;
    HRESULT __stdcall QueryInterface(REFIID, void** out) noexcept override {
        ++queries;
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG __stdcall AddRef() noexcept override { return 2; }
    ULONG __stdcall Release() noexcept override { return 1; }
};
unsigned calls = 0;
void* seen_self = nullptr;
void* seen_arg = nullptr;
HRESULT __stdcall pass(void* self, void* arg) noexcept {
    ++calls;
    seen_self = self;
    seen_arg = arg;
    return S_FALSE;
}
int main() {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    Uri completed(L"https://music.163.com/back/sns?code=200&callbackType=Login");
    assert(completed.Port() == 443 && completed.Host() == L"music.163.com" && completed.Path() == L"/back/sns");
    assert(completed.QueryParsed().GetFirstValueByName(L"code") == L"200");
    assert(completed.QueryParsed().GetFirstValueByName(L"callbackType") == L"Login");
    assert(is_login(Uri(L"https://music.163.com/api/sns/authorize?snsType=5&callbackType=Login")));
    assert(is_login(Uri(L"http://music.163.com/api/sns/authorize?callbackType=Login")));
    assert(!is_login(Uri(L"https://music.163.com/api/sns/authorize?callbackType=Binding")));
    assert(!is_login(Uri(L"https://music.163.com/api/sns/authorize")));
    assert(!is_login(Uri(L"https://music.163.com/back/qq?callbackType=Login")));
    assert(!is_login(Uri(L"https://music.163.com.example.org/api/sns/authorize?callbackType=Login")));
    assert(!is_login(Uri(L"ftp://music.163.com/api/sns/authorize?callbackType=Login")));
    FakeUnknown object;
    for (uintptr_t slot : {0u, 18u, 42u, 7u}) {
        unsigned before = calls;
        assert(NcmDispatch2(&object, reinterpret_cast<void*>(1), pass, slot) == S_FALSE);
        assert(calls == before + 1 && seen_self == &object && seen_arg == reinterpret_cast<void*>(1));
    }
    assert(object.queries == 2);
    assert(NcmDispatch2(nullptr, nullptr, pass, 18) == S_FALSE);
    std::cout
        << "PASS: 7 login URL cases; 5 ABI pass-through cases; no network, cookie writes or WebView activation.\n";
}
