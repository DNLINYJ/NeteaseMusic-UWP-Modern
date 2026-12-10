// Independent regression cases complementing, rather than rerunning, the API core's tests.
#define wmain OriginalPrivilegeTestMain
#include "../api_research/native/privilege_content_test.cpp"
#undef wmain
struct DelayedPassThrough : implements<DelayedPassThrough, IHttpContent, IClosable> {
    HttpStringContent content{L"{\"code\":301}"};
    int reads{};
    Windows::Web::Http::Headers::HttpContentHeaderCollection Headers() { return content.Headers(); }
    bool TryComputeLength(std::uint64_t& n) { return content.TryComputeLength(n); }
    void Close() {}
    IAsyncOperationWithProgress<std::uint64_t, std::uint64_t> BufferAllAsync() {
        auto keep = get_strong();
        co_return co_await content.BufferAllAsync();
    }
    IAsyncOperationWithProgress<IBuffer, std::uint64_t> ReadAsBufferAsync() {
        auto keep = get_strong();
        if (++reads == 2) {
            epoch = 2;
            co_await resume_after(std::chrono::milliseconds(1));
        }
        co_return co_await content.ReadAsBufferAsync();
    }
    IAsyncOperationWithProgress<hstring, std::uint64_t> ReadAsStringAsync() {
        auto keep = get_strong();
        co_return co_await content.ReadAsStringAsync();
    }
    IAsyncOperationWithProgress<IInputStream, std::uint64_t> ReadAsInputStreamAsync() {
        auto keep = get_strong();
        co_return co_await content.ReadAsInputStreamAsync();
    }
    IAsyncOperationWithProgress<std::uint64_t, std::uint64_t> WriteToStreamAsync(IOutputStream const& s) {
        auto keep = get_strong();
        auto out = s;
        co_return co_await content.WriteToStreamAsync(out);
    }
};
int wmain() {
    init_apartment(apartment_type::multi_threaded);
    int failed = 0;
    // Complete tracks do not imply complete permissions: the missing permission IDs must still be fetched.
    try {
        epoch = 1;
        int calls = 0;
        auto original = Parse(LR"({"code":200,"data":[{"id":1,"pl":0,"fee":1,"st":-200}]})");
        ncm::PrivilegeTransportFactory factory = [&](auto const&) {
            return [&](std::wstring const& path, JsonObject const& data) {
                ++calls;
                if (path == L"/api/v3/playlist/detail")
                    return Parse(
                        LR"({"code":200,"playlist":{"trackCount":3,"trackIds":[{"id":1},{"id":2},{"id":3}],"tracks":[{"id":1},{"id":2},{"id":3}]},"privileges":[{"id":1,"pl":320000,"fee":0,"st":0}]})");
                Require(path == L"/api/v3/song/detail");
                auto requested = JsonArray::Parse(data.GetNamedString(L"c"));
                Require(requested.Size() == 2);
                return Parse(
                    LR"({"code":200,"songs":[{"id":2},{"id":3}],"privileges":[{"id":2,"pl":0,"fee":1,"st":0},{"id":3,"pl":128000,"fee":0,"st":0}]})");
            };
        };
        auto wrapped = ncm::MakePrivilegeContent(HttpStringContent(original.Stringify()), RequestContent(), 1, factory);
        auto result = JsonObject::Parse(wrapped.ReadAsStringAsync().get()).GetNamedArray(L"data");
        Require(calls == 2 && result.Size() == 3 && result.GetAt(0).GetObject().GetNamedNumber(L"pl") == 0 &&
                result.GetAt(1).GetObject().GetNamedNumber(L"pl") == 0);
        std::cout << "PASS complete-tracks-missing-permissions\n";
    } catch (...) {
        ++failed;
        std::cout << "FAIL complete-tracks-missing-permissions\n";
    }
    // Epoch changes after Resolve() but during its final async read must not escape to the caller.
    try {
        epoch = 1;
        auto original = make<DelayedPassThrough>();
        auto wrapped = ncm::MakePrivilegeContent(original, RequestContent(), 1, [](auto const&) -> ncm::Transport {
            throw std::runtime_error("should not fetch for code301");
        });
        bool rejected = false;
        try {
            wrapped.ReadAsBufferAsync().get();
        } catch (hresult_error const&) {
            rejected = true;
        }
        Require(rejected && epoch == 2);
        std::cout << "PASS epoch-change-during-final-read\n";
    } catch (...) {
        ++failed;
        std::cout << "FAIL epoch-change-during-final-read\n";
    }
    epoch = 1;
    std::cout << "Independent privilege review: " << (2 - failed) << "/2 passed\n";
    return failed ? 1 : 0;
}
