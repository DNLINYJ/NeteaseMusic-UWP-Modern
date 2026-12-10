// Exercise the production native send adapter with a real WinRT IHttpFilter
// implementation. The filter never uses a transport or opens a connection.
#include "expiry_dispatch.h"
#include "comment_verify_gate.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <thread>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
using SendOp = IAsyncOperationWithProgress<HttpResponseMessage, HttpProgress>;
using SendFn = HRESULT(__stdcall*)(void*, void*, void**);
using namespace std::chrono_literals;

extern "C" HRESULT __stdcall NcmSendWithRecovery(void*, void*, void**, SendFn) noexcept;
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmExpiryCounters[16]{};
static std::atomic<std::uint64_t> epoch{1};
static std::atomic<bool> hasSession{true};
static std::atomic<unsigned> renewalCalls{}, deliveries{};
extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return epoch.load();
}
extern "C" std::uint64_t NcmBeginNativeLoginEpoch() noexcept {
    return epoch.load();
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return true;
}
namespace ncm {
void CheckCommentVerificationOffer(HttpResponseMessage const&, winrt::Windows::Data::Json::JsonObject const&,
                                   std::uint64_t, HttpRequestMessage const&) noexcept {
}
void CheckSongWriteVerificationOffer(HttpResponseMessage const&, winrt::Windows::Data::Json::JsonObject const&,
                                     std::uint64_t, HttpRequestMessage const&) noexcept {
}
void MarkNativeLoginRequest(HttpRequestMessage const&, std::uint64_t) noexcept {
}
std::wstring CaptureExpirySession(std::uint64_t value) {
    return hasSession && value == epoch ? L"fixture-identity" : L"";
}
bool SameExpirySession(std::wstring const&, std::uint64_t, std::wstring const&) {
    return true;
}
std::optional<ExpiredReadRenewal> RenewExpiredSession(std::wstring const&, std::uint64_t, std::wstring const&) {
    ++renewalCalls;
    return {};
}
bool MarkExpiryDelivery(std::wstring const&, std::uint64_t, HttpResponseMessage const&) {
    ++deliveries;
    return true;
}
} // namespace ncm

namespace {
void require(bool value, char const* reason) {
    if (!value) throw std::runtime_error(reason);
}
struct Gates {
    std::mutex mutex;
    std::condition_variable cv;
    bool progress{}, finish{}, innerCancelled{}, sentProgress{};
    bool error{};
    std::atomic<unsigned> calls{};
    HttpResponseMessage response{nullptr};
    void advance(bool complete) {
        std::lock_guard lock(mutex);
        progress = true;
        if (complete) finish = true;
        cv.notify_all();
    }
};
SendOp localSend(std::shared_ptr<Gates> gates) {
    auto cancel = co_await get_cancellation_token();
    cancel.callback([gates] {
        std::lock_guard lock(gates->mutex);
        gates->innerCancelled = true;
        gates->cv.notify_all();
    });
    auto report = co_await get_progress_token();
    co_await resume_background();
    {
        std::unique_lock lock(gates->mutex);
        if (!gates->cv.wait_for(lock, 5s, [&] { return gates->progress || gates->innerCancelled; }))
            throw hresult_error(E_ABORT);
        if (gates->innerCancelled) throw hresult_canceled();
    }
    HttpProgress p{};
    p.Stage = HttpProgressStage::ReceivingContent;
    p.BytesReceived = 73;
    report(p);
    {
        std::unique_lock lock(gates->mutex);
        gates->sentProgress = true;
        gates->cv.notify_all();
        if (!gates->cv.wait_for(lock, 5s, [&] { return gates->finish || gates->innerCancelled; }))
            throw hresult_error(E_ABORT);
        if (gates->innerCancelled) throw hresult_canceled();
    }
    if (gates->error) throw hresult_error(E_ACCESSDENIED);
    co_return gates->response;
}
struct FixtureFilter : implements<FixtureFilter, IHttpFilter> {
    std::shared_ptr<Gates> gates;
    SendOp original{nullptr};
    explicit FixtureFilter(std::shared_ptr<Gates> g) : gates(std::move(g)) {}
    SendOp SendRequestAsync(HttpRequestMessage const& request) {
        ++gates->calls;
        gates->response.RequestMessage(request);
        original = localSend(gates);
        return original;
    }
};
struct Setup {
    std::shared_ptr<Gates> gates = std::make_shared<Gates>();
    com_ptr<FixtureFilter> owner = make_self<FixtureFilter>(gates);
    IHttpFilter filter = owner.as<IHttpFilter>();
    HttpRequestMessage request{nullptr};
    explicit Setup(bool eligible = true) {
        request =
            HttpRequestMessage(HttpMethod::Post(), Uri(eligible ? L"https://music.163.com/eapi/song/like/get"
                                                                : L"https://music.163.com/eapi/playlist/subscribe"));
        request.Content(
            HttpBufferContent(CryptographicBuffer::ConvertStringToBinary(L"fixture", BinaryStringEncoding::Utf8)));
        gates->response = HttpResponseMessage(HttpStatusCode::Ok);
        gates->response.Content(HttpStringContent(L"{\"code\":200,\"result\":\"fixture\"}"));
    }
    ~Setup() { gates->advance(true); }
    SendOp invoke() {
        auto self = get_abi(filter);
        auto original = reinterpret_cast<SendFn>((*reinterpret_cast<void***>(self))[6]);
        void* raw = nullptr;
        check_hresult(NcmSendWithRecovery(self, get_abi(request), &raw, original));
        require(raw != nullptr && gates->calls == 1, "IHttpFilter original send count or out param");
        return SendOp{raw, take_ownership_from_abi};
    }
};
void healthyAndProgress() {
    Setup f;
    auto out = f.invoke();
    require(get_abi(out) != get_abi(f.owner->original), "expected wrapper on read");
    std::atomic<bool> observed{};
    std::atomic<unsigned> forwarded{};
    auto identity = get_abi(out);
    out.Progress([identity, &observed, &forwarded](auto const& sender, HttpProgress const& progress) {
        ++forwarded;
        observed = (get_abi(sender) == identity && progress.Stage == HttpProgressStage::ReceivingContent &&
                    progress.BytesReceived == 73);
    });
    f.gates->advance(false);
    {
        std::unique_lock lock(f.gates->mutex);
        require(f.gates->cv.wait_for(lock, 3s, [&] { return f.gates->sentProgress; }), "progress not emitted");
    }
    require(observed, "outer progress value/sender identity");
    f.gates->advance(true);
    auto response = out.get();
    require(get_abi(response) == get_abi(f.gates->response), "healthy response object changed");
    require(response.Content().ReadAsStringAsync().get() == L"{\"code\":200,\"result\":\"fixture\"}",
            "healthy body not reusable");
    require(f.gates->calls == 1 && renewalCalls == 0 && deliveries == 0, "healthy side effect");
    auto late = f.owner->original.Progress();
    auto outerWeak = make_weak(out);
    out = nullptr;
    auto deadline = std::chrono::steady_clock::now() + 2s;
    while (outerWeak.get() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
    require(!outerWeak.get(), "progress relay retained outer operation");
    const auto before = forwarded.load();
    if (late) late(f.owner->original, HttpProgress{});
    require(before == 1 && forwarded == before, "late original progress invoked released outer operation");
}
void passThrough() {
    for (bool eligible : {false, true}) {
        Setup f(eligible);
        hasSession = !eligible;
        auto out = f.invoke();
        require(get_abi(out) == get_abi(f.owner->original), "mutation/anonymous operation identity changed");
        f.gates->advance(true);
        require(get_abi(out.get()) == get_abi(f.gates->response), "passthrough response changed");
        hasSession = true;
    }
    Setup f;
    f.gates->error = true;
    auto out = f.invoke();
    f.gates->advance(true);
    try {
        (void)out.get();
        throw std::runtime_error("original failure lost");
    } catch (hresult_error const& e) {
        require(e.code() == E_ACCESSDENIED, "wrong original HRESULT");
    }
}
void cancelSend(bool firstAwaitRegistered) {
    Setup f;
    auto out = f.invoke();
    auto deadline = std::chrono::steady_clock::now() + 2s;
    if (firstAwaitRegistered) {
        while (!f.owner->original.Completed() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        require(bool(f.owner->original.Completed()), "wrapper did not register completion");
    }
    out.Cancel();
    {
        std::unique_lock lock(f.gates->mutex);
        require(f.gates->cv.wait_for(lock, 2s, [&] { return f.gates->innerCancelled; }),
                "outer cancellation did not cancel real send");
    }
    try {
        (void)out.get();
        throw std::runtime_error("canceled operation returned result");
    } catch (hresult_canceled const&) {}
}
} // namespace
int main() {
    try {
        init_apartment(apartment_type::multi_threaded);
        healthyAndProgress();
        passThrough();
        cancelSend(false);
        cancelSend(true);
        std::cout << "PASS: exact IHttpFilter ABI, original send once, wrapper progress, healthy response "
                     "identity/body, ineligible calls, original HRESULT, in-flight cancellation. No network.\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT " << std::hex << static_cast<unsigned>(e.code()) << " " << to_string(e.message()) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
