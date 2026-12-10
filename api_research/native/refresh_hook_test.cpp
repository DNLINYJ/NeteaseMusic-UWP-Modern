#include "refresh_hook.h"
#include "refresh_state.h"
#include "refresh_writeback.h"
#include <iostream>
#include <stdexcept>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Headers.h>
#include <winrt/Windows.Foundation.Collections.h>
using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Web::Http;
extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return 1;
}
void Require(bool condition) {
    if (!condition) throw std::runtime_error("refresh hook test failed");
}
int main() {
    init_apartment(apartment_type::multi_threaded);
    try {
        ncm::RefreshState state;
        ncm::RefreshJob job, unused;
        {
            ncm::RefreshState concurrent;
            Require(concurrent.Observe(L"old", 1, 10, job, true));
            Require(concurrent.Finish(job, 1, 200, {L"MUSIC_U=new"}, L"new"));
            concurrent.RememberRotation(L"old", 1, 11);
            Require(concurrent.IsRecentSuccessor(L"old", L"new", 1, 12));
            Require(!concurrent.IsRecentSuccessor(L"old", L"another-account", 1, 12));
            Require(!concurrent.IsRecentSuccessor(L"another-account", L"new", 1, 12));
            Require(!concurrent.IsRecentSuccessor(L"old", L"new", 2, 12));
            Require(!concurrent.IsRecentSuccessor(L"old", L"new", 1, 90011));
            concurrent.MarkDelivered(L"old", 1);
            Require(concurrent.DeliveryStarted(L"old", 1));
            Require(concurrent.Acknowledge(L"new", 1, false));
            Require(!concurrent.Observe(L"new", 1, 13, unused));
            Require(concurrent.IsRecentSuccessor(L"old", L"new", 1, 14));
            concurrent.BeginLogin(L"new", 2);
            Require(!concurrent.IsRecentSuccessor(L"old", L"new", 2, 14));
        }
        {
            // A normal periodic check left six hours on the timer. A later
            // authentication error with a valid grant gets one urgent attempt.
            ncm::RefreshState expired;
            Require(expired.Observe(L"current", 4, 100, job));
            Require(expired.Finish(job, 4, 200, {}, L"current"));
            Require(!expired.Observe(L"current", 4, 101, unused));
            Require(expired.Observe(L"current", 4, 102, job, true));
            Require(expired.InFlight());
            Require(!expired.Observe(L"current", 4, 103, unused, true));
            Require(expired.Finish(job, 4, 400, {}, {}));
            Require(!expired.InFlight());
            Require(!expired.Observe(L"current", 4, 104, unused, true));
            Require(expired.Observe(L"new-login", 5, 105, job, true));
            Require(expired.Finish(job, 5, 301, {}, {}));
            Require(!expired.Observe(L"new-login", 5, 110 + ncm::RefreshState::CooldownMilliseconds, unused, true));
        }
        Require(state.Observe(L"A", 1, 1, job));
        Require(!state.Observe(L"A", 1, 2, unused)); // single flight
        Require(state.Finish(job, 1, 200, {L"MUSIC_U=new"}, L"A2"));
        Require(state.Pending(L"A", 1).size() == 1 && state.Pending(L"B", 1).empty());
        Require(!state.Acknowledge(L"A2", 1, true)); // delivery must precede acknowledgement
        state.MarkDelivered(L"A", 1);
        Require(!state.Acknowledge(L"A", 1, false));  // header delivery is not managed persistence
        Require(state.Pending(L"A", 1).size() == 1);  // business failure may ignore Set-Cookie
        Require(state.Acknowledge(L"A2", 1, false));  // actual persisted successor confirms rotation
        Require(!state.Observe(L"A2", 1, 3, unused)); // renewed token inherits 6h cooldown
        Require(state.NeedsWireProof(L"A2", 1));
        Require(state.CheckWireProof(L"A2", 1, L"A") == ncm::RefreshState::WireMatch::Previous);
        Require(state.CheckWireProof(L"A2", 1, L"A2") == ncm::RefreshState::WireMatch::Confirmed);
        Require(!state.NeedsWireProof(L"A2", 1));
        Require(state.Observe(L"A2", 1, 3 + ncm::RefreshState::CooldownMilliseconds, job));
        Require(!state.Finish(job, 2, 200, {L"MUSIC_U=stale"}, L"A3")); // login epoch changed
        Require(state.Pending(L"A2", 2).empty());
        Require(state.Observe(L"B", 2, 10, job));
        Require(!state.Observe(L"C", 2, 11, unused));
        Require(!state.Finish(job, 2, 200, {L"MUSIC_U=wrong-account"}, L"B2"));
        Require(state.Pending(L"C", 2).empty());
        Require(state.Observe(L"C", 2, 12, job));
        Require(state.Finish(job, 2, 301, {}, {}));
        Require(!state.Observe(L"C", 2, 12 + 3 * ncm::RefreshState::CooldownMilliseconds, unused)); // no 301 retry
        Require(state.Observe(L"D", 3, 13, job));
        state.Invalidate(3, true);
        Require(!state.Finish(job, 3, 200, {L"MUSIC_U=after-logout"}, L"D2"));
        Require(!state.Observe(L"D", 3, 14 + 3 * ncm::RefreshState::CooldownMilliseconds, unused));

        ncm::RefreshState loginState;
        loginState.BeginLogin(L"old", 2); // old response first arrives AFTER the new epoch began
        Require(!loginState.Observe(L"old", 2, 100, job));
        Require(!loginState.Observe(L"old", 2, 100 + 4 * ncm::RefreshState::CooldownMilliseconds, job));
        Require(loginState.Observe(L"new", 2, 101, job));
        Require(loginState.Finish(job, 2, 200, {L"MUSIC_U=new"}, L"new"));
        Require(!loginState.Acknowledge(L"new", 2, false));
        Require(!loginState.Acknowledge(L"new", 2, true));
        loginState.MarkDelivered(L"new", 2);
        Require(loginState.Acknowledge(L"new", 2, true)); // desired name/value state, not proof of expiry

        // Real CookieService replaces its complete serialized contents: a changed
        // token must not erase an untouched CSRF value or restore a deleted cookie.
        auto appended = ncm::LegacyRefreshSnapshot(
            L"NMTID=old; MUSIC_U=old; __csrf=keep; gone=old;",
            {L"MUSIC_U=new; Domain=.music.163.com; Path=/; HttpOnly", L"gone=stale; Path=/; Max-Age=0"},
            L"NMTID=newer; Path=/");
        Require(appended.find(L"__csrf=keep") != appended.npos && appended.find(L"MUSIC_U=new") != appended.npos);
        Require(appended.find(L"gone=") == appended.npos && appended.find(L"NMTID=") == appended.npos);
        auto unchangedRecord = ncm::LegacyRefreshSnapshot(
            L"keep=ok; Domain=.music.163.com; Path=/; HttpOnly, expired=old; Max-Age=0; Path=/", {}, L"");
        Require(unchangedRecord == L"keep=ok; Domain=.music.163.com; Path=/; HttpOnly");

        // Persisted cooldown seed: skips redundant startup refresh within window,
        // still permits one urgent 301 expiry attempt, and resumes after window.
        {
            ncm::RefreshState seeded;
            Require(seeded.CanSeedCooldown(L"acctA", 1));
            Require(seeded.SeedCooldown(L"acctA", 1, 1000, 3600000));
            Require(!seeded.CanSeedCooldown(L"acctA", 1)); // already seeded once
            Require(!seeded.Observe(L"acctA", 1, 1001, unused));
            Require(seeded.Observe(L"acctA", 1, 1002, job, true)); // urgent 301 bypasses persisted cooldown
            Require(seeded.Finish(job, 1, 400, {}, {}));
            Require(!seeded.Observe(L"acctA", 1, 1003, unused, true)); // single urgent attempt only
            Require(seeded.Observe(L"acctA", 1, 1002 + ncm::RefreshState::CooldownMilliseconds, job));
            Require(seeded.Finish(job, 1, 200, {L"MUSIC_U=next"}, L"acctA2"));
            Require(!seeded.CanSeedCooldown(L"acctA2", 1));        // active rotation must not be clobbered by seed
            Require(seeded.CanSeedCooldown(L"acctB", 1) == false); // pending delivery protects current state
        }
        // Cascade continuation policy: stop on renewed or 301/302; continue on 400 / unrenewed 200.
        Require(!ncm::ShouldContinueRefreshCascade(200, 200, true));
        Require(!ncm::ShouldContinueRefreshCascade(301, -1, false));
        Require(!ncm::ShouldContinueRefreshCascade(302, -1, false));
        Require(ncm::ShouldContinueRefreshCascade(200, 400, false));
        Require(ncm::ShouldContinueRefreshCascade(200, 504, false));
        Require(ncm::ShouldContinueRefreshCascade(200, -1, false));
        Require(NcmRefreshCascade[0].load() == 0 && NcmRefreshAutoInfo[0].load() == 0);

        HttpResponseMessage response;
        response.RequestMessage(
            HttpRequestMessage(HttpMethod::Post(), Windows::Foundation::Uri(L"https://music.163.com/api/test")));
        auto self = get_abi(response);
        auto original = reinterpret_cast<NcmComCall2>((*reinterpret_cast<void***>(self))[8]);
        void* headers = nullptr;
        bool handled = false;
        Require(SUCCEEDED(NcmDispatchResponseHeaders(self, &headers, original, 8, &handled)) && handled && headers);
        static_cast<IUnknown*>(headers)->Release();
        auto otherInterface = response.as<Windows::Foundation::IClosable>();
        if (get_abi(otherInterface) != self) {
            handled = true;
            Require(SUCCEEDED(NcmDispatchResponseHeaders(get_abi(otherInterface), nullptr, original, 8, &handled)) &&
                    !handled);
        }
        JsonObject unrelated;
        handled = true;
        Require(SUCCEEDED(NcmDispatchResponseHeaders(get_abi(unrelated), nullptr, original, 8, &handled)) && !handled);
        HSTRING diagnostics{};
        Require(SUCCEEDED(NcmGetRefreshDiagnostics(&diagnostics)));
        UINT32 length{};
        auto raw = WindowsGetStringRawBuffer(diagnostics, &length);
        auto counts = JsonObject::Parse(hstring(std::wstring_view(raw, length)));
        Require(counts.GetNamedNumber(L"observed") == 1);
        Require(counts.GetNamedNumber(L"noCookie") + counts.GetNamedNumber(L"failures") ==
                1); // standalone host lacks package settings
        Require(counts.GetNamedNumber(L"scheduled") == 0);
        WindowsDeleteString(diagnostics);
        std::cout
            << "PASS: exact QI+slot, original header return, no-secret counters, single-flight, cooldown, new account, "
               "auth epoch, login-window old response, persisted acknowledgement, logout, 301 no retry\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT=" << std::hex << static_cast<unsigned>(e.code()) << " " << to_string(e.message()) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
