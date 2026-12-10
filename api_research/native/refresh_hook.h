#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winstring.h>
#include <atomic>
#include <cstdint>
#include <string>

// Fixed layout for read-only debugger/process inspection; contains no credentials.
// 0 observed, 1 noCookie, 2 fromSettings, 3 loginBlocked, 4 wrongHost, 5 sensitive,
// 6 liveMismatch, 7 scheduled, 8 completed, 9 renewed, 10 rejected, 11 discarded,
// 12 injected, 13 failures, 14 http2xx, 15 http3xx, 16 http4xx, 17 http5xx.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshCounters[18];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshAcknowledged;
// [0] authority flags, [1] root container count, [2] usersettings value count,
// [3] serialized Set-Cookie entry count. No cookie values/lengths are exported.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshAuthorityState[4];
// [0] server returned a different MUSIC_U, [1] authority later contained that
// successor. Distinct from desired-cookie-state acknowledgement with same token.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshTokenRotations[2];
// HTTP status, business code (signed low 32 bits), accepted Set-Cookie count,
// whether a MUSIC_U Set-Cookie update was accepted. Never contains values.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshLastResult[4];
// raw Set-Cookie count, accepted count, unaccepted count, input identity flags,
// response top-level field presence flags. No values, IDs or header contents.
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshTransportInfo[5];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshScopeCounts[16];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshMusicUScopes[2];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshWriteback[4];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshCascade[30];
extern "C" __declspec(dllexport) std::atomic<std::uint64_t> NcmRefreshAutoInfo[6];
extern "C" __declspec(dllexport) std::uint64_t __stdcall NcmRefreshCounter(unsigned index) noexcept;
extern "C" __declspec(dllexport) void __stdcall NcmRefreshBeginLogin() noexcept;
// Shared with permission completion to reject old in-flight responses even when
// their first content getter occurs after a new login epoch has already begun.
bool NcmRefreshTokenAllowed(std::wstring const& token) noexcept;

using NcmComCall2 = HRESULT(__stdcall*)(void*, void*);
// Called from NcmDispatch2. Exact IHttpResponseMessage QI + slot8 gates all work.
// Unknown interfaces return handled=false and leave the original call to caller.
HRESULT NcmDispatchResponseHeaders(void* self, void* output, NcmComCall2 original, unsigned slot,
                                   bool* handled) noexcept;
extern "C" __declspec(dllexport) HRESULT __stdcall NcmGetRefreshDiagnostics(HSTRING* json) noexcept;
