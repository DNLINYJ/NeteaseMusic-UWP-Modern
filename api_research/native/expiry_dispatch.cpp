// The old client's one IHttpFilter::SendRequestAsync call uses this adapter.
// Healthy and failed responses retain their original WinRT object unless the
// server has authorized and fulfilled a second, read-only request.
#include "expiry_dispatch.h"
#include "refresh_grant.h"
#include "banner_http.h"
#include "comment_http.h"
#include "comment_verify_gate.h"
#include "daily_history.h"
#include "login_http.h"
#include "song_like_http.h"
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>
#include <memory>
#include <mutex>

extern "C" std::uint64_t NcmAuthEpoch() noexcept;
extern "C" std::uint64_t NcmBeginNativeLoginEpoch() noexcept;

namespace {
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
using SendOperation = IAsyncOperationWithProgress<HttpResponseMessage, HttpProgress>;
using NativeSend = HRESULT(__stdcall*)(void*, void*, void**);

struct ProgressLifetime {
    std::mutex mutex;
    weak_ref<SendOperation> wrapper;
    SendOperation pin() {
        std::lock_guard lock(mutex);
        return wrapper.get();
    }
    void bind(SendOperation const& value) {
        std::lock_guard lock(mutex);
        wrapper = make_weak(value);
    }
};

SendOperation CompletedSend(HttpResponseMessage response) {
    co_return response;
}

SendOperation ObserveRead(SendOperation original, HttpRequestMessage sentRequest, HttpRequestMessage preparedSource,
                          std::wstring identity, std::uint64_t epoch, std::wstring userAgent,
                          std::shared_ptr<ProgressLifetime> lifetime, ncm::LoginOperation loginOp,
                          ncm::CommentOperation comment, ncm::SongWriteOperation songWrite, bool dailyDislike) {
    auto cancel = co_await get_cancellation_token();
    cancel.callback([original]() noexcept {
        try {
            original.Cancel();
        } catch (...) {}
    });
    auto progress = co_await get_progress_token();
    if (original.Status() == AsyncStatus::Started) {
        try {
            original.Progress(
                [progress, relay = std::weak_ptr<ProgressLifetime>(lifetime)](auto const&, HttpProgress const& event) {
                    if (auto owner = relay.lock()) {
                        if (auto wrapper = owner->pin()) progress(event);
                    }
                });
        } catch (hresult_error const&) {
            // Send can finish between Status() and assignment of the delegate.
            if (original.Status() == AsyncStatus::Started) throw;
        }
    }
    co_await resume_background();
    auto response = co_await original;
    if (cancel()) throw hresult_canceled();
    if (!response || NcmAuthEpoch() != epoch) co_return response;
    if (loginOp != ncm::LoginOperation::None) {
        ncm::ObserveLoginResponse(loginOp, response, preparedSource);
        co_return response;
    }
    if (comment != ncm::CommentOperation::None) {
        ncm::ObserveCommentResponse(
            comment, response,
            [&](auto const& envelope) {
                auto attached = response.RequestMessage();
                if (attached && winrt::get_unknown(sentRequest) == winrt::get_unknown(attached))
                    ncm::CheckCommentVerificationOffer(response, envelope, epoch, preparedSource);
            },
            preparedSource);
        co_return response;
    }
    if (songWrite != ncm::SongWriteOperation::None) {
        ncm::ObserveSongWriteResponse(
            songWrite, response,
            [&](auto const& envelope) {
                auto attached = response.RequestMessage();
                if (attached && winrt::get_unknown(sentRequest) == winrt::get_unknown(attached))
                    ncm::CheckSongWriteVerificationOffer(response, envelope, epoch, preparedSource);
            },
            preparedSource);
        co_return response;
    }
    if (dailyDislike) {
        ncm::NormalizeDailyRecommendDislikeResponse(sentRequest, response, epoch);
        co_return response;
    }
    ncm::ExpiryRecoveryCallbacks callbacks;
    callbacks.coordinatedDelivery = true;
    callbacks.isCurrent = [&](std::wstring const& oldToken) {
        return !cancel() && ncm::SameExpirySession(identity, epoch, oldToken);
    };
    callbacks.renewWithGrant = [&](std::wstring const& oldToken) -> std::optional<ncm::ExpiredReadRenewal> {
        if (cancel()) return {};
        return ncm::RenewExpiredSession(oldToken, epoch, userAgent);
    };
    callbacks.onEvent = [](ncm::ExpiryReadEvent item) {
        const auto index = static_cast<unsigned>(item);
        if (index <= 8) ++NcmExpiryCounters[index];
    };
    auto result = ncm::TryRecoverExpiredRead(response, callbacks);
    if (cancel()) throw hresult_canceled();
    if (get_abi(result) != get_abi(response)) {
        try {
            if (!ncm::MarkExpiryDelivery(identity, epoch, result)) co_return response;
        } catch (...) {
            ++NcmExpiryCounters[15];
            co_return response;
        }
    }
    if (ncm::IsDailyRecommendRequest(sentRequest)) ncm::ObserveDailyRecommendTodayResponse(result, epoch);
    co_return result;
}
} // namespace

extern "C" __declspec(dllexport) HRESULT __stdcall NcmSendWithRecovery(void* self, void* argument, void** output,
                                                                       NativeSend original) noexcept {
    if (!original) return E_POINTER;
    auto epoch = NcmAuthEpoch();
    HttpRequestMessage request{nullptr};
    HttpRequestMessage preparedSource{nullptr};
    ncm::LoginOperation loginOp = ncm::LoginOperation::None;
    if (self && argument && output) try {
            auto filter = try_capture<IHttpFilter>(
                [&](auto iid, auto out) { return static_cast<::IUnknown*>(self)->QueryInterface(iid, out); });
            if (filter && get_abi(filter) == self) {
                request = try_capture<HttpRequestMessage>(
                    [&](auto iid, auto out) { return static_cast<::IUnknown*>(argument)->QueryInterface(iid, out); });
                if (request) {
                    loginOp = ncm::IdentifyLoginRequest(request);
                    if (loginOp != ncm::LoginOperation::None) {
                        epoch = NcmBeginNativeLoginEpoch();
                        if (auto prepared = ncm::PrepareLoginRequest(request)) {
                            preparedSource = request;
                            request = std::move(prepared);
                        }
                        ncm::MarkNativeLoginRequest(request, epoch);
                    } else {
                        ncm::MarkNativeLoginRequest(request, epoch);
                        if (epoch == NcmAuthEpoch()) {
                            if (ncm::IsDailyRecommendRequest(request)) {
                                if (auto synthetic = ncm::TryServeDailyHistoryRequest(request, epoch)) {
                                    auto op = CompletedSend(std::move(synthetic));
                                    *output = detach_abi(op);
                                    return S_OK;
                                }
                            }
                            ncm::RewriteBannerClientType(request);
                            auto prepared = ncm::PrepareCommentRequest(request);
                            if (!prepared) prepared = ncm::PrepareSongWriteRequest(request);
                            if (prepared) {
                                preparedSource = request;
                                request = std::move(prepared);
                            }
                        }
                    }
                }
            }
        } catch (...) {
            ++NcmExpiryCounters[15];
        }
    const auto hr = original(self, preparedSource ? get_abi(request) : argument, output);
    if (FAILED(hr) || !request || !output || !*output || epoch != NcmAuthEpoch()) return hr;
    try {
        ++NcmExpiryCounters[9];
        auto comment =
            loginOp == ncm::LoginOperation::None ? ncm::IdentifyCommentRequest(request) : ncm::CommentOperation::None;
        auto songWrite = (loginOp == ncm::LoginOperation::None && comment == ncm::CommentOperation::None)
                             ? ncm::IdentifySongWriteRequest(request)
                             : ncm::SongWriteOperation::None;
        const bool dailyDislike = (loginOp == ncm::LoginOperation::None && comment == ncm::CommentOperation::None &&
                                   songWrite == ncm::SongWriteOperation::None) &&
                                  ncm::IsDailyRecommendDislikeRequest(request);
        std::wstring identity;
        if (loginOp == ncm::LoginOperation::None && comment == ncm::CommentOperation::None &&
            songWrite == ncm::SongWriteOperation::None && !dailyDislike) {
            if (!ncm::IsRecoverableRead(request)) return hr;
            identity = ncm::CaptureExpirySession(epoch);
            if (identity.empty()) return hr;
        }
        auto operation = try_capture<SendOperation>(
            [&](auto iid, auto out) { return static_cast<::IUnknown*>(*output)->QueryInterface(iid, out); });
        if (!operation || get_abi(operation) != *output) return hr;
        std::wstring userAgent;
        auto headers = request.Headers();
        if (headers.HasKey(L"User-Agent")) userAgent = headers.Lookup(L"User-Agent");
        auto lifetime = std::make_shared<ProgressLifetime>();
        auto wrapped = ObserveRead(operation, request, preparedSource, std::move(identity), epoch, std::move(userAgent),
                                   lifetime, loginOp, comment, songWrite, dailyDislike);
        if (wrapped.Status() == AsyncStatus::Error && operation.Status() != AsyncStatus::Error) return hr;
        lifetime->bind(wrapped);
        auto oldReference = static_cast<::IUnknown*>(*output);
        *output = detach_abi(wrapped);
        oldReference->Release();
        if (loginOp == ncm::LoginOperation::None && comment == ncm::CommentOperation::None &&
            songWrite == ncm::SongWriteOperation::None && !dailyDislike)
            ++NcmExpiryCounters[10];
    } catch (...) {
        ++NcmExpiryCounters[15];
    }
    return hr;
}
