#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace ncm {
// Caller serializes access. Identity is a SHA256 digest, never a plaintext token.
struct RefreshJob {
    std::wstring identity;
    std::uint64_t epoch{}, generation{};
};
class RefreshState {
  public:
    static constexpr std::uint64_t CooldownMilliseconds = 6ULL * 60 * 60 * 1000;
    bool IsLoginBlocked(std::wstring const& identity) const {
        return loginBlockAll_ || (!blockedIdentity_.empty() && blockedIdentity_ == identity);
    }
    void BeginLogin(std::wstring oldIdentity, std::uint64_t epoch, bool blockAll = false) {
        blockedIdentity_ = std::move(oldIdentity);
        loginBlockAll_ = blockAll;
        Invalidate(epoch);
    }
    bool Observe(std::wstring const& identity, std::uint64_t epoch, std::uint64_t now, RefreshJob& job,
                 bool confirmedExpiryWithGrant = false) {
        if (IsLoginBlocked(identity)) return false;
        if (!blockedIdentity_.empty() && blockedIdentity_ != identity) blockedIdentity_.clear();
        if (epoch != epoch_ || identity != identity_) {
            bool successor = epoch == epoch_ && identity == successor_;
            identity_ = identity;
            epoch_ = epoch;
            ++generation_;
            pending_.clear();
            delivered_ = false;
            rejected_ = false;
            if (!successor) {
                nextAllowed_ = 0;
                proofFrom_.clear();
                proofTo_.clear();
                receiptFrom_.clear();
                receiptTo_.clear();
            }
            expiryAttempted_ = false;
            successor_.clear();
        }
        if (inFlight_ || rejected_ || !pending_.empty()) return false;
        if (confirmedExpiryWithGrant) {
            if (expiryAttempted_ && now < nextAllowed_) return false;
            expiryAttempted_ = true;
        } else if (now < nextAllowed_)
            return false;
        inFlight_ = true;
        nextAllowed_ = now + CooldownMilliseconds;
        job = {identity_, epoch_, generation_};
        return true;
    }
    bool InFlight() const noexcept { return inFlight_; }
    bool CanSeedCooldown(std::wstring const& identity, std::uint64_t epoch) const noexcept {
        return !identity.empty() && !inFlight_ && pending_.empty() && !IsLoginBlocked(identity) &&
               (identity != identity_ || epoch != epoch_) && !(epoch == epoch_ && identity == successor_);
    }
    bool SeedCooldown(std::wstring const& identity, std::uint64_t epoch, std::uint64_t now, std::uint64_t remainingMs) {
        if (!CanSeedCooldown(identity, epoch) || remainingMs == 0) return false;
        if (remainingMs > CooldownMilliseconds) remainingMs = CooldownMilliseconds;
        if (!blockedIdentity_.empty() && blockedIdentity_ != identity) blockedIdentity_.clear();
        identity_ = identity;
        epoch_ = epoch;
        ++generation_;
        pending_.clear();
        delivered_ = false;
        rejected_ = false;
        proofFrom_.clear();
        proofTo_.clear();
        receiptFrom_.clear();
        receiptTo_.clear();
        expiryAttempted_ = false;
        successor_.clear();
        nextAllowed_ = now + remainingMs;
        return true;
    }
    // In-flight old requests may see the successor after a sibling applied
    // its server response. Keep only the two digests, never credential values.
    void RememberRotation(std::wstring const& source, std::uint64_t epoch, std::uint64_t now) {
        if (source != identity_ || epoch != epoch_ || IsLoginBlocked(source) || pending_.empty() || successor_.empty())
            return;
        receiptFrom_ = source;
        receiptTo_ = successor_;
        receiptUntil_ = now + 90000;
    }
    bool IsRecentSuccessor(std::wstring const& source, std::wstring const& current, std::uint64_t epoch,
                           std::uint64_t now) const {
        return !receiptFrom_.empty() && source == receiptFrom_ && current == receiptTo_ && epoch == epoch_ &&
               now < receiptUntil_ && !IsLoginBlocked(source) && !IsLoginBlocked(current);
    }
    bool DeliveryStarted(std::wstring const& source, std::uint64_t epoch) const {
        return identity_ == source && epoch_ == epoch && delivered_;
    }
    bool Finish(RefreshJob const& job, std::uint64_t currentAuthEpoch, int code, std::vector<std::wstring> cookies,
                std::wstring successor, bool authorityMatches = true) {
        inFlight_ = false;
        if (job.identity != identity_ || job.epoch != epoch_ || job.generation != generation_ ||
            currentAuthEpoch != job.epoch || !authorityMatches || IsLoginBlocked(job.identity))
            return false;
        if (code == 301 || code == 302) {
            rejected_ = true;
            receiptFrom_.clear();
            receiptTo_.clear();
        }
        if (code == 200) {
            pending_ = std::move(cookies);
            successor_ = std::move(successor);
            delivered_ = false;
        }
        return true;
    }
    std::vector<std::wstring> Pending(std::wstring const& identity, std::uint64_t epoch) const {
        return identity == identity_ && epoch == epoch_ && !IsLoginBlocked(identity) ? pending_
                                                                                     : std::vector<std::wstring>{};
    }
    bool Acknowledge(std::wstring const& currentIdentity, std::uint64_t epoch, bool exactPersistedCookies) {
        if (!delivered_ || pending_.empty() || epoch != epoch_ || IsLoginBlocked(currentIdentity)) return false;
        if ((currentIdentity == successor_ && currentIdentity != identity_) ||
            (currentIdentity == identity_ && exactPersistedCookies)) {
            if (currentIdentity != identity_) {
                proofFrom_ = identity_;
                proofTo_ = currentIdentity;
            }
            pending_.clear();
            delivered_ = false;
            return true;
        }
        return false;
    }
    void MarkDelivered(std::wstring const& oldIdentity, std::uint64_t epoch) {
        if (!pending_.empty() && epoch == epoch_ && identity_ == oldIdentity && !IsLoginBlocked(oldIdentity))
            delivered_ = true;
    }
    bool NeedsWireProof(std::wstring const& authority, std::uint64_t epoch) const {
        return !proofTo_.empty() && proofTo_ == authority && epoch == epoch_ && !IsLoginBlocked(authority);
    }
    enum class WireMatch { Unrelated, Previous, Confirmed };
    WireMatch CheckWireProof(std::wstring const& authority, std::uint64_t epoch, std::wstring const& outgoing) {
        if (!NeedsWireProof(authority, epoch)) return WireMatch::Unrelated;
        if (outgoing == proofFrom_) return WireMatch::Previous;
        if (outgoing != proofTo_) return WireMatch::Unrelated;
        proofFrom_.clear();
        proofTo_.clear();
        return WireMatch::Confirmed;
    }
    bool RotationPending(std::wstring const& currentIdentity, std::uint64_t epoch) const {
        return !pending_.empty() && epoch == epoch_ && currentIdentity == successor_ && currentIdentity != identity_ &&
               !IsLoginBlocked(currentIdentity);
    }
    std::wstring const& SourceIdentity() const noexcept { return identity_; }
    void Invalidate(std::uint64_t epoch, bool rejectCurrent = false) {
        ++generation_;
        epoch_ = epoch;
        pending_.clear();
        successor_.clear();
        delivered_ = false;
        proofFrom_.clear();
        proofTo_.clear();
        receiptFrom_.clear();
        receiptTo_.clear();
        if (rejectCurrent) rejected_ = true;
    }

  private:
    std::wstring identity_, successor_, blockedIdentity_, proofFrom_, proofTo_;
    std::wstring receiptFrom_, receiptTo_;
    std::uint64_t receiptUntil_{};
    std::uint64_t epoch_{}, generation_{}, nextAllowed_{};
    bool inFlight_{}, rejected_{}, loginBlockAll_{}, delivered_{}, expiryAttempted_{};
    std::vector<std::wstring> pending_;
};
inline bool ShouldContinueRefreshCascade(int outerCode, int innerBizCode, bool renewed) noexcept {
    if (renewed) return false;
    if (outerCode == 301 || outerCode == 302) return false;
    (void)innerBizCode;
    return true;
}
} // namespace ncm
