#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace ncm::lyric {

constexpr std::uint32_t kSharedMagic = 0x52594C4Eu; // 'NLYR'
constexpr std::uint32_t kSharedVersion = 1u;
constexpr std::size_t kSharedFileBytes = 65536u;
constexpr std::size_t kMaxMetaChars = 128u;
constexpr std::size_t kMaxLrcBytes = 32768u;
constexpr std::size_t kMaxTlyricBytes = 24576u;

enum class LyricStatus : std::uint32_t {
    Idle = 0,
    Loading = 1,
    Ready = 2,
    PureMusic = 3,
    NoLyric = 4,
    Error = 5,
};

enum class BarCommand : std::uint32_t {
    None = 0,
    PlayPause = 1,
    PrevTrack = 2,
    NextTrack = 3,
    CloseBar = 4,
    ToggleTranslation = 5,
};

// Fixed-offset scalar snapshot written by the GC-safe .ncmc track observer in NeteaseMusic.dll
// and read by NcmModern.dll. Never change field order without updating analysis_lyric/lyric_patch.py.
struct alignas(8) TrackSnapshot {
    std::atomic<std::uint64_t> seq; // +0x000: odd while .ncmc is copying, even when stable
    std::int64_t songId;            // +0x008: NetEase track/program id
    std::uint32_t entryType;        // +0x010: 0=song, 1=program
    std::uint32_t titleLen;         // +0x014: UTF-16 code units in title (0..127)
    std::uint32_t artistLen;        // +0x018: UTF-16 code units in artist (0..127)
    std::uint32_t reserved;         // +0x01C
    wchar_t title[kMaxMetaChars];   // +0x020: NUL-terminated UTF-16LE
    wchar_t artist[kMaxMetaChars];  // +0x120: NUL-terminated UTF-16LE
};

static_assert(offsetof(TrackSnapshot, seq) == 0x000);
static_assert(offsetof(TrackSnapshot, songId) == 0x008);
static_assert(offsetof(TrackSnapshot, entryType) == 0x010);
static_assert(offsetof(TrackSnapshot, titleLen) == 0x014);
static_assert(offsetof(TrackSnapshot, artistLen) == 0x018);
static_assert(offsetof(TrackSnapshot, title) == 0x020);
static_assert(offsetof(TrackSnapshot, artist) == 0x120);
static_assert(sizeof(TrackSnapshot) == 0x220);

struct PlaybackStateData {
    std::int64_t songId{};
    std::uint32_t entryType{};
    std::uint32_t lyricStatus{};
    std::int64_t positionMs{};
    std::int64_t durationMs{};
    std::int64_t qpcSample{};
    std::int64_t qpcFreq{};
    std::uint32_t isPlaying{};
    std::uint32_t showTranslation{1};
    std::uint32_t visible{};
    std::uint32_t trackGen{};
    wchar_t title[kMaxMetaChars]{};
    wchar_t artist[kMaxMetaChars]{};
};

struct LyricPayloadData {
    std::int64_t songId{};
    std::uint32_t lrcBytes{};
    std::uint32_t tlyricBytes{};
    char lrcUtf8[kMaxLrcBytes]{};
    char tlyricUtf8[kMaxTlyricBytes]{};
};

struct alignas(8) SharedMemoryBlock {
    std::atomic<std::uint32_t> magic;
    std::atomic<std::uint32_t> version;
    std::atomic<std::uint32_t> uwpPid;
    std::atomic<std::uint32_t> barPid;
    std::atomic<std::uint64_t> uwpHeartbeatMs;
    std::atomic<std::uint64_t> barHeartbeatMs;

    std::atomic<std::uint32_t> cmdSeq;
    std::atomic<std::uint32_t> cmdCode;
    std::atomic<std::uint32_t> cmdAckSeq;
    std::uint32_t cmdReserved;

    std::atomic<std::uint32_t> stateSeq;
    std::uint32_t statePad;
    PlaybackStateData state;

    std::atomic<std::uint32_t> lyricSeq;
    std::uint32_t lyricPad;
    LyricPayloadData lyric;
};

static_assert(sizeof(SharedMemoryBlock) <= kSharedFileBytes);
static_assert(std::atomic<std::uint32_t>::is_always_lock_free);
static_assert(std::atomic<std::uint64_t>::is_always_lock_free);

struct TrackSnapshotCopy {
    std::uint64_t seq{};
    std::int64_t songId{};
    std::uint32_t entryType{};
    std::wstring title;
    std::wstring artist;
};

inline bool ReadTrackSnapshot(TrackSnapshot const& src, TrackSnapshotCopy& out) {
    for (int tries = 0; tries < 8; ++tries) {
        const auto s1 = src.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) != 0) continue;
        const std::int64_t sid = src.songId;
        const std::uint32_t et = src.entryType;
        std::uint32_t tlen = src.titleLen;
        std::uint32_t alen = src.artistLen;
        if (tlen >= kMaxMetaChars) tlen = static_cast<std::uint32_t>(kMaxMetaChars - 1);
        if (alen >= kMaxMetaChars) alen = static_cast<std::uint32_t>(kMaxMetaChars - 1);
        wchar_t tbuf[kMaxMetaChars]{};
        wchar_t abuf[kMaxMetaChars]{};
        if (tlen > 0) std::memcpy(tbuf, src.title, static_cast<std::size_t>(tlen) * sizeof(wchar_t));
        if (alen > 0) std::memcpy(abuf, src.artist, static_cast<std::size_t>(alen) * sizeof(wchar_t));
        std::atomic_thread_fence(std::memory_order_acquire);
        const auto s2 = src.seq.load(std::memory_order_relaxed);
        if (s1 == s2) {
            out.seq = s1;
            out.songId = sid;
            out.entryType = et;
            out.title.assign(tbuf, tlen);
            out.artist.assign(abuf, alen);
            return true;
        }
    }
    return false;
}

inline void WritePlaybackState(SharedMemoryBlock& shm, PlaybackStateData const& data) noexcept {
    const auto cur = shm.stateSeq.load(std::memory_order_relaxed);
    shm.stateSeq.store((cur & ~1u) + 1u, std::memory_order_release);
    std::atomic_thread_fence(std::memory_order_acq_rel);
    std::memcpy(&shm.state, &data, sizeof(PlaybackStateData));
    std::atomic_thread_fence(std::memory_order_release);
    shm.stateSeq.store((cur & ~1u) + 2u, std::memory_order_release);
}

inline bool ReadPlaybackState(SharedMemoryBlock const& shm, PlaybackStateData& out, std::uint32_t* outSeq = nullptr) {
    for (int tries = 0; tries < 8; ++tries) {
        const auto s1 = shm.stateSeq.load(std::memory_order_acquire);
        if ((s1 & 1u) != 0) continue;
        PlaybackStateData tmp{};
        std::memcpy(&tmp, &shm.state, sizeof(PlaybackStateData));
        std::atomic_thread_fence(std::memory_order_acquire);
        const auto s2 = shm.stateSeq.load(std::memory_order_relaxed);
        if (s1 == s2) {
            out = tmp;
            if (outSeq) *outSeq = s1;
            return true;
        }
    }
    return false;
}

inline void WriteLyricPayload(SharedMemoryBlock& shm, std::int64_t songId, std::string const& lrcUtf8,
                              std::string const& tlyricUtf8) noexcept {
    const auto cur = shm.lyricSeq.load(std::memory_order_relaxed);
    shm.lyricSeq.store((cur & ~1u) + 1u, std::memory_order_release);
    std::atomic_thread_fence(std::memory_order_acq_rel);
    shm.lyric.songId = songId;
    const std::size_t ln = lrcUtf8.size() < kMaxLrcBytes ? lrcUtf8.size() : kMaxLrcBytes;
    const std::size_t tn = tlyricUtf8.size() < kMaxTlyricBytes ? tlyricUtf8.size() : kMaxTlyricBytes;
    shm.lyric.lrcBytes = static_cast<std::uint32_t>(ln);
    shm.lyric.tlyricBytes = static_cast<std::uint32_t>(tn);
    if (ln > 0) std::memcpy(shm.lyric.lrcUtf8, lrcUtf8.data(), ln);
    if (tn > 0) std::memcpy(shm.lyric.tlyricUtf8, tlyricUtf8.data(), tn);
    std::atomic_thread_fence(std::memory_order_release);
    shm.lyricSeq.store((cur & ~1u) + 2u, std::memory_order_release);
}

inline bool ReadLyricPayload(SharedMemoryBlock const& shm, std::int64_t& songId, std::string& lrcUtf8,
                             std::string& tlyricUtf8, std::uint32_t* outSeq = nullptr) {
    for (int tries = 0; tries < 8; ++tries) {
        const auto s1 = shm.lyricSeq.load(std::memory_order_acquire);
        if ((s1 & 1u) != 0) continue;
        const std::int64_t sid = shm.lyric.songId;
        std::uint32_t ln = shm.lyric.lrcBytes;
        std::uint32_t tn = shm.lyric.tlyricBytes;
        if (ln > kMaxLrcBytes) ln = static_cast<std::uint32_t>(kMaxLrcBytes);
        if (tn > kMaxTlyricBytes) tn = static_cast<std::uint32_t>(kMaxTlyricBytes);
        std::string ltmp(shm.lyric.lrcUtf8, ln);
        std::string ttmp(shm.lyric.tlyricUtf8, tn);
        std::atomic_thread_fence(std::memory_order_acquire);
        const auto s2 = shm.lyricSeq.load(std::memory_order_relaxed);
        if (s1 == s2) {
            songId = sid;
            lrcUtf8 = std::move(ltmp);
            tlyricUtf8 = std::move(ttmp);
            if (outSeq) *outSeq = s1;
            return true;
        }
    }
    return false;
}

inline void CopyWideField(wchar_t (&dst)[kMaxMetaChars], std::wstring const& src) noexcept {
    const std::size_t n = src.size() < (kMaxMetaChars - 1) ? src.size() : (kMaxMetaChars - 1);
    if (n > 0) std::memcpy(dst, src.data(), n * sizeof(wchar_t));
    dst[n] = L'\0';
}

inline std::int64_t InterpolatePositionMs(PlaybackStateData const& st, std::int64_t nowQpc) noexcept {
    if (!st.isPlaying || st.qpcFreq <= 0 || st.qpcSample <= 0) return st.positionMs;
    const std::int64_t delta = nowQpc - st.qpcSample;
    if (delta <= 0) return st.positionMs;
    // Cap extrapolation to 3 seconds to avoid runaway if playback stalls or app suspends.
    const std::int64_t elapsedMs = (delta * 1000) / st.qpcFreq;
    const std::int64_t clampedElapsed = elapsedMs > 3000 ? 3000 : elapsedMs;
    std::int64_t pos = st.positionMs + clampedElapsed;
    if (st.durationMs > 0 && pos > st.durationMs) pos = st.durationMs;
    return pos;
}

} // namespace ncm::lyric
