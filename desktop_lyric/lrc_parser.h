#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ncm::lyric {

struct LyricLine {
    std::int64_t timeMs{};
    std::wstring text;
    std::wstring translation;
};

struct ActiveLyricResult {
    int currentIndex{-1}; // -1 if before first timestamp or empty
    int nextIndex{-1};    // -1 if no subsequent non-empty line
    float progress{0.0f}; // [0.0, 1.0] progress through currentIndex
};

// Parse standard LRC text (UTF-8) and optional translated LRC (UTF-8),
// sorting timestamps chronologically, expanding multi-tag lines, applying
// [offset:ms], and aligning translations within tolerance.
std::vector<LyricLine> ParseLrcDocument(std::string_view lrcUtf8, std::string_view tlyricUtf8 = {});

// Locate the active lyric line for a given playback position in milliseconds.
ActiveLyricResult FindActiveLyric(std::vector<LyricLine> const& lines, std::int64_t positionMs,
                                  std::int64_t durationMs = 0) noexcept;

// UTF-8 -> UTF-16 conversion helper (Win32 MultiByteToWideChar).
std::wstring Utf8ToWide(std::string_view utf8);

} // namespace ncm::lyric
