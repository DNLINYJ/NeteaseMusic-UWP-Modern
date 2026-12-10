#include "lrc_parser.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <cmath>
#include <cstdlib>

namespace ncm::lyric {
namespace {

std::wstring TrimWide(std::wstring_view s) {
    std::size_t a = 0;
    while (a < s.size() && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n' || s[a] == 0xFEFF))
        ++a;
    std::size_t b = s.size();
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n'))
        --b;
    return std::wstring(s.substr(a, b - a));
}

bool ParseTimestampTag(std::wstring_view tag, std::int64_t& outMs) {
    // Supported formats: mm:ss, mm:ss.xx, mm:ss.xxx, mm:ss:xx
    const std::size_t colon = tag.find(L':');
    if (colon == std::wstring_view::npos || colon == 0 || colon > 4) return false;
    std::int64_t minutes = 0;
    for (std::size_t i = 0; i < colon; ++i) {
        if (tag[i] < L'0' || tag[i] > L'9') return false;
        minutes = minutes * 10 + (tag[i] - L'0');
    }
    const std::wstring_view rest = tag.substr(colon + 1);
    if (rest.empty()) return false;
    std::size_t sep = rest.find(L'.');
    if (sep == std::wstring_view::npos) sep = rest.find(L':');
    const std::wstring_view secPart = (sep == std::wstring_view::npos) ? rest : rest.substr(0, sep);
    if (secPart.empty() || secPart.size() > 3) return false;
    std::int64_t seconds = 0;
    for (wchar_t ch : secPart) {
        if (ch < L'0' || ch > L'9') return false;
        seconds = seconds * 10 + (ch - L'0');
    }
    std::int64_t millis = 0;
    if (sep != std::wstring_view::npos) {
        const std::wstring_view frac = rest.substr(sep + 1);
        if (frac.empty()) return false;
        std::int64_t mult = 100;
        for (std::size_t i = 0; i < frac.size(); ++i) {
            if (frac[i] < L'0' || frac[i] > L'9') return false;
            if (mult > 0) {
                millis += (frac[i] - L'0') * mult;
                mult /= 10;
            }
        }
    }
    outMs = (minutes * 60 + seconds) * 1000 + millis;
    return true;
}

bool ParseOffsetTag(std::wstring_view tag, std::int64_t& outOffsetMs) {
    // [offset:+500] or [offset:-200]
    if (tag.size() < 8) return false;
    auto eq = [](wchar_t a, wchar_t b) { return (a >= L'A' && a <= L'Z' ? a + 32 : a) == b; };
    constexpr std::wstring_view prefix = L"offset:";
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        if (!eq(tag[i], prefix[i])) return false;
    }
    std::wstring val = TrimWide(tag.substr(prefix.size()));
    if (val.empty()) return false;
    wchar_t* end = nullptr;
    const long long parsed = std::wcstoll(val.c_str(), &end, 10);
    if (end == val.c_str()) return false;
    outOffsetMs = static_cast<std::int64_t>(parsed);
    return true;
}

struct RawEntry {
    std::int64_t timeMs{};
    std::size_t order{};
    std::wstring text;
};

std::vector<RawEntry> ParseSingleTrack(std::string_view utf8) {
    std::vector<RawEntry> out;
    if (utf8.empty()) return out;
    const std::wstring wide = Utf8ToWide(utf8);
    std::int64_t offsetMs = 0;
    std::size_t order = 0;

    std::size_t pos = 0;
    while (pos <= wide.size()) {
        std::size_t nl = wide.find(L'\n', pos);
        if (nl == std::wstring::npos) nl = wide.size();
        std::wstring_view line(wide.data() + pos, nl - pos);
        if (!line.empty() && line.back() == L'\r') line.remove_suffix(1);
        pos = nl + 1;

        std::vector<std::int64_t> times;
        std::size_t cursor = 0;
        while (cursor < line.size() && (line[cursor] == L' ' || line[cursor] == L'\t' || line[cursor] == 0xFEFF)) {
            ++cursor;
        }
        while (cursor < line.size() && line[cursor] == L'[') {
            const std::size_t close = line.find(L']', cursor + 1);
            if (close == std::wstring_view::npos) break;
            const std::wstring_view tag = line.substr(cursor + 1, close - cursor - 1);
            std::int64_t ts = 0;
            std::int64_t parsedOffset = 0;
            if (ParseTimestampTag(tag, ts)) {
                times.push_back(ts);
                cursor = close + 1;
            } else if (ParseOffsetTag(tag, parsedOffset)) {
                offsetMs = parsedOffset;
                cursor = close + 1;
            } else {
                // Non-timestamp metadata tag like [ti:...], [ar:...], or JSON credit line -> skip tag.
                cursor = close + 1;
            }
        }
        if (times.empty()) continue;
        std::wstring text = TrimWide(line.substr(cursor));
        for (std::int64_t ts : times) {
            std::int64_t adjusted = ts - offsetMs;
            if (adjusted < 0) adjusted = 0;
            out.push_back(RawEntry{adjusted, order++, text});
        }
    }

    std::stable_sort(out.begin(), out.end(), [](RawEntry const& a, RawEntry const& b) {
        if (a.timeMs != b.timeMs) return a.timeMs < b.timeMs;
        return a.order < b.order;
    });
    return out;
}

} // namespace

std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) return {};
    const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

std::vector<LyricLine> ParseLrcDocument(std::string_view lrcUtf8, std::string_view tlyricUtf8) {
    auto rawMain = ParseSingleTrack(lrcUtf8);
    std::vector<LyricLine> lines;
    lines.reserve(rawMain.size());

    // Merge duplicate timestamps on the same track; drop consecutive blank spacers.
    for (auto const& e : rawMain) {
        if (!lines.empty() && lines.back().timeMs == e.timeMs) {
            if (!e.text.empty()) {
                if (lines.back().text.empty()) {
                    lines.back().text = e.text;
                } else {
                    // Some NetEase LRC files embed original + translation at the exact same timestamp.
                    if (lines.back().translation.empty()) {
                        lines.back().translation = e.text;
                    }
                }
            }
            continue;
        }
        if (e.text.empty()) {
            // Keep a single empty marker only after a non-empty line (marks instrumental interlude).
            if (!lines.empty() && !lines.back().text.empty()) {
                lines.push_back(LyricLine{e.timeMs, {}, {}});
            }
            continue;
        }
        lines.push_back(LyricLine{e.timeMs, e.text, {}});
    }

    // Remove trailing empty spacer.
    while (!lines.empty() && lines.back().text.empty()) {
        lines.pop_back();
    }

    if (lines.empty() || tlyricUtf8.empty()) return lines;

    // Align translated LRC entries to nearest primary lyric line within +-150ms.
    constexpr std::int64_t kAlignToleranceMs = 150;
    auto rawTrans = ParseSingleTrack(tlyricUtf8);
    for (auto const& te : rawTrans) {
        if (te.text.empty()) continue;
        auto it = std::lower_bound(lines.begin(), lines.end(), te.timeMs,
                                   [](LyricLine const& l, std::int64_t t) { return l.timeMs < t; });
        std::size_t bestIdx = lines.size();
        std::int64_t bestDiff = kAlignToleranceMs + 1;
        auto consider = [&](std::vector<LyricLine>::iterator cand) {
            if (cand == lines.end() || cand->text.empty()) return;
            const std::int64_t diff = std::llabs(cand->timeMs - te.timeMs);
            if (diff < bestDiff) {
                bestDiff = diff;
                bestIdx = static_cast<std::size_t>(cand - lines.begin());
            }
        };
        if (it != lines.end()) consider(it);
        if (it != lines.begin()) consider(std::prev(it));
        if (bestIdx < lines.size() && lines[bestIdx].translation.empty()) {
            lines[bestIdx].translation = te.text;
        }
    }

    return lines;
}

ActiveLyricResult FindActiveLyric(std::vector<LyricLine> const& lines, std::int64_t positionMs,
                                  std::int64_t durationMs) noexcept {
    ActiveLyricResult res{};
    if (lines.empty()) return res;

    // Find first line with timeMs > positionMs.
    auto it = std::upper_bound(lines.begin(), lines.end(), positionMs,
                               [](std::int64_t t, LyricLine const& l) { return t < l.timeMs; });
    if (it == lines.begin()) {
        // Before first timestamp: expose first non-empty line as nextIndex.
        for (std::size_t i = 0; i < lines.size(); ++i) {
            if (!lines[i].text.empty()) {
                res.nextIndex = static_cast<int>(i);
                break;
            }
        }
        return res;
    }

    const std::size_t curIdx = static_cast<std::size_t>(std::prev(it) - lines.begin());
    res.currentIndex = static_cast<int>(curIdx);

    for (std::size_t j = curIdx + 1; j < lines.size(); ++j) {
        if (!lines[j].text.empty()) {
            res.nextIndex = static_cast<int>(j);
            break;
        }
    }

    const std::int64_t startMs = lines[curIdx].timeMs;
    std::int64_t endMs = 0;
    if (curIdx + 1 < lines.size()) {
        endMs = lines[curIdx + 1].timeMs;
    } else if (durationMs > startMs) {
        endMs = durationMs;
    } else {
        endMs = startMs + 5000;
    }
    if (endMs > startMs) {
        const double ratio = static_cast<double>(positionMs - startMs) / static_cast<double>(endMs - startMs);
        res.progress = static_cast<float>(std::clamp(ratio, 0.0, 1.0));
    }
    return res;
}

} // namespace ncm::lyric
