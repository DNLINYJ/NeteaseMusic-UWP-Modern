#include "lrc_parser.h"
#include "lyric_ipc.h"
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <string>

namespace {

void Check(bool cond, char const* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        std::exit(1);
    }
}

void TestBasicAndMultiTimestamp() {
    constexpr char kLrc[] = "[ti:Demo]\n"
                            "[00:05.00]Line One\n"
                            "[00:10.50][00:25.00]Chorus\n"
                            "[00:15.250]Line Two\n";
    auto lines = ncm::lyric::ParseLrcDocument(kLrc);
    Check(lines.size() == 4, "expected 4 parsed lines");
    Check(lines[0].timeMs == 5000 && lines[0].text == L"Line One", "line 0");
    Check(lines[1].timeMs == 10500 && lines[1].text == L"Chorus", "line 1");
    Check(lines[2].timeMs == 15250 && lines[2].text == L"Line Two", "line 2");
    Check(lines[3].timeMs == 25000 && lines[3].text == L"Chorus", "line 3 expanded multi-tag");

    auto before = ncm::lyric::FindActiveLyric(lines, 2000, 30000);
    Check(before.currentIndex == -1 && before.nextIndex == 0, "before first line");

    auto mid = ncm::lyric::FindActiveLyric(lines, 12875, 30000);
    Check(mid.currentIndex == 1 && mid.nextIndex == 2, "mid active line");
    Check(mid.progress > 0.49f && mid.progress < 0.51f, "mid line progress ~0.5");

    auto last = ncm::lyric::FindActiveLyric(lines, 27500, 30000);
    Check(last.currentIndex == 3 && last.nextIndex == -1, "last line active");
    Check(last.progress > 0.49f && last.progress < 0.51f, "last line progress");
}

void TestTranslationAlignmentAndDrift() {
    constexpr char kLrc[] = "[00:00.000] 作词 : Test\n"
                            "[00:12.340]Hello world\n"
                            "[00:18.000]Goodbye\n";
    constexpr char kTlyric[] = "[00:00.950]\n"
                               "[00:12.390]你好世界\n"
                               "[00:17.960]再见\n";
    auto lines = ncm::lyric::ParseLrcDocument(kLrc, kTlyric);
    Check(lines.size() == 3, "3 lines");
    Check(lines[0].translation.empty(), "empty translation ignored");
    Check(lines[1].text == L"Hello world" && lines[1].translation == L"你好世界", "aligned +50ms drift");
    Check(lines[2].text == L"Goodbye" && lines[2].translation == L"再见", "aligned -40ms drift");
}

void TestOffsetAndDuplicateSameTimestamp() {
    constexpr char kLrc[] = "[offset:+500]\n"
                            "[00:01.00]First\n"
                            "[00:01.00]第一句\n"
                            "[00:02.00]\n"
                            "[00:05.00]Second\n";
    auto lines = ncm::lyric::ParseLrcDocument(kLrc);
    Check(lines.size() == 3, "offset + duplicate merged + single spacer");
    Check(lines[0].timeMs == 500 && lines[0].text == L"First" && lines[0].translation == L"第一句",
          "same-timestamp dual line");
    Check(lines[1].timeMs == 1500 && lines[1].text.empty(), "instrumental spacer kept");
    Check(lines[2].timeMs == 4500 && lines[2].text == L"Second", "second line shifted by offset");
}

void TestSharedMemoryFileCrossMapping() {
    wchar_t tempDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tempDir);
    std::wstring path = std::wstring(tempDir) + L"ncm_lyric_ipc_test.shm";

    HANDLE f1 = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(f1 != INVALID_HANDLE_VALUE, "open writer file");
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(ncm::lyric::kSharedFileBytes);
    Check(SetFilePointerEx(f1, li, nullptr, FILE_BEGIN) && SetEndOfFile(f1), "size file");
    HANDLE m1 =
        CreateFileMappingW(f1, nullptr, PAGE_READWRITE, 0, static_cast<DWORD>(ncm::lyric::kSharedFileBytes), nullptr);
    Check(m1 != nullptr, "create mapping 1");
    auto* v1 = static_cast<ncm::lyric::SharedMemoryBlock*>(
        MapViewOfFile(m1, FILE_MAP_ALL_ACCESS, 0, 0, ncm::lyric::kSharedFileBytes));
    Check(v1 != nullptr, "map view 1");

    HANDLE f2 = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(f2 != INVALID_HANDLE_VALUE, "open reader file");
    HANDLE m2 =
        CreateFileMappingW(f2, nullptr, PAGE_READWRITE, 0, static_cast<DWORD>(ncm::lyric::kSharedFileBytes), nullptr);
    Check(m2 != nullptr, "create mapping 2");
    auto* v2 = static_cast<ncm::lyric::SharedMemoryBlock*>(
        MapViewOfFile(m2, FILE_MAP_ALL_ACCESS, 0, 0, ncm::lyric::kSharedFileBytes));
    Check(v2 != nullptr, "map view 2");

    std::memset(v1, 0, ncm::lyric::kSharedFileBytes);
    v1->magic.store(ncm::lyric::kSharedMagic, std::memory_order_release);
    v1->version.store(ncm::lyric::kSharedVersion, std::memory_order_release);

    ncm::lyric::PlaybackStateData st{};
    st.songId = 186016;
    st.positionMs = 12345;
    st.durationMs = 200000;
    st.qpcSample = 1000000;
    st.qpcFreq = 10000000;
    st.isPlaying = 1;
    st.visible = 1;
    ncm::lyric::CopyWideField(st.title, L"晴天");
    ncm::lyric::CopyWideField(st.artist, L"周杰伦");
    ncm::lyric::WritePlaybackState(*v1, st);
    ncm::lyric::WriteLyricPayload(*v1, 186016, "[00:01.00]故事的小黄花", "[00:01.00]Story flower");

    Check(v2->magic.load(std::memory_order_acquire) == ncm::lyric::kSharedMagic, "magic visible across views");
    ncm::lyric::PlaybackStateData got{};
    Check(ncm::lyric::ReadPlaybackState(*v2, got), "read playback state across views");
    Check(got.songId == 186016 && got.positionMs == 12345 && std::wstring(got.title) == L"晴天",
          "playback state matches");
    Check(ncm::lyric::InterpolatePositionMs(got, 1500000) == 12395, "qpc interpolation +50ms");

    std::int64_t gotSid = 0;
    std::string gotLrc, gotTlrc;
    Check(ncm::lyric::ReadLyricPayload(*v2, gotSid, gotLrc, gotTlrc), "read lyric payload across views");
    Check(gotSid == 186016 && gotLrc == "[00:01.00]故事的小黄花" && gotTlrc == "[00:01.00]Story flower",
          "lyric payload matches");

    UnmapViewOfFile(v2);
    CloseHandle(m2);
    CloseHandle(f2);
    UnmapViewOfFile(v1);
    CloseHandle(m1);
    CloseHandle(f1);
    DeleteFileW(path.c_str());
}

} // namespace

int main() {
    TestBasicAndMultiTimestamp();
    TestTranslationAlignmentAndDrift();
    TestOffsetAndDuplicateSameTimestamp();
    TestSharedMemoryFileCrossMapping();
    std::printf("PASS: desktop_lyric core (LRC parser, alignment, interpolation, shared-file IPC)\n");
    return 0;
}
