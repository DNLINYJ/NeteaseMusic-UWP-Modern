#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef GetCurrentTime
#include "lyric_bridge.h"
#include "lyric_ui.h"
#include "../api_research/native/startup_media_prime.h"
#include <roapi.h>
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Media.Playback.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.UI.Core.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>
#include <atomic>
#include <list>
#include <mutex>
#include <string>
#include <unordered_map>

extern "C" {
__declspec(dllexport) ncm::lyric::TrackSnapshot NcmLyricTrackSnapshot{};
__declspec(dllexport) std::atomic<std::uint64_t> NcmDesktopLyricCounters[12]{};
}

namespace ncm::lyric {
namespace {

using namespace winrt;
using namespace winrt::Windows::ApplicationModel::Core;
using namespace winrt::Windows::Data::Json;
using namespace winrt::Windows::Foundation;
using namespace winrt::Windows::Media::Playback;
using namespace winrt::Windows::Storage;
using namespace winrt::Windows::UI::Core;
using namespace winrt::Windows::Web::Http;
using namespace winrt::Windows::Web::Http::Filters;

constexpr wchar_t kSettingEnabledKey[] = L"NcmDesktopLyricEnabled";
constexpr wchar_t kAppSettingsContainer[] = L"appsettings";
constexpr wchar_t kLyricTransKey[] = L"lyrictranenable";
constexpr std::size_t kMaxCacheEntries = 32;
constexpr ULONGLONG kBarAliveTimeoutMs = 3000;
constexpr ULONGLONG kLaunchCooldownMs = 3000;

struct __declspec(uuid("D784837F-1100-3C6B-A455-F6262CC331B6")) IFullTrustProcessLauncherStaticsRaw : ::IInspectable {
    virtual HRESULT __stdcall LaunchFullTrustProcessForCurrentAppAsync(void** asyncAction) noexcept = 0;
};

struct CachedLyric {
    LyricStatus status{LyricStatus::NoLyric};
    std::string lrcUtf8;
    std::string tlyricUtf8;
};

std::once_flag g_initOnce;
std::atomic<bool> g_enabled{false};
std::atomic<bool> g_uiVisible{false};
std::atomic<std::uint32_t> g_trackGen{0};
std::atomic<ULONGLONG> g_lastLaunchAttemptMs{0};

std::mutex g_ipcMutex;
HANDLE g_shmFile = INVALID_HANDLE_VALUE;
HANDLE g_shmMap = nullptr;
SharedMemoryBlock* g_shm = nullptr;
std::uint32_t g_lastHandledCmdSeq = 0;
std::uint64_t g_lastSnapshotSeq = 0;
TrackSnapshotCopy g_currentTrack{};
LyricStatus g_currentLyricStatus = LyricStatus::Idle;
std::int64_t g_fetchingSongId = 0;

std::mutex g_cacheMutex;
std::list<std::int64_t> g_lruOrder;
std::unordered_map<std::int64_t, std::pair<CachedLyric, std::list<std::int64_t>::iterator>> g_cache;

PTP_TIMER g_pollTimer = nullptr;
std::mutex g_timerMutex;

std::string WideToUtf8(std::wstring_view wide) {
    if (wide.empty()) return {};
    const int needed =
        WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

bool LoadPersistedEnabled() noexcept {
    try {
        auto values = ApplicationData::Current().LocalSettings().Values();
        if (values.HasKey(kSettingEnabledKey)) {
            auto boxed = values.Lookup(kSettingEnabledKey);
            if (auto b = boxed.try_as<bool>()) return *b;
            if (auto i = boxed.try_as<std::int32_t>()) return *i != 0;
        }
    } catch (...) {}
    return false;
}

void SavePersistedEnabled(bool enabled) noexcept {
    try {
        auto values = ApplicationData::Current().LocalSettings().Values();
        values.Insert(kSettingEnabledKey, box_value(enabled));
    } catch (...) {}
}

bool ReadNativeTranslationEnabled() noexcept {
    try {
        auto containers = ApplicationData::Current().LocalSettings().Containers();
        if (containers.HasKey(kAppSettingsContainer)) {
            auto values = containers.Lookup(kAppSettingsContainer).Values();
            if (values.HasKey(kLyricTransKey)) {
                auto boxed = values.Lookup(kLyricTransKey);
                if (auto b = boxed.try_as<bool>()) return *b;
                if (auto i = boxed.try_as<std::int32_t>()) return *i != 0;
                if (auto s = boxed.try_as<hstring>()) return *s != L"false" && *s != L"0" && *s != L"False";
            }
        }
    } catch (...) {}
    return true;
}

void ToggleNativeTranslationEnabled() noexcept {
    try {
        const bool next = !ReadNativeTranslationEnabled();
        auto settings = ApplicationData::Current().LocalSettings();
        auto container = settings.CreateContainer(kAppSettingsContainer, ApplicationDataCreateDisposition::Always);
        container.Values().Insert(kLyricTransKey, box_value(next));
    } catch (...) {}
}

bool EnsureSharedMemoryLocked() noexcept {
    if (g_shm) return true;
    try {
        std::wstring dir(ApplicationData::Current().LocalFolder().Path());
        dir += L"\\ncm_lyric";
        CreateDirectoryW(dir.c_str(), nullptr);
        std::wstring filePath = dir + L"\\live_v1.shm";

        CREATEFILE2_EXTENDED_PARAMETERS ext{};
        ext.dwSize = sizeof(ext);
        ext.dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
        HANDLE hf = CreateFile2(filePath.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                OPEN_ALWAYS, &ext);
        if (hf == INVALID_HANDLE_VALUE) {
            NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
            return false;
        }

        LARGE_INTEGER fileSize{};
        if (!GetFileSizeEx(hf, &fileSize) || fileSize.QuadPart < static_cast<LONGLONG>(kSharedFileBytes)) {
            LARGE_INTEGER target{};
            target.QuadPart = static_cast<LONGLONG>(kSharedFileBytes);
            if (!SetFilePointerEx(hf, target, nullptr, FILE_BEGIN) || !SetEndOfFile(hf)) {
                CloseHandle(hf);
                NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
                return false;
            }
        }

        HANDLE hm = CreateFileMappingFromApp(hf, nullptr, PAGE_READWRITE, kSharedFileBytes, nullptr);
        if (!hm) {
            CloseHandle(hf);
            NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
            return false;
        }

        auto* view =
            static_cast<SharedMemoryBlock*>(MapViewOfFileFromApp(hm, FILE_MAP_ALL_ACCESS, 0, kSharedFileBytes));
        if (!view) {
            CloseHandle(hm);
            CloseHandle(hf);
            NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
            return false;
        }

        const bool fresh = view->magic.load(std::memory_order_acquire) != kSharedMagic ||
                           view->version.load(std::memory_order_acquire) != kSharedVersion;
        if (fresh) {
            std::memset(view, 0, kSharedFileBytes);
            view->version.store(kSharedVersion, std::memory_order_relaxed);
            view->magic.store(kSharedMagic, std::memory_order_release);
        }
        view->uwpPid.store(GetCurrentProcessId(), std::memory_order_release);
        view->uwpHeartbeatMs.store(GetTickCount64(), std::memory_order_release);
        g_lastHandledCmdSeq = view->cmdSeq.load(std::memory_order_acquire);

        g_shmFile = hf;
        g_shmMap = hm;
        g_shm = view;
        NcmDesktopLyricCounters[7].store(1, std::memory_order_relaxed);
        return true;
    } catch (...) {
        NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
        return false;
    }
}

bool TryGetCachedLyric(std::int64_t songId, CachedLyric& out) {
    std::lock_guard lock(g_cacheMutex);
    auto it = g_cache.find(songId);
    if (it == g_cache.end()) return false;
    g_lruOrder.splice(g_lruOrder.begin(), g_lruOrder, it->second.second);
    out = it->second.first;
    return true;
}

void PutCachedLyric(std::int64_t songId, CachedLyric entry) {
    std::lock_guard lock(g_cacheMutex);
    auto it = g_cache.find(songId);
    if (it != g_cache.end()) {
        it->second.first = std::move(entry);
        g_lruOrder.splice(g_lruOrder.begin(), g_lruOrder, it->second.second);
        return;
    }
    g_lruOrder.push_front(songId);
    g_cache.emplace(songId, std::make_pair(std::move(entry), g_lruOrder.begin()));
    while (g_cache.size() > kMaxCacheEntries && !g_lruOrder.empty()) {
        const auto oldest = g_lruOrder.back();
        g_lruOrder.pop_back();
        g_cache.erase(oldest);
    }
}

bool LooksLikePureMusic(std::string const& lrcUtf8) {
    // NetEase commonly sends "[00:05.00]纯音乐，请欣赏" without setting nolyric=true.
    if (lrcUtf8.find("\xe7\xba\xaf\xe9\x9f\xb3\xe4\xb9\x90") != std::string::npos) {
        std::size_t lineCount = 0;
        for (char c : lrcUtf8) {
            if (c == '\n') ++lineCount;
        }
        if (lineCount <= 4) return true;
    }
    return false;
}

fire_and_forget FetchLyricAsync(std::int64_t songId) {
    CachedLyric result{};
    result.status = LyricStatus::Error;
    try {
        HttpBaseProtocolFilter filter;
        filter.AutomaticDecompression(true);
        filter.AllowAutoRedirect(true);
        filter.CacheControl().ReadBehavior(HttpCacheReadBehavior::MostRecent);
        HttpClient client(filter);
        auto headers = client.DefaultRequestHeaders();
        headers.UserAgent().TryParseAdd(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
        headers.Referer(Uri(L"https://music.163.com/"));

        std::wstring url = L"https://music.163.com/api/song/lyric?id=" + std::to_wstring(songId) + L"&lv=-1&tv=-1";
        auto resp = co_await client.GetAsync(Uri(url));
        if (resp && resp.IsSuccessStatusCode()) {
            hstring body = co_await resp.Content().ReadAsStringAsync();
            JsonObject root{nullptr};
            if (JsonObject::TryParse(body, root)) {
                const bool noLyric = root.HasKey(L"nolyric") &&
                                     root.Lookup(L"nolyric").ValueType() == JsonValueType::Boolean &&
                                     root.GetNamedBoolean(L"nolyric");
                const bool uncollected = root.HasKey(L"uncollected") &&
                                         root.Lookup(L"uncollected").ValueType() == JsonValueType::Boolean &&
                                         root.GetNamedBoolean(L"uncollected");
                std::string lrcUtf8;
                std::string tlyricUtf8;
                if (root.HasKey(L"lrc") && root.Lookup(L"lrc").ValueType() == JsonValueType::Object) {
                    auto lrcObj = root.GetNamedObject(L"lrc");
                    if (lrcObj.HasKey(L"lyric") && lrcObj.Lookup(L"lyric").ValueType() == JsonValueType::String) {
                        lrcUtf8 = WideToUtf8(lrcObj.GetNamedString(L"lyric"));
                    }
                }
                if (root.HasKey(L"tlyric") && root.Lookup(L"tlyric").ValueType() == JsonValueType::Object) {
                    auto tlObj = root.GetNamedObject(L"tlyric");
                    if (tlObj.HasKey(L"lyric") && tlObj.Lookup(L"lyric").ValueType() == JsonValueType::String) {
                        tlyricUtf8 = WideToUtf8(tlObj.GetNamedString(L"lyric"));
                    }
                }

                if (noLyric || LooksLikePureMusic(lrcUtf8)) {
                    result.status = LyricStatus::PureMusic;
                } else if (uncollected || lrcUtf8.empty()) {
                    result.status = LyricStatus::NoLyric;
                } else {
                    result.status = LyricStatus::Ready;
                    result.lrcUtf8 = std::move(lrcUtf8);
                    result.tlyricUtf8 = std::move(tlyricUtf8);
                }
                NcmDesktopLyricCounters[2].fetch_add(1, std::memory_order_relaxed);
            } else {
                NcmDesktopLyricCounters[4].fetch_add(1, std::memory_order_relaxed);
            }
        } else {
            NcmDesktopLyricCounters[4].fetch_add(1, std::memory_order_relaxed);
        }
    } catch (...) {
        NcmDesktopLyricCounters[4].fetch_add(1, std::memory_order_relaxed);
        result.status = LyricStatus::Error;
    }

    if (result.status != LyricStatus::Error) {
        PutCachedLyric(songId, result);
    }

    std::lock_guard lock(g_ipcMutex);
    if (g_fetchingSongId == songId) g_fetchingSongId = 0;
    if (g_currentTrack.songId == songId) {
        g_currentLyricStatus = result.status;
        if (EnsureSharedMemoryLocked()) {
            WriteLyricPayload(*g_shm, songId, result.lrcUtf8, result.tlyricUtf8);
            g_trackGen.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

fire_and_forget LaunchCompanionAsync() {
    try {
        NcmDesktopLyricCounters[5].fetch_add(1, std::memory_order_relaxed);
        hstring className(L"Windows.ApplicationModel.FullTrustProcessLauncher");
        com_ptr<IFullTrustProcessLauncherStaticsRaw> statics;
        HRESULT hr = RoGetActivationFactory(static_cast<HSTRING>(get_abi(className)),
                                            __uuidof(IFullTrustProcessLauncherStaticsRaw), statics.put_void());
        if (FAILED(hr) || !statics) {
            NcmDesktopLyricCounters[6].store(static_cast<std::uint32_t>(hr), std::memory_order_relaxed);
            co_return;
        }
        void* rawAction = nullptr;
        hr = statics->LaunchFullTrustProcessForCurrentAppAsync(&rawAction);
        NcmDesktopLyricCounters[6].store(static_cast<std::uint32_t>(hr), std::memory_order_relaxed);
        if (FAILED(hr) || !rawAction) co_return;
        IAsyncAction action{rawAction, take_ownership_from_abi};
        co_await action;
        NcmDesktopLyricCounters[6].store(0, std::memory_order_relaxed);
    } catch (...) {
        NcmDesktopLyricCounters[6].store(static_cast<std::uint32_t>(to_hresult()), std::memory_order_relaxed);
        NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
    }
}

void HandleBarCommand(BarCommand cmd) noexcept {
    NcmDesktopLyricCounters[8].fetch_add(1, std::memory_order_relaxed);
    switch (cmd) {
    case BarCommand::PlayPause: DispatchTransportButtonClick(1); break;
    case BarCommand::PrevTrack: DispatchTransportButtonClick(0); break;
    case BarCommand::NextTrack: DispatchTransportButtonClick(2); break;
    case BarCommand::CloseBar: SetDesktopLyricEnabled(false); break;
    case BarCommand::ToggleTranslation: ToggleNativeTranslationEnabled(); break;
    default: break;
    }
}

void CALLBACK PollTimerCallback(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER) noexcept {
    BarCommand pendingCmd = BarCommand::None;
    std::int64_t songToFetch = 0;
    bool needLaunch = false;
    try {
        std::lock_guard lock(g_ipcMutex);
        if (!EnsureSharedMemoryLocked()) return;
        const ULONGLONG nowMs = GetTickCount64();
        g_shm->uwpPid.store(GetCurrentProcessId(), std::memory_order_release);
        g_shm->uwpHeartbeatMs.store(nowMs, std::memory_order_release);

        const auto cmdSeq = g_shm->cmdSeq.load(std::memory_order_acquire);
        if (cmdSeq != g_lastHandledCmdSeq) {
            pendingCmd = static_cast<BarCommand>(g_shm->cmdCode.load(std::memory_order_acquire));
            g_lastHandledCmdSeq = cmdSeq;
            g_shm->cmdAckSeq.store(cmdSeq, std::memory_order_release);
        }

        TrackSnapshotCopy snap{};
        if (ReadTrackSnapshot(NcmLyricTrackSnapshot, snap) && snap.seq != g_lastSnapshotSeq) {
            const bool songChanged =
                (snap.songId != g_currentTrack.songId) || (snap.entryType != g_currentTrack.entryType);
            g_lastSnapshotSeq = snap.seq;
            g_currentTrack = snap;
            if (songChanged || g_currentLyricStatus == LyricStatus::Idle) {
                NcmDesktopLyricCounters[1].fetch_add(1, std::memory_order_relaxed);
                g_trackGen.fetch_add(1, std::memory_order_relaxed);
                if (snap.entryType != 0 || snap.songId <= 0) {
                    g_currentLyricStatus = LyricStatus::NoLyric;
                    WriteLyricPayload(*g_shm, snap.songId, {}, {});
                } else {
                    CachedLyric cached{};
                    if (TryGetCachedLyric(snap.songId, cached)) {
                        NcmDesktopLyricCounters[3].fetch_add(1, std::memory_order_relaxed);
                        g_currentLyricStatus = cached.status;
                        WriteLyricPayload(*g_shm, snap.songId, cached.lrcUtf8, cached.tlyricUtf8);
                    } else {
                        g_currentLyricStatus = LyricStatus::Loading;
                        WriteLyricPayload(*g_shm, snap.songId, {}, {});
                        if (g_fetchingSongId != snap.songId) {
                            g_fetchingSongId = snap.songId;
                            songToFetch = snap.songId;
                        }
                    }
                }
            }
        }

        // If user enabled lyrics when a song was already captured while lyrics were Idle/Error, retry fetch.
        if (g_enabled.load(std::memory_order_relaxed) && g_currentTrack.entryType == 0 && g_currentTrack.songId > 0 &&
            (g_currentLyricStatus == LyricStatus::Idle || g_currentLyricStatus == LyricStatus::Error) &&
            g_fetchingSongId != g_currentTrack.songId) {
            CachedLyric cached{};
            if (TryGetCachedLyric(g_currentTrack.songId, cached)) {
                g_currentLyricStatus = cached.status;
                WriteLyricPayload(*g_shm, g_currentTrack.songId, cached.lrcUtf8, cached.tlyricUtf8);
                g_trackGen.fetch_add(1, std::memory_order_relaxed);
            } else {
                g_currentLyricStatus = LyricStatus::Loading;
                g_fetchingSongId = g_currentTrack.songId;
                songToFetch = g_currentTrack.songId;
            }
        }

        std::int64_t posMs = 0;
        std::int64_t durMs = 0;
        std::uint32_t playing = 0;
        LARGE_INTEGER qpc{};
        LARGE_INTEGER freq{};
        QueryPerformanceCounter(&qpc);
        QueryPerformanceFrequency(&freq);
        if (NcmStartupMediaCounters[5].load(std::memory_order_relaxed) >= 3) {
            try {
                auto player = BackgroundMediaPlayer::Current();
                if (player) {
                    auto session = player.PlaybackSession();
                    if (session) {
                        const auto state = session.PlaybackState();
                        playing = (state == MediaPlaybackState::Playing) ? 1u : 0u;
                        posMs = std::chrono::duration_cast<std::chrono::milliseconds>(session.Position()).count();
                        durMs =
                            std::chrono::duration_cast<std::chrono::milliseconds>(session.NaturalDuration()).count();
                        QueryPerformanceCounter(&qpc);
                    }
                }
            } catch (...) {}
        }

        const bool enabled = g_enabled.load(std::memory_order_relaxed);
        PlaybackStateData out{};
        out.songId = g_currentTrack.songId;
        out.entryType = g_currentTrack.entryType;
        out.lyricStatus = static_cast<std::uint32_t>(g_currentLyricStatus);
        out.positionMs = posMs;
        out.durationMs = durMs;
        out.qpcSample = qpc.QuadPart;
        out.qpcFreq = freq.QuadPart;
        out.isPlaying = playing;
        out.showTranslation = ReadNativeTranslationEnabled() ? 1u : 0u;
        out.visible = enabled ? 1u : 0u;
        out.trackGen = g_trackGen.load(std::memory_order_relaxed);
        CopyWideField(out.title, g_currentTrack.title);
        CopyWideField(out.artist, g_currentTrack.artist);
        WritePlaybackState(*g_shm, out);

        if (enabled && g_uiVisible.load(std::memory_order_relaxed)) {
            const auto barBeat = g_shm->barHeartbeatMs.load(std::memory_order_acquire);
            const bool barAlive = barBeat > 0 && nowMs >= barBeat && (nowMs - barBeat) < kBarAliveTimeoutMs;
            if (!barAlive) {
                const auto prevAttempt = g_lastLaunchAttemptMs.load(std::memory_order_relaxed);
                if (nowMs >= prevAttempt && (nowMs - prevAttempt) >= kLaunchCooldownMs) {
                    g_lastLaunchAttemptMs.store(nowMs, std::memory_order_relaxed);
                    needLaunch = true;
                }
            }
        }
    } catch (...) {
        NcmDesktopLyricCounters[11].fetch_add(1, std::memory_order_relaxed);
    }

    if (songToFetch > 0) FetchLyricAsync(songToFetch);
    if (needLaunch) LaunchCompanionAsync();
    if (pendingCmd != BarCommand::None) HandleBarCommand(pendingCmd);
}

void EnsurePollTimerRunning() noexcept {
    std::lock_guard lock(g_timerMutex);
    if (g_pollTimer) return;
    g_pollTimer = CreateThreadpoolTimer(PollTimerCallback, nullptr, nullptr);
    if (g_pollTimer) {
        FILETIME due{};
        ULARGE_INTEGER uli{};
        uli.QuadPart = static_cast<ULONGLONG>(-100 * 10000LL); // 100ms initial delay
        due.dwLowDateTime = uli.LowPart;
        due.dwHighDateTime = uli.HighPart;
        SetThreadpoolTimer(g_pollTimer, &due, 200, 30);
    }
}

void PushVisibilityImmediately(bool enabled) noexcept {
    bool needLaunch = false;
    {
        std::lock_guard lock(g_ipcMutex);
        if (EnsureSharedMemoryLocked()) {
            const ULONGLONG nowMs = GetTickCount64();
            g_shm->uwpPid.store(GetCurrentProcessId(), std::memory_order_release);
            g_shm->uwpHeartbeatMs.store(nowMs, std::memory_order_release);
            PlaybackStateData st{};
            ReadPlaybackState(*g_shm, st);
            st.visible = enabled ? 1u : 0u;
            st.showTranslation = ReadNativeTranslationEnabled() ? 1u : 0u;
            WritePlaybackState(*g_shm, st);

            if (enabled) {
                const auto barBeat = g_shm->barHeartbeatMs.load(std::memory_order_acquire);
                const bool barAlive = barBeat > 0 && nowMs >= barBeat && (nowMs - barBeat) < kBarAliveTimeoutMs;
                if (!barAlive) {
                    g_lastLaunchAttemptMs.store(nowMs, std::memory_order_relaxed);
                    needLaunch = true;
                }
            }
        }
    }
    if (needLaunch) LaunchCompanionAsync();
}

} // namespace

static bool IsForegroundAppProcess() noexcept {
    static const bool isMainApp = []() noexcept {
        wchar_t exePath[MAX_PATH]{};
        const DWORD n = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return false;
        std::wstring_view sv(exePath, n);
        const auto slash = sv.find_last_of(L"\\/");
        if (slash != std::wstring_view::npos) sv.remove_prefix(slash + 1);
        return _wcsicmp(std::wstring(sv).c_str(), L"NeteaseMusic.exe") == 0;
    }();
    return isMainApp;
}

void EnsureDesktopLyricInitialized() noexcept {
    if (!IsForegroundAppProcess()) return;
    std::call_once(g_initOnce, []() noexcept {
        const bool enabled = LoadPersistedEnabled();
        g_enabled.store(enabled, std::memory_order_relaxed);
        NcmDesktopLyricCounters[0].store(enabled ? 1u : 0u, std::memory_order_relaxed);
        if (enabled) {
            EnsurePollTimerRunning();
        }
    });
}

bool IsDesktopLyricEnabled() noexcept {
    if (!IsForegroundAppProcess()) return false;
    EnsureDesktopLyricInitialized();
    return g_enabled.load(std::memory_order_relaxed);
}

void SetDesktopLyricEnabled(bool enabled) noexcept {
    if (!IsForegroundAppProcess()) return;
    EnsureDesktopLyricInitialized();
    g_enabled.store(enabled, std::memory_order_relaxed);
    NcmDesktopLyricCounters[0].store(enabled ? 1u : 0u, std::memory_order_relaxed);
    SavePersistedEnabled(enabled);
    if (enabled) {
        EnsurePollTimerRunning();
    }
    PushVisibilityImmediately(enabled);
    SyncDesktopLyricUiVisuals();
}

void ToggleDesktopLyricEnabled() noexcept {
    if (!IsForegroundAppProcess()) return;
    SetDesktopLyricEnabled(!IsDesktopLyricEnabled());
}

void NotifyDesktopLyricUiHeartbeat(std::uintptr_t slot) noexcept {
    if (!IsForegroundAppProcess()) return;
    if (slot != 6 && slot != 8 && slot != 11) return;
    EnsureDesktopLyricInitialized();
    if (!g_uiVisible.load(std::memory_order_relaxed)) {
        try {
            auto cw = CoreWindow::GetForCurrentThread();
            if (cw && cw.Visible()) {
                g_uiVisible.store(true, std::memory_order_relaxed);
                if (g_enabled.load(std::memory_order_relaxed)) {
                    EnsurePollTimerRunning();
                    PushVisibilityImmediately(true);
                }
            }
        } catch (...) {}
    }
    if (g_uiVisible.load(std::memory_order_relaxed) &&
        NcmDesktopLyricCounters[9].load(std::memory_order_relaxed) == 0) {
        TryEnsureBottomBarButtonAttached();
    }
}

} // namespace ncm::lyric
