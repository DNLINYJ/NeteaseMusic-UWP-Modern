#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <appmodel.h>
#include <d2d1.h>
#include <dwmapi.h>
#include <dwrite.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl_core.h>
#include <wrl/client.h>

#include "lrc_parser.h"
#include "lyric_ipc.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Microsoft::WRL::ComPtr;
using namespace ncm::lyric;

constexpr wchar_t kWndClass[] = L"NcmDesktopLyricBarWnd";
constexpr UINT kWmTrayIcon = WM_APP + 1;
constexpr UINT_PTR kTimerId = 1;
constexpr int kHotkeyToggleLock = 1;
constexpr UINT kTrayId = 1;

constexpr UINT kMenuToggleLock = 1001;
constexpr UINT kMenuToggleTrans = 1002;
constexpr UINT kMenuResetPos = 1003;
constexpr UINT kMenuClose = 1004;

constexpr int kMinWidthDip = 460;
constexpr int kMaxWidthDip = 1600;
constexpr int kDefaultWidthDip = 860;
constexpr int kMinFontDip = 18;
constexpr int kMaxFontDip = 46;
constexpr int kDefaultFontDip = 28;
constexpr float kToolbarHeightDip = 30.0f;
constexpr float kPaddingXDip = 24.0f;
constexpr float kPaddingBottomDip = 12.0f;
constexpr float kResizeBorderDip = 10.0f;

enum class ToolbarBtnId {
    None = -1,
    Prev = 0,
    PlayPause = 1,
    Next = 2,
    FontDown = 3,
    FontUp = 4,
    Trans = 5,
    Lock = 6,
    Close = 7,
};

struct ToolbarButton {
    ToolbarBtnId id{ToolbarBtnId::None};
    D2D1_RECT_F rect{};
    wchar_t const* label{L""};
    bool active{false};
};

// DirectWrite custom renderer that converts glyphs into D2D path geometry for crisp dark outline + shadow + fill.
class OutlineTextRenderer final : public IDWriteTextRenderer {
  public:
    OutlineTextRenderer(ID2D1Factory* factory, ID2D1RenderTarget* rt, ID2D1Brush* fillBrush, ID2D1Brush* strokeBrush,
                        ID2D1Brush* shadowBrush, ID2D1StrokeStyle* strokeStyle, float strokeWidth)
        : factory_(factory), rt_(rt), fill_(fillBrush), stroke_(strokeBrush), shadow_(shadowBrush),
          strokeStyle_(strokeStyle), strokeWidth_(strokeWidth) {}

    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(++refCount_); }
    ULONG STDMETHODCALLTYPE Release() override {
        const long c = --refCount_;
        if (c == 0) delete this;
        return static_cast<ULONG>(c);
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IDWritePixelSnapping) ||
            riid == __uuidof(IDWriteTextRenderer)) {
            *ppv = static_cast<IDWriteTextRenderer*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE IsPixelSnappingDisabled(void*, BOOL* isDisabled) override {
        *isDisabled = FALSE;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetCurrentTransform(void*, DWRITE_MATRIX* transform) override {
        rt_->GetTransform(reinterpret_cast<D2D1_MATRIX_3X2_F*>(transform));
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetPixelsPerDip(void*, FLOAT* pixelsPerDip) override {
        FLOAT dpiX = 96.0f, dpiY = 96.0f;
        rt_->GetDpi(&dpiX, &dpiY);
        *pixelsPerDip = dpiX / 96.0f;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE DrawGlyphRun(void*, FLOAT baselineOriginX, FLOAT baselineOriginY, DWRITE_MEASURING_MODE,
                                           DWRITE_GLYPH_RUN const* glyphRun, DWRITE_GLYPH_RUN_DESCRIPTION const*,
                                           IUnknown*) override {
        if (!glyphRun || glyphRun->glyphCount == 0 || !glyphRun->fontFace) return S_OK;
        ComPtr<ID2D1PathGeometry> path;
        HRESULT hr = factory_->CreatePathGeometry(&path);
        if (FAILED(hr)) return hr;
        ComPtr<ID2D1GeometrySink> sink;
        hr = path->Open(&sink);
        if (FAILED(hr)) return hr;
        hr = glyphRun->fontFace->GetGlyphRunOutline(
            glyphRun->fontEmSize, glyphRun->glyphIndices, glyphRun->glyphAdvances, glyphRun->glyphOffsets,
            glyphRun->glyphCount, glyphRun->isSideways, (glyphRun->bidiLevel % 2) != 0, sink.Get());
        sink->Close();
        if (FAILED(hr)) return hr;

        D2D1_MATRIX_3X2_F prev{};
        rt_->GetTransform(&prev);

        if (shadow_) {
            rt_->SetTransform(D2D1::Matrix3x2F::Translation(baselineOriginX, baselineOriginY + 2.0f) * prev);
            rt_->DrawGeometry(path.Get(), shadow_, strokeWidth_ + 1.4f, strokeStyle_);
            rt_->FillGeometry(path.Get(), shadow_);
        }

        rt_->SetTransform(D2D1::Matrix3x2F::Translation(baselineOriginX, baselineOriginY) * prev);
        if (stroke_ && strokeWidth_ > 0.0f) {
            rt_->DrawGeometry(path.Get(), stroke_, strokeWidth_, strokeStyle_);
        }
        if (fill_) {
            rt_->FillGeometry(path.Get(), fill_);
        }
        rt_->SetTransform(prev);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE DrawUnderline(void*, FLOAT, FLOAT, DWRITE_UNDERLINE const*, IUnknown*) override {
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DrawStrikethrough(void*, FLOAT, FLOAT, DWRITE_STRIKETHROUGH const*, IUnknown*) override {
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DrawInlineObject(void*, FLOAT, FLOAT, IDWriteInlineObject*, BOOL, BOOL,
                                               IUnknown*) override {
        return S_OK;
    }

  private:
    long refCount_{1};
    ID2D1Factory* factory_;
    ID2D1RenderTarget* rt_;
    ID2D1Brush* fill_;
    ID2D1Brush* stroke_;
    ID2D1Brush* shadow_;
    ID2D1StrokeStyle* strokeStyle_;
    float strokeWidth_;
};

struct BarConfig {
    int x{-99999};
    int y{-99999};
    int widthDip{kDefaultWidthDip};
    int fontSizeDip{kDefaultFontDip};
    bool locked{false};
};

struct AppState {
    HWND hwnd{nullptr};
    HICON trayIcon{nullptr};
    bool trayAdded{false};
    bool trayMenuOpen{false};
    UINT wmTaskbarCreated{0};
    ULONGLONG lastVisibilityCheckMs{0};
    ULONGLONG lastDesktopMigrateMs{0};
    ComPtr<IVirtualDesktopManager> vdm;
    bool demoMode{false};

    std::wstring ipcDir;
    std::wstring shmPath;
    std::wstring cfgPath;
    HANDLE shmFile{INVALID_HANDLE_VALUE};
    HANDLE shmMap{nullptr};
    SharedMemoryBlock* shm{nullptr};
    HANDLE uwpProcess{nullptr};
    DWORD trackedUwpPid{0};
    ULONGLONG startTick{0};

    BarConfig cfg{};
    UINT dpi{96};
    int winX{100};
    int winY{100};
    int winW{kDefaultWidthDip};
    int winH{126};

    // Cached playback & parsed lyrics
    PlaybackStateData playback{};
    std::uint32_t lastLyricSeq{0};
    std::int64_t parsedSongId{0};
    std::vector<LyricLine> lines;
    std::wstring dispPrimary;
    std::wstring dispSecondary;
    bool dispSecondaryIsTranslation{false};

    // Interactive state
    bool mouseInside{false};
    bool trackingMouse{false};
    bool dragging{false};
    int resizingEdge{0}; // -1 left, +1 right, 0 none
    POINT dragStartScreen{};
    int dragStartWinX{0};
    int dragStartWinY{0};
    int dragStartWinW{0};
    float hoverAlpha{0.0f};
    ToolbarBtnId hoveredBtn{ToolbarBtnId::None};
    ToolbarBtnId pressedBtn{ToolbarBtnId::None};
    std::vector<ToolbarButton> buttons;

    std::wstring toastText;
    ULONGLONG toastUntilMs{0};

    bool dirty{true};
    UINT currentTimerMs{0};

    // Direct2D / DirectWrite / GDI DIB resources
    ComPtr<ID2D1Factory> d2dFactory;
    ComPtr<IDWriteFactory> dwriteFactory;
    ComPtr<ID2D1DCRenderTarget> dcRt;
    ComPtr<ID2D1StrokeStyle> roundStroke;
    ComPtr<IDWriteTextFormat> fmtPrimary;
    ComPtr<IDWriteTextFormat> fmtSecondary;
    ComPtr<IDWriteTextFormat> fmtToolbar;
    ComPtr<IDWriteTextFormat> fmtToast;
    int cachedFmtFontDip{0};

    HDC memDc{nullptr};
    HBITMAP dibBmp{nullptr};
    HBITMAP oldBmp{nullptr};
    int dibW{0};
    int dibH{0};
};

AppState g_app;

float DpiScale() noexcept {
    return static_cast<float>(g_app.dpi) / 96.0f;
}
int DipToPx(float dip) noexcept {
    return static_cast<int>(std::lround(dip * DpiScale()));
}
float PxToDip(int px) noexcept {
    return static_cast<float>(px) / DpiScale();
}

int ComputeDesiredHeightDip(int fontDip) noexcept {
    const float primaryH = static_cast<float>(fontDip) * 1.42f;
    const float secondaryH = std::max(14.0f, static_cast<float>(fontDip) * 0.72f) * 1.42f;
    return static_cast<int>(std::ceil(kToolbarHeightDip + 8.0f + primaryH + 4.0f + secondaryH + kPaddingBottomDip));
}

std::wstring GetPackageFamilyNameStr() {
    UINT32 len = 0;
    const LONG rc = GetCurrentPackageFamilyName(&len, nullptr);
    if (rc != ERROR_INSUFFICIENT_BUFFER || len == 0) return {};
    std::wstring buf(len, L'\0');
    if (GetCurrentPackageFamilyName(&len, buf.data()) != ERROR_SUCCESS) return {};
    if (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return buf;
}

std::wstring ResolveIpcDirectory(std::wstring const& overrideShm) {
    if (!overrideShm.empty()) {
        const auto slash = overrideShm.find_last_of(L"\\/");
        return slash != std::wstring::npos ? overrideShm.substr(0, slash) : L".";
    }
    PWSTR localAppData = nullptr;
    std::wstring base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData) {
        base = localAppData;
        CoTaskMemFree(localAppData);
    }
    const std::wstring pfn = GetPackageFamilyNameStr();
    if (!base.empty() && !pfn.empty()) {
        return base + L"\\Packages\\" + pfn + L"\\LocalState\\ncm_lyric";
    }
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    return std::wstring(tmp) + L"ncm_lyric_demo";
}

void LoadConfig() {
    g_app.cfg.x = GetPrivateProfileIntW(L"Bar", L"X", -99999, g_app.cfgPath.c_str());
    g_app.cfg.y = GetPrivateProfileIntW(L"Bar", L"Y", -99999, g_app.cfgPath.c_str());
    g_app.cfg.widthDip = std::clamp(
        static_cast<int>(GetPrivateProfileIntW(L"Bar", L"WidthDip", kDefaultWidthDip, g_app.cfgPath.c_str())),
        kMinWidthDip, kMaxWidthDip);
    g_app.cfg.fontSizeDip = std::clamp(
        static_cast<int>(GetPrivateProfileIntW(L"Bar", L"FontSizeDip", kDefaultFontDip, g_app.cfgPath.c_str())),
        kMinFontDip, kMaxFontDip);
    g_app.cfg.locked = GetPrivateProfileIntW(L"Bar", L"Locked", 0, g_app.cfgPath.c_str()) != 0;
}

void SaveConfig() {
    if (g_app.cfgPath.empty()) return;
    CreateDirectoryW(g_app.ipcDir.c_str(), nullptr);
    auto writeInt = [&](wchar_t const* key, int val) {
        wchar_t buf[32]{};
        std::swprintf(buf, 32, L"%d", val);
        WritePrivateProfileStringW(L"Bar", key, buf, g_app.cfgPath.c_str());
    };
    writeInt(L"X", g_app.winX);
    writeInt(L"Y", g_app.winY);
    writeInt(L"WidthDip", g_app.cfg.widthDip);
    writeInt(L"FontSizeDip", g_app.cfg.fontSizeDip);
    writeInt(L"Locked", g_app.cfg.locked ? 1 : 0);
}

void ClampWindowToWorkArea(bool forceCenterBottom) {
    const int heightDip = ComputeDesiredHeightDip(g_app.cfg.fontSizeDip);
    g_app.winW = DipToPx(static_cast<float>(g_app.cfg.widthDip));
    g_app.winH = DipToPx(static_cast<float>(heightDip));

    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    if (forceCenterBottom || g_app.cfg.x == -99999 || g_app.cfg.y == -99999) {
        g_app.winX = work.left + ((work.right - work.left) - g_app.winW) / 2;
        g_app.winY = work.bottom - g_app.winH - DipToPx(20.0f);
    } else {
        g_app.winX = g_app.cfg.x;
        g_app.winY = g_app.cfg.y;
        POINT center{g_app.winX + g_app.winW / 2, g_app.winY + g_app.winH / 2};
        HMONITOR mon = MonitorFromPoint(center, MONITOR_DEFAULTTONEAREST);
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (GetMonitorInfoW(mon, &mi)) {
            const RECT& r = mi.rcWork;
            if (g_app.winX + 80 > r.right) g_app.winX = r.right - g_app.winW;
            if (g_app.winX + g_app.winW - 80 < r.left) g_app.winX = r.left;
            if (g_app.winY + 40 > r.bottom) g_app.winY = r.bottom - g_app.winH;
            if (g_app.winY < r.top) g_app.winY = r.top;
        }
    }
    g_app.cfg.x = g_app.winX;
    g_app.cfg.y = g_app.winY;
}

void ShowToast(std::wstring msg, ULONGLONG durationMs = 2400) {
    g_app.toastText = std::move(msg);
    g_app.toastUntilMs = GetTickCount64() + durationMs;
    g_app.dirty = true;
}

void SendBarCommand(BarCommand cmd) {
    if (!g_app.shm) return;
    g_app.shm->cmdCode.store(static_cast<std::uint32_t>(cmd), std::memory_order_release);
    g_app.shm->cmdSeq.fetch_add(1, std::memory_order_acq_rel);
}

bool EnsureWindowOnCurrentDesktop(bool force) noexcept;

void ApplyLockStyle(bool locked, bool showHint) {
    g_app.cfg.locked = locked;
    if (g_app.hwnd) {
        EnsureWindowOnCurrentDesktop(true);
        LONG_PTR ex = GetWindowLongPtrW(g_app.hwnd, GWL_EXSTYLE);
        if (locked) {
            ex |= WS_EX_TRANSPARENT;
            g_app.mouseInside = false;
            g_app.hoveredBtn = ToolbarBtnId::None;
            g_app.pressedBtn = ToolbarBtnId::None;
            g_app.hoverAlpha = 0.0f;
        } else {
            ex &= ~WS_EX_TRANSPARENT;
        }
        SetWindowLongPtrW(g_app.hwnd, GWL_EXSTYLE, ex);
        SetWindowPos(g_app.hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }
    if (showHint) {
        ShowToast(locked ? L"已锁定鼠标穿透 · 双击托盘图标或 Ctrl+Alt+L 解锁" : L"已解锁桌面歌词 · 可拖动位置");
    }
    SaveConfig();
    g_app.dirty = true;
}

bool OpenSharedMemory() {
    if (g_app.demoMode) return true;
    CreateDirectoryW(g_app.ipcDir.c_str(), nullptr);
    HANDLE hf = CreateFileW(g_app.shmPath.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(hf, &size) || size.QuadPart < static_cast<LONGLONG>(kSharedFileBytes)) {
        LARGE_INTEGER target{};
        target.QuadPart = static_cast<LONGLONG>(kSharedFileBytes);
        if (!SetFilePointerEx(hf, target, nullptr, FILE_BEGIN) || !SetEndOfFile(hf)) {
            CloseHandle(hf);
            return false;
        }
    }
    HANDLE hm = CreateFileMappingW(hf, nullptr, PAGE_READWRITE, 0, static_cast<DWORD>(kSharedFileBytes), nullptr);
    if (!hm) {
        CloseHandle(hf);
        return false;
    }
    auto* view = static_cast<SharedMemoryBlock*>(MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, kSharedFileBytes));
    if (!view) {
        CloseHandle(hm);
        CloseHandle(hf);
        return false;
    }
    g_app.shmFile = hf;
    g_app.shmMap = hm;
    g_app.shm = view;
    g_app.shm->barPid.store(GetCurrentProcessId(), std::memory_order_release);
    g_app.shm->barHeartbeatMs.store(GetTickCount64(), std::memory_order_release);
    return true;
}

void CloseSharedMemory() {
    if (g_app.shm) {
        if (g_app.shm->barPid.load(std::memory_order_acquire) == GetCurrentProcessId()) {
            g_app.shm->barHeartbeatMs.store(0, std::memory_order_release);
            g_app.shm->barPid.store(0, std::memory_order_release);
        }
        UnmapViewOfFile(g_app.shm);
        g_app.shm = nullptr;
    }
    if (g_app.shmMap) {
        CloseHandle(g_app.shmMap);
        g_app.shmMap = nullptr;
    }
    if (g_app.shmFile != INVALID_HANDLE_VALUE) {
        CloseHandle(g_app.shmFile);
        g_app.shmFile = INVALID_HANDLE_VALUE;
    }
    if (g_app.uwpProcess) {
        CloseHandle(g_app.uwpProcess);
        g_app.uwpProcess = nullptr;
    }
}

HICON CreateTrayIconBitmap() {
    // Draw a crisp 32x32 NetEase red circle with white "词" glyph for the tray icon.
    constexpr int kSize = 32;
    HDC screenDc = GetDC(nullptr);
    HDC memDc = CreateCompatibleDC(screenDc);

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = kSize;
    bmi.bmiHeader.biHeight = -kSize;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP colorBmp = CreateDIBSection(screenDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    HBITMAP old = static_cast<HBITMAP>(SelectObject(memDc, colorBmp));

    if (bits) {
        std::memset(bits, 0, kSize * kSize * 4);
        if (g_app.d2dFactory && g_app.dwriteFactory) {
            D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
                D2D1_RENDER_TARGET_TYPE_DEFAULT,
                D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED), 96.0f, 96.0f);
            ComPtr<ID2D1DCRenderTarget> rt;
            if (SUCCEEDED(g_app.d2dFactory->CreateDCRenderTarget(&props, &rt))) {
                RECT rc{0, 0, kSize, kSize};
                if (SUCCEEDED(rt->BindDC(memDc, &rc))) {
                    rt->BeginDraw();
                    rt->Clear(D2D1::ColorF(0, 0, 0, 0));
                    ComPtr<ID2D1SolidColorBrush> redBrush;
                    ComPtr<ID2D1SolidColorBrush> whiteBrush;
                    rt->CreateSolidColorBrush(D2D1::ColorF(0.776f, 0.184f, 0.184f, 1.0f), &redBrush);
                    rt->CreateSolidColorBrush(D2D1::ColorF(1.0f, 1.0f, 1.0f, 1.0f), &whiteBrush);
                    rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(16.0f, 16.0f), 14.5f, 14.5f), redBrush.Get());
                    ComPtr<IDWriteTextFormat> fmt;
                    if (SUCCEEDED(g_app.dwriteFactory->CreateTextFormat(
                            L"Microsoft YaHei UI", nullptr, DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STYLE_NORMAL,
                            DWRITE_FONT_STRETCH_NORMAL, 18.0f, L"zh-CN", &fmt))) {
                        fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
                        fmt->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
                        rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
                        rt->DrawTextW(L"词", 1, fmt.Get(), D2D1::RectF(0.0f, 0.0f, 32.0f, 31.0f), whiteBrush.Get());
                    }
                    rt->EndDraw();
                }
            }
        }
    }

    SelectObject(memDc, old);
    DeleteDC(memDc);
    HBITMAP maskBmp = CreateBitmap(kSize, kSize, 1, 1, nullptr);
    ICONINFO ii{};
    ii.fIcon = TRUE;
    ii.hbmColor = colorBmp;
    ii.hbmMask = maskBmp;
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(colorBmp);
    DeleteObject(maskBmp);
    ReleaseDC(nullptr, screenDc);
    return icon;
}

void InitTrayIcon() {
    g_app.trayIcon = CreateTrayIconBitmap();
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_app.hwnd;
    nid.uID = kTrayId;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = kWmTrayIcon;
    nid.hIcon = g_app.trayIcon ? g_app.trayIcon : LoadIconW(nullptr, IDI_APPLICATION);
    wcscpy_s(nid.szTip, L"网易云音乐 桌面歌词（双击解锁/锁定）");
    g_app.trayAdded = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
}

void RemoveTrayIcon() {
    if (g_app.trayAdded && g_app.hwnd) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = g_app.hwnd;
        nid.uID = kTrayId;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        g_app.trayAdded = false;
    }
    if (g_app.trayIcon) {
        DestroyIcon(g_app.trayIcon);
        g_app.trayIcon = nullptr;
    }
}

void RequestCleanExit() {
    RemoveTrayIcon();
    if (g_app.hwnd && IsWindow(g_app.hwnd)) {
        DestroyWindow(g_app.hwnd);
    } else {
        PostQuitMessage(0);
    }
}

bool EnsureDcRenderTarget() {
    if (g_app.dcRt) return true;
    if (!g_app.d2dFactory) return false;
    D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
        D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED),
        96.0f, 96.0f);
    return SUCCEEDED(g_app.d2dFactory->CreateDCRenderTarget(&props, g_app.dcRt.GetAddressOf()));
}

bool InitD2D() {
    if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, g_app.d2dFactory.GetAddressOf()))) return false;
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                   reinterpret_cast<IUnknown**>(g_app.dwriteFactory.GetAddressOf())))) {
        return false;
    }
    if (!EnsureDcRenderTarget()) return false;

    D2D1_STROKE_STYLE_PROPERTIES strokeProps =
        D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND,
                                    D2D1_LINE_JOIN_ROUND, 2.0f, D2D1_DASH_STYLE_SOLID, 0.0f);
    g_app.d2dFactory->CreateStrokeStyle(strokeProps, nullptr, 0, g_app.roundStroke.GetAddressOf());

    g_app.dwriteFactory->CreateTextFormat(L"Microsoft YaHei UI", nullptr, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                                          DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 13.0f, L"zh-CN",
                                          g_app.fmtToolbar.GetAddressOf());
    if (g_app.fmtToolbar) {
        g_app.fmtToolbar->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        g_app.fmtToolbar->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    }

    g_app.dwriteFactory->CreateTextFormat(L"Microsoft YaHei UI", nullptr, DWRITE_FONT_WEIGHT_NORMAL,
                                          DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12.5f, L"zh-CN",
                                          g_app.fmtToast.GetAddressOf());
    if (g_app.fmtToast) {
        g_app.fmtToast->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        g_app.fmtToast->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    }
    return true;
}

void EnsureTextFormats() {
    if (g_app.cachedFmtFontDip == g_app.cfg.fontSizeDip && g_app.fmtPrimary && g_app.fmtSecondary) return;
    g_app.fmtPrimary.Reset();
    g_app.fmtSecondary.Reset();
    const float primaryDip = static_cast<float>(g_app.cfg.fontSizeDip);
    const float secondaryDip = std::max(14.0f, primaryDip * 0.72f);

    if (SUCCEEDED(g_app.dwriteFactory->CreateTextFormat(L"Microsoft YaHei UI", nullptr, DWRITE_FONT_WEIGHT_BOLD,
                                                        DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                                        primaryDip, L"zh-CN", g_app.fmtPrimary.GetAddressOf()))) {
        g_app.fmtPrimary->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        g_app.fmtPrimary->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
        g_app.fmtPrimary->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        DWRITE_TRIMMING trim{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
        ComPtr<IDWriteInlineObject> ellipsis;
        if (SUCCEEDED(g_app.dwriteFactory->CreateEllipsisTrimmingSign(g_app.fmtPrimary.Get(), &ellipsis))) {
            g_app.fmtPrimary->SetTrimming(&trim, ellipsis.Get());
        }
    }
    if (SUCCEEDED(g_app.dwriteFactory->CreateTextFormat(L"Microsoft YaHei UI", nullptr, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                                                        DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                                        secondaryDip, L"zh-CN", g_app.fmtSecondary.GetAddressOf()))) {
        g_app.fmtSecondary->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        g_app.fmtSecondary->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
        g_app.fmtSecondary->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        DWRITE_TRIMMING trim{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
        ComPtr<IDWriteInlineObject> ellipsis;
        if (SUCCEEDED(g_app.dwriteFactory->CreateEllipsisTrimmingSign(g_app.fmtSecondary.Get(), &ellipsis))) {
            g_app.fmtSecondary->SetTrimming(&trim, ellipsis.Get());
        }
    }
    g_app.cachedFmtFontDip = g_app.cfg.fontSizeDip;
}

bool EnsureDib(int w, int h) {
    if (g_app.memDc && g_app.dibBmp && g_app.dibW == w && g_app.dibH == h) return true;
    if (g_app.memDc && g_app.oldBmp) {
        SelectObject(g_app.memDc, g_app.oldBmp);
        g_app.oldBmp = nullptr;
    }
    if (g_app.dibBmp) {
        DeleteObject(g_app.dibBmp);
        g_app.dibBmp = nullptr;
    }
    if (!g_app.memDc) {
        HDC screen = GetDC(nullptr);
        g_app.memDc = CreateCompatibleDC(screen);
        ReleaseDC(nullptr, screen);
    }
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    g_app.dibBmp = CreateDIBSection(g_app.memDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!g_app.dibBmp) return false;
    g_app.oldBmp = static_cast<HBITMAP>(SelectObject(g_app.memDc, g_app.dibBmp));
    g_app.dibW = w;
    g_app.dibH = h;
    return true;
}

void RebuildToolbarLayout(float widthDip) {
    g_app.buttons.clear();
    struct Spec {
        ToolbarBtnId id;
        wchar_t const* label;
        float w;
        bool active;
    };
    const bool playing = g_app.playback.isPlaying != 0;
    const bool transOn = g_app.playback.showTranslation != 0;
    const Spec specs[] = {
        {ToolbarBtnId::Prev, L"⏮", 28.0f, false},    {ToolbarBtnId::PlayPause, playing ? L"⏸" : L"▶", 30.0f, false},
        {ToolbarBtnId::Next, L"⏭", 28.0f, false},    {ToolbarBtnId::FontDown, L"A-", 28.0f, false},
        {ToolbarBtnId::FontUp, L"A+", 28.0f, false}, {ToolbarBtnId::Trans, L"译", 28.0f, transOn},
        {ToolbarBtnId::Lock, L"锁", 28.0f, false},   {ToolbarBtnId::Close, L"✕", 28.0f, false},
    };
    constexpr float kGap = 6.0f;
    float totalW = 0.0f;
    for (auto const& s : specs)
        totalW += s.w;
    totalW += kGap * (static_cast<float>(std::size(specs)) - 1.0f);
    float x = (widthDip - totalW) * 0.5f;
    const float top = 6.0f;
    const float h = 22.0f;
    for (auto const& s : specs) {
        g_app.buttons.push_back(ToolbarButton{s.id, D2D1::RectF(x, top, x + s.w, top + h), s.label, s.active});
        x += s.w + kGap;
    }
}

ToolbarBtnId HitTestButton(float dipX, float dipY) {
    if (g_app.cfg.locked || g_app.hoverAlpha < 0.05f) return ToolbarBtnId::None;
    for (auto const& b : g_app.buttons) {
        if (dipX >= b.rect.left && dipX <= b.rect.right && dipY >= b.rect.top && dipY <= b.rect.bottom) {
            return b.id;
        }
    }
    return ToolbarBtnId::None;
}

void UpdateDisplayLines() {
    std::wstring nextPrimary;
    std::wstring nextSecondary;
    bool nextIsTrans = false;

    const std::wstring title = g_app.playback.title;
    const std::wstring artist = g_app.playback.artist;
    std::wstring trackLabel = title;
    if (!artist.empty()) {
        if (!trackLabel.empty()) trackLabel += L" - ";
        trackLabel += artist;
    }

    const auto status = static_cast<LyricStatus>(g_app.playback.lyricStatus);
    if (g_app.demoMode) {
        nextPrimary = L"桌面歌词 · 网易云音乐 UWP";
        nextSecondary = L"拖动可调整位置，悬停可调节字号与锁定穿透";
        nextIsTrans = true;
    } else if (status == LyricStatus::Ready && !g_app.lines.empty()) {
        LARGE_INTEGER nowQpc{};
        QueryPerformanceCounter(&nowQpc);
        const std::int64_t posMs = InterpolatePositionMs(g_app.playback, nowQpc.QuadPart);
        const auto active = FindActiveLyric(g_app.lines, posMs, g_app.playback.durationMs);
        if (active.currentIndex >= 0 && !g_app.lines[static_cast<std::size_t>(active.currentIndex)].text.empty()) {
            auto const& cur = g_app.lines[static_cast<std::size_t>(active.currentIndex)];
            nextPrimary = cur.text;
            if (g_app.playback.showTranslation != 0 && !cur.translation.empty()) {
                nextSecondary = cur.translation;
                nextIsTrans = true;
            } else if (active.nextIndex >= 0) {
                nextSecondary = g_app.lines[static_cast<std::size_t>(active.nextIndex)].text;
            }
        } else {
            // Intro or instrumental gap: show track title on line 1 and upcoming lyric on line 2.
            nextPrimary = trackLabel.empty() ? L"网易云音乐" : trackLabel;
            if (active.nextIndex >= 0) {
                nextSecondary = g_app.lines[static_cast<std::size_t>(active.nextIndex)].text;
            }
        }
    } else if (status == LyricStatus::PureMusic) {
        nextPrimary = trackLabel.empty() ? L"纯音乐，请欣赏" : trackLabel;
        nextSecondary = L"纯音乐，请欣赏";
    } else if (status == LyricStatus::Loading) {
        nextPrimary = trackLabel.empty() ? L"正在加载歌词..." : trackLabel;
        nextSecondary = L"正在加载歌词...";
    } else if (!trackLabel.empty()) {
        nextPrimary = trackLabel;
        nextSecondary = (status == LyricStatus::Error) ? L"歌词加载失败" : L"暂无歌词";
    } else {
        nextPrimary = L"网易云音乐 桌面歌词";
        nextSecondary = L"等待播放歌曲...";
    }

    if (nextPrimary != g_app.dispPrimary || nextSecondary != g_app.dispSecondary ||
        nextIsTrans != g_app.dispSecondaryIsTranslation) {
        g_app.dispPrimary = std::move(nextPrimary);
        g_app.dispSecondary = std::move(nextSecondary);
        g_app.dispSecondaryIsTranslation = nextIsTrans;
        g_app.dirty = true;
    }
}

void DrawOutlinedLine(std::wstring const& text, IDWriteTextFormat* fmt, float leftDip, float topDip, float widthDip,
                      float maxHeightDip, ID2D1Brush* fill, ID2D1Brush* stroke, ID2D1Brush* shadow, float strokeWidth) {
    if (text.empty() || !fmt) return;
    ComPtr<IDWriteTextLayout> layout;
    if (FAILED(g_app.dwriteFactory->CreateTextLayout(text.c_str(), static_cast<UINT32>(text.size()), fmt, widthDip,
                                                     maxHeightDip, &layout))) {
        return;
    }
    ComPtr<OutlineTextRenderer> renderer;
    renderer.Attach(new OutlineTextRenderer(g_app.d2dFactory.Get(), g_app.dcRt.Get(), fill, stroke, shadow,
                                            g_app.roundStroke.Get(), strokeWidth));
    layout->Draw(nullptr, renderer.Get(), leftDip, topDip);
}

void RenderFrame() {
    if (!g_app.hwnd || !EnsureDcRenderTarget()) return;
    if (!EnsureDib(g_app.winW, g_app.winH)) return;
    EnsureTextFormats();

    const float scale = DpiScale();
    const float widthDip = PxToDip(g_app.winW);
    const float heightDip = PxToDip(g_app.winH);
    RebuildToolbarLayout(widthDip);

    RECT bindRc{0, 0, g_app.winW, g_app.winH};
    if (FAILED(g_app.dcRt->BindDC(g_app.memDc, &bindRc))) return;

    g_app.dcRt->SetDpi(static_cast<FLOAT>(g_app.dpi), static_cast<FLOAT>(g_app.dpi));
    g_app.dcRt->SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    g_app.dcRt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);

    g_app.dcRt->BeginDraw();
    g_app.dcRt->Clear(D2D1::ColorF(0.0f, 0.0f, 0.0f, 0.0f));

    // When unlocked, paint an imperceptible 1/255 alpha hit-test surface inside the rounded
    // bar so mouse hover and dragging work smoothly over gaps between characters without flicker.
    if (!g_app.cfg.locked) {
        const float a = g_app.hoverAlpha;
        const float bgAlpha = std::max(1.0f / 255.0f, 0.62f * a);
        ComPtr<ID2D1SolidColorBrush> bgBrush;
        g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(0.07f, 0.07f, 0.10f, bgAlpha), &bgBrush);
        const D2D1_ROUNDED_RECT rr =
            D2D1::RoundedRect(D2D1::RectF(1.0f, 1.0f, widthDip - 1.0f, heightDip - 1.0f), 12.0f, 12.0f);
        g_app.dcRt->FillRoundedRectangle(rr, bgBrush.Get());

        if (a > 0.01f) {
            ComPtr<ID2D1SolidColorBrush> borderBrush;
            g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.16f * a), &borderBrush);
            g_app.dcRt->DrawRoundedRectangle(rr, borderBrush.Get(), 1.0f);

            ComPtr<ID2D1SolidColorBrush> btnHoverBg;
            ComPtr<ID2D1SolidColorBrush> btnPressBg;
            ComPtr<ID2D1SolidColorBrush> btnText;
            ComPtr<ID2D1SolidColorBrush> btnActiveText;
            g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.16f * a), &btnHoverBg);
            g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.28f * a), &btnPressBg);
            g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(0.94f, 0.94f, 0.97f, 0.95f * a), &btnText);
            g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(1.0f, 0.40f, 0.40f, 1.0f * a), &btnActiveText);

            for (auto const& b : g_app.buttons) {
                if (b.id == g_app.pressedBtn || b.id == g_app.hoveredBtn) {
                    const D2D1_ROUNDED_RECT br = D2D1::RoundedRect(b.rect, 5.0f, 5.0f);
                    g_app.dcRt->FillRoundedRectangle(br,
                                                     b.id == g_app.pressedBtn ? btnPressBg.Get() : btnHoverBg.Get());
                }
                if (g_app.fmtToolbar) {
                    g_app.dcRt->DrawTextW(b.label, static_cast<UINT32>(std::wcslen(b.label)), g_app.fmtToolbar.Get(),
                                          b.rect, b.active ? btnActiveText.Get() : btnText.Get());
                }
            }
        }
    }

    // 2. Crisp outlined lyric lines (Line 1: primary, Line 2: translation or next line)
    const float textW = std::max(100.0f, widthDip - kPaddingXDip * 2.0f);
    const float primaryTop = kToolbarHeightDip + 6.0f;
    const float primaryH = static_cast<float>(g_app.cfg.fontSizeDip) * 1.42f;
    const float secondaryTop = primaryTop + primaryH + 2.0f;
    const float secondaryH = std::max(14.0f, static_cast<float>(g_app.cfg.fontSizeDip) * 0.72f) * 1.42f;

    ComPtr<ID2D1LinearGradientBrush> primaryFill;
    {
        D2D1_GRADIENT_STOP stops[2] = {
            {0.0f, D2D1::ColorF(1.0f, 1.0f, 1.0f, 1.0f)},
            {1.0f, D2D1::ColorF(1.0f, 0.90f, 0.90f, 1.0f)},
        };
        ComPtr<ID2D1GradientStopCollection> coll;
        if (SUCCEEDED(g_app.dcRt->CreateGradientStopCollection(stops, 2, &coll))) {
            g_app.dcRt->CreateLinearGradientBrush(
                D2D1::LinearGradientBrushProperties(D2D1::Point2F(0.0f, primaryTop),
                                                    D2D1::Point2F(0.0f, primaryTop + primaryH)),
                coll.Get(), &primaryFill);
        }
    }
    ComPtr<ID2D1SolidColorBrush> primaryFallback;
    ComPtr<ID2D1SolidColorBrush> secondaryFill;
    ComPtr<ID2D1SolidColorBrush> strokeBrush;
    ComPtr<ID2D1SolidColorBrush> shadowBrush;
    g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(1.0f, 1.0f, 1.0f, 1.0f), &primaryFallback);
    g_app.dcRt->CreateSolidColorBrush(g_app.dispSecondaryIsTranslation ? D2D1::ColorF(0.95f, 0.96f, 0.99f, 0.96f)
                                                                       : D2D1::ColorF(0.84f, 0.86f, 0.91f, 0.85f),
                                      &secondaryFill);
    g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(0.05f, 0.05f, 0.08f, 0.90f), &strokeBrush);
    g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(0.0f, 0.0f, 0.0f, 0.42f), &shadowBrush);

    const float primaryStroke = std::clamp(static_cast<float>(g_app.cfg.fontSizeDip) * 0.11f, 2.2f, 4.0f);
    const float secondaryStroke = std::clamp(primaryStroke * 0.80f, 1.8f, 3.2f);
    DrawOutlinedLine(g_app.dispPrimary, g_app.fmtPrimary.Get(), kPaddingXDip, primaryTop, textW, primaryH,
                     primaryFill ? static_cast<ID2D1Brush*>(primaryFill.Get()) : primaryFallback.Get(),
                     strokeBrush.Get(), shadowBrush.Get(), primaryStroke);
    if (!g_app.dispSecondary.empty()) {
        DrawOutlinedLine(g_app.dispSecondary, g_app.fmtSecondary.Get(), kPaddingXDip, secondaryTop, textW, secondaryH,
                         secondaryFill.Get(), strokeBrush.Get(), shadowBrush.Get(), secondaryStroke);
    }

    // 3. Optional brief toast pill (e.g. on Lock/Unlock)
    const ULONGLONG now = GetTickCount64();
    if (!g_app.toastText.empty() && now < g_app.toastUntilMs && g_app.fmtToast) {
        const float remain = static_cast<float>(g_app.toastUntilMs - now);
        const float ta = remain < 350.0f ? remain / 350.0f : 1.0f;
        const float pillW = std::min(widthDip - 24.0f, 340.0f);
        const float pillX = (widthDip - pillW) * 0.5f;
        const D2D1_RECT_F tr = D2D1::RectF(pillX, 4.0f, pillX + pillW, 28.0f);
        ComPtr<ID2D1SolidColorBrush> tbg;
        ComPtr<ID2D1SolidColorBrush> tfg;
        g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(0.08f, 0.08f, 0.11f, 0.82f * ta), &tbg);
        g_app.dcRt->CreateSolidColorBrush(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.96f * ta), &tfg);
        g_app.dcRt->FillRoundedRectangle(D2D1::RoundedRect(tr, 12.0f, 12.0f), tbg.Get());
        g_app.dcRt->DrawTextW(g_app.toastText.c_str(), static_cast<UINT32>(g_app.toastText.size()),
                              g_app.fmtToast.Get(), tr, tfg.Get());
    }

    (void)scale;
    const HRESULT endHr = g_app.dcRt->EndDraw();
    if (endHr == D2DERR_RECREATE_TARGET) {
        g_app.dcRt.Reset();
        g_app.dirty = true;
        return;
    }
    if (FAILED(endHr)) return;

    POINT ptDst{g_app.winX, g_app.winY};
    SIZE sz{g_app.winW, g_app.winH};
    POINT ptSrc{0, 0};
    BLENDFUNCTION blend{};
    blend.BlendOp = AC_SRC_OVER;
    blend.SourceConstantAlpha = 255;
    blend.AlphaFormat = AC_SRC_ALPHA;
    HDC screenDc = GetDC(nullptr);
    UpdateLayeredWindow(g_app.hwnd, screenDc, &ptDst, &sz, g_app.memDc, &ptSrc, 0, &blend, ULW_ALPHA);
    ReleaseDC(nullptr, screenDc);
    g_app.dirty = false;
}

void UpdateTimerRate() {
    const ULONGLONG now = GetTickCount64();
    const bool animating = (!g_app.cfg.locked && ((g_app.mouseInside && g_app.hoverAlpha < 1.0f) ||
                                                  (!g_app.mouseInside && g_app.hoverAlpha > 0.0f))) ||
                           (!g_app.toastText.empty() && now < g_app.toastUntilMs);
    const UINT desired =
        (g_app.playback.isPlaying != 0 || animating || g_app.dragging || g_app.resizingEdge != 0) ? 33u : 180u;
    if (desired != g_app.currentTimerMs && g_app.hwnd) {
        SetTimer(g_app.hwnd, kTimerId, desired, nullptr);
        g_app.currentTimerMs = desired;
    }
}

void AdjustFontSize(int delta) {
    const int next = std::clamp(g_app.cfg.fontSizeDip + delta, kMinFontDip, kMaxFontDip);
    if (next == g_app.cfg.fontSizeDip) return;
    g_app.cfg.fontSizeDip = next;
    const int oldBottom = g_app.winY + g_app.winH;
    g_app.winH = DipToPx(static_cast<float>(ComputeDesiredHeightDip(g_app.cfg.fontSizeDip)));
    g_app.winY = oldBottom - g_app.winH;
    ClampWindowToWorkArea(false);
    SaveConfig();
    g_app.dirty = true;
}

void ExecuteToolbarButton(ToolbarBtnId id) {
    switch (id) {
    case ToolbarBtnId::Prev: SendBarCommand(BarCommand::PrevTrack); break;
    case ToolbarBtnId::PlayPause: SendBarCommand(BarCommand::PlayPause); break;
    case ToolbarBtnId::Next: SendBarCommand(BarCommand::NextTrack); break;
    case ToolbarBtnId::FontDown: AdjustFontSize(-2); break;
    case ToolbarBtnId::FontUp: AdjustFontSize(2); break;
    case ToolbarBtnId::Trans: SendBarCommand(BarCommand::ToggleTranslation); break;
    case ToolbarBtnId::Lock: ApplyLockStyle(true, true); break;
    case ToolbarBtnId::Close:
        SendBarCommand(BarCommand::CloseBar);
        RequestCleanExit();
        break;
    default: break;
    }
}

bool IsSystemShellOrOverlayWindow(HWND candidate) noexcept {
    wchar_t cls[64]{};
    const int n = GetClassNameW(candidate, cls, static_cast<int>(std::size(cls)));
    if (n <= 0) return false;
    std::wstring_view sv(cls, static_cast<std::size_t>(n));
    return sv == L"Shell_TrayWnd" || sv == L"Shell_SecondaryTrayWnd" || sv == L"NotifyIconOverflowWindow" ||
           sv == L"TopLevelWindowForOverflowXamlIsland" || sv == L"#32768" || sv == L"Windows.UI.Core.CoreWindow" ||
           sv == L"XamlExplorerHostIslandWindow" || sv == L"ForegroundStaging" || sv == L"MultitaskingViewFrame";
}

bool IsWindowCloakedByShell(HWND hwnd) noexcept {
    DWORD cloaked = 0;
    if (SUCCEEDED(DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked)))) {
        return (cloaked & DWM_CLOAKED_SHELL) != 0;
    }
    return false;
}

bool IsWindowOffCurrentDesktop(HWND hwnd) noexcept {
    if (IsWindowCloakedByShell(hwnd)) return true;
    if (g_app.vdm) {
        BOOL onCurrent = TRUE;
        if (SUCCEEDED(g_app.vdm->IsWindowOnCurrentVirtualDesktop(hwnd, &onCurrent)) && !onCurrent) {
            return true;
        }
    }
    return false;
}

bool HasOverlappingNonFullscreenWindowAbove(HWND hwnd) noexcept {
    RECT selfRc{};
    if (!GetWindowRect(hwnd, &selfRc)) return false;
    HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    const bool hasMon = mon && GetMonitorInfoW(mon, &mi) != FALSE;

    HWND cur = GetWindow(hwnd, GW_HWNDPREV);
    int steps = 0;
    while (cur && steps < 64) {
        ++steps;
        if (IsWindowVisible(cur) && !IsIconic(cur) && !IsWindowCloakedByShell(cur) &&
            !IsSystemShellOrOverlayWindow(cur)) {
            RECT r{};
            RECT inter{};
            if (GetWindowRect(cur, &r) && IntersectRect(&inter, &selfRc, &r)) {
                // Respect genuine fullscreen videos/games covering the entire monitor.
                const bool isFullscreen = hasMon && r.left <= mi.rcMonitor.left && r.top <= mi.rcMonitor.top &&
                                          r.right >= mi.rcMonitor.right && r.bottom >= mi.rcMonitor.bottom;
                if (isFullscreen) return false;
                return true;
            }
        }
        cur = GetWindow(cur, GW_HWNDPREV);
    }
    return false;
}

bool EnsureWindowOnCurrentDesktop(bool force) noexcept {
    if (!g_app.hwnd || !IsWindow(g_app.hwnd)) return false;
    const ULONGLONG now = GetTickCount64();
    if (!force && (now - g_app.lastDesktopMigrateMs) < 400) return false;
    if (!IsWindowOffCurrentDesktop(g_app.hwnd)) return false;
    g_app.lastDesktopMigrateMs = now;
    // Hiding and re-showing with SW_SHOWNOACTIVATE cleanly migrates a top-level window
    // onto the active Windows 10/11 Virtual Desktop without stealing keyboard focus.
    ShowWindow(g_app.hwnd, SW_HIDE);
    ShowWindow(g_app.hwnd, SW_SHOWNOACTIVATE);
    SetWindowPos(g_app.hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    g_app.dirty = true;
    return true;
}

void ShowTrayContextMenu() {
    EnsureWindowOnCurrentDesktop(true);
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, kMenuToggleLock,
                g_app.cfg.locked ? L"解锁桌面歌词 (Ctrl+Alt+L)" : L"锁定鼠标穿透 (Ctrl+Alt+L)");
    AppendMenuW(menu, MF_STRING | (g_app.playback.showTranslation ? MF_CHECKED : 0), kMenuToggleTrans, L"显示翻译歌词");
    AppendMenuW(menu, MF_STRING, kMenuResetPos, L"居中重置位置");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kMenuClose, L"关闭桌面歌词");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(g_app.hwnd);
    g_app.trayMenuOpen = true;
    const UINT cmd =
        TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_app.hwnd, nullptr);
    g_app.trayMenuOpen = false;
    DestroyMenu(menu);

    switch (cmd) {
    case kMenuToggleLock: ApplyLockStyle(!g_app.cfg.locked, true); break;
    case kMenuToggleTrans: SendBarCommand(BarCommand::ToggleTranslation); break;
    case kMenuResetPos:
        ClampWindowToWorkArea(true);
        SaveConfig();
        g_app.dirty = true;
        RenderFrame();
        break;
    case kMenuClose:
        SendBarCommand(BarCommand::CloseBar);
        RequestCleanExit();
        break;
    default: break;
    }
}

bool PollSharedMemoryAndCheckLiveness() {
    if (g_app.demoMode) return true;
    if (!g_app.shm) return false;

    const ULONGLONG now = GetTickCount64();
    g_app.shm->barPid.store(GetCurrentProcessId(), std::memory_order_release);
    g_app.shm->barHeartbeatMs.store(now, std::memory_order_release);

    if (g_app.shm->magic.load(std::memory_order_acquire) != kSharedMagic ||
        g_app.shm->version.load(std::memory_order_acquire) != kSharedVersion) {
        return (now - g_app.startTick) < 5000;
    }

    // Track UWP parent process handle for immediate exit when NeteaseMusic exits/crashes.
    const DWORD pid = g_app.shm->uwpPid.load(std::memory_order_acquire);
    if (pid != 0 && pid != g_app.trackedUwpPid) {
        if (g_app.uwpProcess) CloseHandle(g_app.uwpProcess);
        g_app.uwpProcess = OpenProcess(SYNCHRONIZE, FALSE, pid);
        g_app.trackedUwpPid = pid;
    }
    if (g_app.uwpProcess && WaitForSingleObject(g_app.uwpProcess, 0) == WAIT_OBJECT_0) {
        return false;
    }
    // Only fall back to heartbeat timeout if we could not open a SYNCHRONIZE handle to NeteaseMusic.exe.
    // When uwpProcess is open and still running, a brief heartbeat pause (e.g. during PLM/suspend) must not kill the bar.
    const ULONGLONG uwpBeat = g_app.shm->uwpHeartbeatMs.load(std::memory_order_acquire);
    if (!g_app.uwpProcess && uwpBeat > 0 && now > uwpBeat && (now - uwpBeat) > 7000) {
        return false;
    }

    PlaybackStateData next{};
    if (ReadPlaybackState(*g_app.shm, next)) {
        if (next.visible == 0 && (now - g_app.startTick) > 600) {
            return false;
        }
        if (next.isPlaying != g_app.playback.isPlaying || next.showTranslation != g_app.playback.showTranslation) {
            g_app.dirty = true;
        }
        g_app.playback = next;
    }

    const auto lseq = g_app.shm->lyricSeq.load(std::memory_order_acquire);
    if (lseq != g_app.lastLyricSeq && (lseq & 1u) == 0) {
        std::int64_t sid = 0;
        std::string lrc, tlrc;
        std::uint32_t seqRead = 0;
        if (ReadLyricPayload(*g_app.shm, sid, lrc, tlrc, &seqRead)) {
            g_app.lastLyricSeq = seqRead;
            g_app.parsedSongId = sid;
            g_app.lines = ParseLrcDocument(lrc, tlrc);
            g_app.dirty = true;
        }
    }
    return true;
}

void OnTick() {
    if (!PollSharedMemoryAndCheckLiveness()) {
        RequestCleanExit();
        return;
    }

    // Animate hover opacity smoothly
    if (!g_app.cfg.locked) {
        const float target = (g_app.mouseInside || g_app.dragging || g_app.resizingEdge != 0) ? 1.0f : 0.0f;
        if (std::fabs(g_app.hoverAlpha - target) > 0.01f) {
            const float step = 0.22f;
            g_app.hoverAlpha = target > g_app.hoverAlpha ? std::min(1.0f, g_app.hoverAlpha + step)
                                                         : std::max(0.0f, g_app.hoverAlpha - step);
            g_app.dirty = true;
        }
    }

    const ULONGLONG now = GetTickCount64();
    if (g_app.hwnd && !g_app.dragging && g_app.resizingEdge == 0 && !g_app.trayMenuOpen &&
        (now - g_app.lastVisibilityCheckMs) >= 250) {
        g_app.lastVisibilityCheckMs = now;
        if (!EnsureWindowOnCurrentDesktop(false)) {
            const bool visible = IsWindowVisible(g_app.hwnd) != FALSE && !IsIconic(g_app.hwnd);
            const bool topmost = (GetWindowLongPtrW(g_app.hwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
            if (!visible) {
                ShowWindow(g_app.hwnd, SW_SHOWNOACTIVATE);
                g_app.dirty = true;
            }
            if (!visible || !topmost || HasOverlappingNonFullscreenWindowAbove(g_app.hwnd)) {
                SetWindowPos(g_app.hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            }
        }
    }
    if (!g_app.toastText.empty()) {
        if (now >= g_app.toastUntilMs) {
            g_app.toastText.clear();
            g_app.dirty = true;
        } else if ((g_app.toastUntilMs - now) < 400) {
            g_app.dirty = true;
        }
    }

    UpdateDisplayLines();
    if (g_app.dirty) {
        RenderFrame();
    }
    UpdateTimerRate();
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (g_app.wmTaskbarCreated != 0 && msg == g_app.wmTaskbarCreated) {
        RemoveTrayIcon();
        InitTrayIcon();
        return 0;
    }
    switch (msg) {
    case WM_TIMER:
        if (wParam == kTimerId) OnTick();
        return 0;

    case WM_HOTKEY:
        if (wParam == kHotkeyToggleLock) {
            ApplyLockStyle(!g_app.cfg.locked, true);
            RenderFrame();
        }
        return 0;

    case kWmTrayIcon:
        if (LOWORD(lParam) == WM_LBUTTONDBLCLK) {
            ApplyLockStyle(!g_app.cfg.locked, true);
            RenderFrame();
        } else if (LOWORD(lParam) == WM_RBUTTONUP || LOWORD(lParam) == WM_CONTEXTMENU) {
            ShowTrayContextMenu();
        }
        return 0;

    case WM_DPICHANGED: {
        g_app.dpi = HIWORD(wParam);
        const auto* suggested = reinterpret_cast<RECT const*>(lParam);
        if (suggested) {
            g_app.winX = suggested->left;
            g_app.winY = suggested->top;
        }
        ClampWindowToWorkArea(false);
        g_app.dirty = true;
        RenderFrame();
        return 0;
    }

    case WM_DISPLAYCHANGE:
        ClampWindowToWorkArea(false);
        g_app.dirty = true;
        RenderFrame();
        return 0;

    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;

    case WM_SETCURSOR: {
        if (!g_app.cfg.locked && LOWORD(lParam) == HTCLIENT) {
            POINT pt{};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            const float dipX = PxToDip(pt.x);
            const float dipY = PxToDip(pt.y);
            const float widthDip = PxToDip(g_app.winW);
            if (dipX <= kResizeBorderDip || dipX >= widthDip - kResizeBorderDip) {
                SetCursor(LoadCursorW(nullptr, IDC_SIZEWE));
                return TRUE;
            }
            if (HitTestButton(dipX, dipY) != ToolbarBtnId::None) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            SetCursor(LoadCursorW(nullptr, IDC_SIZEALL));
            return TRUE;
        }
        break;
    }

    case WM_MOUSEMOVE: {
        if (g_app.cfg.locked) return 0;
        if (!g_app.trackingMouse) {
            TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, hwnd, 0};
            TrackMouseEvent(&tme);
            g_app.trackingMouse = true;
        }
        if (!g_app.mouseInside) {
            g_app.mouseInside = true;
            g_app.dirty = true;
            UpdateTimerRate();
        }

        if (g_app.dragging || g_app.resizingEdge != 0) {
            POINT pt{};
            GetCursorPos(&pt);
            const int dx = pt.x - g_app.dragStartScreen.x;
            const int dy = pt.y - g_app.dragStartScreen.y;
            if (g_app.dragging) {
                g_app.winX = g_app.dragStartWinX + dx;
                g_app.winY = g_app.dragStartWinY + dy;
                SetWindowPos(hwnd, HWND_TOPMOST, g_app.winX, g_app.winY, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
            } else {
                const int minW = DipToPx(static_cast<float>(kMinWidthDip));
                const int maxW = DipToPx(static_cast<float>(kMaxWidthDip));
                if (g_app.resizingEdge > 0) {
                    g_app.winW = std::clamp(g_app.dragStartWinW + dx, minW, maxW);
                } else {
                    const int newW = std::clamp(g_app.dragStartWinW - dx, minW, maxW);
                    g_app.winX = g_app.dragStartWinX + (g_app.dragStartWinW - newW);
                    g_app.winW = newW;
                }
                g_app.cfg.widthDip =
                    std::clamp(static_cast<int>(std::lround(PxToDip(g_app.winW))), kMinWidthDip, kMaxWidthDip);
                g_app.dirty = true;
                RenderFrame();
            }
            return 0;
        }

        const float dipX = PxToDip(static_cast<short>(LOWORD(lParam)));
        const float dipY = PxToDip(static_cast<short>(HIWORD(lParam)));
        const ToolbarBtnId hit = HitTestButton(dipX, dipY);
        if (hit != g_app.hoveredBtn) {
            g_app.hoveredBtn = hit;
            g_app.dirty = true;
            RenderFrame();
        }
        return 0;
    }

    case WM_MOUSELEAVE:
        g_app.trackingMouse = false;
        g_app.mouseInside = false;
        g_app.hoveredBtn = ToolbarBtnId::None;
        g_app.dirty = true;
        UpdateTimerRate();
        return 0;

    case WM_LBUTTONDOWN: {
        if (g_app.cfg.locked) return 0;
        const float dipX = PxToDip(static_cast<short>(LOWORD(lParam)));
        const float dipY = PxToDip(static_cast<short>(HIWORD(lParam)));
        const float widthDip = PxToDip(g_app.winW);
        const ToolbarBtnId hit = HitTestButton(dipX, dipY);
        if (hit != ToolbarBtnId::None) {
            g_app.pressedBtn = hit;
            SetCapture(hwnd);
            g_app.dirty = true;
            RenderFrame();
            return 0;
        }
        GetCursorPos(&g_app.dragStartScreen);
        g_app.dragStartWinX = g_app.winX;
        g_app.dragStartWinY = g_app.winY;
        g_app.dragStartWinW = g_app.winW;
        if (dipX <= kResizeBorderDip) {
            g_app.resizingEdge = -1;
        } else if (dipX >= widthDip - kResizeBorderDip) {
            g_app.resizingEdge = 1;
        } else {
            g_app.dragging = true;
        }
        SetCapture(hwnd);
        return 0;
    }

    case WM_LBUTTONUP: {
        if (GetCapture() == hwnd) ReleaseCapture();
        if (g_app.pressedBtn != ToolbarBtnId::None) {
            const float dipX = PxToDip(static_cast<short>(LOWORD(lParam)));
            const float dipY = PxToDip(static_cast<short>(HIWORD(lParam)));
            const ToolbarBtnId clicked = g_app.pressedBtn;
            g_app.pressedBtn = ToolbarBtnId::None;
            g_app.dirty = true;
            if (HitTestButton(dipX, dipY) == clicked) {
                ExecuteToolbarButton(clicked);
            }
            RenderFrame();
            return 0;
        }
        if (g_app.dragging || g_app.resizingEdge != 0) {
            g_app.dragging = false;
            g_app.resizingEdge = 0;
            g_app.cfg.x = g_app.winX;
            g_app.cfg.y = g_app.winY;
            SaveConfig();
            return 0;
        }
        return 0;
    }

    case WM_CLOSE:
    case WM_ENDSESSION: RequestCleanExit(); return 0;

    case WM_DESTROY:
        KillTimer(hwnd, kTimerId);
        UnregisterHotKey(hwnd, kHotkeyToggleLock);
        RemoveTrayIcon();
        g_app.hwnd = nullptr;
        PostQuitMessage(0);
        return 0;

    default: return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    const HRESULT coHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    std::wstring overrideShm;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            if (wcscmp(argv[i], L"--demo") == 0) {
                g_app.demoMode = true;
            } else if (wcscmp(argv[i], L"--shm") == 0 && i + 1 < argc) {
                overrideShm = argv[++i];
            }
        }
        LocalFree(argv);
    }

    const std::wstring pfn = GetPackageFamilyNameStr();
    const std::wstring mutexName = L"Local\\NcmDesktopLyricBar_" + (pfn.empty() ? L"Standalone" : pfn);
    HANDLE singleMutex = CreateMutexW(nullptr, FALSE, mutexName.c_str());
    if (!singleMutex) {
        if (SUCCEEDED(coHr)) CoUninitialize();
        return 0;
    }
    const DWORD waitRc = WaitForSingleObject(singleMutex, 400);
    if (waitRc != WAIT_OBJECT_0 && waitRc != WAIT_ABANDONED) {
        CloseHandle(singleMutex);
        if (SUCCEEDED(coHr)) CoUninitialize();
        return 0;
    }

    auto releaseMutexAndCleanup = [&]() {
        ReleaseMutex(singleMutex);
        CloseHandle(singleMutex);
        if (SUCCEEDED(coHr)) CoUninitialize();
    };

    g_app.startTick = GetTickCount64();
    g_app.ipcDir = ResolveIpcDirectory(overrideShm);
    g_app.shmPath = overrideShm.empty() ? (g_app.ipcDir + L"\\live_v1.shm") : overrideShm;
    g_app.cfgPath = g_app.ipcDir + L"\\bar_config.ini";

    LoadConfig();
    if (!OpenSharedMemory()) {
        releaseMutexAndCleanup();
        return 1;
    }
    if (!InitD2D()) {
        CloseSharedMemory();
        releaseMutexAndCleanup();
        return 2;
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kWndClass;
    if (!RegisterClassExW(&wc)) {
        CloseSharedMemory();
        releaseMutexAndCleanup();
        return 3;
    }

    // Query primary monitor DPI for initial sizing
    POINT origin{0, 0};
    HMONITOR mon = MonitorFromPoint(origin, MONITOR_DEFAULTTOPRIMARY);
    UINT dpiX = 96, dpiY = 96;
    HMODULE shcore = LoadLibraryW(L"Shcore.dll");
    if (shcore) {
        using GetDpiForMonitorFn = HRESULT(WINAPI*)(HMONITOR, int, UINT*, UINT*);
        if (auto fn = reinterpret_cast<GetDpiForMonitorFn>(GetProcAddress(shcore, "GetDpiForMonitor"))) {
            if (SUCCEEDED(fn(mon, 0, &dpiX, &dpiY)) && dpiX >= 96) {
                g_app.dpi = dpiX;
            }
        }
        FreeLibrary(shcore);
    }
    ClampWindowToWorkArea(false);

    DWORD exStyle = WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
    if (g_app.cfg.locked) exStyle |= WS_EX_TRANSPARENT;

    g_app.hwnd = CreateWindowExW(exStyle, kWndClass, L"网易云音乐 桌面歌词", WS_POPUP, g_app.winX, g_app.winY,
                                 g_app.winW, g_app.winH, nullptr, nullptr, hInstance, nullptr);
    if (!g_app.hwnd) {
        CloseSharedMemory();
        releaseMutexAndCleanup();
        return 4;
    }

    g_app.wmTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    (void)CoCreateInstance(CLSID_VirtualDesktopManager, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&g_app.vdm));
    InitTrayIcon();
    RegisterHotKey(g_app.hwnd, kHotkeyToggleLock, MOD_CONTROL | MOD_ALT, 'L');

    PollSharedMemoryAndCheckLiveness();
    UpdateDisplayLines();
    if (g_app.cfg.locked) {
        ShowToast(L"桌面歌词已锁定穿透 · 双击托盘图标或 Ctrl+Alt+L 解锁", 2600);
    }
    ShowWindow(g_app.hwnd, SW_SHOWNOACTIVATE);
    RenderFrame();
    UpdateTimerRate();

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    RemoveTrayIcon();
    if (g_app.hwnd && IsWindow(g_app.hwnd)) {
        UnregisterHotKey(g_app.hwnd, kHotkeyToggleLock);
        DestroyWindow(g_app.hwnd);
        g_app.hwnd = nullptr;
    }
    if (g_app.memDc && g_app.oldBmp) SelectObject(g_app.memDc, g_app.oldBmp);
    if (g_app.dibBmp) DeleteObject(g_app.dibBmp);
    if (g_app.memDc) DeleteDC(g_app.memDc);
    CloseSharedMemory();
    g_app.vdm.Reset();
    g_app.dcRt.Reset();
    g_app.roundStroke.Reset();
    g_app.fmtPrimary.Reset();
    g_app.fmtSecondary.Reset();
    g_app.fmtToolbar.Reset();
    g_app.fmtToast.Reset();
    g_app.dwriteFactory.Reset();
    g_app.d2dFactory.Reset();
    releaseMutexAndCleanup();
    return 0;
}
