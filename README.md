# NeteaseMusic-UWP-Modern

面向 Windows 10/11 (x64) 的**网易云音乐 UWP（`1.4.1.0`）现代化修复与功能增强改造版**。

本项目在不依赖代理/系统劫持的前提下，通过可重复构建的 PE 二进制补丁与原生 C++/WinRT 扩展模块（`NcmModern.dll`、`NcmLyricBar.exe`），修复旧版 UWP 客户端在现代网易云服务端上的接口失效与稳定性问题，并补齐桌面歌词、PC 风格双击播控、历史日推等常用功能。

> 本仓库仅包含补丁代码、原生扩展源码、构建脚本与公钥证书，**不包含**任何官方闭源安装包或私钥文件。

---

## 我们改了什么（核心修复）

- **全链路 HTTPS 与大歌单/资源适配**
  - 将客户端内嵌接口升级为 HTTPS，将失效的 `/eapi/playlist/v4/detail` 切换至 `/eapi/v3/playlist/detail`。
  - 突破原版 1000 首大歌单截断限制，自动补全后续曲目与音质/VIP 权限字段。
  - 修复首页 Banner 点击跳转、歌单/单曲封面图加载与喜欢/取消喜欢接口兼容问题。
- **登录与会话体系**
  - 修复手机号密码、短信验证码、邮箱与 QQ 登录流程，移除已失效的微软邮箱登录入口。
  - 统一处理 EAPI / WEAPI 会话 Cookie 隔离与空 `__csrf` 兼容，支持登录态自动刷新与过期无感续期重放。
- **评论系统修复**
  - 修复评论区加载、刷新替换与点赞计数同步逻辑。
  - 将发评论、回复、删除、点赞/取消赞切换至现代 WEAPI 协议，保留服务端错误提示并接入验证弹窗。
- **启动与运行时稳定性**
  - 修复冷启动偶发白屏/卡死、侧边栏未初始化及 `PlaybackService` 与 `BackgroundMediaPlayer` 启动死锁。
  - 修复 `NeteaseMusicNative.dll` 中 `FileMappingWrapper::InitFile` 无符号下溢越界崩溃。
  - 全部 `.ncmc` 补丁块遵循 `.NET Native` GC 安全规范（零 `call` 指令、完整 Win64 `.pdata` 展开链），杜绝 GC 栈遍历导致的随机闪退。

## 我们加了什么功能（新增特性）

- **桌面浮动歌词（Desktop Bridge 伴生进程）**
  - 原生 Win32 + Direct2D / DirectWrite 逐像素 Alpha 描边渲染，全透明无边框，浅色/深色壁纸均清晰可读。
  - 自动同步实时播放进度与双语翻译（联动原生设置页「歌词翻译」开关），主窗口最小化后仍持续更新，主程序退出时自动销毁。
  - 支持悬停控制条（上一首 / 播放暂停 / 下一首 / 字号调节 / 译文开关 / 锁定 / 关闭）、拖动定位与边缘调宽并记忆位置。
  - 支持锁定鼠标穿透（`WS_EX_TRANSPARENT`），可通过右下角红色「词」托盘图标或全局快捷键 `Ctrl + Alt + L` 随时解锁。
  - 在底部播放栏最右侧注入 **「词」** 按钮，并与设置页「桌面歌词」开关双向同步。
- **原生二维码扫码登录**
  - 在登录页集成原生网易云 App 扫码登录流程（支持二维码生成、轮询状态、扫码确认与自动登录跳转）。
- **PC 风格双击单曲播放**
  - 双击歌曲时仅将当前单曲插入播放列表下一首并立即播放（若已在列表中则直接跳转），不再替换整张播放列表；「播放全部」保持原样。
  - 在设置页提供与原生布局一致的「双击单曲仅添加到播放列表」开关。
- **历史每日推荐**
  - 在每日推荐页标题栏旁集成「历史日推」切换入口，支持拉取云端近期历史日推并在本地自动归档。

---

## 目录结构

```text
.
├── build.py                  # 主构建与签名打包脚本（生成 .appx）
├── build_x64_bundle.py       # x64 .appxbundle 打包脚本
├── build_native.cmd          # 编译 UWP 原生扩展 NcmModern.dll
├── native_hook.py            # .ncmi/.ncmc/.ncmu 节注入与 .pdata 展开表生成
├── patchlib.py               # 基线校验与 HTTPS 补丁工具
├── analysis_auth/            # 登录拦截、登录 UI 与二维码扫码登录实现
├── analysis_comments/        # 评论刷新/点赞计数二进制补丁与打包校验
├── analysis_lyric/           # 前台切歌曲目观察钩子（GC 安全）
├── analysis_playlist/        # 大歌单突破补丁与计划定义
├── analysis_playmode/        # 双击单曲播放模式补丁
├── analysis_startup/         # 冷启动稳定性与 Native FileMapping 修复补丁
├── api_research/native/      # NcmModern.dll 核心网络适配、评论、日推、播控与设置 UI
├── desktop_lyric/            # 桌面歌词 IPC、LRC 解析、UWP 桥接与 NcmLyricBar.exe
└── certs/repacked.cer        # 用于侧载安装的自签名公钥证书（不含私钥）
```

---

## 安装与构建

### 1. 信任签名证书（首次安装预构建包）

本项目的签名公钥证书位于 [`certs/repacked.cer`](certs/repacked.cer)（指纹 `C592AA4847CB43C5ACF2DBAB735D3FE690D2D613`）。安装 `.appx` 前需以管理员身份将其导入「本地计算机 → 受信任的根证书颁发机构」：

```powershell
Import-Certificate -FilePath .\certs\repacked.cer -CertStoreLocation Cert:\LocalMachine\Root
Add-AppxPackage -Path .\NeteaseMusic_<version>_x64_test.appx
```

### 2. 从源码自行构建

**环境要求**
- Windows 10/11 x64
- Visual Studio 2022/2026（MSVC x64 + UWP 工具集）与 Windows 10/11 SDK（含 `makeappx.exe`、`signtool.exe`、`cppwinrt` 头文件）
- Python 3.11+（`pip install pefile capstone keystone-engine unicorn`）
- 在仓库上级目录放置来自 [exp-3/CloudMusic.UWP-Repacked](https://github.com/exp-3/CloudMusic.UWP-Repacked) 的基线包 `Cloud.Music.UWP.Repacked-1.4.1.0_universal.appxbundle` 与本地签名证书 `repacked.pfx` / `repacked.cer`

**构建命令**

```powershell
# 构建隔离测试身份包（不覆盖原版 1.4.1.0）
python .\build.py --test-identity --comment-profile 1

# 构建并输出与原包同身份的预览包
python .\build.py --comment-profile 1
```

---

## 测试与代码规范

- **Python 补丁与仿真测试**（覆盖大歌单、启动稳定性、评论、双击播控、桌面歌词钩子与协议适配）：
  ```powershell
  python .\analysis_lyric\test_lyric_patch.py
  python .\analysis_playmode\test_playmode_patch.py
  python .\analysis_startup\test_startup_patch.py
  python .\analysis_startup\test_native_filemapping_patch.py
  python .\analysis_playlist\test_playlist_patch.py
  python .\analysis_comments\test_refresh_patch.py
  python .\analysis_comments\test_like_count_patch.py
  ```
- **C++ 核心单元测试**：运行 `desktop_lyric\test_lyric_core.cmd`、`api_research\native\*_test.cmd`、`analysis_auth\test_*.cmd`。
- **代码格式与静态检查**：Python 使用 `ruff check .` / `ruff format --check .`；C++ 使用 `.clang-format` 与 MSVC `/W4`。

---

## 引用、致谢与免责声明

- 基线安装包 `Cloud.Music.UWP.Repacked-1.4.1.0_universal.appxbundle` 来源于 [exp-3/CloudMusic.UWP-Repacked](https://github.com/exp-3/CloudMusic.UWP-Repacked)（网易云音乐 UWP 去自动更新 + 故障修复重打包版）。
- 二维码生成使用了 Project Nayuki 的 [QR Code generator library](https://www.nayuki.io/page/qr-code-generator-library)（MIT License，详见 [`analysis_auth/qr/NOTICE.txt`](analysis_auth/qr/NOTICE.txt)）。
- 本项目仅供逆向工程学习与个人旧版客户端维护研究，不提供任何版权音乐资源、VIP 破解或官方客户端原包；请遵守网易云音乐用户协议及相关法律法规。
