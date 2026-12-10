# 网易云音乐 UWP 1.4.1 改造工作区

全部新增源码、分析和构建产物保存在此目录。输入为上级目录的原始 `Cloud.Music.UWP.Repacked-1.4.1.0_universal.appxbundle`，不复用旧补丁 DLL，不修改原安装包。

原身份 x64 更新包位于 `dist/NeteaseMusic_3.1.0.22_x64.appxbundle`。双击这个 bundle 可走 Windows 更新安装流程。带 `test.appx` 的包使用单独的测试身份。本机安装和运行验收使用测试身份。

## 启动白屏的恢复入口

2026-12-06 用户报告原身份 1.4.1.0 偶尔启动后只有页面框架，需反复点击图标才能恢复。核对发现当前原版 DLL 与原始 bundle 完全一致。当天 00:16:24 留下部分初始化记录，00:16:42 新进程启动后于 00:16:44 记录初始化完成。具体停在哪一步尚未捕获。

白屏时可双击 [网易云音乐-重新启动.exe](dist/网易云音乐-重新启动.exe)。它结束当前 Windows 会话中属于原身份的网易云进程，等待退出后激活一次应用。运行会中断该版本正在进行的播放或下载，适合卡在白屏时使用。工具无需管理员权限，源码在 [restart_music.cpp](analysis_startup/restart_music.cpp)。

这是手动恢复入口，应用内部的启动问题尚未修复。使用独立测试身份连续验证了四次重新启动，签名后又验证一次，每次应用均记录初始化完成，原版播放进程保持运行。自动 UI 捕获工具超时，用户随后确认签名工具启动的测试窗口左侧菜单和主页内容正常显示。[验证记录](analysis_startup/restart-test-results.json) · [签名后验证](analysis_startup/signed-restart-test-results.json) · [本次观察](analysis_startup/observations.json)

## 第 22 版评论刷新与点赞修复验收

2026-12-07 核对原 UWP 请求头、社区及官网协议差异后，定位到第 21 版 WEAPI 点赞仍被判 `250`（设备安全风险）的直接问题：原请求的 HTTP `Cookie` 中带有 UWP 专属字段（`os=uwp; osver=...; appver=3.1.0; deviceId=...`，其中 `appver=3.1.0` 为重打包版本号，官方 UWP 历史上不存在），第 20/21 版将整条 `Cookie` 原样复制到了网页端 `/weapi/v1/comment/like` 与 `/unlike`，同时缺少 `Origin: https://music.163.com`；评论刷新 `/eapi/v1/resource/comments/*` 则缺少非空 `User-Agent`、内层 `__csrf` 及歌单线程前缀 `A_PL_0_`。

第 22 版（`--comment-profile 1`）修正如下：
- **WEAPI 点赞 / 取消赞**（[comment_http.cpp](api_research/native/comment_http.cpp)）：剥离复制到 `/weapi/` 的 `os`/`osver`/`appver`/`deviceId`，仅保留真实会话 Cookie（`MUSIC_U`、`__csrf`、`NMTID`、`__remember_me` 等），补齐 `Origin: https://music.163.com`、`Referer: https://music.163.com/` 与 `User-Agent: NeteaseMusicUWPRebuild/3.1.0`；验证网关（[comment_verify_gate.cpp](api_research/native/comment_verify_gate.cpp)）改为按解析后的 `MUSIC_U`/`__csrf` 核验会话一致性。
- **EAPI 评论区刷新**：对 `/eapi/v1/resource/comments/*` 补齐 `User-Agent: NeteaseMusicUWPRebuild/3.1.0`、将外层 `__csrf` 同步补入 EAPI 内层 `header`（保留精确 64 位 ID），并在 `IsThreadPath` 中补入歌单前缀 `A_PL_0_`。

**第 22 版真实账号实测全部通过。** 测试进程 `3.1.0.22` 现场诊断录得评论刷新 3/3、点赞 4/4、取消赞 4/4 全部返回 HTTP 200 / 业务码 200，0 次 250 拒绝，用户确认可用。测试包、原身份预览包及发布 `.appxbundle` 内的 `NeteaseMusic.dll` 与 `NcmModern.dll` 均已逐字节校验一致并通过签名验证。[第 22 版现场记录](analysis_comments/manual-action-live-22.json) · [多配置离线回归入口](api_research/native/comment_profiles_test.cmd)

## 第 20、21 版的 WEAPI 点赞

评论点赞和取消赞已采用 `/weapi/v1/comment/like` 与 `/weapi/v1/comment/unlike`。请求使用当前操作的 Cookie，正文包含原评论所属的 `threadId`、精确字符串形式的 `commentId`，以及同会话的 `csrf_token`。一次点击经原网络发送入口发送一次，成功后由旧客户端更新赞数。移植复用了工作区已有的 WEAPI 加密实现。[请求适配](api_research/native/comment_http.cpp) · [离线回归入口](api_research/native/comment_weapi_transport_test.cmd)

第 20 版现场确认实际发送协议为 WEAPI，网易云仍返回业务码 250，用户看到设备风险提示。应用交给网络层的请求没有显式 UA；Windows 网络层仍可能补充请求头。此次协议迁移没有通过线上点赞验收。[现场记录](analysis_comments/manual-action-live-20.json) · [Windows 请求头说明](https://learn.microsoft.com/en-us/uwp/api/windows.web.http.httprequestmessage.headers)

第 21 版在 WEAPI 请求缺少或具有空 UA 时补上本客户端标识 `NeteaseMusicUWPRebuild`。输入已含非空 UA 时使用其原值。诊断记录补入和解析状态，既有会话位描述迁移前的原 EAPI 请求。源码、包和测试日志均保存在当前 F 盘工作区。

**第 21 版的真实点赞仍返回 250。** 一次手动点击对应一次响应，诊断确认 WEAPI 转换成功、自身 UA 已补入且能通过 WinRT 解析，用户仍看到设备风险提示。补齐显式 UA 尚不足以恢复点赞；这些结果不能识别服务端具体采用的 UA 判断规则。运行 DLL 与发布包一致。[第 21 版现场记录](analysis_comments/manual-action-live-21.json)

25 项离线回归已通过，覆盖精确评论 ID、两条评论独立的点赞状态、点赞与取消赞后的刷新、缺失及空 UA 补齐、已有 UA 保留，以及各种失败时单次发送。两个版本的真实账号操作均未通过点赞验收。[本地测试结果](analysis_comments/weapi-transport-test-21.log)

## 评论刷新和点赞

第 18 版记录到一次真实点赞。网易云收到请求后返回业务码 250，没有附带客户端能识别的完整验证信息。该请求的 HTTP Cookie 和 EAPI 内层属于同一登录会话。Cookie 含有网易云签发的 `__csrf`，内层缺少有效值。脱敏记录见 [第 18 版现场结果](analysis_comments/manual-action-live-18.json)。

第 19 版在用户点击点赞或取消赞时，将本次请求 Cookie 中的 `__csrf` 补入同一会话的 EAPI 内层。操作仍由原客户端向原接口发送一次。网易云返回成功后，客户端才更新已赞状态和赞数。社区实现也从同一会话的 Cookie 取这个字段。[请求构造代码](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/util/request.js#L390-L425)

使用[离线回归测试](api_research/native/comment_click_transport_test.cmd)可复现完整操作。模拟服务端接受点赞后，单独刷新该评论，得到 `liked=true`、赞数 42；取消赞后再次刷新，得到 `liked=false`、赞数 41。独立解析发送内容核对了超过 `2^53` 的评论编号。模拟服务端明确返回 250 时，实际只收到一次请求，赞数保持原值。

**真实账号的点赞仍失败。** 第 19 版测试进程记录到两次点赞响应，均被网易云拒绝。最后一次请求内外的 `MUSIC_U` 和 `__csrf` 分别一致，返回 HTTP 200、业务码 250，用户看到设备安全风险提示。两次响应均未识别到可用的验证信息。第 19 版修复了请求字段遗漏，未通过线上点赞验收。[第 19 版现场结果](analysis_comments/manual-action-live-19.json)

2026-12-03 复核了网易云官网歌曲页的 `comment-update` 处理函数。它收到 250 时显示服务端消息，缺省提示为“点赞异常”；该分支没有开启验证的步骤。原 UWP 对同一条评论有请求进行中的标记，一次正常的命令调用只走一个写请求。现场快照汇总了两次响应，未记录每次点击，不能据此认定一次点击发了两次。后续如取得网易云针对该请求发出的验证指引，可再核对客户端是否支持。[网易云官网歌曲页脚本](https://s3.music.126.net/web/s/pt_song_index_7b01779146ea6d788fc29e7595d82870.js)

同日进一步核对了 HyPlayer 当前引用的 provider 和 SPlayer 的 Rust API 实现。两者评论点赞均使用 WEAPI v1。原 UWP 使用 EAPI v1，双方的传输协议有差异。源码对照证明了该差异，对当前账号换用协议后的结果尚无实测。[固定提交及接口记录](analysis_comments/protocol/comment-like-current-sources-20261203.json)

官方开放平台无需登录的目录返回了 370 篇含正文的文档。其中评论相关功能包括读取、发布和回复，已解析的路由中未出现评论点赞替代接口。结果仅覆盖此次公开目录。Enhanced 的 issue #60 另有用户报告评论点赞返回 250，作者自述网页和手机可用；该报告没有证明与当前账号同根因，也没有展示经验证的修复提交。[官方目录路由记录](analysis_comments/protocol/official-api-catalog-20261203.json) · [社区问题记录](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/issues/60)

测试用户在独立安装的第 15 版复现了点赞时的“未知错误”。同次操作中，列表读取返回业务码 200，点赞返回 HTTP 200、业务码 250。网易云把具体原因放在 `msg` 中，旧版界面读取 `message`。第 16 版把原消息交还界面，用户确认看到了网易云的设备安全风险提示和代码 250。服务器拒绝的点赞保留失败状态。

第 17 版在刷新与点赞成功回调重叠时按评论当前的 `liked` 状态更新计数。热门与最新评论组共享同一行对象时，一个成功回调只计一次。点赞和取消点赞各只发送一次，操作结果由原接口返回。

点赞和取消点赞都从选中的评论行取得线程与 64 位评论 ID。行内缺少线程时，须核对资源类型和编号才能借用页面的线程。已加载的非分页评论页在能逐行确认归属时，手动刷新从首屏游标开始，成功才替换旧评论；失败保留原行、总数和“还有更多”状态。首次加载、显式分页及无法确认的集合沿用原逻辑。异步完成时按原资源类型与编号复核；动态线程还有发布者维度，本轮实测覆盖歌曲评论。

第 17 版现场手动刷新返回 HTTP 200、业务码 200，用户确认评论显示正常。同期记录的一次点赞返回 250，原始签名请求的身份字段包含 `MUSIC_U`，没有 `MUSIC_A`。该现场证据与此前 QQ 重登时的匿名 cookie 复用症状不同。客户端无法从这个返回码推断服务端采用的全部设备风险信号。

现场复现与修复后的反馈记录分别在 `analysis_comments/initial-user-repro.json`、`analysis_comments/error-ui-live-16.json`。公开评论首页、下一页与重新刷新首页的核对结果在 `analysis_comments/protocol/native-get-read-probe.json`，回归测试在 `analysis_comments/diagnostics/comment-http-test-results.json` 和 `analysis_comments/like-count-test-result.txt`。

第 17 版的现场记录是 `analysis_comments/manual-refresh-live-17.json` 和 `analysis_comments/manual-action-live-17.json`。刷新失败保留旧列表、迟到响应和点赞目标配对的机器码测试在 `analysis_comments/patch-test.log`。

## 第 18 版的官方安全验证

网易云返回评论点赞或取消点赞错误时，如果同一响应包含可核对的官方验证页或完整验证参数，已登录用户可以选择“打开官方验证页”或“获取验证二维码”。二维码在本机生成，用户用网易云音乐 App 扫码后，可点击“查询结果”。只有服务端确认验证成功，窗口才显示通过。完成验证后，是否再次点赞由用户决定。

仅含错误文字的 250 会继续显示原文。第 17 版现场记录能确认设备风险提示和请求内层有登录身份，当时没有采集验证字段，也不能从那次签名体的 CSRF 缺失推断服务端的判定原因。第 18 版的脱敏诊断另外记录了请求显式 HTTP Cookie 的字段存在位、能否与原签名会话比较，以及是否收到了完整验证指令。两个层面都未观察到的值用空值表示。

本轮使用模拟响应运行了真实 WinRT 发送路径的端到端测试，覆盖只有 `msg` 的拒绝、有效验证、账号变化和重复读取。运行包和发布包内的应用 DLL 已逐字节校验。实际账号完成验证后能否点赞仍取决于网易云。

[社区点赞接口文档](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/public/docs/home.md#L1848-L1883) · [验证接口文档](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/public/docs/home.md#L4489-L4525) · [测试源码](api_research/native/comment_verify_gate_test.cpp)

## 当前证据与待完成项

| 目标 | 已有证据 | 仍需完成 |
|---|---|---|
| 播放列表超过 1000 首 | 70 处经过语义核查的常量统一至 100000；保留原生详情分批加载；新增真实权限补齐后，实际 UWP 收到全部 3006 条权限；用户确认当前账号建立 2908 首队列，最后一首正常播放 | 已完成当前 x64 运行验收，实际可播放数由服务端账号权限决定 |
| 默认 HTTP 改 HTTPS | 主 API 基址、两个默认图片主机、找回密码与 QQ 分享地址均采用 HTTPS，测试包已收到 HTTPS API 成功响应 | 运行时由服务端提供的媒体地址仍遵循响应内容 |
| QQ 二次登录 | 已在正确的原生 WebView 调用边界清理旧音乐会话并跳过旧字典重新注入；用户首轮登录及不重启、不清数据的退出后再次 QQ 登录均成功；实际 WebView 为 SameThread | 不是对所有服务器风控原因的承诺；自然过期后的长期观察尚未进行 |
| 登录 token 刷新 | 首个符合条件的响应可触发后台刷新，进程运行期间同一会话有六小时冷却。客户端优先选取与刷新凭据匹配的地址，只有普通登录和 CSRF cookie 时采用官网的网页刷新协议。换发的访问凭据经原 CookieService 写回 | 第 11 版实测收到 QQ 成功回调，能读到 `MUSIC_U`，三个刷新地址均无可绑定的 `MUSIC_R_U`。第 11 版原生刷新和第 12 版沿用同一登录态的网页刷新均返回内层 `bizCode=400`，均未下发新 token。此次 QQ 会话自动续期未通过验收 |
| 新登录 API | 依用户 2026-12-02 指示暂不纳入当前交付；相关实验源码保留在分析目录，已从当前构建和登录入口移除 | 当前集中完成 token 刷新，不继续扫码登录实验 |

## 访问凭据已经过期时

第 14 版在原客户端收到读取请求的结果时检查业务码。当前覆盖 7 个已确认的只读接口，包括“我喜欢”的歌曲、用户歌单、歌单详情、云盘、每日歌曲推荐、歌单权限和播放地址。HTTP 200 的响应正文里也可能包含业务码 301。

原请求带有同一账号的登录身份，且该会话仍有服务端签发并绑定到刷新地址的有效凭据时，一次明确的未认证响应可以立即触发恢复。客户端检查服务端的换发结果，用返回的登录 cookie 和 CSRF 凭据重新构造这条只读请求，成功后将响应及更新后的会话交给旧客户端。查询、读歌单和音乐播放的授权判断仍由服务端执行。

| 手动构造的情形 | 首次业务码 | 刷新请求数 | 读请求总数 | 最终业务码 |
|---|---:|---:|---:|---:|
| 访问凭据失效，刷新凭据有效 | 301 | 1 | 2 | 200 |
| 访问与刷新凭据均失效 | 301 | 1 | 1 | 301 |
| 访问凭据失效，缺少刷新凭据 | 301 | 0 | 1 | 301 |

本表使用本地模拟签发方和测试账号标识。另有一次无账号的真实云盘读取，服务器返回 HTTP 200 和业务码 301，客户端识别后将未登录错误交回原程序。第 11、12 版的 QQ 实测发生在账号仍可使用时，QQ 成功回调没有观察到可绑定的刷新凭据。真实 QQ 自然过期后的换发仍缺少服务端实证。

复核用的测试结果在 `api_research/native/expired_request_test_results.json`。GitHub 文档与独立实验的链接在 `api_research/expired-session-sources.md`。

在本目录运行以下命令即可复现。第一条命令编译并运行本地过期测试。第二条命令向网易云云盘接口发起一次不含账号凭据的只读请求，用于核对服务端的未登录返回格式。

```powershell
.\api_research\native\expired_request_test_build.cmd
.\api_research\native\expired-test-build\expired_request_test.exe --probe-logged-out
```

## 构建

目前只修改并验证原 bundle 中的 **x64** 应用。不会把未修改的 ARM/x86 包标成已修复版本。

```powershell
# 在本目录执行；只构建，不安装。
python .\build.py --test-identity --version 3.1.0.22 --comment-profile 1
# 同一构建的 DLL 用于原身份及其资源 bundle。
python .\build.py --skip-native-build --version 3.1.0.22 --comment-profile 1
python .\build_x64_bundle.py .\dist\NeteaseMusic_3.1.0.22_x64_modern-preview.appx --bundle-version 2026.1207.0.22
```

构建脚本每次从原始 bundle 重新读取文件，校验整个 bundle 和原 DLL 的 SHA-256，再应用具有原字节断言的补丁。打包内容来自原包的明确文件清单，额外加入 `NcmModern.dll` 和本地二维码库的 MIT 许可。抓包、证书私钥、旧数据库和分析文件不会混入包内。

当前构建依赖本机的 Python、Visual Studio C++ 工具链、Windows SDK、上级目录原有的签名证书。`build_native.cmd` 使用 UWP `/MD` 运行库；manifest 最低 VCLibs 版本为本机已验证的 `14.0.33519.0`。

输入指纹：

```text
bundle SHA256: 769344a900cf88ee2c6fa7cdea2c5794d34c0e3963cec969ae2b60efdf76ab7a
x64 DLL SHA256: 77e278099fd7ecbcce0acc3578d60ec28a2879e84d0bfd47797261f9d306b4d1
```

每个包旁边的 `.report.json` 记录该次构建的全部常量改动、PE 改动、原始与产物指纹及 staging 路径。当前运行情况以实测记录为准，成功编译和签名验证不代表功能验收完成。

## 关键代码与证据

- `patchlib.py`：基线校验及 HTTPS 冻结字符串补丁。
- `analysis_playlist/playlist_patch.py`、`playlist-patches.json`、`playlist-review.json`：70 处播放/追加/队列/缓存范围补丁及逐函数证据。
- `native_hook.py`：新增独立权限的 PE 区段、原生导入与 chained unwind；保留原 .NET Native P/Invoke 调用和返回地址。
- `analysis_auth/auth_hook.cpp`：新登录导航清理及原生 COM 分派。
- `api_research/native/refresh_*.{h,cpp}`：刷新协议、状态机与响应回写。
- `api_research/native/refresh_grant.cpp` 管理精确限定于刷新地址的服务端 cookie。系统 cookie 容器保存原值，绑定信息确保刷新只使用同一账号的凭据。
- `runtime-playlist-complete-7.json` 记录应用进程实际收到的全部 3006 条歌曲权限。`runtime-qq-repeat-login.json` 记录同进程 QQ 复登时的清理和导航次数。
- `runtime-refresh-qq-relogin-11.json` 记录第 11 版 QQ 重登后的授权回调、刷新地址凭据检查和服务端结果。快照时间为台北时间 2026-12-02 01:25:06。
- `runtime-refresh-web-12.json` 记录同一登录态的网页刷新结果。服务端返回 22 个日志和反馈 cookie，其中 `MUSIC_A_T` 和 `MUSIC_R_T` 各 11 个。
- `analysis_playlist/final-test-results.txt`：13 项机器码及 PE 测试结果。
- `analysis_playlist/live-queue-2570-evidence.json`：真实队列与公开歌单逐 ID 的顺序及权限对照。
- `analysis_auth/previous-cc-session-review.json`：此前同项目 Claude Code 讨论的脱敏复核。旧讨论作为参考，不替代本轮验收。

## 运行诊断

```powershell
python .\read_test_diagnostics.py
```

该脚本仅寻找 `1F8B0F94.122165AE053F.RebuildTest` 的测试进程，读取我们自己 DLL 导出的固定计数及状态位，不执行远程代码，不读取 cookie、token 或原安装的内存。输出为 `runtime-diagnostics.json`。

本机系统使用 `127.0.0.1:10808` 代理。原安装已有回环豁免，新的测试身份最初没有。已为测试身份单独补齐该设置，之后用户确认公开歌单成功加载。未改全局代理或证书验证设置。

原生分页只改变客户端的加载与队列限制；每首歌的真实播放权限仍应来自服务端。刷新接口用于延续有效会话，不能将已被服务器撤销的会话重新变为有效；失效后需要重新登录。
