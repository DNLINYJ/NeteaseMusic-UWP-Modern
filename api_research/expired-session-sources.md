# 网易云登录态过期后的恢复证据

查阅日期为 2026-12-02。第 11 版与第 12 版的本地请求都发生在账号可正常访问歌曲时。下列公开材料可用来设计失效后的处理和测试。

| 来源 | 能确认的范围 |
|---|---|
| [维护版接口文档，第 210–216 行](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/public/docs/home.md#L210-L216) | 需要登录的接口可能在没有收到会话 cookie 时返回业务码 301。该结果说明此次请求未获认证。单条 301 无法区分服务端主动失效、本地 cookie 缺失和缓存。 |
| [网易云音乐官网的请求分发脚本](https://s3.music.126.net/web/s/core_bed3a891fcb580c670f4f4c1580f79b0.js) | 按 UTF-8 解码后的字符位置约 84449，业务响应分发器判断 response.code 为 301，并在对应窗口处理函数可用、路由未排除时调用 showKickoutModal，然后继续分发响应。该分支本身没有触发自动重放。脚本 SHA-256 为 6b7f21e57f9f4a35001dd081cf8f145bccccec83d5cf855e501bb66cefa9e19e。 |
| [刷新文档，第 356–360 行](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/public/docs/home.md#L356-L360) 与 [实现，第 3–19 行](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/module/login_refresh.js#L3-L19) | 封装向网易云的刷新接口提交现有会话，外层 200 后转交响应 cookie。没有定义所有过期 QQ 会话都能换发。原项目维护者也说明应接收并保存服务端的新 cookie。[维护者回复](https://github.com/Binaryify/NeteaseCloudMusicApi/issues/89#issuecomment-323757202) |
| [第三方 Go 客户端的返回结构和实测注释，第 214–239 行](https://github.com/chaunsin/netease-cloud-music/blob/77f510b48f9f7956f83fcf7fe8bdb348ae6ab92b/api/weapi/login.go#L214-L239) | 响应另有 bizCode。作者实测缺少 MUSIC_R_U 时出现内部 400。注释中对其他数值含义的说明是作者推测。 |
| [Campanula 维护者 2026-10-08 的现场报告，第 4 节](https://github.com/campanula-music/campanula/issues/14#issuecomment-6063317872) | 两次真实网易云登录使用短信和网易云 App 扫码。其 cookie 里 MUSIC_U 和两个刷新路径下的 MUSIC_R_U 均被标为 180 天有效。会话有效期间，刷新确实返回了新 MUSIC_U 和新 __csrf。报告明确没有测到自然过期后恢复。退出还会使同一设备下的旧凭据和续期凭据一同失效。因此不能用主动退出模拟自然过期，也不能把这次短信或扫码结果用于断言 QQ 会签发同样的凭据。 |
| [2022 年维护者对旧扫码失败的回复](https://github.com/Binaryify/NeteaseCloudMusicApi/issues/1421#issuecomment-1090011950) | 当时观察到能请求会员歌曲的扫码 cookie 仍可能被刷新接口拒绝。与 2026 年独立现场结果对照，登录方式或年代不同均可能有不同结果。两项研究均未验证旧 UWP 的 QQ 过期会话。 |
| [QQ 互联官网的授权和续期文档，Step 2–3](https://wiki.connect.qq.com/%E4%BD%BF%E7%94%A8authorization_code%E8%8E%B7%E5%8F%96access_token/) | QQ 的服务端刷新面向注册网站应用，需要该应用的 appid、appkey 和 QQ 实际签发的最新 refresh_token。QQ 返回自己的 access_token、有效期和下一枚 refresh_token。这份契约没有为网易云客户端提供从 QQ 令牌构造 MUSIC_U 的转换。 |

**本项目的验收条件。** 先记录一个原本已认证的只读业务请求收到确切的未登录结果，保留同一账号且仍有效的网易云刷新授权。触发一次刷新，核对服务端签发新 MUSIC_U、客户端保存成功、再次执行同一只读请求恢复业务成功及原账号。如果原请求有副作用，应由调用方按其幂等性决定是否重试。若刷新授权本身也已过期、已撤销或从未签发，结果应保留为需要用户重新授权。

当前没有一手资料证明本项目实测的 QQ 会话在未获刷新授权的前提下可以在自然过期后静默恢复，也没有公开资料证明带两个等长 180 天有效期 cookie 的样本必然存在一个先后过期的窗口。服务端可独立于本地过期时间撤销会话。测试夹具能够验证捕获失效、刷新、回写和重试的客户端因果链；真实换发仍需符合条件的服务端会话。
