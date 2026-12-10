# 评论协议对照

2026-12-03 在公开歌曲 186016 上进行无账号只读测试。保存的记录只有路由、状态、条数、类型及聚合比较。复现命令为 `python read_comments_probe.py`。

| 测试 | HTTP / 业务码 | 最新 / 热门 | 分页核对 |
|---|---|---:|---|
| UWP `/api/v1/resource/comments/get` 首页 | 200 / 200 | 5 / 15 | `resourceType=4`、数值 `resourceId=186016`，顺序与具名歌曲线程完全一致 |
| 同接口下一页 | 200 / 200 | 5 / 0 | `offset=5`、`beforeTime=上页末项时间`，与首页重叠 0 条 |
| 将 `offset`、`beforeTime` 重置为 0 | 200 / 200 | 5 / 15 | 回到首页，本次采样重叠 5 条 |

上述响应的 `Cache-Control` 均为 `no-cache, no-store`。一次短时采样无法判断有新评论时的更新时间，也不能排除客户端的 UI 状态或请求排序错误。客户端处理后续页时应保留之前呈现的首页热评。对应原始聚合记录为 `native-get-read-probe.json`。

维护版[歌曲评论模块](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/module/comment_music.js#L4-L14) 接受资源 ID、limit、offset、beforeTime。[新评论模块](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/module/comment_new.js#L5-L35) 使用 threadId、pageNo、pageSize 以及随排序方式变化的 cursor。真实的 v2 按时间排序响应在 data 下返回 comments、hasMore、字符串 cursor。v1 的 comments、hotComments、more 位于顶层。v1 正确使用原七个参数时可用。早期对照 `initial-read-probe.json` 中发给 /get 的 400 来自使用了另一接口的字段，不能作为 /get 故障证据。

维护版[点赞模块](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/module/comment_like.js#L5-L18) 使用 WEAPI 的 `/api/v1/comment/like` 或 `/api/v1/comment/unlike`，字段为 `threadId`、`commentId`。该模块直接传递收到的 cid，并未要求它必须是 JSON 数字或必须是字符串。资源类型展示层的歌曲类型 0 会映射成线程前缀 `R_SO_4_`。动态则沿用服务端提供的完整 threadId。[类型映射](https://github.com/NeteaseCloudMusicApiEnhanced/api-enhanced/blob/23d9e9d7ee5dfeccfc3b15916ccd9da1f76d3ea4/util/config.json#L2-L10)。

本次歌曲首页的五个最新 commentId 均超过有符号 32 位，其中四个超过无符号 32 位。请求应全程保留精确十进制 ID。宽度观测本身不能证明旧版本存在截断。原程序的 EAPI 路径与维护版 WEAPI 存在协议差异，本次研究没有向服务端发出点赞或取消点赞，不对具体账号的写入结果或两个传输方式是否等价作结论。
