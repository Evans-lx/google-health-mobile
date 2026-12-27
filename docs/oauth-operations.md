# 两层授权排查与验证

## 先定位出错的请求

`POST /mcp` 先校验客户端 Bearer，再调用 Google 工具。服务发出的 HTTP 401 表示第一步未通过。Google 侧拒绝会在工具执行阶段报错。只读状态查询读取已保存的 Google 授权信息，单看 `connected` 无法验证 Google 刷新是否成功。

| 观察结果 | 含义和下一步 |
| --- | --- |
| 首次请求超时，或是 HTML 加载页 | 先无凭证调用 `GET /health`，确认收到服务自己的 JSON，随后再调 MCP。比较两次 `started_at`，确认是否换了进程。 |
| MCP 401 | 有失效 Bearer 时，响应的 `WWW-Authenticate` 包含 `error="invalid_token"`。检查客户端是否向 `/oauth/token` 发起刷新。缺少凭证时不附加这个错误。 |
| 令牌端点 400、`invalid_grant` | 查对应日志类别。已轮换、过期或无效的刷新令牌不能继续使用。仅在确认没有更新的可用凭证时重新连接受影响的客户端。 |
| 存储不可用，HTTP 503 | 保留已有授权。按 `Retry-After` 退避，恢复后再验证。若先前的响应丢失，先检查凭据库中的最新状态，避免并行刷新。 |
| Google 请求被拒 | 检查 `google_refresh` 与 `google_api`。先确认 Google 授权有问题，再考虑重新连接 Google。 |

## 存储和到期时间

- Render 必须配置 `DATABASE_URL`。动态客户端保存在 `mcp_oauth_clients`，一次性授权码摘要保存在 `mcp_oauth_codes`，两种令牌的摘要保存在 `mcp_oauth_tokens`，Google 凭证的 AES-GCM 密文保存在 `oauth_tokens`。服务不需要更换原有数据库或加密密钥。
- 授权码有效 5 分钟。第一层访问令牌有效 1 小时，刷新令牌有效 30 天且只可使用一次。数据库事务将消耗旧凭证、校验绑定和写入新凭证一并提交。过期的摘要在初始化清理时保留最多一天的回溯窗口，以便区分近期过期和查无记录。过期凭证始终不可用。
- Google 访问令牌到期时间见状态结果顶层 `expires_at`。读取实际数据时会按需刷新，同一用户的并发刷新会合并。第一层的到期时间在 `mcp.expires_at`。`mcp.auth_method` 为 `oauth` 才能验证第一层刷新，旧版静态服务凭证会显示 `service_token` 且没有到期时间。
- `mcp.storage` 为 `postgres` 才能跨进程保留两层授权。非 Render 的本地开发模式可在没有数据库时运行，MCP 记录仅保存在内存中，Google 凭证使用加密文件。

## 排查日志

服务只记录固定事件名、操作和结果。不要记录请求或响应正文、认证头、完整回调地址、凭证、个人标识、健康数据或数据库连接串。托管平台的日志有保留期，旧版没有细分类别。没有日志无法反推失效原因。

| 操作 | 可用线索 |
| --- | --- |
| `bearer` | `valid`、`legacy` 表示通过。失败可分为 `missing`、`malformed`、`expired`、`unknown`、`binding_mismatch`、`unavailable`。 |
| `code`、`refresh` | `success` 只证明服务端已将响应交给网络栈。客户端还要保存新凭证。关注 `client_mismatch`、`missing_client_id`、`unknown`、`expired`、`cancelled`、`response_lost` 和 `unavailable`。 |
| `google_refresh` | `success` 表示取得可用凭证。`invalid_grant` 是 Google 拒绝刷新授权。`rejected` 和 `unavailable` 分别表示其他拒绝和暂时无法完成操作。 |
| `google_api` | `retry_after_401` 表示准备刷新并重试一次，`rejected` 表示最终仍被拒绝。 |

公共客户端使用 `token_endpoint_auth_method=none`，刷新请求携带原客户端的 `client_id`、`grant_type=refresh_token` 和凭据库中的当前刷新令牌。发给本服务的范围限于 `health.read`，资源使用发现文档中的 MCP 地址。每条连接仅允许一个刷新请求在途。服务能在提交前检测到断开时回滚。若事务已提交而响应未送达，服务无法确认客户端是否收到或保存了新值，旧令牌仍会被拒绝。不要反复提交同一旧令牌。

## 验收

1. 保持原连接不变，调用 `google_health_status` 以及一个已知日期的只读数据。记录 UTC 时间、是否成功、`mcp.auth_method`、`mcp.storage`、两层到期时间及 `mcp.server_started_at`。无需记录实际健康数值。
2. 等待实例自然休眠或完成正常部署。用同一连接复测。进程启动时间变化但第一层到期时间相同，说明原访问凭证跨进程仍有效。单凭等待时间不能证明发生了重启。
3. 首次访问凭证过期后再读取数据。相同连接仍然成功且第一层到期时间前移，才能验证该客户端续期。若客户端另行发起了新授权，应从新授权后重新计算。
4. 对目标客户端连续七天每天早晚各测一次。单独记录超时、HTTP 401、刷新失败和工具层错误。另一客户端的成功不能抵扣目标客户端失败。
5. 本地可运行 `npm run check`。设置 `TEST_DATABASE_URL` 指向独立的本机测试库（库名以 `google_health_test` 开头）即可运行 PostgreSQL 集成测试。测试会在随机隔离的 schema 内模拟写入失败并清理。切勿传入生产库。

参考 [Google Health 日汇总限制](https://developers.google.com/health/aggregate-data)、[Render 免费实例休眠](https://render.com/docs/free)、[Neon 计算资源休眠](https://neon.com/docs/introduction/scale-to-zero)、[Bearer 错误响应](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1)和 [OAuth 刷新安全建议](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14)。
