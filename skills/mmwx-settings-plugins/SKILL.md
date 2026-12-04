---
name: mmwx-settings-plugins
description: 读写妙妙屋X的运维类系统设置(agent 自动升级、采集 / 上报间隔、合并订阅、短链接开关、订阅输出格式、第三方客户端协议过滤、证书指纹、外部节点下发、转发内网终点、节点名倍率 / 流量前缀、静默模式、普通用户权限、订阅域名用户入口、更新走 CDN、agent 日志、分享文案模板),以及插件的查看、启用 / 停用、日志、设置、卸载。当用户说"开 agent 自动升级""上报间隔改一下""开合并订阅""关短链接""订阅改成 json""Surge 下发 VLESS""节点名显示剩余流量""开静默模式""普通用户能看哪些页面""插件报错了""启用这个插件""改插件设置""卸载插件"时使用。
---

# 系统设置与插件(妙妙屋X)

## A. 系统设置

只有下面 17 项运维类设置能经 MCP 改。外观(壁纸、logo、主题、品牌等)和安全类(安全设置、白名单、强制加密、主控 / Agent 地址、API 令牌、外部 HTTPS)不在这里,安全类经 `api_call` 也改不了,请用户在网页端操作。

1. `system_setting_get`(`name`):**改之前先读**当前值。
2. `system_setting_set`(`name` + `value`,`value` 里只放要改的字段)。后端整体覆盖的设置,工具会先读当前值把没给的字段补齐;标了「必填」的字段必须给;标了 confirm 的要 `confirm: true`。

| name | 字段 | 说明 | confirm |
|---|---|---|---|
| `agent-auto-upgrade` | `enabled`、`window_start` / `window_end`(0-23 点,主控本机时间,可跨零点) | 在时段内一台一台把 agent 升到最新;第一台失败停手 24 小时。升级会重启 agent 和它托管的 xray | 要 |
| `intervals` | `speed_collect_interval`(≥1)、`traffic_collect_interval`(≥10)、`traffic_check_interval`(≥10,重启生效)、`heartbeat_interval`(≥5,重启生效)、`report_interval`(1-60,热生效),单位秒 | 上报间隔会同步给所有 agent;调大面板更新变慢,调小加重主控负载 | 要 |
| `merged-subscription` | `enabled`(必填) | 合并订阅:一条链接 = 用户名下全部生效套餐 | — |
| `short-link` | `enable_short_link`(必填) | `/x/` 短链接总开关;**关掉后所有短链接订阅立即失效** | 要 |
| `subscription-output-format` | `subscription_output_format`(必填,`yaml` / `json`) | Clash 订阅输出格式 | — |
| `client-protocol-filter` | `miu`(`official_only` / `all`)、`snell_v6` / `anytls_reality` / `tailscale`(`auto` / `official_only` / `all`)、`surge_vless`(`off` / `all`) | 只有部分客户端认的协议怎么下发;官方客户端(UA 带 MeowX 或链接带 `?t=meowx`)任何口径都照发。Miu 设 `all` 时官方 mihomo 会整份拒载;Surge 开 VLESS 前确认用户 Surge 都升级了 | — |
| `ca-cert-no-pin` | `enabled`(必填) | 公共 CA 证书的节点在订阅里不钉证书指纹,续期后客户端不用重拉订阅;自签照旧钉 | — |
| `external-nodes-deliver-to-users` | `enabled`(必填) | 外部节点下发给普通用户时不再过凭据检测 | — |
| `forward-allow-private-terminus` | `enabled`(必填) | 允许转发终点用内网 / 保留地址(默认拦截,防 SSRF);改后后台重推全部转发链 | 要 |
| `node-name-multiplier-prefix` | `enabled`、`left`、`right` | 倍率 ≠ 1 的节点名前拼「左分隔符 + 倍率 + 右分隔符」 | — |
| `package-node-traffic-name` | `enabled`、`traffic_mode`(`remaining` / `percent` / `none`)、`expire_mode`(`days` / `date` / `none`) | 订阅节点名里追加剩余流量 / 有效期 | — |
| `silent-mode` | `silent_mode`、`silent_mode_timeout`(分钟,默认 15) | 面板对外一律 404,只有最近 N 分钟拉过订阅的用户 / IP 能打开;主控重启后前 N 分钟不拦 | 要 |
| `user-permissions` | `pages`(`subscription` / `generator` / `templates` / `subscribe-files` / `custom-rules` / `nodes` / `forward`)、`quota_template` / `quota_override` / `quota_subscribe`、`routed_outbound_enabled`、`quota_routed_outbound`、`daily_limit_routed_outbound`、`package_overlay_enabled` | 普通用户能看的页面和配额(全局默认,套餐里还能单独设) | — |
| `subscription-domain` | `portal_enabled`、`master_user_login_disabled` | 读取 = 订阅域名诊断(DNS、证书、Nginx);写入 = 订阅域名兼做用户登录入口 / 禁止普通用户在主控域名登录。会改写主控 Nginx 并重启 TG 机器人 | 要 |
| `update-cdn` | `enabled`(必填) | 主控 / agent 更新包走 CDN 加速,关了直连 GitHub | — |
| `agent-log` | `agent_log_enabled`(必填) | agent 交互高频日志,排障时临时开,同步给所有在线 agent | — |
| `redeem-template` | `redeem_template`(必填,空 = 恢复默认) | 建用户后「复制分享文案」模板,占位符如 `{主控域名}` `{用户名}` `{密码}`;读取会返回占位符当前取值 | — |

**静默模式要特别小心**:开启后面板对外回 404,**MCP 入口也可能一起被挡掉**,管理员自己也可能进不去。开之前和用户确认他知道怎么进来(在有效期内先从自己的 IP 拉一次自己的订阅),并说清 MCP 之后可能连不上、要关只能回网页端。

订阅域名本身在网页端「主控地址」里填(MCP 不能改);填好后让主控自动写 Nginx 见 `mmwx-api-fallback`。

## B. 插件

1. `plugin_list`:每个插件的 `id`、`version`、`status`(`enabled` / `disabled` / `error` / `needs_consent`)、`error` / `last_error`、`fail_count`、`signed_by`(`official` 官方 / `developer` 开发者 / 空 = 未签名)、`permissions`(声明的权限)与 `granted`(已授予)、`has_settings`。返回 `disabled_by_env=true` = 主控设了 `MMWX_DISABLE_PLUGINS`,所有插件都不会加载。给 `id` 看单个插件的完整 manifest。
2. **启用**:`plugin_set_enabled`(`id`,`enabled: true`,`confirm: true`)。启用 = **同意并授予 manifest 里声明的全部权限**,并在主控上加载它的代码。启用前把 `permissions` 和签名来源讲给用户听,未签名的尤其要提醒。`status=needs_consent`(升级后要了新权限)也是用它同意。
3. **停用**:`plugin_set_enabled`(`enabled: false`),不需要 confirm。
4. **报错 / 被熔断**:`plugin_logs`(`id`,`limit` 默认 200、最多 1000),新的在前;加载失败、熔断停用、设置保存后 `onChange` 出错都记在这里。
5. **设置**:`plugin_settings_get` 看 `schema`(类型 / 默认值 / 必填)和当前 `values`(password 类打码)。`plugin_settings_set`(`id` + `values` 只放要改的项),工具先读再合并;打码的 password 原样写回 = 不改;按 schema 校验,必填项不能空。保存后插件会收到 `onChange`。
6. **卸载**:`plugin_uninstall`(`id`,`confirm: true`)。连同设置、存储的数据(KV / 文件)和日志一起删,**不可恢复**。只是暂时不用就停用。
7. 安装插件包、信任未签名插件、开发会话**不提供**(`api_call` 也拒),请用户在网页端操作。

## 注意

- 需 `confirm: true` 并先征得用户同意:`system_setting_set`(表里标「要」的那几项)、`plugin_set_enabled`(启用)、`plugin_uninstall`。
- 改设置前先 `system_setting_get` 读出当前值告诉用户「从什么改成什么」。
