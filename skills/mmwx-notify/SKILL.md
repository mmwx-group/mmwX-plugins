---
name: mmwx-notify
description: 在妙妙屋X里管理通知与公告——推送渠道(内置 Telegram、飞书、钉钉、Server酱、Bark、邮件、额外的 Telegram)的添加 / 修改 / 测试 / 删除,哪些事件要推送及阈值,给用户发公告(面板横幅 + TG 机器人推送、按套餐定向、编辑重推、删除)。当用户说"加个飞书通知""通知发到邮箱""测一下通知""服务器掉线没收到通知""别推登录通知""流量到 80% 提醒""发个公告""维护通知""只通知某个套餐的用户"时使用。
---

# 通知与公告(妙妙屋X)

两件事别混:**通知**是发给管理员的告警(服务器离线、超额等),**公告**是发给用户的消息。

## A. 推送渠道(发到哪)

1. `notify_channel_list`:渠道列表、可订阅的事件分组 `event_groups`、可加的渠道类型 `types`。每个渠道有 `enabled`、`configured`(参数是否齐全)、`params`(密钥已打码)、`events`、`last_error` / `last_ok_at`(最近一次发送结果)。
2. **内置 Telegram 是 `id=0`**,排在第一个,很特殊:
   - 只能用 `notify_channel_update` 改 `enabled` 和 `events`;
   - 它的 bot token / chat id 要用 `notify_config_set`(`telegram_bot_token` / `telegram_chat_id`)改;
   - 不能删,只能停用。
3. 新建:`notify_channel_create`(`type` + `params`,可选 `name`、`events`、`enabled` 默认 true)。各类型的 `params`(值一律是字符串):

   | type | params |
   |---|---|
   | `feishu` / `dingtalk` | `webhook`(必填,机器人地址)、`secret`(加签密钥,可选) |
   | `serverchan` | `sendkey` |
   | `bark` | `device_key`(必填)、`server`(自建服务器,可选)、`group`、`level` |
   | `telegram` | `bot_token`、`chat_id` |
   | `smtp` | `host`、`port`(空 = 按加密方式 587 / 465 / 25)、`security`(`starttls` 默认 / `tls` / `none`)、`username`、`password`、`from`、`from_name`、`to`(多个收件人逗号分隔) |

   启用状态下参数不全会被拒。
4. 测试:`notify_channel_test`(`id`,0 = 内置 Telegram)。**会真的发出一条消息**,先告诉用户。也可以不给 `id`、给 `type` + `params` 测还没保存的配置。失败时返回服务商的报错。
5. 修改:`notify_channel_update`(`id` + 要改的字段)。`params` 只给要改的几项,工具会和已保存的合并。
   - 密钥项(`webhook` / `secret` / `sendkey` / `device_key` / `bot_token` / `password`)读出来是打码的;**原样传回打码值 = 沿用原值**,不会被改成星号。
   - 换 `type` 时旧密钥不沿用,`params` 要给全。
6. 删除:`notify_channel_delete`(`id` > 0,`confirm: true`)。
7. `events`:这个渠道订阅哪些事件分组(取值见 `event_groups`,如 `server_offline`、`over_limit`);空 = 全部已开的事件。

## B. 通知设置(发不发、什么时候发)

**某类事件发不发由这里的全局开关决定,渠道只决定发到哪**。渠道订阅了某个分组,但这里的开关关着,照样不发。

1. `notify_config_get`:总开关 `notify_enabled`;各类事件开关(`notify_login`、`notify_server_offline`、`notify_over_limit`、`notify_package_expiring` …);阈值(`notify_traffic_threshold_percent`、`notify_package_expiring_days`、`notify_agent_long_offline_minutes`、`notify_server_tolerance_seconds`,以及 `probe_*` 线路质量、`forward_*` 转发告警、`server_resource_*` 资源告警);每日流量推送时间 `notify_daily_traffic_time` 与模板;内置 Telegram 的 token(打码)/ chat id;Telegram 代理 `telegram_proxy_url` / API 地址 `telegram_api_base`。
2. `notify_config_set`(`changes`:只放要改的键,键名同上)。后端整体覆盖,工具先读全量再叠上 `changes` 写回,不认识的键会报错并列出可用键。
   - 打码的 `telegram_bot_token` 原样写回不会改;要换 token 就给新的明文。
   - 改 `telegram_proxy_url` / `telegram_api_base` 会重启 TG 机器人。

### 「没收到通知」排查顺序

1. `notify_config_get`:`notify_enabled` 和对应事件开关开了没;阈值是不是设得太宽(比如离线容忍秒数)。
2. `notify_channel_list`:渠道 `enabled`、`configured`;`events` 有没有订这个分组;`last_error` 是什么。
3. `notify_channel_test` 发一条看通不通(会真发)。
4. Telegram 渠道报网络错误:主控连不上 Telegram,可以配 `telegram_proxy_url`(代理)或 `telegram_api_base`(自建 API 地址)。

## C. 公告(发给用户)

1. `announcement_list`:**只列没过期的**。字段:`id`、`type`、`title`、`body`、`package_ids`、`via_bot`、`via_miniapp`、`node_id`、`expires_at`、`bot_delivered_at`(TG 已推送时间)。
2. 发布:`announcement_save`(不给 `id`):
   - `body` 必填;`title`、`type`(`general` 公告 / `maintenance` 维护 / `sub_update` 订阅更新)。
   - `via_miniapp`(面板 / Mini App 横幅)和 `via_bot`(TG 机器人推送)**新建都默认 true**。`via_bot=true` 时机器人在 1 分钟内推给持有对应套餐的用户,**需 `confirm: true`**。只想挂横幅、不推 TG,就设 `via_bot: false`。
   - `package_ids`:只发给持有这些套餐的用户(`package_list` 的 ID);`[]` = 全体**有套餐**的用户(没有生效套餐的用户看不到)。
   - `expires_minutes`:多少分钟后过期,0 = 永不过期。
   - 发之前把正文、推送范围、是否推 TG 给用户确认。
3. 编辑:`announcement_save`(`id` + 要改的字段),没给的沿用原值。
   - **TG 已推出去的消息改不了**;要让 TG 用户看到新内容,加 `rebroadcast_bot: true`(需 `confirm: true`)重新推一条带「【更新】」前缀的新消息。
   - `node_id ≠ 0` 的是节点被墙 / 恢复时系统自动发的公告,只能改正文。
4. 删除:`announcement_delete`(`id`,`confirm: true`)。面板横幅立即消失,**TG 已推送的消息撤不回**。
5. 公告模板和被墙探测源的配置没有专用工具,见 `mmwx-api-fallback` 的「公告模板配置」。

## 注意

- 需 `confirm: true` 并先征得用户同意:`notify_channel_delete`、`announcement_save`(会推 TG 时)、`announcement_delete`。
- `notify_channel_test` 不要求 confirm,但会真发消息,别反复测。
- 渠道密钥、bot token 是机密,不要在回复里贴出来;读出来的打码值也不要试图还原。
