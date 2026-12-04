---
name: mmwx-api-fallback
description: 妙妙屋X的专用 MCP 工具没覆盖某个功能时,用 api_routes 找主控 REST 接口、用 api_call 兜底调用——先 GET 看形状、整体覆盖的接口先读全量再改、非 GET 要确认、拒绝名单与上传限制;附规则集 CRUD、入口按时段上线、公告模板配置、移除分享不合规项、从入站摘掉一个用户凭据、订阅域名自动写 Nginx 等例子。当专用工具里找不到要做的操作,或用户说"没有这个工具""面板里能点但你做不了""规则集""rule-providers""入口按时段上线""公告模板"时使用。
---

# 通用接口兜底:api_routes + api_call(妙妙屋X)

**先找专用工具**。专用工具会替你补齐参数、先读后合并、做二次确认;`api_call` 只是把请求原样发给主控,出错代价更大。专用工具确实做不了时才用这里。

## 步骤

1. **找接口**:`api_routes`(`keyword`,空格分隔多个词都要命中,如 `"rule-providers"`、`"remote nginx"`;或 `prefix`,如 `/api/admin/system-settings/`;可加 `method`,`limit` 默认 80、最多 300)。返回每条 `path`(模板里的 `{p}` 是路径参数)、`methods`、`scope`(`admin` 只有管理员令牌能调 / `all` 普通用户令牌也能调)、`denied`(非空 = `api_call` 拒绝调用,写明原因)。
   - 清单来自前端实际在用的接口,只含 `/api/admin/` 与 `/api/user/` 开头的。没列出的接口也可以按已知路径直接调。
   - **清单只有方法和路径,不含参数放 query 还是 body、字段名是什么。**
2. **先 GET 看返回形状**:`api_call`(`method: GET`,`path`,参数放 `query`)。GET 不需要 confirm,也不能带 `body`。
3. **再写**:`api_call`(`method` = POST / PUT / PATCH / DELETE,`path`,`body`,`confirm: true`)。
   - **很多更新接口是整体覆盖**:没带的字段会被清空或重置成默认。改之前先 GET 拿全量,只改要改的字段,再整份提交。
   - 写之前把要发的请求(方法、路径、body)给用户看,等同意再带 `confirm: true`。
4. 结果:HTTP 状态 ≥ 300、返回 `success: false`、或流式返回 `type: error` 都算失败,原样告诉用户。

## 参数规则

- `path` 只能以 `/api/admin/` 或 `/api/user/` 开头;不带协议和主机、不带 `?` `#`(查询参数放 `query`)、不能含 `{p}`(换成实际值)、不能有 `..` 或连续的 `/`。含中文 / 空格的路径段可以直接写。
- `query` 是对象:字符串 / 数字 / 布尔原样拼进查询串,数组和对象会被 JSON 编码成一个值,空字符串跳过。
- `body` 是 JSON 对象,原样作为请求体;POST / PUT / PATCH 没给 `body` 时发 `{}`。
- **上传类(multipart)接口做不了**,这里只发 JSON。

## 拒绝名单

下面这些不论什么方法、带不带 confirm 都拒绝(会把管理员锁在外面、泄露或轮换机密、在主控上跑任意代码、覆盖整库,或是上传类)。遇到就告诉用户请他自己在网页端操作:

| 路径(前缀) | 原因 |
|---|---|
| `/api/admin/security-settings`、`/api/admin/security/whitelist`、`/api/admin/firewall-whitelist` | 安全设置 / 白名单,改错会把管理员锁在外面 |
| `/api/admin/system-settings/require-encryption` | 强制加密开关 |
| `/api/admin/system-settings/api-token` | 读取 / 轮换 API 令牌(轮换会让当前 MCP 连接失效) |
| `/api/admin/system-settings/agent-url`、`agent-alt-url` | Agent 通信地址 / 备用地址 |
| `/api/admin/system-settings/master-url`、`master-domain`、`master-migration`、`external-https` | 主控地址、换域名、迁移、外部 HTTPS |
| `/api/admin/remote-servers/reveal-token`、`shared-token`、`reset-agent-token`、`reset-server-token`、`reset-all-tokens` | 揭示 / 轮换 agent 与共享令牌 |
| `/api/admin/server-share/reset-token` | 轮换分享令牌(专用工具 `server_share_reset_token` 可以做) |
| `/api/admin/migrate/`、`/api/admin/database/migrate` | 迁移导入、切换数据库 |
| `/api/admin/enable-https`、`/api/admin/deploy-master-cert` | 主控开 HTTPS / 部署证书 |
| `/api/admin/license/settings` | 许可证设置(含密钥) |
| `/api/admin/action-guard/` | 写操作二次认证票据 |
| `/api/admin/update/` | 升级主控;只放行 `GET /api/admin/update/check` |
| `/api/admin/credentials` | 改管理员用户名 / 密码 |
| `/api/admin/open-api` | 开放 API 的 HMAC 金钥 |
| `/api/admin/backup/download`、`/api/admin/backup/restore` | 整库备份下载 / 用备份覆盖整库 |
| `/api/admin/certificates/download`、`/api/admin/certificates/upload` | 证书私钥下载 / 上传 |
| `/api/admin/plugins/upload`、`/api/admin/plugins/_trusted-keys`、`/api/admin/plugins/<id>/trust`、`/api/admin/plugins/<id>/dev` | 装插件包、信任公钥、信任未签名插件、开发会话 |
| `/api/admin/system-settings/branding/logo`、`branding/icon`、`panel-wallpaper/upload`、`login-wallpaper/upload` | 上传类 |
| `/api/user/password`、`2fa`、`passkey`、`api-tokens`、`token`、`qr-login`、`firewall-token`、`firewall-whitelist` | 账号安全与机密 |

## 常用例子

以下方法、路径、字段都对照过主控 handler 代码。

### 规则集(rule-providers)托管

订阅里 `rule-providers` 引用主控自己的地址:公开下载地址是 `<主控地址>/rules/<name>`。

- 列表:`GET /api/admin/rule-providers` → `providers`、`url_prefix`(`/rules/`)。
- 单个:`GET /api/admin/rule-providers/<id>` → `provider`、`binary`(二进制 `.mrs` 不回内容)。
- 新建:`POST /api/admin/rule-providers`,body `{name, display_name, source, remote_url, refresh_minutes, content}`。
  - `name`:字母数字开头,只能用字母、数字、`.`、`_`、`-`,最长 64,不能重复(它就是公开地址里的文件名)。
  - `source`:`remote`(`remote_url` 必须 http/https,`refresh_minutes` 最少 5,建完立刻抓一次)或 `manual`(手写 `content`,最大 4 MB)。
- 立刻重新抓:`POST /api/admin/rule-providers/<id>/refresh`。
- 修改:`PUT /api/admin/rule-providers/<id>`,**整体覆盖**:先 GET,把 `name` / `display_name` / `source` / `remote_url` / `refresh_minutes` / `content` 全带上再改。不带 `source` 会被当成 `manual`(远程源变手动);手动源不带 `content` 会被清空。
- 删除:`DELETE /api/admin/rule-providers/<id>`。

### 入口组按时段上线

入口组每台服务器只在设定时段进入口域名(时段外从入口域名摘掉,转发规则不动)。时间按主控时区,`HH:MM`。

- 查看:`GET /api/admin/forward/groups/<组id>/entry-schedule`。
- 设置:`PUT /api/admin/forward/groups/<组id>/entry-schedule`,body `{"enabled": true, "members": {"<服务器id>": [{"start": "08:00", "end": "20:00"}]}}`。
  - **整体覆盖**:`members` 里没列的服务器 = 全天在线;要保留别的服务器的时段,先 GET 再一起提交。
  - 每台最多 6 段;开始和结束不能相同(全天在线就不设);可以跨零点(如 `22:00`–`06:00`)。
  - 服务器必须是这个组的成员;只对设了入口域名的链有意义。

### 公告模板配置

- `GET /api/admin/system-settings/announcements` → `config`、`probe_tester_ids`(被墙探测用哪些家用测速端)、`official_probe`。
- `PUT /api/admin/system-settings/announcements`,body `{"config": {…}}`:**`config` 整体覆盖**,先 GET 拿全量改完再整份提交;`probe_tester_ids` / `official_probe` 不带就不改。
- 公告本身的发布 / 编辑用专用工具 `announcement_save`(见 `mmwx-notify`)。

### 移除分享不合规项(拥有方)

1. `server_share_violations`(`id`)列出不合规项。
2. `POST /api/admin/server-share/violations/remove`,body `{"id": <分享id>, "inbounds": ["<入站tag>"], "forwards": ["<转发规则id>"], "tunnels": ["<隧道id>"]}`(都是字符串,取 violations 里各项的 `id`)。只会删这条分享名下的东西。对方的节点随之失效,先和用户确认对方知情。

### 从某台服务器的入站摘掉一个用户凭据

用于「超额 / 禁用后仍有流量」(`traffic_leak_list` 的 `sources` 给出服务器和凭据 email)。

- `POST /api/admin/remote/inbounds`,`query` `{"server_id": <服务器id>}`,body `{"action": "remove-client", "tag": "<入站tag>", "client": {"email": "<凭据email>"}}`。
- 按 email 匹配;socks / http 入站的账号没有 email 字段,要再带 `"user": "<用户名>"`。
- 只改那台 agent 上的入站,不改主控里的用户和套餐。

### 订阅域名:让主控自动写 Nginx

订阅域名本身在网页端「主控地址」里填(在拒绝名单里)。填好后:`system_setting_get`(`subscription-domain`)看诊断,再 `POST /api/admin/system-settings/subscription-domain/apply`(不需要 body)让主控管理的 Nginx 自动配好。会改写主控的 Nginx。

## 注意

- 非 GET 一律要 `confirm: true`,且先把完整请求给用户过目。
- 不确定字段时先 GET;GET 也看不出写法时,不要猜着发写请求,告诉用户这一步请在网页端做。
- 返回里如果有令牌、密钥等机密,不要原样转述。
