---
name: mmwx-server-share
description: 在妙妙屋X主控之间共享服务器(PRO)——拥有方把单台服务器分享出去、设限制、查不合规项、吊销与换令牌;把几台打成共享套餐分发给多个接收方并管理到期 / 额度;接收方用地址 + 令牌接入单台或整个共享套餐。当用户说"把这台分享给朋友""给别人一台机器用""共享套餐""限制对方流量 / 端口 / 协议""对方超额了""吊销分享""令牌泄露了换一个""接入别人分享的服务器""对方给了我一个令牌"时使用。
---

# 主控之间共享服务器(妙妙屋X)

## 先分清角色

- **拥有方**:服务器是自己的,分享给另一个妙妙屋X主控。用 A(单台)、B(共享套餐)。
- **接收方**:拿到对方给的「拥有方主控地址 + 令牌」,在自己的主控里接入。用 C。
- 拥有方需要许可证开通服务器分享(PRO),没有时这些工具回 403。接收方接入的每台服务器都占本机许可证的服务器名额,满了回 403。

## 令牌的规矩(两边都适用)

- 令牌**只在创建 / 重置的那一次明文返回**,之后查不到。它是机密:只发给接收方本人,不要贴群、不要写进日志。
- 返回里的 `owner_url_hint` 只是对本主控地址的猜测;发给对方的应该是**本面板对外可访问的地址**,和用户确认后再发。
- 一个令牌**第一次被接入时就绑定**那台接收方主控,别的主控再用会被拒。

## A. 拥有方:分享单台

1. `server_list` 拿 `server_id`。`is_federated=true` 的是别人分享给你的,**不能再分享**。仅监控服务器也能分享,对方只能拿它当转发入口 / 中转。
2. 定权限 —— `allow_manage_xray`**建好后改不了**(要改只能吊销重建),先和用户说清:
   - `false`(默认):对方只能管自己经这条分享建的入站;出站 / 路由规则按 `limits.allow_outbounds` / `allow_routing` 放行。
   - `true`(全权):对方能看 / 改这台的完整 Xray 配置,**能看到你其他用户的入站**,慎用。全权时端口、协议、入站数限制照样生效。
3. `server_share_create`(`server_id`,`label` 写接收方是谁,可带 `limits`)→ 拿到 `id` 与 `share_token`,连同本面板对外地址私下发给对方。
4. 日常:`server_share_list`(`server_id`)看每条分享的 `usage`(本周期 `used_bytes` / `quota_bytes` / `next_reset`)、`inbound_count`、`violation_count`、`bound_at`(空 = 还没人接入)。`assignment_id > 0` 的是共享套餐自动建的子分享,这里的单台工具改不了,去 B。
5. 改限制:`server_share_set_limits`(`id` + `server_id` + 要改的 `limits` 字段 / `label`)。工具先读出现有限制再合并,没传的保持原样;要取消某项就显式传 0 / false / 空串。**立即生效**:额度重判,可能马上封锁或解封对方。
6. **额度用完**会封掉对方在这台上的全部入站和转发:`server_share_set_limits`(`reset_usage: true`)清零本周期用量即解封;或调大 `traffic_quota_bytes`。
7. **收紧限制后**查不合规:`server_share_violations`(`id`):每项 `kind`(`inbound` / `forward` / `tunnel`)、`id`、`protocol`、`port`、`reasons`。移除:和用户确认后 `api_call`(`POST /api/admin/server-share/violations/remove`,`confirm: true`),body `{"id": <分享id>, "inbounds": ["<入站tag>"], "forwards": ["<转发规则id>"], "tunnels": ["<隧道id>"]}`,取 violations 里对应项的 `id`(都是字符串),只会删这条分享名下的东西;也可以请用户在面板「分享 → 不合规项」里点。
8. **吊销**:`server_share_revoke`(`id`,`confirm: true`)。令牌立即失效,对方的转发、统计名单、额度封锁规则都撤掉;`delete_inbounds` 默认 `true` = 一并删对方建的入站 / 出站 / 路由规则(对方节点失效)。设 `false` 的话那些入站**还留在你的机器上继续跑流量**,一般不要这样。
9. **换令牌**(泄露,或对方要换一台主控接入):`server_share_reset_token`(`id`,`confirm: true`)。旧令牌立即失效并解除绑定,对方已建的入站照跑,但换上新令牌之前管不了。

### 限制字段(`limits`,数值 0 / 空 = 不限)

| 字段 | 含义 |
|---|---|
| `traffic_quota_bytes` | 每周期流量额度(字节,1 GiB = 1073741824),对方全部入站 + 转发合计 |
| `traffic_reset_day` | 每月几号重置(1-31);0 = 不重置,从设置额度那一刻起算 |
| `bandwidth_up_mbps` / `bandwidth_down_mbps` | 对方在这台上所有节点和转发共用的上 / 下行总带宽 |
| `user_conn_limit` | 对方入站上每个用户的并发连接数 |
| `user_ip_limit` + `user_ip_action` | 每个用户在线 IP 数;超限 `kick_oldest` 踢最早的 / `reject` 拒新的 |
| `port_ranges` | 允许的端口,如 `"21000-21099,443"`(unix socket 入站不受限) |
| `max_inbounds` | 最多建几个入站 |
| `allowed_protocols` | 允许的入站协议:vless / vmess / trojan / shadowsocks / hysteria2 / anytls / snell / mieru / miu / ssh / socks / http / wireguard |
| `deny_forward` / `deny_tunnel` | 禁止端口转发 / 禁止反向隧道 |
| `max_forwards`、`forward_rate_mbps`、`forward_conn_limit`、`forward_ip_limit` | 转发条数、每条转发的限速 / 连接数 / IP 数 |
| `allow_outbounds` + `max_outbounds` | 非全权时是否允许对方建出站、最多几个 |
| `allow_routing` + `max_routing_rules` | 非全权时是否允许对方建路由规则、最多几条 |

## B. 拥有方:共享套餐(多台打包、多份分发)

1. **建套餐**:`share_package_save`(不给 `id`),必填:
   - `name`(不能重名);
   - `servers`:`[{server_id, multiplier, quota_bytes}]`,至少一台。`multiplier` 0-100(不填 = 1),这台用量 × 倍率计入套餐;`quota_bytes` 是这台自己的每周期额度(按计入量算),用完只封这一台;
   - `reset_mode`:`monthly`(+ `reset_day`)/ `days`(+ `cycle_days` 1-3650,从分发或清零起算)/ `none`。
   - 可选:`quota_bytes`(总额度,各台 × 倍率合计,用完封整份分发)、`direction`(`both` / `down` / `up`)、`default_days`(分发默认有效期,0 = 长期)、`grace_days`(到期后几天自动吊销,0 = 到期只封不吊销)、`allow_manage_xray`、`hide_multiplier`(不让接收方看倍率)、`limits`(套到每台子分享上,其中 `traffic_quota_bytes` / `traffic_reset_day` 不生效)。
2. **发给一个接收方**:`share_package_assign`(`package_id` + `label` 接收方名称,可选 `days`)→ 返回分发 `id`、`share_token`(接收方用它一次接入全部服务器)。`servers[]` 里「令牌.服务器 ID」形式的组合令牌只给不支持共享套餐的老版本接收方逐台接入用。每台子分享有一台没建成,整份分发撤回(报 500)。
3. **改套餐**:`share_package_save`(`id` + 要改的字段)。只盖传了的字段,`limits` 按字段合并,`servers` 传了就整份替换。改动同步到每一份分发:新加的服务器自动给每个接收方建上;**移出的服务器会吊销对应子分享并删接收方在那台的入站**,这时必须 `confirm: true`(工具会列出被移出的服务器)。返回的 `problems[]` 要看。已删除的服务器 ID 会被忽略。
4. **看分发**:`share_package_assignment_list`(`package_id`)列每份分发的 `expires_at`、`blocked` / `block_reason`(`quota` 额度用完 / `expired` 到期)、`bound_at`、`usage`;`share_package_assignment_list`(`id`)看详情,`usage.servers` 有每台的原始量、倍率、计入量、单台额度、是否被单独封。
5. **改一份分发**:`share_package_assignment_update`(`id`):
   - `label` 改名;`expires_at`(RFC3339,空串 = 改成长期)和 `renew_days` 二选一;
   - `renew_days`:没过期从到期日往后加,已过期从现在起算;长期的分发不能续期;
   - `reset_usage: true` 清零本周期用量(需 `confirm: true`)。
   - 续期或清零后被封的分发自动解封。总额度用完或到期封整份;单台额度用完只封那台。
6. **吊销 / 换令牌**:`share_package_assignment_revoke`(`id`,`confirm: true`,`delete_inbounds` 默认 `true`);`share_package_assignment_reset_token`(`id`,`confirm: true`,接收方要在它那边的共享套餐卡片里换上新令牌)。
7. **删套餐**:`share_package_delete`(`id`,`confirm: true`)。还有没吊销的分发会被拒(409),先逐份 `share_package_assignment_revoke`。

## C. 接收方:接入

### 单台

1. `shared_server_add`(`owner_url` + `share_token`,可选 `name`、`prefix` 新建入站 tag 前缀)。`owner_url` 不写协议默认 https。
2. 常见失败:401 令牌无效 / 已吊销;403 对方没开通 PRO,或令牌已被别的主控绑定;502 连不上对方;自己填的 `name` 撞名 409(不填则自动加序号)。
3. 共享套餐的分发令牌(不带「.数字」后缀)不能用这个工具,会报令牌无效 —— 走下面的套餐接入。
4. 接入后 `server_list` 里多出一台 `is_federated=true` 的服务器。不要了用 `server_delete`(只删本地,不动对方机器)。

### 共享套餐

1. `shared_server_package_add`(`owner_url` + `share_token` + `dry_run: true`)先预览:`is_package=false` 说明这是单台令牌,改用 `shared_server_add`;`info` 里有套餐名、额度、到期、服务器、限制。**预览同样会把令牌绑定到本主控**。
2. 确认后正式接入(去掉 `dry_run`,可选 `prefix`、`create_group` 默认 `true` = 建一个以套餐名命名的服务器分组)。返回 `added[]` 和 `failed[]`,`failed` 最常见的原因是许可证服务器名额用完。
3. 之后每 5 分钟和拥有方同步一次:套餐新加的服务器自动接入;本地删掉的不会再接回来。
4. `shared_server_packages` 看状态:`last_sync_at` / `last_error`、`info.status`(`ok` / `quota` / `expired`)、`servers[].removed`。不想等 5 分钟:`api_call`(`POST /api/admin/remote-servers/shared-packages/sync`,body `{"id": <本地共享套餐id>}`,`confirm: true`)立刻同步一次。
5. 不再跟踪:`shared_server_package_remove`(`id`,`confirm: true`)。`delete_servers` 默认 `false` = 只断开套餐同步,服务器和节点保留(仍是单台共享服务器);`true` = 连同服务器和节点一起从本地删(删不掉报错,套餐保留,可重试)。

### 接收方能做 / 不能做

- 能:在共享服务器上建节点、建转发、测速、看自己入站的流量审计。
- 不能:看 / 改拥有方完整 Xray(除非对方给了全权)、重启拥有方的 Xray、调整出站顺序、看全机审计、超出限制建入站(403)、在 NAT 随机端口范围外建入站(409)、把它再分享出去。
- 超限、被封:看 `shared_server_packages` 的 `info` 或面板;要找拥有方调额度 / 续期,接收方自己改不了。

## 注意

- 需 `confirm: true` 并先征得用户同意:`server_share_revoke`、`server_share_reset_token`、`share_package_save`(移出服务器时)、`share_package_delete`、`share_package_assignment_update`(`reset_usage`)、`share_package_assignment_revoke`、`share_package_assignment_reset_token`、`shared_server_package_remove`。
- 令牌是机密:回给用户时提醒他私下转交;不要在汇报里重复贴令牌。
- 吊销时默认会删对方的入站,对方的用户会立刻断。动手前和用户确认对方已知情。
