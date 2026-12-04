---
name: mmwx-server-ops
description: 妙妙屋X服务器上的运维杂项——装 / 卸 Cloudflare WARP 出站、改 Xray DNS(Fake-IP 环境)、全部服务器一键更新 geoip / geosite、测出站通不通、扫描机器上已有的入站建节点、切换「偷自己」、把 Xray 配置回滚到历史快照、nginx 漏洞检查与批量升级。当用户说"装个 WARP""解锁走 WARP""DNS 被劫持 / Fake-IP""更新 geo 数据""这个出站通不通""机器上已经有入站了帮我出节点""开 / 关偷自己""xray 配置改坏了回滚""nginx 有漏洞要升级"时使用。
---

# 服务器运维杂项(妙妙屋X)

按场景分节,先找到对应的那一节。`server_id` 都从 `server_list` 拿。

| 场景 | 节 |
|---|---|
| 让部分流量走 Cloudflare WARP 出去 | A |
| 机器的 DNS 是 Fake-IP / 被劫持,xray 解析不对 | B |
| 更新 geoip / geosite | C |
| 某个出站(落地、代理、WARP)通不通 | D |
| 机器上已经有 xray 入站,要变成节点 | E |
| 开 / 关「偷自己」,或换伪装站 | F |
| xray 配置改坏了,要回到之前的版本 | G |
| nginx 版本有漏洞,要升级 | H |

## A. WARP 出站

1. `server_warp_status`:看 `installed`、`license_active`(是不是 WARP+)、`addr_v4` / `addr_v6`、`network_mode`、`outer_family`。
2. `server_warp_install`(`server_id`):注册 WARP 并在 xray 里注入 `warp-v4` / `warp-v6` 两个出站。**不重启 xray**;已经装过再调 = 按当前设置刷新出站(幂等)。
   - `network_mode`:`dual`(IPv4 + IPv6)/ `ipv4`(只要 IPv4,会拆掉 `warp-v6`)。
   - `outer_family`:本机用哪个地址族连 Cloudflare,`auto` / `ipv4` / `ipv6`。没有原生 IPv6 的机器想要 IPv6 出口:`outer_family=ipv4` + `network_mode=dual`。
   - 不传这两项沿用已保存的设置(首次 = `dual` + `auto`)。
   - 有 WARP+ 授权码就带 `license`;只想换授权码也是带 `license` 再调一次(Cloudflare 会换 peer,出站重建)。
3. **装好不等于在用**:还要 `server_routing_update`(`action=add_rule`,`confirm: true`)把需要的流量指到 `warp-v4` / `warp-v6`,例如 `{"domain":["geosite:openai"],"outboundTag":"warp-v4"}`。`add_rule` 追加在规则末尾,前面有兜底规则先命中就不会生效,先 `server_routing_get` 看清顺序。
4. 卸载:`server_warp_remove`(`confirm: true`)。会在 Cloudflare 注销设备、删两个出站;**还指向它们的路由规则会失效**,卸之前先 `server_routing_get` 找出引用并和用户商量怎么改。

## B. Xray DNS

设置存在 agent 上(主控不存)。

1. `server_xray_dns_get`(可带 `probe: true` 重新探测一次系统 DNS):看 `mode`、`dns`、`freedom_strategy`、`env`(系统 DNS 探测结果,是否 Fake-IP)、`auto_applied`(自动模式是否已因 Fake-IP 套用)、`defaults`。
2. 三种模式:
   - `auto`(默认):平时跟随系统,**检测到 Fake-IP 才**在运行时套用这里的 `dns`;只对内嵌 xray 生效。
   - `system`:完全跟随系统解析。
   - `custom`:把 `dns` 与解析策略写进 xray 配置文件,内嵌 / 外置 xray 都生效。
3. `server_xray_dns_set`(`server_id` + `mode`,`confirm: true`):
   - `dns` 是 xray 原生 dns 段,`system` 以外至少要一个 `servers`,如 `{"servers":[{"address":"https+local://1.1.1.1/dns-query"}],"queryStrategy":"UseIPv4"}`。xray 校验不过直接拒绝。
   - `freedom_strategy`:直连出站的解析策略(`AsIs` / `UseIPv4` / `UseIPv6v4` …)。
   - `dns`、`freedom_strategy` 不传就沿用当前值。
4. 保存通常会**重启 xray**,所有连接断一下;新配置起不来会自动回滚。
5. 返回 409 且 `need_agent_upgrade=true`:agent 太旧,先 `server_agent_upgrade`。

## C. 一键更新 geodata

1. `server_geodata_update`(`action=start`,`confirm: true`):后台给**全部服务器**更新 geoip / geosite。同一时间只能跑一批,已在跑回 409。
2. `server_geodata_update`(`action=status`)轮询,直到 `job.running=false`(通常几分钟)。每台状态:`updated`(有变化,**这台会重启 xray**)/ `unchanged` / `skipped`(`reason`:离线、仅监控、共享来的、agent 太旧)/ `failed`。
3. 报给用户:哪些更新了(重启过 xray)、哪些跳过及原因、哪些失败。

## D. 出站连通性测试

1. `server_inbound_outbounds`(`server_id`)列出这台的出站 tag。
2. `server_outbound_test`(`server_id` + `tags`,可选 `url` 测试地址):让 agent 经每个出站访问测试地址。一次最多 64 个,每个最多试两次、每次 5 秒,较慢。
3. 看 `results[]`:`tag`、`success`、`latency_ms`、`status_code`、`error`。
4. 限制:要内嵌 xray 模式 + 新版 agent;共享来的服务器、仅监控服务器回 409。

## E. 扫描已有入站建节点

1. `server_scan`(`server_id`):扫描这台 xray 的入站并同步进节点管理 —— 能认领的已有节点直接绑定,缺的**直接新建**(和面板「扫描」按钮一样),同时刷新 xray 运行状态。`ensure_xray: true` = xray 没在跑时先拉起来。返回 `synced_count` / `claimed_count` / `created_count` / `skipped_count` / `sync_errors`。
2. 双栈服务器想自己选建 IPv4 还是 IPv6:`server_scan` 带 `defer_create: true`,要新建的节点先不建,列在 `pending`(`tag` / `protocol` / `port` / `name` / `v6_supported`)。
3. 再 `server_scan_import`(`server_id` + `items`):每项 `tag` + `ip_version`(`v4` / `v6` / `both`,不填按 v4),可给 `name` / `name_v6`。同一入站同一地址族已有节点会跳过;走 WSS 反代的入站不能建 v6。
4. `force_override: true` 会**删掉同名旧节点**再建,需 `confirm: true`;不给则同名自动加后缀。
5. 共享来的服务器不能扫描。

## F. 切换「偷自己」

`server_steal_mode_switch`(`server_id` + `steal_mode`,`confirm: true`):

- `steal_mode`:`tunnel`(经 tunnel-in 转发,默认的偷自己)/ `fallback`(回落)/ `default`(关闭偷自己,REALITY 改偷外部网站)。
- 开启前提:服务器已填**域名**(伪装站用这个域名和它的证书),缺 nginx 会自动装。
- 关闭(`default`)必须给 `reality_dest`(`域名:端口`,如 `www.microsoft.com:443`,不能是本机域名),而且服务器上**不能还有 WSS 入站**。
- 伪装站:`site_type` = `static`(静态页)/ `proxy`(反代某个网站,`site_value` 必填反代地址)。**模式不变、只传 `site_type` / `site_value` = 只重新部署伪装站**,不动 xray。
- 都要求:服务器在线、不是共享来的或仅监控的、**没有已禁用的节点**(先 `node_set_enabled` 启用,或删掉)。
- 只搬 REALITY 主入站;会重写 xray 配置并重启(起不来自动恢复原配置),节点地址 / 端口原地刷新。可能要几分钟。客户端要更新订阅。

## G. Xray 配置快照回滚

主控每次改 xray 配置后会自动留一份快照。

1. `xray_snapshot_list`(`server_id`,可带 `limit`):新的在前,每条 `id`、`source`(来源)、`status`(`current` 当前 / `old` 历史)、`created_at`、`size_bytes`。
   - `with_config: true` 带完整配置,**很大且含密钥和用户凭据**,只在要比对时用,不要外发。
2. 和用户确认回到哪一份,讲清影响:**这份快照之后新建的入站 / 节点在 xray 里会消失**。
3. `xray_snapshot_restore`(`snapshot_id`,`confirm: true`):先部署引用的证书 → agent 测配置(不通过就不写,返回 xray 原始报错)→ 写入 → 重启 xray → 按禁用记录重新禁用该禁用的节点。
4. 回滚后 `server_service_status` 确认 xray 在跑。

## H. nginx 漏洞与升级

1. `nginx_security_status`(`scope=overview`):漏洞公告,`advisory.recommended` 是推荐版本,`cves` 列出漏洞。
2. `nginx_security_status`(`scope=servers`,可 `refresh: true` 强制重查,否则缓存 5 分钟):每台的 nginx 版本、`vulnerable`、`outdated`、`can_upgrade`(false 时 `reason`:不是面板装的 / agent 太旧 / 离线等)。
3. 挑 `can_upgrade=true` 的,和用户确认后 `nginx_security_upgrade`(`server_ids`,`confirm: true`):后台**逐台串行**编译,吃满 CPU,每台几分钟;升级时 nginx 重启,走 nginx 的 WSS、偷自己伪装站会短暂中断。已有一批在跑回 409。
4. `nginx_security_status`(`scope=batch`)看进度:每台 `state`(`pending` / `running` / `success` / `failed`)、`message`、最后几行日志。
5. 主控本机的 nginx:`nginx_security_status`(`scope=overview`)里看它的情况;没有专用工具,和用户确认后 `api_call`(`POST /api/admin/nginx-security/master-upgrade`,`confirm: true`)启动后台升级,不能升级时回 409 并说明原因;进度用 `api_call`(`GET /api/admin/nginx-security/master-upgrade`)看。升级时主控 nginx 会重启,经它访问的面板(和 MCP)会短暂断开。也可以请用户在面板里点升级。

## 注意

- 高危、需 `confirm: true` 并先征得用户同意的:`server_warp_remove`、`server_xray_dns_set`、`server_geodata_update`(start)、`server_scan_import`(`force_override`)、`server_steal_mode_switch`、`xray_snapshot_restore`、`nginx_security_upgrade`。其中会重启 xray / nginx 的,告诉用户连接会断一下。
- 出问题先看日志:`logs_agent`(`server_id`,`service=xray|agent|nginx`)。
