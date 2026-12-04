---
name: mmwx-traffic-audit
description: 在妙妙屋X里核对流量账——某个用户的流量为什么这么多、和他自己看到的对不上、总量和各用户加起来不一致、怀疑账号被共享;查谁现在在线、开了几条连接;开启并查询「流量审计」(用户访问了哪些网站);处理超额 / 禁用后仍在跑流量的账号。当用户说"流量对不上""帮我查这个用户的流量""谁在用这个节点""有没有共享账号""这部分流量是谁的""谁在线""他开了几条连接""开流量审计""他都上了什么网站""超额了怎么还有流量"时使用。
---

# 流量对账(妙妙屋X)

与 `mmwx-traffic-report`(出概览)不同,这个技能回答的是「**这一笔流量到底是谁的、对不对**」。A–D 是流量对账,全程只读;E 是实时连接数;F 是面板的「流量审计」功能(记录访问了哪些网站,要先开启);G 是超额 / 禁用后仍有流量。

## 先确认数据是完整的

`task_runs`(`task=traffic_collector`)看采集任务最近有没有失败。明细接口返回里的 `incomplete_dates` 列出了数据不完整的日期,报结论时要说明。

## A. 一个用户的流量

1. `traffic_ledger_user`:`username` + `cycle`(`current` 当前套餐周期 / `prev` 上一周期);要看任意日期就不给 `cycle`,改给 `from` / `to`(`YYYY-MM-DD`)。
   - `by_node`:按节点拆开,看是哪个节点用得多。
   - `by_date`:按天,看是哪几天冲上去的。
   - `packages`:用户有多个套餐实例时,可以再带 `assignment_id` 只看其中一个。
2. 计费量 ≠ 原始字节:套餐是双向计费或节点有倍率时,计费量是加权后的值。跟用户解释时两个数都给。

## B. 一个节点的流量

`traffic_ledger_node`:`node_id` + `from` / `to`,`by_user` 列出每个用户在这个节点上用了多少。

## C. 总量对不上

1. `traffic_ledger_servers`(`from` / `to`):每台服务器的汇总。
2. `traffic_ledger_unattributed`(`from` / `to`):**没有归到任何用户或节点**的流量 —— 系统凭据(中转、转发链出口)、已删除节点的历史流量、Reality 防盗拦下的非法流量等。各用户相加比服务器总量少,差额通常就在这里。

## D. 怀疑账号被共享

1. `traffic_ledger_user_ips`:`username` + `from` / `to`,列出这段时间连接用过的来源 IP(按天、按节点)。
2. 同一天来自多个不同地区或运营商的 IP,是共享的迹象;但移动网络换基站、家宽重拨也会换 IP,不要只凭 IP 数量下结论。
3. `user_subaccounts`(用户名)可以看他在各节点上的凭据标识,配合节点侧日志核对。
4. 看此刻的情况:`traffic_user_connections`(`username`)给出他现在的连接数和来源 IP(见 E)。

## E. 谁在线、开了几条连接

数据来自 agent 每次上报,实时、存在内存里不落库;主控重启后要等 agent 重新上报。

- `traffic_user_connections`:不给 `username` 返回全部用户的 `connections`(用户名 → 连接数,没连接的不出现);给 `username` 返回这个人的连接数、来源 IP(IP → 连接数)和归属地 `geo`。全部用户默认不带 IP,要看给 `include_ips: true`。
- `traffic_node_connections`:不给 `node_id` 返回 `connections`(节点 ID → 连接数)与 `users`(节点 ID → {用户名: 连接数});给 `node_id` 只看这个节点,含各用户的来源 IP(`user_ips`)。
- 读数时注意:
  - `connection_count_ready=false`:数字可能偏小,`not_ready_server_ids` 里的服务器还没报全。
  - `excluded_server_names`:外置 Xray 的服务器,天然不统计连接数。
  - 双栈节点是两行,连接按客户端实际用的地址族记;agent 太旧时 v6 那行恒为 0。

## F. 流量审计(访问了哪些网站)

审计记录的是「谁、什么时候、经哪个节点 / 出口、去了哪个网站、多少流量」。**开之前和用户确认合规**(告知用户、当地法规)。

1. `traffic_audit_status`:`enabled` 是系统总开关;开着时还有 `config`(`enabled_servers`、`retention_days`)、`servers`(每台 `supported` / `reason`、`enabled`、`bytes` 能否看流量与实时列表、`last_pull` 上次取数的时间 / 行数 / 错误、`relay_from` 有哪些服务器把流量转进这台)、`tz_offset`。**总开关关着时其余审计工具全部 403。**
2. 开启:`traffic_audit_configure`(`enabled: true`,`enabled_servers` 要审计的服务器 ID,可选 `retention_days` 1-180,默认 30)。`enabled_servers` 是整组替换,不给就保持原样。
   - 只能审计**内嵌 Xray 且 agent 够新**的服务器;`supported=false` 时 `reason` 是 `monitor_only` / `external_xray` / `agent_too_old`。
   - **中转机和落地机都要勾上**,才认得出落地上的流量是哪个用户的;`relay_from` 提示还有哪些服务器把流量转进来。
   - 新开的服务器马上取一次数,之后每 5 分钟一次,按小时聚合。
3. 查询(时间默认最近 24 小时,可用 `hours` 或 `from` / `to` unix 秒;可按 `server_id` / `node_id` / `username` / `category` / `hod` 钟点过滤;`order` = `visits` 或 `bytes`):
   - `traffic_audit_overview`:合计(访问次数、网站数、用户数、上下行字节)、按小时 / 钟点 / 节点 / 类别 / 出口拆分、`users`(访问最多的前 500 个,`users_total` 是总数)。
   - `traffic_audit_sites`:网站排行(`host`、`category`、`visits`、`users`、`share`、`uplink` / `downlink`、访问它最多的节点)。**查「某个用户都去了哪」带 `username`**;带 `hod` 时 `vs_usual` = 这个钟点的访问量 ÷ 平时每小时的访问量。`limit` 默认 50,最多 500。
   - `traffic_audit_active`(`server_id`,可带 `username`):现场向这台 agent 要**当前进行中**的连接(来源地址、节点、出站、目标、已用字节)。要求这台在审计名单里、在线、`bytes=true`。`truncated=true` = 连接太多只给了一部分;`tracking=false` = agent 刚开始跟踪,更早开始的连接看不到。
4. 关闭:`traffic_audit_configure`(`enabled: false`),不再取数,已有记录不删。从名单里移出服务器时加 `purge_disabled: true` + `confirm: true` 会把它们的已有记录一并删掉,**不可恢复**。

读数时注意:老 agent 只有访问次数、流量为 0;默认不算 `xxx@system` 系统账号(落地机上看到的中转那一跳),要算给 `include_system: true`;钟点按主控时区。

## G. 超额 / 禁用后仍有流量

1. `traffic_leak_list`:列出超额 / 禁用时凭据已被摘掉,之后却又跑出超过 20 MB 流量的对象(首页「需要处理」最前面那块红色)。每条:`subject`、`kind`(`over_limit` 用户超额 / `assignment` 某份独立套餐超额 / `disabled` 用户已禁用)、`username`、`package_name`、`leak_bytes`、`first_leak_at` / `last_leak_at`、`sources`(哪台服务器上哪个凭据 email 在跑,前 5 个)。
2. 原因多半是凭据被别的流程(按库重建入站、整份重新下发等)加回了某台服务器。**系统只检测、不补救。**
3. 处理:按 `sources` 定位到服务器和凭据 email → 在那台服务器上把这条凭据摘掉 → `traffic_leak_dismiss`(`subject`)以当前流量为新基准,之后再涨超过阈值会重新报。
   - 摘凭据:先 `server_inbound_list`(`server_id`)找到这个 email 在哪个入站(tag),和用户确认后 `api_call`(`POST /api/admin/remote/inbounds`,`query` `{"server_id": <id>}`,body `{"action": "remove-client", "tag": "<入站tag>", "client": {"email": "<凭据email>"}}`,`confirm: true`)。socks / http 入站再在 `client` 里带 `"user": "<用户名>"`。只改那台 agent 上的入站。
   - 备选:请用户在面板这台服务器的入站里删掉这条凭据。
4. 对象恢复正常(放出来了 / 改了额度 / 删了)后会自动从清单消失,不用 dismiss。

## 给结论时

- 写明口径:日期范围(或套餐周期)、是原始量还是计费量。
- 有 `incomplete_dates` 就照实说哪几天数据不全。
- 处理建议只给出、不代为执行:限速用 `user_set_limits`,改流量上限用 `user_set_traffic_limit`,续期用 `user_extend`,清零本周期流量用 `user_reset_traffic`;确认共享后作废旧凭据 / 链接见 `mmwx-account-recovery`。都要用户同意后再做。
- 本技能里的写操作只有 `traffic_audit_configure`(`purge_disabled` 要 `confirm: true`)和 `traffic_leak_dismiss`,同样先征得用户同意。
