---
name: mmwx-forward
description: 在妙妙屋X里搭建与运维转发链——建转发组 / 链、在链上建入口节点、组负载策略与故障转移、转发引擎(relay / iptables / nftables)、透传客户端真实 IP 与连接保持、入口地址与 IPv6 入口、专线与地址池、各跳端口、限速、隐藏出口节点、用户出口、排查转发不通。当用户说"做个中转""加一条转发链""落地机走中转""转发不通""端口被占了""入口挂了自动切""落地看不到真实 IP""走专线 / IPLC""用内核转发""固定出口 IP""用户出口"时使用。
---

# 转发链(妙妙屋X)

目标:把「客户端 → 入口机 → (可选中间机) → 落地」这条链路搭起来并能持续运维。

## 按问题找节

| 想做 / 遇到 | 节 |
|---|---|
| 从零搭一条链、在链上出节点 | A |
| 入口有多台怎么分流量、某台挂了自动摘掉 | B |
| 想要更快的内核转发 / 为什么回落成 relay | C |
| 落地要看到客户端真实 IP、同一客户端固定走同一台 | D |
| 订阅里的入口写什么地址、IPv6 入口节点 | E |
| 专线(IX / IPLC)、一台机器多个地址、各跳用哪段端口 | F |
| 单个绑定限速、限连接数 | G |
| 不想让出口节点出现在节点列表 / 某些用户固定从某个出口出网 | H |
| 转发不通、降级、待下发 | I |

## 概念(先分清,不然会绕)

- **转发组**:一组服务器 + 负载策略。链的每一跳是一个组,组里多台就是这一跳的负载均衡。**组的策略由上一跳执行**;入口组没有上一跳,策略落在入口域名的 DNS 上(见 B)。
- **转发链**:有序的组列表。**第一个组是入口,最后一个是出口**。同一台服务器在一条链里只能出现一次。
- **单组链**:只有一个组也合法 —— 要么 Mode B 转到已有节点,要么入口组只有一台、它入口即出口。不要为了凑两跳去建空的出口组。
- **链上建节点的两种模式**(`forward_chain_create_node`):
  - **Mode A**(不给 `existing_node_id`):出口组每台按 `protocol` 自建落地入站,全链同一套凭据。
  - **Mode B**(给 `existing_node_id`):出口组再延伸一跳,中继到一个已有落地节点,用**发起转发的那个用户自己的**凭据。
- **转发协议**:一律 TCP + UDP 都转(落地不收的那种自然没流量),一般不用传 `relay_protocol`。
- **计费口径**:只算**入口那一跳**,再乘链的流量倍率。不是每跳都算 —— 跟用户解释账单时要说清楚。

## A. 搭一条链

1. **看现状**:`forward_overview` 看全部链的状态,`forward_group_list` / `forward_chain_list` 看已有的组和链,别重复建。
2. **建组**:`forward_group_create`,`name` + `members`(元素 `{server_id, weight, seq}`,`seq` 决定组内顺序,入口组可加 `dns_line`)。策略与故障转移见 B。入口、(可选)中转、出口各建一个组。
3. **建链**:`forward_chain_create`:
   - `name` + `group_ids`(**按跳顺序,入口在前**);
   - `port_range_start` / `port_range_end` 划定入口端口区间;
   - 入口组多台、要 DNS 分流:给 `dns_domain`(入口域名,A 记录)+ `dns_provider_id`(`dns_provider_list` 拿),入口域名不能和别的链重复;要 IPv6 入口再给 `dns_domain_v6`(见 E);
   - `engine`:默认 `relay`,见 C;
   - 可选 `server_addrs`:建链时就给各台设地址(也可以之后 `forward_server_addr_set` 逐台改,见 F)。
4. **出节点**:
   - 推荐 `forward_chain_create_node`(`chain_id`,`port` 留空自动分配):Mode A 给 `protocol` / `settings` / `stream_settings`(可选 `cert_id`、`reality_guard`、`sniffing`);Mode B 给 `existing_node_id`。`username` 指定节点归属(默认 admin)。
   - 入口每台各一个节点:`entry_separate: true`(或 `entry_server_id` 只用某一台的 IP);出口每台独立端口并固定:`exit_separate: true`(或 `exit_server_id`)。入口分离 / 指定入口不能和 `ip_version=v6/both` 一起用。
   - 旧式 `forward_chain_bind_node`(`chain_id` + `node_id`,`port` 不填时工具先向主控要一个空闲端口):把已有节点绑到入口端口,出口按 `exit_protocol` 自建落地。新链一般用 `forward_chain_create_node`。
5. **核对**:`forward_overview`(`chain_id`)看这条链的 `status` / `status_reason`、绑定节点与连接数;`forward_chain_get`(`chain_id`,`include_status: true`)看 `issues` 和各台引擎状态。

改跳、改组成员、绑定 / 建节点、改限额、改引擎、改运行选项时,主控都会自动重推这条链。`forward_chain_apply`(`chain_id`)用来**手动再推一次**(怀疑没下发、agent 刚恢复上线)。

## B. 组负载策略与故障转移

`balance_strategy`(`forward_group_create` / `forward_group_update`):

| 策略 | 中转 / 出口组(上一跳按它挑) | 入口组(落在入口域名 DNS 上) |
|---|---|---|
| `round_robin`(默认) | 轮询 | 全部健康入口都进记录 |
| `weighted` | 按 `weight` 加权 | 普通 A 记录没有权重,等同轮询 |
| `least_conn` | 最少连接 | 连接数明显多于最闲那台的入口暂时撤出 DNS(最多撤一半),降下来再加回 |
| `lowest_latency` | 只用到出口总延迟最低的那台,其余备用 | 只发布最低延迟那一台;新的要快 15% 再多 5ms 才换,避免来回改记录 |
| `priority` | 主备,按成员顺序用第一台健康的 | 只发布排最前、还健康的那一台 |
| `percentage` | 按剩余流量 | 动态权重明显落后(配额快用完)的入口暂时撤下 |
| `cycle` | 按周期 | 同上 |

- 入口组的策略**只对链设了入口域名(`dns_domain` + DNS 服务商)的节点生效**;入口分离 / 指定入口建的节点客户端连的是固定一台,策略无从生效。任何时候入口域名里至少留一台。
- 入口组分线路解析:成员带 `dns_line`(电信 / 联通 / 移动 / 境外,空 = 默认线路),需要 DNS 服务商支持按线路解析;上面的策略在每条线路里各挑一遍。
- 「连接保持」不再是组策略,是链上的 `sticky` 开关(见 D)。
- **入口按时段上线**(某台入口只在指定时段进入口域名):没有专用工具,用 `api_call` 调 `/api/admin/forward/groups/<组id>/entry-schedule`(GET 看、PUT 整体覆盖),写法见 `mmwx-api-fallback`。

**故障转移**:组上 `failover_enabled: true` + `offline_ms_threshold`(毫秒;RTT 超过它算不健康,0 = 只看掉线)。上一跳对本组成员做健康检查,掉线 / 超阈值的摘掉。

- 新建默认**关**:老 agent 在全部成员都不健康时会直接断连。`lowest_latency` / `priority` 会强制开健康检查。
- 入口组:阈值按入口到下一跳的延迟算,超阈值的从入口域名摘掉;全组都超时照常发布、不会删空;恢复后约 30 秒加回。
- `forward_group_update` 只改传了的字段。**组可能被几条链共用,改它会影响所有这些链**,先 `forward_chain_list` 看清。
- 改入口组成员默认两阶段卸载:先撤出入口 DNS,排空期过后再删规则,避免切断在用连接;`immediate_unload: true` 跳过排空立即删。`forward_group_set_members` 只换成员、不动策略。

## C. 转发引擎

- `relay`(默认):用户态,支持限速、透传真实 IP、连接保持。
- `iptables` / `nftables`:内核 DNAT,更快。遇到限速、只有 IPv6 的上游、域名解析失败等情况,agent 会**逐条回落 relay**。
- 设链默认引擎:`forward_chain_create` / `forward_chain_update` 的 `engine`,或 `forward_chain_set_options` 的 `engine`。
- 组级覆盖:`forward_chain_set_options` 的 `group_engines`(`[{group_id, engine}]`,只改列出的组;`engine=follow` = 去掉覆盖、跟随链)。覆盖存在「链 × 组」上,含义是「这条链上从这个组出发的那一跳用什么引擎」。
- 看实际在用什么:`forward_chain_get`(`include_status: true`)的 `engine_status`(每台设定 / 实际引擎,`notes` 是回落原因);`forward_overview` 的 `alerts` 里 `fallback` 一类。

## D. 透传真实 IP、连接保持、落地认 PROXY 头

都用 `forward_chain_set_options`(`chain_id`,`confirm: true`,只改传了的项,整条链重推)。

**透传客户端真实 IP**(`client_ip_passthrough: true`):

- TCP:入口能插 TOA 时用 TOA(整链可以走内核引擎),否则入口写 PROXY v2 头(入口走 relay)。出口只采信链上服务器发来的头。
- UDP:走 UOA —— 入口在每条流的头几个包尾部加 16 字节标记,出口 agent 用 tc eBPF 剥掉;出口确认能剥了,入口才开始加。
- 生效范围:只对 Mode A 的绑定,以及落地节点在自己服务器上、能走 TOA 的 Mode B。链至少要两跳。按状态机逐台逐步生效,不是开了立刻全有。

已知限制(先跟用户讲清):

- UOA 要求**入口和出口两头的 agent 都支持**,且出口是内嵌 Xray;**中间跳不用升级**。
- **入口组里有一台不支持时,整条链的 UDP 透传停用**,状态里会说明是哪台。
- **IPv6 客户端的 UDP 第一期不带标记**,落地看到的来源是入口机。
- 专线商做了源地址转换(SNAT)时,必须在那条专线的 `peer_src_ips` 里登记来源 IP(`forward_line_endpoint_save`),否则出口不采信 PROXY 头。
- **SOCKS5 的 UDP 经转发链本来就不通**,和透传无关,别当成透传的问题去查。

**连接保持**(`sticky: true`,链级):同一客户端 IP 每一跳恒定落同一台。开它会同时开透传;**连接保持开着时关不掉透传**(要关透传先或同时传 `sticky: false`)。每个组都只有一台时不会下发;agent 不认时 `forward_overview` 里 `sticky_pending=true`。

**落地认 PROXY 头**(`landing_pp: [{node_id, enabled}]`):只对绑定落地节点(Mode B)的端口有意义,入口写 PROXY 头给落地;落地入站必须能认 PROXY 头,否则直接连不上。`node_id` 是绑在这条链上的节点。

**看是否生效**:`forward_chain_get`(`chain_id`,`include_status: true`),看 `engine_status.client_ip`:

- `ports[]`:TCP 每个端口 `ready`、`mode`(`toa` / `proxy`)、没生效时的回落原因;
- `udp[]`:UDP 透传 `active` / `note`;
- `servers[]`:各台 `ready` / `pending` / `offline` / `upgrade`(`upgrade` = 这台 agent 要升级,`server_agent_upgrade`);
- `skipped`:没参与透传的绑定(比如 Mode B 落地不在自己服务器上)。

## E. 入口地址与 IPv6 入口节点

- 订阅里入口节点写的地址:设了 `dns_domain` 就是入口域名;否则按入口机的入口地址。
- 改某台入口机的入口地址:`forward_server_addr_set`(`chain_id` + `server_id` + `entry_mode`,`confirm: true`):`auto` 跟随服务器地址 / `v4` 公网 IPv4 / `v6` 公网 IPv6 / `manual` 用 `entry_addr`。只能给入口组的机器设;**改了会把停在旧入口地址上的入口节点一起改**。
- `forward_chain_update` 换入口域名(`dns_domain` / `dns_domain_v6`)会把已有入口节点的订阅地址一起改掉,并删掉旧域名上编排写的记录。
- IPv6 入口节点:先 `forward_chain_update` 给链设 `dns_domain_v6`(AAAA,与 v4 域名分开),再 `forward_chain_create_node`(`ip_version: v6` 或 `both`)。

## F. 专线、地址池、各跳端口

先看现状:`forward_server_addrs_get`:

- `chain_id` + `server_id`:这台在这条链里的全部候选与设置(`candidates`、`manual_addr`、`bind_addr`、`sources` 每个上一跳实际连它的地址与探测结果、`pool` / `pool_mode`、`line_endpoints`、入口地址);
- 只给 `chain_id`:链上每台的摘要,`include_ports: true` 附带各台端口范围与实际监听端口;
- 只给 `server_id`:还没保存的链里给这台选地址用的候选。

**专线**(登记在**被连的那台**,即落地 / 中转上):

1. `forward_line_endpoint_save`(不给 `id` = 新建):`server_id` + `maps`,可选 `name`、`peer_src_ips`。映射三种:
   - `range`:专线端口段与本机同号一一对应(`port_start` / `port_end`);
   - `offset`:专线端口 = 本机端口 + `offset`;
   - `single`:专线 `ext_port` → 本机 `local_port`(按端口卖的端口表一行一个)。
   - `allowed_src`:限定哪些上一跳服务器能接进这条映射。同一专线地址下各映射的专线端口不能重叠。
2. `forward_line_endpoint_test`(`id`,可选 `map_id`):在专线那台开临时监听,让上一跳经专线打过来,TCP 和 UDP 各测一次。映射没限定 `allowed_src` 时必须给 `src_server_ids`。映射多时要好几分钟,客户端可能先超时,之后用 `forward_line_endpoint_list` 看 `last_test`。
3. 测通后放进地址池(下一步)。修改专线(给 `id`)需 `confirm: true`,改映射 / 来源 IP 会重推所有用它的链。删除 `forward_line_endpoint_delete`(`confirm: true`);还在地址池里的删不掉(409,返回 `used_by`)。

**地址池**(上一跳在多个地址 / 专线之间分流):`forward_server_addr_set`(`chain_id` + `server_id` + `pool` + `pool_mode`,`confirm: true`):

- `pool`:`[{kind:"line", line_id}, {kind:"ip", addr}]`,可带 `weight`(1-100)、`dns_line`(入口机才有意义)、`enabled`;整体替换,`[]` = 清空恢复默认。`kind=ip` 的地址必须是这台网卡上 / 登记过的地址。
- `pool_mode`:`weighted` 按权重 / `priority` 主备(按顺序用第一个通的)。
- 地址池非空时 `manual_addr` 不生效。`single` 映射的端口只能给一条链用。
- 同一台在别的链里也要这套地址池:`forward_server_addrs_apply_pool`(`server_id` + `from_chain_id`,`confirm: true`),返回 `applied` 和 `skipped`(含原因)。

**其它地址设置**(同一个工具):`manual_addr`(上一跳连它用哪个地址,空串 = 自动)、`family`(自动选址的地址族)、`bind_addr`(它连下一跳从哪个本机 IP 出去,必须是网卡上真有的地址,老 agent 不支持)。改错会让上一跳连不上它。

**各跳端口**:`forward_server_addr_set` 的 `port_min` / `port_max`(要一起给,都 0 = 清掉,跟随服务器 / 链):这条链在这台用哪段端口。入口机的范围必须包住已在用的入口端口;共享来的服务器要和拥有方允许的端口段有重叠。

## G. 限速与配额

1. 单条绑定的限制:`forward_chain_set_limit`(`chain_id` + `node_id` + `rate_mbps` / `conn_limit` / `ip_limit`,0 表示不限),保存即自动重推。
2. 限速会让内核引擎在这条上回落 relay(见 C)。
3. 套餐维度的转发配额(能建几条、限速多少)在套餐里配,不在这套工具里改。

## H. 隐藏出口节点、用户出口

- **隐藏出口节点**:`forward_settings`(`hide_exit_nodes: true`)。之后在链上新建 / 绑定节点时,出口组自建的出口节点和被中继的落地节点自动放进隐藏节点(节点管理不显示,订阅只给入口节点)。只影响之后新建的,已有节点不动。不传参数 = 只查看当前值。
- **用户出口**(某份套餐的用户固定从某个出口出网,通常是一个 SOCKS5 节点):
  1. `user_exit_get`(可带 `username`)拿 `assignment_id`,看现有 `exit_node_id` 和各台中转上的 `servers[].state`。
  2. `user_exit_set`(`items: [{assignment_id, exit_node_id}]`,`confirm: true`)。这份绑定在各台中转上的账号全部改从这个出口出网;不产生子节点、订阅不变。`exit_node_id: 0` = 取消。
  3. 出口连不上时**不回落直连**:状态 `exit_down`,面板标红并通知。其它状态:`applied` / `pending` / `offline` / `agent_old`(升级 agent)/ `unsupported` / `error`。返回里的 `failures` 要看。

## I. 排障

1. **`forward_overview` —— 第一站**。看 `alerts`:`broken` 不通 / `degraded` 降级 / `fallback` 内核引擎回落 relay / `pending` 待下发 / `legacy` agent 版本旧;每条链的 `status`、`status_reason`、各组成员在线、`e2e_ms` 端到端延迟、`availability_24h`。给 `chain_id` 看单条详情和绑定节点连接数。
2. `forward_status`:每台服务器上规则的下发状态与监听。
3. 结构问题:`forward_chain_get`(`chain_id`)的 `issues` 非空 = 有规则下发不了(缺跳、组为空等);`include_status: true` 看引擎与透传状态。
4. 规则在、但连不上:`forward_chain_connections`(`chain_id`)看实时连接,区分「没连上」还是「连接数打满」。
5. 某跳的地址 / 专线:`forward_server_addrs_get`(`chain_id` + `server_id`)看 `sources` 里的探测结果,哪个上一跳连它不通。
6. 历史曲线:`forward_metrics`(`server_id` + `rule_id`,rule_id 从 `forward_status` 取,形如 `fwd-c7-p30082-h0`)。
7. 机器上的实际情况:`logs_agent`(`server_id`,`service=agent`)。

### 常见坑

- **怀疑没下发**:先 `forward_overview` 看是不是 `pending`;agent 刚恢复的话 `forward_chain_apply` 手动再推一次。
- **端口被占**:入口端口分配走链的端口区间(和各跳端口范围);区间太窄或被别的进程占了会建不出来。让主控自动分配,别手工指定。
- **删组删不掉**:被链引用的组必须先改链的跳(`forward_chain_set_hops`)才能删。`forward_chain_set_hops` 不传 `branches` = 保留原分支,传 `[]` = 清空。
- **同一台出现两次**:一条链里一台服务器只能出现一次,换组 / 加分支时会被拒。
- **仅监控服务器**不能当出口落地。
- **入口策略没效果**:链没设入口域名,或节点是入口分离 / 指定入口建的。
- **开了 `landing_pp` 后落地不通**:落地入站不认 PROXY 头。
- **UDP 透传没生效**:先看 `engine_status.client_ip.udp` 的 `note`,多半是入口组里有一台 agent 不支持。

## 注意

- 需要 `confirm: true` 的:`forward_group_delete`、`forward_chain_delete`、`forward_chain_unbind_node`、`forward_chain_set_options`、`forward_server_addr_set`、`forward_server_addrs_apply_pool`、`forward_line_endpoint_save`(修改)、`forward_line_endpoint_delete`、`user_exit_set`。删链会让链上已绑定的节点一并失效。
- 改组、改跳(`forward_group_update` / `forward_group_set_members` / `forward_chain_set_hops`)、改链(`forward_chain_update`)、改绑(`forward_chain_rebind_node`)不要求 confirm,但都会立刻改线上转发 —— 同样先 `forward_chain_get` / `forward_group_get` / `forward_server_addrs_get` 把现状读出来给用户确认,再动手。
- `forward_chain_rebind_node` 的 `chain_id` 是**目标链**,会断开这个节点现有的连接。
- 出口如果是别人套餐里的节点,凭据由主控按**发起转发的那个用户**解析,不要手工去抄目标节点的配置。
