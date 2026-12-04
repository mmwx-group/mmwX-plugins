---
name: mmwx-troubleshoot
description: 排查妙妙屋X的常见故障——节点离线、服务器掉线、xray 未运行 / 改坏、落地出站不通、CDN 节点不通、转发链告警、用户订阅异常/无法连接、超额后仍在跑流量。当用户说"节点连不上""服务器离线了""某用户用不了""xray 挂了""xray 配置改坏了""落地不通""CDN 节点连不上""转发链报警""超额了还有流量"时使用。
---

# 故障排查(妙妙屋X)

目标:定位问题、给出结论与修复建议;只在征得同意后做写操作。

## A. 服务器/服务层面
1. `server_list` 看目标服务器 `status` 与 `xray_running`。
2. **资源排查**:`server_system_info`(传 server_id)看 CPU/内存/磁盘是否打满——OOM 或磁盘满会导致 xray 反复挂掉。
3. 若 connected 但 xray 未运行:`server_service_status`(传 server_id)确认,再向用户确认后用 `server_service_control`(server_id / service=xray / action=restart,**高危需 confirm:true**)。
4. 若服务器 disconnected:多为 agent 掉线/网络问题,提示用户检查该机 agent 与网络(此类不在 agent 可修范围)。
5. **xray 起不来 / 刚改完配置就坏了**:`logs_agent`(`service=xray`)看报错;确认是最近一次改动导致的,`xray_snapshot_list`(`server_id`)找改坏之前那份,和用户确认后 `xray_snapshot_restore`(`confirm: true`)回滚。快照之后新建的入站会消失,先讲清。见 `mmwx-server-ops` G。
6. **同 IP 排查**:`server_list` 返回里比对各服务器的 `ip_address` 与 `same_host_as_master`,看是否有重复登记(同一台机器被加了两次会触发 agent_token 抢占,双方反复互踢)。

## B. 节点层面
1. `node_list` 找到目标节点,`node_get`(传 id)看完整配置;核对其 `server`/`port`/`inbound_tag`。
2. **TCP 连通性诊断**:`node_tcping`(host=节点 server,port=节点端口)从主控视角探测能否打通,排除中间网络问题。
3. `tunnel_list` 看该节点是否被 tunnel 转发、转发是否正常。
4. 需要时 `server_inbound_list`(传 server_id)核对入站是否存在、配置是否匹配。
5. 配置层深挖:`server_xray_config_get`(传 server_id)拉完整 xray 配置看路由/入站细节;`server_routing_get` 看路由规则;`custom_rule_list` 看自定义分流规则是否冲突。
6. 怀疑链路速度问题时,触发 `mmwx-node-speedtest` 技能测速佐证。
7. **入口通、但出不去**(路由子节点、落地出站、WARP、负载均衡成员):`server_inbound_outbounds` 拿出站 tag,`server_outbound_test`(`server_id` + `tags`)看每个出站 `success` / `latency_ms` / `error`。要内嵌 xray + 新版 agent。见 `mmwx-server-ops` D。
8. **走 Cloudflare CDN 的 WSS 节点不通**:`cdn_binding_get`(`server_id`)看 `binding.status` 和 `steps` 里哪一步是 `error`(ssl 模式、回源端口、WAF 质询最常见);修完 `cdn_binding_set` 只传 `server_id` 重新检查。见 `mmwx-cdn`。
9. **解析不对 / DNS 被劫持**(机器的 DNS 是 Fake-IP):`server_xray_dns_get` 看 `env` 和 `auto_applied`。见 `mmwx-server-ops` B。

## B2. 日志(定位到具体报错)
1. `logs_system`(可带 `level=ERROR` / `q=关键字` / `lines`)读主控日志——大部分故障的第一手材料都在这。
2. `logs_agent`(`server_id`,可带 `service=xray|agent|nginx` 与 `lines`)读远端 agent/xray 的日志;`logs_agent_files` 看有哪些日志文件可读。
3. `task_runs`(可带 `task` / `status`)看定时任务有没有在跑、有没有连续失败——「流量不涨」「服务器显示离线」经常是采集任务挂了而不是节点坏了。

## B3. 转发链层面(节点走转发时)
1. `forward_overview` 先看全局 —— 转发排障第一站:`alerts`(`broken` 不通 / `degraded` 降级 / `fallback` 内核引擎回落 relay / `pending` 待下发 / `legacy` agent 旧)、每条链的 `status` 与 `status_reason`;给 `chain_id` 看单条链详情。
2. `forward_status`:每台转发服务器的规则是否下发成功、监听是否起来。
3. `forward_chain_list` / `forward_chain_get`(`chain_id`)看链的跳序与结构问题列表(`issues`);`include_status: true` 看引擎与透传真实 IP 的生效情况;`forward_group_list` 看每一跳的组里有哪些服务器。
4. `forward_chain_connections`(`chain_id`)看实时连接——「连不上」要区分是没连上还是连接数打满了。
5. `forward_metrics`(`server_id` + `rule_id`,rule_id 从 `forward_status` 里取)看这条规则的历史流量与延迟曲线。
6. 改跳、改成员、绑定等保存时主控会自动重推;`forward_overview` 显示 `pending`、或 agent 刚恢复时,`forward_chain_apply`(`chain_id`)手动再推一次。
7. 透传、专线、地址池、入口策略等细节见 `mmwx-forward`。

## B4. 证书层面
1. `cert_list` 看目标域名的证书是否过期、自动续期与自动部署是否开着。TLS 类入站在证书过期后会直接连不上。
2. 确认过期后:`cert_renew`(`id`)续期,再 `cert_deploy`(`id`)部署到 nginx/xray;两者都做完才生效。

## C. 用户层面
1. `user_detail`(传 username)看其状态(是否被禁用)、限额覆盖、订阅短码。
2. `package_assignment_list`(传 username)看**多套餐实例**分配(现在的主路径):到期时间、流量覆盖、是否 active。
3. `traffic_user_detail`(传 username)看是否已超额(超额会被限速/阻断)。
4. **订阅排查**:`user_subscription_links`(传 username)拿到他应该用的链接,和用户手里那条对比 —— 短码不一样说明他用的是旧链接(凭据或短码被换过)。`links` 为空 = 没绑套餐。
5. **登不进面板**:`security_login_locks` 看账号或 IP 是否被锁;`security_ban_list` 看 IP 是否被封。处理见 `mmwx-account-recovery`。
6. **订阅更新失败(403)但节点还能连**:`user_list` 看他的 `subscription_fetch`,不是 `on` 就是订阅获取被关了,`user_set_subscription_fetch` 打开。见 `mmwx-onboard-user`。
7. **手里只有一条订阅链接**:`user_lookup_subscription`(`link`)反查是谁的、哪个套餐实例。
8. **超额 / 禁用了还在跑流量**:`traffic_leak_list` 看 `sources`(哪台服务器上哪个凭据);处理见 `mmwx-traffic-audit` G。
9. 结论可能是:用户被禁用(可 `user_set_status` 启用)、超额(`user_reset_traffic` 清零本周期 / `user_set_traffic_limit` 提额 / 换套餐)、未绑定套餐(`package_assignment_upsert`)、用着旧链接(把 `user_subscription_links` 的新链接发给他)、被锁 / 被封(`security_login_unlock` / `security_unban_ip`)。这些写操作**先和用户确认再做**。

## D. 模板/规则配置层面
1. **预览订阅**:若用户报订阅内容异常,用 `template_v3_preview_with_tags`(`template_filename` + 可选 `selected_tags`)按面板里的节点渲染这份模板;`template_v3_analyze`(`subscription_filename` 或直接贴 `subscription_content`)看一份订阅的地区 / 标签分布;改模板前用 `template_v3_preview`(模板内容 + 节点)试渲染。
2. `custom_rule_list` 看自定义分流是否影响了用户走向(命中 DIRECT 错路等)。

## E. 专用工具做不了时
专用工具里找不到的操作(规则集、入口按时段上线、主控本机 nginx 升级、从入站摘掉单个凭据等),用 `api_routes` 找接口、`api_call` 调,规矩和例子见 `mmwx-api-fallback`。

## 注意
- 先诊断、后动手;每个写操作前说明你将做什么。
- 高危操作(重启服务、删用户等)需 `confirm: true`。
- 卸载 xray / nginx、重置 agent 令牌等操作不开放,遇到需要这类处理的情况,给人工指引。
- `server_xray_config_get` 拉取的是远程服务器的实际生效配置(诊断金标准),与"主控记录的应有配置"比对可发现飘移。
- 路由确实需要改时用 `server_routing_update`(`action=set|add_rule|remove_rule`,**高危需 confirm:true**)。删规则优先用 `marktag` 或 `outbound_tag` 定位,**别只给 index** —— 规则顺序会漂,按下标删很容易删错一条。
