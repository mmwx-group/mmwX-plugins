---
name: mmwx-load-balancer
description: 在妙妙屋X里管理全局负载均衡器(服务管理 → 负载均衡)——把几个落地节点 / 出站组成一个 Xray balancer,部署到用它的服务器,统一修改、删除、让某台脱离统一管理,以及让分流规则用上它。当用户说"几个落地做负载均衡""落地挂了自动切""多个出口轮着用""最低延迟落地""改一下均衡器""这台单独改过了别同步"时使用。
---

# 全局负载均衡器(妙妙屋X)

## 概念

- **定义存在主控**,生效的是各台服务器 Xray 里的 `routing.balancers`。一个均衡器可以部署到多台服务器,改定义时主控逐台重写。
- **成员**(`members`,至少一个):
  - `node`:落地节点(`node_id`)。部署时主控在那台服务器上自动建一个专用出站 `lbn-<节点id>-o`。不能是路由子节点或 WireGuard 节点。
  - `outbound`:服务器上已有的出站 tag(哪台有这个出站就在哪台生效),不能用 `lbn-` 开头的。
  - `direct` / `block`。
- **兜底**(`fallback`,可选,结构同成员):成员都不可用时走它。
- **策略**(`strategy`):`random` / `roundRobin` / `leastPing` / `leastLoad`。`leastPing` 和带兜底的 `random` / `roundRobin` 会在服务器上开 observatory,`leastLoad` 开 burstObservatory(探测地址 `probe_url`,间隔 `probe_interval`,默认 `10s`;`leastLoad` 可给 `ping_config`)。
- **tag**:部署后它在那台服务器上叫 `lb-<id>`(撞名时会带后缀),**以 `load_balancer_deploy` 返回的 tag 为准**。

## A. 新建并部署

1. `node_list` 找落地节点 ID;或 `server_inbound_outbounds` 看服务器上已有的出站 tag。
2. `load_balancer_list` 看有没有现成的,别重复建。
3. `load_balancer_save`(不给 `balancer_id`):`name`(≤40 字)、`strategy`、`members`,可选 `fallback`、`probe_url`、`probe_interval`。新建后它**还不在任何服务器上**。
4. `load_balancer_deploy`(`balancer_id` + `server_id`):部署到要用它的服务器(通常是中转 / 入口那台)。走配置事务,`xray -test` 通过才生效;返回 `tag` 和 `warnings`。共享来的服务器不能部署。
5. 让流量用上它,见 C。

## B. 修改、同步、删除

- **修改**:`load_balancer_save`(`balancer_id` + 要改的字段,`confirm: true`)。没传的字段沿用原值,`members` 传了就整体替换;`fallback` 传 `{}` = 去掉兜底。保存后逐台重写所有部署,返回 `results`(每台 ok / error),失败的标为待同步、后台重试。会影响线上流量,先和用户确认。
- **手动同步全部部署**:`load_balancer_deploy`(只给 `balancer_id`,不给 `server_id`)。
- **看状态**:`load_balancer_list` 的 `deploy_views`(每台的 `tag`、`status` = `synced` / `pending`、`error`)、`detached_views`(已脱离统一管理的服务器)。
- **删除**:`load_balancer_delete`(`confirm: true`)。先在每台部署上摘掉它:**引用它的规则改成直连**、指向它的子节点改回普通出站,全部成功才删定义。有服务器处理失败(离线等)时返回 `success=false` 和 `results`,均衡器先保留,恢复后再删一次。删之前先查引用(下面 D)告诉用户哪些流量会变直连。
- **成员节点被删**:主控会自动把它从成员里摘掉;成员全空时自动删掉均衡器并发通知。

## C. 让节点用上它

均衡器部署后只是 Xray 里多了一个 balancer,**要有路由规则指向它**才有流量。

1. **首选:建一个指向均衡器的路由子节点**。`routed_outbound_create`(`parent_node_id` + `label` + `balancer_tag`)。
   - `balancer_tag` 填**父节点所在服务器**上已部署的均衡器 tag(`load_balancer_deploy` 返回的,通常是 `lb-<均衡器ID>`)。所以先把均衡器部署到父节点所在的那台。
   - 给了 `balancer_tag` 就不建出站,子节点的规则直接指向均衡器;它和 `from_node_id` / `outbound` 互斥。
   - 再用 `package_toggle_node` 把子节点加进套餐,套餐里的用户才会走它。在 `references` 里显示为 `routed`。
   - 子节点的其它规矩(label 格式、改名、删除)见 `mmwx-routed-outbound`。
2. **备选:路由规则直接引用**(同一个入站上按域名分流等)。`server_routing_update`(`action=add_rule`,`confirm: true`)加一条 `balancerTag` 规则,如 `{"inboundTag":["<入站tag>"],"domain":["geosite:openai"],"balancerTag":"lb-3"}`。`add_rule` 追加在末尾,前面的兜底规则会先命中;要排到前面得 `server_routing_get` 读出全部规则后用 `action=set` 整份写回(把原有规则原样带上)。这样加的规则在 `references` 里显示为 `rule`。
3. **备选:面板里引用**。分流画板、整节点落地里都可以直接选负载均衡器,主控会自动维护规则(分别显示为 `split` / `whole`)。

## D. 查谁在用它

`load_balancer_list`(`balancer_id`):只返回这个均衡器的 `references`,`kind` 为 `split`(分流画板)/ `whole`(整节点落地)/ `routed`(子节点)/ `rule`(路由规则)。默认按快照查;`live: true` 直接读各台线上配置(慢,但不依赖快照)。

## E. 某台单独改过:脱离统一管理

- 在某台的「Xray 管理 → 路由」里手改过这个均衡器、不想被统一定义覆盖:`load_balancer_detach`(`balancer_id` + `server_id`,`confirm: true`)。之后改均衡器不再同步到这台,删均衡器也不动这台,那台的配置原样保留。
- 想收回统一管理:`load_balancer_deploy`(`balancer_id` + `server_id`)再部署一次,按统一定义重写。

## 排障

- 部署失败:看返回的 error;多半是 `xray -test` 没过(成员出站写错、引用了那台没有的出站 tag)或服务器离线。`logs_agent`(`service=xray`)看原始报错。
- 一直 `pending`:那台离线,上线后后台会重试;也可以 `load_balancer_deploy` 手动同步。
- 落地挂了没切走:`random` / `roundRobin` 不带兜底时不做健康探测,用 `leastPing`,或加 `fallback`;再用 `server_outbound_test` 测一下各成员出站(`lbn-<节点id>-o`)通不通。

## 注意

- `load_balancer_save`(修改)、`load_balancer_delete`、`load_balancer_detach` 需要 `confirm: true`,先征得用户同意。
- 修改和删除都会改多台服务器的线上路由,做之前把影响范围(D 查出来的引用)告诉用户。
