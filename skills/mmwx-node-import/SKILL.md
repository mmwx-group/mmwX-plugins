---
name: mmwx-node-import
description: 在妙妙屋X里导入外部节点(分享链接、Clash YAML、base64 订阅、Surge 行、订阅地址)、给节点挂 / 取消外部中转或复制一个中转副本、修复中转出站里的创建者凭据、把导入的节点加进套餐分给用户、禁用 / 启用节点。当用户说"导入这几个节点""把这个订阅里的节点导进来""节点挂个中转""换成中转地址""复制一个走中转的""中转流量算到我头上了""把这个节点加到套餐里""先把这个节点停一下"时使用。
---

# 导入节点与外部中转(妙妙屋X)

## A. 导入外部节点

1. **先预演**:`node_import`(`dry_run: true`)+ 二选一:
   - `content`:多行分享链接(`vless://` `vmess://` `ss://` `trojan://` `hysteria2://` …)、Clash YAML(整份 / 只有 `proxies` / 单条)、base64 订阅文本或 Surge 行;
   - `subscription_url`:外部订阅地址,主控现场拉**一次**。只导入当时的快照,之后不会跟着订阅更新(要持续跟着对方订阅同步节点,是面板里「外部订阅」那一套,不是这个工具)。内网和云元数据地址会被拒。对方按 UA 下发不同格式时才改 `user_agent`(默认 `clash-meta/2.4.0`)。
   返回解析出的节点清单(名称、协议、地址、端口),给用户过目。
2. **正式导入**:同样的参数去掉 `dry_run`。可选:
   - `tags`:给这批打标签;默认 content 导入为「手动输入」,订阅导入为订阅名或订阅域名;
   - `force_node_skip_cert: true`:对方是自签证书时给每个节点写 skip-cert-verify;
   - `relay_server` / `relay_port`:整批挂外部中转(见 B);
   - `enabled`:导入后是否启用,默认 `true`。
3. 返回新建节点的 `id` / 名称 / 协议。

导入的规矩:

- 同名节点自动加后缀。
- SS2022 密钥无效时**整批拒收**,把那条改对或去掉再导。
- `server` 指向本面板已注册服务器的节点会占许可证的**节点名额**,名额满了整批拒收(`license_status` 看上限)。
- 导入的是外部节点:没有凭据管理,所有人用的是同一份配置;归当前管理员,不进套餐就只有管理员自己的订阅里有。

## B. 外部中转(只改订阅里的地址)

这里的「中转」**只改下发给客户端的地址**:节点的 `server:port` 换成 `relay_server:relay_port`,原地址记在节点的 `relay_orig_server` / `relay_orig_port` 上。**中转机本身要用户自己先搭好**(NAT 转发、隧道、CDN 等),转到原地址;主控不会改任何服务器上的入站。客户端更新订阅后才生效。

`node_set_relay`(`id` + `action`):

- `set`:挂中转(已挂的换成新地址)。`relay_server` 必填;`relay_port` 不填 = 沿用节点原端口。
- `cancel`:取消中转,地址还原。
- `copy`:原节点不动,复制一个挂了中转的新节点(名字加 `name_suffix`,默认 `tunnel`),副本沿用原节点的入站凭据。适合「直连和中转都要」。

挂之前先确认中转机已经能转通原地址,否则用户更新订阅后直接断。

## C. 修复中转出站的凭据(流量算错人)

症状:中转 → 落地那一跳、路由出站的流量被重复算到创建者(通常是管理员)头上。原因是早期版本在 agent 上的落地出站里用了「创建者账号凭据」,升级后不重新保存不会自己变。

1. `node_repair_relay_credentials`(默认只预演):看 `report`:`servers_scanned`、`outbounds_scanned`、`updated`、`already_ok`、`skipped`、`failed`,`details`(最多 200 条)里 `status=pending` 的就是会改的。
2. 和用户确认后 `node_repair_relay_credentials`(`apply: true`,`confirm: true`):逐台串行把它们换成系统凭据。**会换 uuid,正走在这些中转上的连接掉线重连一次。**
3. 幂等,可重复跑;有 `failed` 多半是服务器离线,上线后再跑一次。

这个工具修的是中转出站;管理员自己的节点连不上用 `admin_repair_node_credentials`,普通用户的凭据问题用 `user_reset_credentials`(见 `mmwx-account-recovery`)。

## D. 把节点分给用户

导入的节点要进套餐,用户的订阅里才有:

- `package_toggle_node`(`package_id` + `node_id` + `member: true`)。只动这一个节点,**等下发完成才返回**,失败整体回滚(多半是服务器离线),返回 `changed` 说明有没有真改。
- 移出:`member: false` + `confirm: true`,该套餐全部用户在这个节点上立刻断开。
- 不要为加一个节点去用 `package_update`:它的 `nodes` 是整组替换,漏带会把别的节点一起摘掉。
- 套餐原来一个节点都没勾 = 没有节点,往里加就只含这一个。

## E. 临时停用 / 恢复一个节点

`node_set_enabled`(`id` + `enabled`):

- 禁用(`enabled: false`,需 `confirm: true`):不删节点、不删入站,普通入站把监听改成 127.0.0.1,偷自己 tunnel 里的 REALITY 入站改走 nginx;同一个入站上的 v4 / v6 / 中转几行一起禁用。在用的连接会断开。
- 路由子节点、转发链入口这类不直接对应入站的,只在订阅里隐藏 —— `warnings` 会说明已下发的配置仍能连。
- 只监听回环的入站(nginx 反代的 WSS 等)不能这样禁用,会被拒。
- 返回 `node_ids`(一起受影响的节点)、`mode`、`warnings`(依赖它的子节点 / 中转 / 转发链不会级联,这里提示)。
- 启用(`enabled: true`)不需要 confirm。

## 注意

- 需 `confirm: true` 并先征得用户同意:`node_repair_relay_credentials`(`apply`)、`package_toggle_node`(移出)、`node_set_enabled`(禁用)。
- `node_import` 不带 `dry_run` 会直接建节点;解析结果和用户预期不一致时先停下来问。
- 外部订阅地址可能带对方的 token,不要在回复里原样贴出来。
