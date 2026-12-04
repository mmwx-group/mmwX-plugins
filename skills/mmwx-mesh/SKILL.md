---
name: mmwx-mesh
description: 在妙妙屋X里管理喵窝组网(内置 Headscale / Tailscale 兼容)——开启与中继服务器、控制入口(主控套了 CDN 时)、允许哪些账号用、受管服务器入网的三种订阅模式、设备列表与删除。当用户说"开喵窝""组网""异地组网""中继选哪台""设备连不上喵窝""让某个用户也能用喵窝""服务器加入喵窝""订阅里加喵窝节点""删掉一台设备"时使用。
---

# 喵窝组网(妙妙屋X)

## 概念

- **喵窝**:主控内置的 Headscale 控制服务,用户的设备(手机、电脑、OpenWrt、NAS)用 Tailscale 兼容客户端登录后互通。
- **中继服务器**:跑 DERP + STUN 的那台,必须是一台装了 agent 的受管服务器(中继跑在 agent 上)。**主控本机不能直接当中继**,要当中继就在主控机上也装一个 agent、把它当受管服务器加进来。
- **控制入口**:设备连哪个地址登录。默认就是主控对外地址;主控域名套了 CDN 时要换(见 B)。
- **服务器入网**:让受管服务器也加入喵窝,订阅里可以出「经喵窝连接」的节点(见 D)。

## A. 开启

1. `mesh_status`:看 `mesh.settings`(当前设置)、`mesh.relay_options`(能选做中继的服务器)、`servers.licensed`(许可证是否开通服务器入网)。
2. 选中继:优先选线路好、公网可达、能放行 DERP / STUN 端口的那台。
3. `mesh_update`(`enabled: true` + `relay_server_id`,`confirm: true`)。只改传了的项,其余沿用当前值。开启时必须有中继服务器。
4. 保存后主控在后台启动 Headscale 并部署中继。再 `mesh_status` 看:
   - `mesh.status.ready`、`waiting_relay`(还在等中继部署)、`error`;
   - `mesh.relay`:中继部署状态(`running` / `error` / `cert_mode` / `firewall`)。`firewall` 是中继那台 agent 报的本机防火墙情况;云厂商安全组拦没拦,要用户自己去控制台看。
   - 证书刚签好或 agent 刚升级时,中继自检可能要等到 5 分钟。
5. 设备登录后用 `mesh_device_list` 确认上线。

## B. 控制入口(主控域名套了 CDN)

主控域名套了 CDN(开了小云朵)时,设备的控制连接要绕开 CDN,用 `mesh_update`(`control_entry`,`confirm: true`)换一个入口:

- `direct`:主控在 `control_port`(默认 8443)上用 `control_domain` 的证书直接提供控制入口。`control_domain` 填一个**不经 CDN** 的子域名(解析到主控、灰云)。
- `relay`:经中继服务器的域名转给主控。要求中继服务器有域名、且证书管理里有它的证书。
- 空:连 `control_url`(空 = 主控对外地址)。

`mesh_status` 的 `mesh.control_check` 是控制入口自检结果。

## C. 谁能用、设备管理

- **允许的账号**:管理员默认能用。其他面板账号要加进 `allowed_users`:`mesh_update`(`allowed_users: ["alice","bob"]`,`confirm: true`)。**整体替换**,要保留的也要带上;从名单移除的账号约 30 秒后它的设备被删。
- 其他设置:`device_limit`(每个账号的设备上限,0 = 不限)、`device_relay_off`(关掉设备中继,即用户的 OpenWrt / NAS 给别的设备转发 UDP,默认开着)、`magic_dns`(MagicDNS 后缀)、`map_pool`(映射地址池 CIDR)。
- **设备列表**:`mesh_device_list`:`devices`(`id`、`name`、`dns_name`、`ipv4`、`online`、`last_seen`、`routes` 已生效网段、`pending_routes` 未批网段、`username`)和 `sites`(站点 / 网段)。喵窝没开或未就绪时为空。
- **删设备**:`mesh_device_delete`(`device_id` 取自 `devices[].id`,`confirm: true`)。设备要重新登录才能再入网。

## D. 服务器入网

前提:喵窝已开且就绪、`mesh_status` 的 `servers.licensed=true`、服务器 agent 在线且支持入网(Linux)、不是共享来的服务器。

`mesh_servers_set`(`server_id` + `enabled`,可选 `mode`):

| mode | 订阅里的效果 |
|---|---|
| `join` | 只入网,订阅不变 |
| `extra` | 原节点之外再发一份经喵窝连接的「· 喵窝」节点 |
| `only` | 订阅里的节点改成只经喵窝连接 |

- 不传 `mode` 沿用这台当前的模式(没设过 = `join`)。改模式就是 `enabled: true` + 新 `mode`。
- `enabled: false` = 退网,经喵窝连它的客户端会断开,需 `confirm: true`。
- 结果看 `mesh_status` 的 `servers.servers[]`:`mode`、`ip`、`status.state`(`off` / `joining` / `online` / `failed` / `offline`)、`agent_online`、`supported`。
- 服务器封了 80 / 443 出站、只能走备用地址时,控制地址要用非 443 端口(B 里的 `direct` + `control_port`)。

## 排障

- 一直 `waiting_relay`:看 `mesh.relay.error` 和 `firewall`;中继服务器离线或端口没放行最常见。
- 设备登录不上:主控域名是不是套了 CDN(走 B);`mesh.control_check` 看自检。
- 某个用户登录被拒:他不在 `allowed_users` 里,或达到 `device_limit`。
- 服务器入网卡在 `joining` / `failed`:`supported=false` 是 agent 太旧或不是 Linux(`server_agent_upgrade`);`agent_online=false` 先处理离线;`servers.licensed=false` 是许可证没开通。

## 注意

- `mesh_update` 每次都要 `confirm: true`。**关喵窝、换中继、换控制地址会让已连的设备断开或要重新登录**,先告诉用户。
- `mesh_device_delete`、`mesh_servers_set`(退网)需 `confirm: true`。
