---
name: mmwx-cdn
description: 在妙妙屋X里给服务器接 Cloudflare CDN(小云朵),让 WSS 节点经 Cloudflare 连接——建代理记录、签证书、SSL / 回源端口 / WebSockets / 安全规则逐项检查,补完 Token 权限后重新检查,换主机名、撤掉 CDN。当用户说"套个 CDN""WSS 走 Cloudflare""开小云朵""CF 节点连不上""回源端口不对""被 CF 质询"时使用。
---

# Cloudflare CDN 接 WSS(妙妙屋X)

目标:让一台服务器上的 WSS 入站经 Cloudflare 代理接入。**一台服务器只有一个 CDN 主机名**,这台所有 WSS 入站共用;一个主机名也只能绑一台服务器。

## 主控会替你做什么

`cdn_binding_set` 一次跑完下面几步,每步结果在返回的 `steps` 里(`status`:`ok` / `warn` / `pending` / `error`,`detail` 是原因):

| step | 做什么 |
|---|---|
| `dns` | 建开了代理(小云朵)的 A / AAAA 记录,指向服务器公网地址 |
| `cert` | 已有覆盖这个主机名的有效证书就用;没有就用同一个 Cloudflare 凭据走 DNS-01 签 Let's Encrypt |
| `ssl` | 只对这个主机名设 SSL = Full (strict),不改全站 |
| `origin` | 回源端口不是 443 时加 Origin Rule,客户端照样连 443 |
| `websockets` | 检查 WebSockets 是否开着 |
| `waf` | 被 Cloudflare 安全规则质询时,加一条只对这个主机名的跳过规则 |

只动主控自己建的记录和规则;你自己在 Cloudflare 里建的同名记录不会被覆盖。

## 前提

- 面板「DNS 供应商」里有一个 **Cloudflare 类型**的账号(MCP 不能增删 DNS 供应商,没有就请用户在面板加)。
- 它的 API Token 至少要有 **Zone · DNS · Edit**(建记录、签证书都靠它)。下面几项缺了对应步骤会是 `warn` / `error`:Zone · Config Rules · Edit(`ssl`)、Zone · Origin Rules · Edit(回源端口不是 443 时的 `origin`)、Zone · WAF · Edit(`waf`)、Zone Settings 读权限(`websockets`)。
- 主机名所在的域名必须在这个 Cloudflare 账号里。
- 服务器有公网 IPv4 或 IPv6,上面已经有走 nginx 的 WSS 入站。

## 步骤

1. `dns_provider_list`:找 `provider_type` 是 Cloudflare 的那一个,记下 `id`。
2. (可选)`dns_provider_list`(`provider_id`):列这个账号下的域名(zones),确认主机名能挂在哪个域名下。
3. `cdn_binding_get`(`server_id`):看这台是否配过。`binding` 为 null = 没配。
4. `cdn_binding_set`:`server_id` + `provider_id` + `hostname`(完整主机名,如 `hk-cdn.example.com`)。
   - `zone_id` 可省,按主机名自动匹配。
   - `origin_port` 可省 = 这台 WSS nginx 的端口;NAT 机填映射后的**外部**端口。
   - 同步执行,最长约 90 秒。
5. **HTTP 200 不代表成功**。看返回的 `binding.status`(`ok` / `pending` / `error`)、`last_error`,以及 `steps` 里每一项。
6. `cert` 是 `pending`:等一两分钟,`cdn_binding_get` 再看;签好后 `cdn_binding_set` **只传 `server_id`** 重新检查一遍。
7. **节点要自己核对**:绑定只配 Cloudflare 侧和证书,不会改节点。经 CDN 连的 WSS 节点,地址、TLS SNI、WebSocket Host 都要是这个主机名,端口用 `binding.client_port`(通常 443)。`node_get` 核对,不对就在面板改或用 `node_update` 换 `clash_config`。

## 改 / 重新检查 / 撤掉

- **重新检查**:`cdn_binding_set` 只传 `server_id`(`provider_id` 和 `hostname` 都不传),按已保存的配置把所有步骤再跑一遍。补完 Token 权限、在 Cloudflare 里改过设置、证书刚签好时用。
- **换主机名**:`cdn_binding_set` 带新的 `hostname`(`provider_id` 也要一起给),会先删掉旧主机名上主控建的记录。用旧主机名的节点要跟着改。
- **服务器 IP 变了**:主控会在后台让小云朵记录跟着新地址走,一般不用管;不放心就重新检查一次。
- **撤掉**:`cdn_binding_delete`(`server_id`,`confirm: true`)。删主控建的 DNS 记录和 SSL / Origin / WAF 规则,再删本地配置;证书保留到期。走 CDN 主机名连的节点会立刻连不上,先和用户确认没人在用。

## 按 step 排障

- `dns` error「没有公网 IPv4 / IPv6」:NAT 机要在服务器设置里锁定入口 IP 并填公网地址。
- `cert` error:多半是 Token 没有 DNS Edit,或主机名不在这个账号的域名里;看 `detail`。
- `ssl` error「全站 SSL 模式是 Flexible / Off」:Cloudflare 会用 http 回源,WSS 不通。让用户把全站改成 Full (strict),或给 Token 加 Config Rules · Edit 后重新检查(主控只改这个主机名)。`warn` 表示读不到全站模式,请用户自己确认是 Full 或 Full (strict)。
- `origin` warn「没有 Origin Rules 权限」:客户端改连回源端口本身,`client_port` 会变成这个端口 —— 节点端口要跟着改。
- `origin` error「不是 Cloudflare 认的端口」:Cloudflare 代理只认 443、2053、2083、2087、2096、8443。给 Token 加 Origin Rules · Edit,或把 nginx / NAT 映射改成其中之一。
- `websockets` warn「读不到」:Token 没有 Zone Settings 读权限;WebSockets 默认是开的,一般无碍。
- `waf` error:给 Token 加 WAF · Edit 后重新检查。已经加了跳过规则还被质询,多半是免费版的 Bot Fight Mode(只能在 Cloudflare 的 Security → Bots 里关)、安全级别「I'm Under Attack」或托管规则,要用户在 Cloudflare 里对这个主机名放行。

## 注意

- `cdn_binding_delete` 是高危操作,需 `confirm: true`,先征得用户同意。
- 主机名与 Token 都属于用户的 Cloudflare 账号,不要替用户去 Cloudflare 里改全站设置;缺权限就告诉用户缺哪一项。
