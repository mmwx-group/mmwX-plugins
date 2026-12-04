---
name: mmwx-onboard-user
description: 在妙妙屋X里开通一个新用户的完整流程——创建账号、选择或新建套餐、绑定、拿到订阅链接;以及开完之后的调整——改昵称、开关订阅获取、按节点 / 按单份套餐限速限设备、套餐到期降级、给套餐单独加减一个节点。当用户说"开通/新增一个用户""给某人开个套餐""新建账号并配置好节点""先别让他更新订阅""这个节点给他限速""他那份套餐单独限一下""到期别直接停,降成基础套餐""把这个节点加到套餐里"时使用。
---

# 开通新用户(妙妙屋X)

目标:从零给一个新用户配好可用的订阅。

## 步骤

1. **确认信息**:向用户索取 用户名、初始密码;问清要绑定的套餐(已有套餐名,或新建套餐的参数:流量 GB、周期天数、包含哪些节点、是否限速/限设备)。
2. **看现有资源**(只读):
   - `package_list` 看是否已有合适套餐。
   - 需要选节点时 `node_list` 看可用节点及其 ID。
3. **(可选)新建套餐**:`package_create`,参数 `name / traffic_limit_gb / cycle_days / nodes(节点ID数组) / traffic_mode(oneway|twoway) / speed_limit_mbps / device_limit`。记下返回的套餐 ID。
4. **创建用户**:`user_create`,参数 `username / password`(可带 `email / nickname`)。
5. **绑定套餐**:优先用 `package_assignment_upsert`(`username / package_id`,可带 `start_date / expire_date`(YYYY-MM-DD)、`permanent`(长期有效)、`is_reset / reset_day`、`traffic_limit_override_gb`)—— 这是**套餐实例**口径,一个用户可以同时绑多个套餐,现在的主路径。
   老的 `package_assign` 走 `users.package_id` 单套餐口径,只在明确要那套老行为时才用;两者混用会让用户端算出来的额度对不上。
6. **核对**:`user_detail`(传 username)看账号状态,再用 `package_assignment_list`(传 username)确认套餐实例已建好、到期时间与额度正确。
7. **(可选)补 email / 备注**:`user_set_email`、`user_set_remark` 把用户信息补全(都是覆盖式更新,会写入 db)。
8. **拿订阅链接**:`user_subscription_links`(`username`,可带 `client_type`)。每个套餐实例一条 `…/x/<实例短码>?t=<客户端>`,和面板「复制订阅」给的一样。
   - `client_type` 默认 `auto`(按客户端自动识别格式);用户说明了客户端就指定:`meowx` / `clash` / `stash` / `shadowrocket` / `surge` / `loon` / `qx` / `egern` / `sing-box` / `v2ray` / `uri`。
   - 返回 `links` 为空 = 还没绑上套餐,回到第 5 步。
9. **交付**:把订阅链接和初始密码**私下**发给用户(不要发到群里)。如需临时 / 限时订阅,用 `temp_subscription_create`。

## 开完之后的调整

### 昵称

`user_set_nickname`(`username` + `nickname`,空字符串 = 清掉)。流量审计、订阅反查里会一起显示。

### 订阅获取开关

`user_set_subscription_fetch`(`username` + `enabled`):

- 关掉后他的**所有订阅链接**(短链接、token 链接、临时订阅、代理集合)一律回 403,客户端更新订阅会失败;但**已经导入的节点照样能连** —— 这不是停用户,停用户用 `user_set_status`。
- 管理员关的(`admin_off`)用户自己在 TG 小程序里打不开;打开则不论之前是谁关的都恢复。
- 打开时可带 `duration_seconds`(60 秒到 7 天)限时打开,到期自动回到打开前的关闭状态;不带 = 永久打开。关闭时不能带。
- 当前状态看 `user_list` 的 `subscription_fetch`(`on` / `user_off` / `admin_off`)。

### 限速、设备数、IP 数:三层优先级

从高到低:

1. **单份套餐**:`user_set_package_limits`(`username` + `assignment_id`)—— 用户绑了多份套餐、只想让其中一份限得不一样时用。`assignment_id` 从 `package_assignment_list` 拿。
2. **用户级**:`user_set_limits`(对他全部套餐的整体限制)、`user_set_node_limits`(按节点)。
3. **套餐本身**:`package_create` / `package_update` 里的 `speed_limit_mbps` / `device_limit`。

规则:

- `0` = **显式不限**(会盖住下层的限制);想「不设、跟随下层」就是不设 / 清掉。
- `user_set_package_limits`:可设 `speed_limit_override`、`device_limit_override`、`ip_limit_override`、`ip_over_limit_action_override`(`reject` / `kick_oldest`)、`node_speed_overrides`、`node_device_overrides`。只改传了的字段,其余保持原值(工具先读后合并);要去掉某项覆写、回落到用户级 → 套餐,把字段名放进 `clear`(同一个字段不能既给值又放进 `clear`)。
- `user_set_node_limits`:`node_speed_overrides` / `node_device_overrides` 都是「节点 ID → 值」的对象,如 `{"12": 50}`。传了哪张就**整张替换**那张(没传的那张保持原样);清空一张传 `{}`;删掉某个节点的键 = 那个节点回落到用户级 / 套餐。现有值看 `user_list` 的 `node_speed_limit_overrides` / `node_device_limit_overrides`(单份套餐的看 `package_assignment_list` 同名字段)。
- 值 > 0 的限速、IP 数、按节点限额要许可证的限速器功能(PRO),否则 403。保存后异步下发,有几秒延迟。

### 到期降级

`package_set_expire_policy`(`package_id` + `expire_action`):

- `degrade`:这份套餐到期时不直接停用,而是切到 `expire_degrade_package_id`(降级套餐,不能是自己)—— 节点按差集换、凭据不变、流量周期清零从降级额度重新算;宽限 `expire_grace_days`(1-365)天后再按到期回收。宽限期内续费(`user_extend` 等)会自动换回原套餐。
- `stop`:到期即停用(默认行为,清掉降级策略)。
- 只影响之后到期的,已在降级期的不变。现有策略看 `package_list` 的 `expire_policies`(只列开了降级的)。

### 套餐单独加 / 减一个节点

`package_toggle_node`(`package_id` + `node_id` + `member`):

- 只动这一个节点,**等下发完成才返回**,失败整体回滚(多半是服务器离线)。返回 `changed` 说明有没有真改(按目标状态幂等)。
- 移出(`member: false`)需 `confirm: true`:该套餐全部用户在这个节点上的凭据被撤掉,立刻断开。
- 不要为加一个节点去 `package_update`:它的 `nodes` 是整组替换,漏带会把别的节点一起摘掉。
- 套餐一个节点都没勾 = 没有节点,往里加就只含这一个。

## 注意
- 绑定套餐会异步下发入站凭据,核对前可稍等。
- **一个用户绑多个套餐是常态**:核对额度、排查"流量对不上"时要用 `package_assignment_list` 看全部实例,只看 `user_detail` 会漏。多个套餐就有多条订阅链接,都发给用户并说明各是哪个套餐。
- **给用户发订阅不需要建订阅文件**:链接来自绑定的套餐。订阅文件(`subscribe_file_*`)是管理员维护的配置来源(导入的外部订阅、模板绑定),跟开用户无关。
- 不要把密码明文回显在公开频道。
- 若 `user_create` 报用户名已存在,改用其它用户名或先 `user_list` 核对。
- 用户忘了密码、链接泄露、要清流量:见 `mmwx-account-recovery`。
