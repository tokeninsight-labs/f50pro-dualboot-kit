# uplink-user — 受限用户的网络开关服务（`f50pro-uplink` + `f50pro-sim`）

给**受限账号**（`user`，无 shell）使用的 ubus 服务，配合 `rpcd` ACL 白名单工作。
管理员侧（LuCI）不受影响，也不需要这些服务。

| 文件 | 落点 | 作用 |
|---|---|---|
| `f50pro-uplink.rpcd` | `/usr/libexec/rpcd/f50pro-uplink` | rpcd 插件：`status/enable/disable/exits/set_exit/reload/diag` |
| `f50pro-uplink.sh` | `/usr/libexec/f50pro-uplink.sh` | **状态机 + 路由 + kill-switch**（唯一权威） |
| `f50pro-uplink-connector.sh` | `/usr/libexec/f50pro-uplink-connector.sh` | 隧道连接器（L2TP：xl2tpd + ppp，可选 strongswan） |
| `f50pro-sync.sh` | `/usr/libexec/f50pro-sync.sh` | 拉取和上报共用的配置解析、请求签名和入口选择，无独立服务 |
| `f50pro-cfgpull.sh` | `/usr/libexec/f50pro-cfgpull.sh` | 拉取签名配置并渲染 `config.env` / `exits.json` / 规则（不影响用户开关与已选出口） |
| `f50pro-cfgpull.init` | `/etc/init.d/f50pro-cfgpull` | 定时拉取（默认 900s + 抖动；未配置时待机） |
| `f50pro-report.sh` | `/usr/libexec/f50pro-report.sh` | 上报运行状态（链路/当前出口/配置指纹/规则数），**不含凭据** |
| `f50pro-report.init` | `/etc/init.d/f50pro-report` | 定时上报（默认 60 秒） |
| `f50pro-uplink.init` | `/etc/init.d/f50pro-uplink` | procd supervisor（每 3 s tick） |
| `f50pro-wifi.rpcd` | `/usr/libexec/rpcd/f50pro-wifi` | 本机热点名称与密码 |
| `f50pro-sim.rpcd` | `/usr/libexec/rpcd/f50pro-sim` | rpcd 插件：`status/set_slot`（逻辑数据卡切换） |
| `f50pro-user.acl.json` | `/usr/share/rpcd/acl.d/f50pro-user.json` | 用户 ACL 组（默认拒绝 + 逐方法白名单） |
| `install.sh` | — | 幂等安装器（`--dry-run` 可预览） |

## 接口

### `f50pro-uplink`

| 方法 | 入参 | 返回 |
|---|---|---|
| `status` | `{}` | `{ok, enabled, feature_allowed, configured, state:"down"\|"connecting"\|"up"\|"error", mode, since, iface?, error?, exit_mode, exit}` |
| `enable` | `{}` | `{ok, accepted:true, enabled:true}` |
| `disable` | `{}` | `{ok, accepted:true, enabled:false}` |
| `exits` | `{}` | `{ok, supported, exit_mode, current, exits}`（仅公开字段） |
| `set_exit` | `{id}` 或 `{mode:"default"}` | `{ok, accepted:true, current}` 或 `{ok:0, error}` |
| `reload` | `{}` | `{ok, reloaded:true}`（管理面） |
| `diag` | `{}` | `{ok, ...}`（管理面，不含凭据） |

`enabled` 为本机偏好，`feature_allowed` 表示许可，`configured` 表示专线地址已配置。未获许可时直连，禁止开启。`up` 仅表示分流入口已就绪，仍需检查错误。

`error` 取值：`not_configured` / `missing_dependency:xl2tpd|ppp|strongswan` / 空。

### `f50pro-sim`

| 方法 | 入参 | 返回 |
|---|---|---|
| `status` | `{job_id?}` | `{ok, supported, current_slot, available_slots, online, reason?, job_state}` |
| `set_slot` | `{slot:1\|2}` | `{ok, accepted, job_id}` / `{ok:0, error}` |

`supported:false` 表示本机探测不到可用的厂商方法（界面应显示"不支持"并禁用操作）。

受限账号可通过 HTTP `/ubus` 调用 `session.destroy` 注销当前会话，参数传空对象，由 HTTP 服务填入当前会话 ID。

`f50pro-wifi.status` 只返回本机热点名称。`f50pro-wifi.update` 接收 `expected_ssid`、`ssid` 和可选 `key`，校验原名称和唯一主热点后提交并重载。受限账号不授予 UCI。

### ACL 组（`f50pro-user`）

```json
{
  "f50pro-user": {
    "description": "F50 Pro 使用者：Wi-Fi / 中继 / SIM 槽位 / 海外网络开关",
    "read": {
      "ubus": {
        "f50pro-repeater": ["status", "scan"],
        "f50pro-sim": ["status"],
        "f50pro-uplink": ["status", "exits"],
        "f50pro-wifi": ["status"]
      }
    },
    "write": {
      "ubus": {
        "f50pro-repeater": ["connect", "disconnect"],
        "f50pro-sim": ["set_slot"],
        "f50pro-uplink": ["enable", "disable", "set_exit"],
        "f50pro-wifi": ["update"],
        "session": ["destroy"]
      }
    }
  }
}
```

**不授予**：`uci` 写 `network/dhcp/firewall`、任何 `openclash`/`strongswan`/`xl2tpd` 配置、
`file`、`f50pro-uplink.reload|diag`、修改密码。默认拒绝，新增能力按方法逐个放开。

## 状态机与 IPv4 分流

- 用户关闭或服务端禁用时移除策略，全部直连。主路由表始终由系统管理，保留 WAN 建链和管理通信。
- 开启时，`br-lan` 转发流量由优先级 10502 查表 205 进入 `f50tun0`。普通流量经 WAN 直连。
- `l2tp` 与 `exit` 都绑定 `UPLINK_TUNNEL_IFACE`，并以 `routing-mark: 3920` 由优先级 10501 查表 206。SOCKS5 连接也必须经 PPP。代理不支持 UDP ASSOCIATE 时对应请求失败。
- 两张表均预置低优先级 unreachable 路由。PPP 断线后普通直连继续工作，专线请求失败。分流进程退出时暂停未分类 LAN 转发，防止漏到主表。
- 部署需支持 `ip -4 rule`、保留上述表号、标记与优先级，安装器为默认接口 `f50tun0` 配置 `lan` → `f50tun` 单向转发。自定义 TUN 名时应同步修改防火墙设备名。`state=up` 表示分流就绪，同时检查 `error` 判断专线状态。

## 配置

`/etc/f50pro/uplink/config.env`（0600，含凭据）：

```sh
UPLINK_CONNECTOR=l2tp
UPLINK_TUNNEL_IFACE=ppp0
UPLINK_L2TP_SERVER=
UPLINK_L2TP_USER=
UPLINK_L2TP_PASS=
UPLINK_L2TP_MTU=1400
UPLINK_IPSEC_ENABLE=0
UPLINK_IPSEC_PSK=
# 可选：SIM 方法名覆盖（探测不出时才需要）
# UPLINK_SIM_OBJ=unisoc-euicc
# UPLINK_SIM_STATUS_METHOD=...
# UPLINK_SIM_SET_METHOD=...
```

用户开关单独存 `/etc/f50pro/uplink/enabled`（`1`/`0`），**不与配置混在一起**，
避免配置更新覆盖用户选择。出口选择单独存 `selected_exit`。文件缺省时跟随配置，`@default` 表示用户明确使用专线默认出口，其余值为独立节点 ID（字母、数字、点、横线或下划线）。有效空列表使用专线并保留偏好，配置不可读或节点失效时禁止回落。`exit_mode` 分别为 `default`、`node`、`unavailable` 或 `invalid`。仅 `node` 上报节点 ID。切换失败后回读实际选择。最近一分钟内最后一条内核日志为所选出口拨号错误时，`status.error` 返回 `exit_dial_failed`，不返回日志。无告警不能证明节点可用。

### 配置拉取（cfgpull）

```
/etc/f50pro/uplink/cfgpull.conf    # 0600
  CFGPULL_URL=https://admin.example.com
  CFGPULL_BACKUP_URL_1=https://backup.example.net
  CFGPULL_BACKUP_URL_2=https://backup.example.org
  CFGPULL_DEVICE_ID=SIM00001
  CFGPULL_INTERVAL=900
/etc/f50pro/uplink/device.key      # 每台设备自己的 HMAC 密钥（64 hex，刷机时写入）
/etc/f50pro/uplink/pubkey.usign    # usign 公钥
```

`scripts/kit.py provision-openwrt` 和独立配网脚本共用 `--device-code`、`--cfg-url`、可重复两次的 `--cfg-backup-url`、
`--cfg-device-key-file`、`--cfg-pubkey-file`、`--cfg-interval`、`--geodata-dir` 和 `--base-whitelist-file`。
首次启用拉取时须提供对应的两行 usign 配置公钥。省略公钥会保留已有文件，固件更新密钥独立管理。

入口填 HTTPS 根地址，所有地址应指向同一服务、共享设备身份和版本。相同地址按优先级去重。
旧单入口配置仍可使用。升级时同步安装 `f50pro-sync.sh`、拉取器和上报器，再重启这两个服务。
配置备用地址后需有 curl、flock、TLS 校验、usign 验签及包含设备号与版本的签名配置。

- 网络或证书故障、跳转、502/503/504 时按顺序尝试其他入口，不跟随跳转。鉴权、限流、验签、版本或资产摘要异常时停止本轮。
- 切换时重新下载配置原文和签名，不携带上一入口的 ETag。验证资产和状态接口后再应用，拒绝版本倒退或同版本不同内容。全部失联时保留已应用配置并退避。
- 两个服务共享 `/tmp/run/f50pro-origin.state`，仅拉取器在锁内更改。备用运行时约每 5 分钟探测优先级更高的入口，连续两次通过且驻留至少 10 分钟才回切。重启或修改配置后从主地址开始。

```sh
f50pro-cfgpull.sh            # 拉一次
f50pro-cfgpull.sh render f.json  # 只渲染本地 payload（排障）
```

- 启动立即检查，默认每 900 秒加 0–60 秒抖动。失败后按 60、180、540、900 秒退避并加抖动，成功后恢复正常周期。
- curl 在已验签、应用和重载完成后缓存 `etag`。下轮本地校验通过时发送 `If-None-Match`，收到 304 即结束。200 响应的强 ETag 为原始配置 SHA-256 前 32 个十六进制字符加双引号。仅有 uclient-fetch 或 wget 时每轮拉取配置及签名，资产仍按需下载。
- `config_version` 保存已应用的配置版本，`assets.versions` 保存实际资产版本。旧载荷缺版本时仍验签，不缓存 ETag。
- 请求签名覆盖 `设备号\n时间戳\n路径`；用 `openssl` 计算，每台设备独立密钥。
- 响应用 `usign -V` 验签；失败或缺少公钥时**默认拒绝写入**（调试可 `CFGPULL_ALLOW_UNSIGNED=1`）。
- 渲染是原子的（staging → mv），只写 `config.env` / `exits.json`（访问规则走下面的资产，不再落成 `rules.dns`）；
  **永不覆盖** `enabled` 与 `selected_exit`。
- `feature_allowed=0` 时状态机按直连处理（不建链、不启用 socks5），但配置文件保留。

### 分流规则（mihomo 白名单，默认直连）

管控对象是「**走 L2TP 专线**」的流量，不是「能不能上网」：直连能到的（国内站、可直连的海外站）
不在管理范围，所以默认动作是 `wan`（直连），**不是 REJECT**。

```yaml
rules:
  - RULE-SET,uplink-deny,wan         # ① 例外：不许走专线 → 回直连
  - RULE-SET,uplink-deny-ipcidr,wan
  - RULE-SET,uplink-allow,<exit>     # ② 长尾补充：允许走专线
  - RULE-SET,uplink-allow-ipcidr,<exit>
  - GEOSITE,geolocation-!cn,<exit>   # ③ 基线：绝大多数海外站（无 GeoSite.dat 时跳过本行）
  - GEOIP,!CN,<exit>,no-resolve      # ④ 依赖地址库实际标签，指定网段请用 CIDR
  - MATCH,wan                        # ⑤ 其余直连
```

- `<exit>`：选了 socks5 出口是 `exit`，否则是 `l2tp`。非空池内选择失效时使用 `REJECT`，禁止自动改走裸 PPP。
- Mihomo 从 UDP 443 的 QUIC 握手中嗅探可见域名，按同一套规则分流。SOCKS5 出口需由提供方支持 UDP ASSOCIATE。设备不主动拒绝 UDP 443，连接失败后是否重试 TCP 由客户端决定。
- `uplink-deny` / `uplink-allow` 是 **file 型 rule-provider**，由 cfgpull 从管理端资产写入；
  文件名由资产的 `role` 决定（`allow` → `uplink-allow.yaml`，`deny` → `uplink-deny.yaml`），
  **设备不靠资产名猜用途**；文件不存在则对应 provider 与规则都不输出（老设备行为不变）。
- 域名使用 `allow` 和 `deny`。网段使用 `allow-ipcidr` 和 `deny-ipcidr`，对应 `behavior: ipcidr`。每个角色只接收一个文件。
- 显式 `assets` 数组撤销缺席的受管规则，空数组撤销全部受管规则。缺少该字段时保留旧规则。配网基线首次被接管前保留。
- `engine` 不是 `mihomo` 的资产会被跳过（未来同平台可能有 sing-box 等引擎）。
- 热重载走 mihomo 的 `external-controller`（`127.0.0.1:9091`，secret 在
  `/etc/f50pro/uplink/mihomo/.api.secret`，0600）；不可用时 `reload-assets` 自动退化为重启。

### 资产版本检查（rule-provider / geodata）

payload 里的 `assets[]` 是**版本索引**（`name` / `kind` / `rev` / `sha256` / `size_gz` / `size_raw` / `path`）：

| kind | 落点 | 生效方式 |
|---|---|---|
| `rule-provider` | `/etc/f50pro/uplink/mihomo/ruleset/uplink-<role>.yaml` | `reload-assets` → mihomo 热重载（毫秒级） |
| `geodata` | `/etc/f50pro/uplink/mihomo/<name>`（`GeoSite.dat` / `Country.mmdb`） | 重启运行中的 mihomo |

- **只下载缺失、损坏或 rev、sha256 变化的资产**（本地缓存 `/etc/f50pro/uplink/assets.versions`：
  每行 `<name> <rev> <sha256>`）。
- 下载的是 `.gz`，**校验解压后的 sha256**（与 `assets[].sha256` 比对）才落盘；替换前旧内容留 `.prev`。
- 单个资产失败时保留可用旧版和已成功的配置，不提交 ETag。重载失败会保留 `.reload-pending`，下轮重试重载。
- `geodata` 变更必须重启（mihomo 只在启动时加载），`rule-provider` 只热重载。

### 状态上报

可选只读诊断默认关闭。部署方单独安装可信的 `/usr/libexec/f50diag` 并在 `cfgpull.conf` 显式设置 `REPORT_DIAGNOSTICS=1` 后，设备上报 `remote_boot`（本次启动 UUID）。收到 `remote` 时将响应经标准输入交给诊断程序，参数依次为本地管理地址、设备号、实验标志（生产留空）。诊断程序必须独立校验签名、设备、启动标识和有效期，只向原 HTTPS 服务回连，只允许预设只读检查。上报脚本不执行响应内的命令。
候选入口的确认上报保持同一启动标识，忽略返回的诊断任务。仅正常上报能触发回连。

`f50pro-report.sh` 复用上面的 `CFGPULL_URL` / `CFGPULL_DEVICE_ID` / `device.key`，
把 `f50pro-uplink.sh status` 的结果与配置指纹 POST 到
`/v1/device/{device_id}/status`（同样 HMAC 签名，覆盖路径）。

可选的 `REPORT_INTERVAL`（默认 60 秒）与 `F50PRO_CLIENT_VERSION` 写在 `cfgpull.conf` 里。
上报响应可带 `config_version`（正整数）及 `config_sha256`（原始配置的 SHA-256）。初次同步、版本或摘要变化时立即调用本地拉取器，沿用配置验签和资产校验。成功后补报一次。用户开关和本地出口选择保持不变。
同时升级两个脚本。快速同步使用 `flock` 与定时检查互斥，不依赖诊断。缺少 `flock` 或有效版本提示时，启动及每 900 秒加抖动的检查继续运行。

`asset_count` 与 `assets_sha256` 来自同一份 `assets.versions` 快照。每行按下发顺序记录 `name rev sha256`，以 LF 结尾。
下载失败时保留校验通过的旧版本，缺失文件不计数。服务端可独立核对配置指纹和资产版本。

## 安装

`provision-openwrt --standalone-mihomo` 从缓存的 `openclash_offline` 发布包校验并提取
`mihomo`、`GeoSite.dat` 和 `Country.mmdb` 到 `/etc/f50pro/uplink/mihomo/`。
通过 `--geodata-dir` 可提供初始数据库。重复安装保留已有的独立数据库和已同步的规则。
这个选项与 `--openclash` 互斥，后者仍可用于需要完整插件的环境。

分流启用后，首个 dnsmasq 实例只向本机 Mihomo 转发，暂停使用系统上游。
关闭时恢复原有的 `server` 和 `noresolv`。旧版迁移保留原备用服务器。
域名 deny 和 allow 分别使用直连 DNS 和所选出口的 DoH，优先于地理分类。
海外 DoH 默认用 Cloudflare 和 Google，可用 `UPLINK_DNS_OVERSEAS` 指定逗号分隔的上游。
出现 `dnsmasq_failed` 时检查本机监听、未提交的 DHCP 修改和服务重启结果。

`verify --uplink-split` 在 OpenWrt 端执行 `f50pro-uplink.sh verify-split`。
它核对已同步的资产摘要、测试配置能否加载，并用回环 HTTP 请求验证默认直连、
域名规则和 GEOSITE 分流。测试专线使用拒绝出站，无需真实账号，不更改设备开关、DNS 或路由。
启用专线时还核对 TUN、策略路由、DNS 监听和 dnsmasq 上游。实际 PPP 和 SOCKS5 出口需要另做链路测试。

**正常路径：`provision-openwrt` 自动安装**（`_ensure_uplink_user`）——上传资产 → `sh -n` 语法闸门 →
执行 `install.sh` → 等 rpcd 注册 → 读两个服务的 `status`。账号密码默认取本次应用的 root 密码，
可用 `--user-account-password` 指定不同值。

手工安装（调试/单机热装）：

```sh
./install.sh --dry-run                        # 先看要做什么
./install.sh --user-password '<打印在机身的密码>'   # 装服务 + 建 user 账号
ubus call f50pro-uplink status                # 自检
```

安装器：落文件 → 建 `user` 账号（`/bin/false`）→ 写 `/etc/config/rpcd` 登录段
（`user` → ACL 组 `f50pro-user`）→ reload rpcd → enable 服务。

## 实现说明与现状

| 部分 | 状态 |
|---|---|
| 状态机 / 路由 / kill-switch / rpcd 协议 / ACL | ✅ 已实现；`provision-openwrt` 自动安装并校验 rpcd 注册 |
| L2TP 连接器（xl2tpd + ppp + 可选 strongswan） | 已在 OpenWrt 虚拟机验证 IKEv1 PSK 传输模式和 PPP 拨号。需要 swanctl、内核 IPsec 和 nftables XFRM 支持。协商失败时禁止明文拨号 |
| SIM 槽位 | 通过 mu300dash 的 data_sim_get/set/status 切换逻辑数据卡，固件 0/1 对应 SIM 1/2。双卡未就绪时禁用。 |

### 为什么用 POSIX sh 而不是 ucode

本仓库的 `f50pro-repeater.rpcd` 用 ucode（大量文本解析）。这里改用 sh 的原因：
sh 可以用 `sh -n` 与桩程序在无设备的开发机上跑通状态机分支；解析负担不大的场景优先可验证性。

### MSS / MTU

不在脚本里手工 clamp：OpenWrt firewall 的 `mtu_fix`（默认开）会做 TCP MSS clamping。
隧道 MTU 由 `UPLINK_L2TP_MTU`（默认 1400）控制。若出现"能连不能开网页"，先查 `mtu_fix`。

## 测试

```sh
.venv/bin/python -m pytest tests/test_uplink_user_assets.py -q
```

覆盖：脚本语法、ACL 形状（不得含 openclash/unisoc/file/通配）、rpcd `list` 协议、
状态机三条主分支、开关持久化、`status` 不泄露凭据、安装器 dry-run 安全、
以及全仓库 lint：**禁止 `$var` 紧跟非 ASCII 字符**
（bash 3.2 / busybox ash 会把中文首字节并入变量名，已在本项目踩过多次）。
