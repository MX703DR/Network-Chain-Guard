# Network Chain Guard

用于协调 BoxProxy、AdGuard 和 Android VPN 的 KernelSU 模块。通过管理器 WebUI 查看本机拓扑、路由、过滤状态与模块日志。

[下载安装包](https://github.com/MX703DR/Network-Chain-Guard/releases/latest) · [版本说明](CHANGELOG.md) · [更新清单](update.json)

## 安装

需要 ARM64 Android、支持 WebUI 的 KernelSU 或 SukiSU、KSU BusyBox、curl、xxd、ip、ss 和 iptables。当前适配 BoxProxy（com.boxproxy.box）的 Mihomo TUN 规则模式与 AdGuard（com.adguard.android）的 Root 自动代理模式。不同 ROM、网络组件版本、端口布局或 Android 系统工具输出可能影响兼容性。

从 Releases 下载发布的模块 ZIP，核对同名 SHA-256 文件后通过管理器安装。按管理器提示重启，首次解锁后检查规则页。GitHub 自动生成的 Source code 压缩包仅供开发。

模块有 Root 权限。启用模块会维护策略路由、防火墙、Box 脚本清单和过滤规则文件，将控制接口限制在本机，并协调已启用的网络组件。安装前请确认设备具备恢复手段，避免与其他管理相同规则的模块冲突。

## 本机设置

所有设备共用相同的选项。首次安装时可选开关均关闭，家庭网络列表和用户空间豁免列表为空。已有本机设置独立保存。模块不会根据设备品牌、型号或外形选择策略。

| 选项 | 启用后的行为 |
| --- | --- |
| 允许自动启停 | 可分别指定进入家庭 Wi-Fi、其他 Wi-Fi、移动数据时的动作。仅在网络类别变化时判断，启动时只记录初始状态。 |
| 忽略移动数据 | 仅处理 Wi-Fi 和有线出口。Wi-Fi 自动启停仍可独立配置。 |
| 家庭 Wi-Fi | 可添加当前网络、手动输入或逐个移除。按完整 SSID 区分大小写和空格，同名网络采用同一策略，不能用于身份验证。 |
| 用户空间豁免 | 动态列出本机其他 Android 用户的数字 ID。只对选中用户的整个 UID 范围豁免 TCP 透明过滤与网页回送。主用户、Box 原有分流、独立 DNS 过滤不变。 |
| VPN | 根据实际接口、UID 和路由协调系统 VPN。默认仅保留专用路由，可单独允许接管默认路由或启用分域解析。 |
| DNS 和协议识别 | 可单独启用核心与管理进程的 DNS 路由标记、redir-host 和网页协议识别。未设置本机解析策略时不会指定外部解析服务或代理组。 |

Box 自身的启动设置由 Box 管理。需要对某台设备锁定手动启停时，可在该设备的私有配置目录创建空文件 `manual-only`。只有该设备会拒绝自动启停，移除标记后可重新配置。

## 运行机制

- Android 系统可能在应用间共用 DNS 结果，绕过 Box 的应用也会使用这些地址。配置本机直连和代理解析后，模块按订阅中的域名规则选择解析路径。若订阅有唯一的目标地区直连规则（`GEOIP`），且最后的 `MATCH` 指向代理组，未命中域名规则的查询先用直连解析。Mihomo 按同一份 GeoIP 数据库判断结果，需要时再通过代理组解析。域名的解析结果可能在系统中缓存一段时间。
- 自动判断需要明确的直连组和代理解析组。多地区直连、已有备用解析策略、仅按来源 IP 或不触发解析的地区规则均保留原先的解析方式。VPN 分域解析及显式直连订阅保留各自的出口。WebUI 的 DNS 配置项显示生成的分流地区。
- 拓扑页按网页、绕过 Box、免过滤和 VPN 展示基于本机规则推断的流量路径。Box 核心就绪后可以在系统浏览器中打开本地面板。
- 在规则模式下，符合条件的 TUN 网页连接先由 Box 选择出口，经本地桥进入 AdGuard，再回到已选出口。模块会读取 AdGuard 应用过滤例外。桥或透明代理不可用时尝试旁路。网页桥只处理 TCP 80 和 443。
- 规则页检查进程、端口、IPv4 和 IPv6 规则及已加载的规则数量。状态正常仅表示本机检查通过。日志页最多展示最近 160 条模块事件，不记录 SSID、订阅链接和浏览历史。

## 私有配置

配置目录为 `/data/adb/network-chain-module/`，权限为 0700。请勿将该目录提交到版本库。普通设置通过 WebUI 管理。

- `vpn-dns-profiles` 为可选的备用分域解析表。每行依次填写包名、域名后缀、解析地址，用空格分隔。仅在启用分域解析且 VPN 未提供对应 DNS 信息时使用。
- `box-profile` 可指定需要校正权限的 Box 配置文件名，仅支持 mihomo 目录下的普通 YAML 文件。设置后再从 WebUI 开启权限修复。
- `resolver-policy.json` 为可选的本机解析策略，使用 UTF-8 JSON 对象，最大 8 KiB。可提供地址数组 `direct`、`remote`、`bootstrap`，出站组名 `group`、直连组名数组 `directGroups`。代理解析只在组名完全匹配时启用。布尔字段 `replacePolicy`、`loopback`、`ipv6`、`rememberSelection` 分别控制已有规则的解析地址替换、回环 DNS 监听、DNS IPv6 与出口选择记忆。请勿在解析地址中放入凭据，生成的脚本需要由 Box 读取。

## 更新与构建

管理器读取 [KernelSU 更新清单](https://kernelsu.org/guide/module.html)。出现更高的 versionCode 时在模块列表确认更新。WebUI 的版本检查只按需请求 GitHub，不会静默安装。

需要 Python 3.10+ 和 Go 1.22+，构建只使用标准库。配置测试另外需要 Node.js 18+。

```sh
go test ./...
node tests/config.js
python tools/build.py
```

脚本交叉编译 ARM64 程序，按固定清单生成 dist/ 下的模块 ZIP、校验文件以及仓库根目录的 update.json。测试目录不进入安装包。Android 设备上可在安装后用 Root shell 运行 tests/policy.sh，测试在独立临时目录进行，不会切换实际网络。
