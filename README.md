# meshlan：不需要服务器的虚拟局域网

每台机器有一个固定的虚拟 IP（`10.213.77.x`），无论它在哪个网络，都用这个 IP 访问。

## 原理
- **数据**：标准 WireGuard（Linux 用内核模块）。手机、Windows 可以直接用官方 App。
- **状态**：每台机器保存全体成员的最新状态（地址、在线情况、负载），每 3 秒在隧道内互相同步，并存盘。
- **找地址**：谁收到某成员的包，谁就知道它当前的公网地址，并告诉其他人。其他人立刻向新地址发包，双方同时发包即可穿过防火墙和 NAT。
- **选路**：每 2 秒探测所有路径，优先直连网线，其次选延迟低的。断了自动切换，恢复后自动切回。
- **中继**：两台机器无法直连时，经过标了 `"relay": true` 的共同成员转发（仍然加密，但中继机能看到内容）。

## 限制
机器换到一个**全新的**网络后，第一个包必须能到达至少一台成员。如果所有成员都在防火墙或 NAT 后面，
谁都收不到这个包，仅仅「在线」是不够的。所以至少要有一台「可达成员」。
回到以前用过的网络，如果公网地址和端口没变，则不需要可达成员。

## 实测（2026-12）
| 项目 | 结果 |
|---|---|
| 两台有主机防火墙的 Linux，单向 UDP | 被丢弃 |
| 同上，双向同时发 | 通（直连网线、公网 IPv4、IPv6） |
| 家用宽带 → 有外围防火墙的机构网络，主动发 | 被外围防火墙丢弃 |
| 同上，双向同时发 | 通（IPv4、IPv6） |
| 对称 NAT 加运营商 NAT 后面的机器 | 固定端口打洞不通，不能当可达成员 |

## 使用
    meshlan.py init <名字>      # 生成本机密钥，输出公钥，填进 network.json
    sudo meshlan.py up          # 运行（前台）；常驻用 meshlan.service
    meshlan.py status           # 各成员、当前路径、延迟
    sudo meshlan.py refresh     # 立即重新识别网络（平时会自动检测）
    meshlan.py export phone     # 给手机/Windows 生成 WireGuard 配置，可转二维码

默认目录是 `/etc/meshlan`（`network.json`、`name`、`private.key`），可用 `--dir` 指定。
所有机器使用同一份 `network.json`（参考 `network.example.json`；`exclude` 填其他 VPN 的网段，避免隧道套隧道）。私钥只留在本机。需要 `wireguard-tools`。

## 下载
[Releases](https://github.com/hengne/meshlan/releases) 里有打包好的单文件程序，不需要安装 Python。目前都是**原型预发布版**。

| 平台 | 文件 | 能做什么 | 验证情况 |
|---|---|---|---|
| Linux x86_64 | `meshlan-linux-x86_64.tar.gz` | 全部功能。需要 glibc ≥ 2.28、内核 WireGuard、`wireguard-tools`、`iproute2` | 冒烟测试和网络模拟都通过 |
| macOS arm64 / x86_64 | `meshlan-macos-*.tar.gz` | 按设计是全部功能，需要 `brew install wireguard-go wireguard-tools` | **从未在 Mac 上运行过**，只做了静态检查 |
| Windows x86_64 | `meshlan-config-windows-x86_64.zip` | **受限版：只能 `init` 和 `export`**。agent 不能在 Windows 上运行 | 只在 Wine 中测过，没有在真正的 Windows 上测过 |

- `wg` 不包含在程序里，必须能在 PATH 中找到。Windows 上请先安装官方 WireGuard。
- Windows 加入网络：用 `export <名字>` 生成配置，导入官方 WireGuard。不能同步状态、自动选路或使用中继。
- macOS 程序没有经过 Apple 公证，从浏览器下载后需要先运行 `xattr -d com.apple.quarantine meshlan`。
- macOS 版首次运行会解压到当前用户的缓存目录。请先不加 `sudo` 运行一次 `./meshlan --help`，再用 `sudo` 运行，否则缓存会归 root 所有。
- Linux 版每次运行会解压到临时目录；如果 `/tmp` 是 `noexec`，请把 `TMPDIR` 设到别处。
- Windows 程序没有签名，SmartScreen 可能会警告。

自己打包：`packaging/build-release.sh`（Linux x86_64，需要 podman 和 curl），结果在 `dist/release/`。

## 测试
- `tests/smoke.sh <meshlan 命令>`：在本机真正启动、停止一次 agent，需要 sudo。
- `tests/sim.sh`：不需要 root，在隔离的网络命名空间里模拟防火墙和 NAT，约 30 秒。
  `MESHLAN=dist/bin/meshlan-linux-x86_64 tests/sim.sh` 测试打包后的程序。
- `tests/windows-wine.sh`：在 Wine 中测试 Windows 受限版。

## 状态
- Linux：模拟测试通过；两台真机短时间运行通过。没有长期运行过。
- macOS：代码已写，**从未运行过**。
- Windows / 手机：用官方 WireGuard；手机换网只在模拟中测过，Windows 没有实际连接过。它们不能使用中继。
