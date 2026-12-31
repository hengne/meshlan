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

## 2026-12-31 实测
| 项目 | 结果 |
|---|---|
| pc5↔pc6 单向 UDP | 被 firewalld 丢弃 |
| pc5↔pc6 双向同时发 | 通（直连网线、IPv4 到 eno1、IPv6；WiFi↔WiFi 的 IPv4 不通） |
| 家里 Mac → CERN，主动发 | 被 CERN 外围防火墙丢弃 |
| 家里 Mac ↔ pc5，双向同时发 | 通（IPv4、IPv6） |
| Mac 开 CERN VPN → pc5/pc6，主动发 | 包能到达主机，还需主机的 firewalld 放行 |
| Mac 家的 NAT | IPv4 改端口但映射稳定；IPv6 端口不变 |
| sariputra 的 NAT | 对称 NAT，外面还有一层运营商 NAT，不能当可达成员 |

## 使用
    meshlan.py init <名字>      # 生成本机密钥，输出公钥，填进 network.json
    sudo meshlan.py up          # 运行（前台）；常驻用 meshlan.service
    meshlan.py status           # 各成员、当前路径、延迟
    sudo meshlan.py refresh     # 立即重新识别网络（平时会自动检测）
    meshlan.py export phone     # 给手机/Windows 生成 WireGuard 配置，可转二维码

默认目录是 `/etc/meshlan`（`network.json`、`name`、`private.key`），可用 `--dir` 指定。
所有机器使用同一份 `network.json`。私钥只留在本机。需要 `wireguard-tools`。

## 测试
`tests/sim.sh`：不需要 root，在隔离的网络命名空间里模拟防火墙和 NAT，约 30 秒。

## 状态
- Linux：模拟测试通过；pc5↔pc6 真机短时间运行通过。
- macOS：代码已写，**未测试**（需要 `brew install wireguard-go wireguard-tools`）。
- Windows / 手机：用官方 WireGuard；手机换网只在模拟中测过。它们不能使用中继。
