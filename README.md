# meshlan：不需要服务器的虚拟局域网

每台机器有一个固定的虚拟 IP（`10.213.77.x`），无论它在哪个网络，都用这个 IP 访问。

## 原理
- **数据**：标准 WireGuard（Linux 用内核模块）。手机、Windows 可以直接用官方 App。
- **成员**：名单由管理员签名，自动同步到每台机器。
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

## 安装
从 [Releases](https://github.com/hengne/meshlan/releases) 下载。都是**原型预发布版**，没有代码签名证书。

| 系统 | 安装包 | 单文件程序（运行即安装） |
|---|---|---|
| Linux x86_64（glibc ≥ 2.28） | `sh meshlan-install-linux-x86_64.sh` | `chmod +x meshlan-linux-x86_64 && ./meshlan-linux-x86_64` |
| macOS 13 或更新，Apple 芯片 | `meshlan-macos-arm64.dmg` | `meshlan-macos-arm64` |
| macOS 13 或更新，Intel | `meshlan-macos-x86_64.dmg` | `meshlan-macos-x86_64` |
| Windows x86_64（**受限版**） | `meshlan-setup-windows-x86_64.exe` | 就是左边这个 |

- 安装后命令是 `meshlan`，程序在 `/opt/meshlan`，密钥和网络配置在 `/etc/meshlan`。需要的 `wg` 和 `wireguard-go` 已经带上。
- 需要管理员权限时会自动询问密码。更新：再运行一次新的安装包。卸载：`meshlan uninstall`，加 `--purge` 会连密钥和网络一起删除。
- **不会开机自动启动**：重启后运行一次 `meshlan`（或 `meshlan up --background`）。
- **macOS 首次打开**：双击后会提示无法验证开发者。点“完成”，再到“系统设置 > 隐私与安全性”里点“仍要打开”。
  单文件程序下载后先运行 `xattr -d com.apple.quarantine meshlan-macos-*; chmod +x meshlan-macos-*`。
- **Windows**：后台程序不能在 Windows 上运行。安装的只是一个引导工具，真正的连接用官方 WireGuard。SmartScreen 会警告，点“更多信息 > 仍要运行”。

## 组网
直接运行 `meshlan`，按提示选择。对应的命令：

    meshlan create                    # 第一台：新建网络，成为管理员
    meshlan invite                    # 管理员：显示邀请码，等对方加入，核对指纹后同意
    meshlan join                      # 新机器：粘贴邀请码
    meshlan invite --ssh 主机名       # 能 SSH 过去的机器：自动安装并加入，不用邀请码
    meshlan device 名字               # 手机或 Windows：显示二维码；加 --out 文件 则写成配置文件
    meshlan members / status          # 成员名单 / 当前连接
    meshlan remove 名字               # 移除成员
    meshlan admin add 名字            # 增加管理员（建议至少两台）
    meshlan leave / down / up --background

- **回执码**：两边都在防火墙或 NAT 后面时，新机器会显示一个短码，把它输入到邀请的那一边，双方就会同时发包打洞。
- **公共 STUN**：只有打洞需要、而本机又不知道自己的公网地址时，才询问公共 STUN 服务器（Google、Cloudflare、小米）。它们只看到公网 IP 和端口。用 `--no-stun` 可以禁止。
- **入口机器**：至少有一台能被主动连入，机器换到陌生网络后才能自动连回来。程序会互相检测并在 `status` 里显示；它不会自己改防火墙或路由器，只告诉你该运行什么。需要放行 UDP 47800 和 47801。
- 手机和 Windows 只连一台入口机器（必须是 Linux），那台离线时它们也会断开。

## 安全
- 邀请码 10 分钟内有效，只能用一次。它只能用来申请加入；管理员核对指纹并同意之前，对方进不了网络。
- 成员名单由管理员用 Ed25519 签名（`ssh-keygen`），其他机器不能伪造或修改。
- 管理员的签名密钥是 `/etc/meshlan/admin.key`，没有密码保护；能以 root 登录管理员机器的人就能改名单。
- 手机二维码和 Windows 配置里含有私钥，用完请删除。

## 手工方式
不用向导时，可以自己写 `network.json`（见 `network.example.json`），每台机器用 `meshlan init 名字` 生成密钥，再运行 `meshlan up`。`exclude` 填其他 VPN 的网段，避免隧道套隧道。

## 自己打包
`packaging/build-release.sh 版本号`，在 Linux x86_64 上构建全部安装包，需要 podman、git、curl 和 python3-pip，结果在 `dist/release/`。

## 测试
- `tests/smoke.sh <meshlan 命令>`：在本机真正启动、停止一次 agent，需要 sudo。
- `tests/sim.sh`：不需要 root，在隔离的网络命名空间里模拟防火墙和 NAT，约 30 秒。
  `MESHLAN=dist/bin/meshlan-linux-x86_64 tests/sim.sh` 测试打包后的程序。
- `tests/wizard.sh`：在同样的模拟网络里测试向导：邀请码、回执码、各种 NAT 和防火墙组合、手机、移除和重新加入。
- `tests/windows-installer.sh`：在 Wine 中测试 Windows 安装器。
- `tests/test_roster.py`：对签名名单的伪造、篡改和并发修改。

## 状态
- Linux：模拟测试通过；两台真机通过 SSH 方式和邀请码方式都成功组网。没有长期运行过。
- macOS：程序和安装包在 Apple 芯片的 Mac 上测过，申请加入和打洞也测过；**后台程序（需要管理员权限的部分）从未在 Mac 上运行过**。
- Windows：安装器只在 Wine 中测过，**没有在真正的 Windows 上测过**。
- 手机：只在模拟中测过，**没有用真手机测过**。
