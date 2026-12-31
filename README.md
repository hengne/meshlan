# meshlan：不需要服务器的虚拟局域网

每台机器有一个固定的虚拟 IP（`10.213.77.x`），无论它在哪个网络，都用这个 IP 访问。

## 原理
- **数据**：标准 WireGuard（Linux 用内核模块）。手机、Windows 可以直接用官方 App。
- **成员**：名单由管理员签名，自动同步到每台机器。
- **状态**：每台机器保存全体成员的最新状态（地址、在线情况、负载），每 3 秒在隧道内互相同步，并存盘。
- **找地址**：谁收到某成员的包，谁就知道它当前的公网地址，并告诉其他人。其他人立刻向新地址发包，双方同时发包即可穿过防火墙和 NAT。
- **选路**：每 2 秒探测所有路径，优先直连网线，其次选延迟低的。断了自动切换，恢复后自动切回。
- **中继**：两台机器无法直连时，自动经另一台共同成员转发（每一段都加密，但中继机能看到内容）。

## 限制
机器换到一个**全新的**网络后，第一个包必须能到达至少一台成员。如果所有成员都在防火墙或 NAT 后面，
谁都收不到这个包，仅仅「在线」是不够的。所以至少要有一台「可达成员」；哪些成员可达由程序自己检测，不用指定。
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
- **后台运行**：安装时自动注册为系统服务，开机自动启动，异常退出会自动重启，不用手动 `meshlan up`。卸载时一起移除。
  Linux 是 systemd 服务 `meshlan`（日志：`journalctl -u meshlan`），macOS 是 LaunchDaemon `io.github.hengne.meshlan`（日志：`/var/log/meshlan.log`）。
  没有 systemd 的 Linux 不能注册，安装时会说明。
- **macOS 首次打开**：双击后会提示无法验证开发者。点“完成”，再到“系统设置 > 隐私与安全性”里点“仍要打开”。
  单文件程序下载后先运行 `xattr -d com.apple.quarantine meshlan-macos-*; chmod +x meshlan-macos-*`。
- **Windows**：后台程序不能在 Windows 上运行，因为它依赖 Linux 和 macOS 的网络接口。替代方案：`meshlan connect 配置文件` 把连接注册成官方 WireGuard 的
  Windows 服务，开机自动连接，不用登录。需要先装官方 WireGuard。SmartScreen 会警告，点“更多信息 > 仍要运行”。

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
    meshlan leave                     # 本机离开网络
    meshlan down / up                 # 停止 / 启动后台服务
    meshlan firewall                  # 显示本机要放行什么，不会改动

- **回执码**：两边都在防火墙或 NAT 后面时，新机器会显示一个短码，把它输入到邀请的那一边，双方就会同时发包打洞。
- **公共 STUN**：只有打洞需要、而本机又不知道自己的公网地址时，才询问公共 STUN 服务器（Google、Cloudflare、小米）。它们只看到公网 IP 和端口。用 `--no-stun` 可以禁止。
- **中转是自动的**：不用指定入口或中转主机。两台成员无法直连时，程序自动选一台两边都能连到的 Linux 成员来中转；它下线或转发不通，约 15 秒内换另一台；能直连时自动改回直连。
  `meshlan status` 会列出谁能被主动连入、谁能中转。
- **中转只在成员之间**：从 mesh0 进来的包只能回到 mesh0，由程序自己加的策略路由保证，与防火墙无关。不做 NAT，不当出口节点。macOS 和 Windows 不能中转。
- **手机和 Windows**：会为每台能被主动连入的成员各生成一份配置，第一份是首选，其余备用。它们连到哪台，其他成员会自动跟过去。
  但官方 WireGuard 不会自动切换：一条断了，要在设备上手动换另一条。
- **防火墙**：程序不会自己改防火墙或路由器。`meshlan firewall` 会显示本机要放行什么（UDP 47800、47801，以及 mesh0 到 mesh0 的转发）。
  **不要把 mesh0 加进 public 或 trusted 区域**：同一区域的接口之间会互相转发。

### 做不到的情况
程序不会绕过防火墙，所以下面的情况连不上：
- 所有成员都在防火墙或 NAT 后面，而某台机器换到了全新的网络：没有成员能收到它的第一个包。回到以前的网络，或重新用邀请码和回执码，就能恢复。
- 两台成员无法直连，又没有第三台能中转。例如只有两台机器，或者其他 Linux 成员的防火墙都不允许转发。
- 对称 NAT 后面的机器只能连到能被主动连入的成员，再经它中转。

## 安全
- 邀请码 10 分钟内有效，只能用一次。它只能用来申请加入；管理员核对指纹并同意之前，对方进不了网络。
- 成员名单由管理员用 Ed25519 签名（`ssh-keygen`），其他机器不能伪造或修改。
- 管理员的签名密钥是 `/etc/meshlan/admin.key`，没有密码保护；能以 root 登录管理员机器的人就能改名单。
- 手机二维码和 Windows 配置里含有私钥，用完请删除。

## 手工方式
不用向导时，可以自己写 `network.json`（见 `network.example.json`），每台机器用 `meshlan init 名字` 生成密钥，再运行 `meshlan up`。`exclude` 填其他 VPN 的网段，避免隧道套隧道；`relay` 标出允许中转的机器。

## 自己打包
`packaging/build-release.sh 版本号`，在 Linux x86_64 上构建全部安装包，需要 podman、git、curl 和 python3-pip，结果在 `dist/release/`。

## 测试
- `tests/smoke.sh <meshlan 命令>`：在本机真正启动、停止一次 agent，需要 sudo。
- `tests/sim.sh`：不需要 root，在隔离的网络命名空间里模拟防火墙和 NAT，约 30 秒。
  `MESHLAN=dist/bin/meshlan-linux-x86_64 tests/sim.sh` 测试打包后的程序。
- `tests/wizard.sh`：在同样的模拟网络里测试向导：邀请码、回执码、各种 NAT 和防火墙组合、自动中转和切换、手机、移除和重新加入。
- `tests/windows-installer.sh`：在 Wine 中测试 Windows 安装器。
- `tests/test_roster.py`：对签名名单的伪造、篡改和并发修改。

## 状态
- **Linux**：模拟测试通过，包括自动中转、下线切换、手机换配置。两台真机通过 SSH 方式和邀请码方式都成功组网；重启和强制结束服务后都能自动恢复。
  经真机中转测过（手机由程序模拟），真机上只有一台能中转，所以“换另一台”只在模拟中测过。没有长期运行过，没有重启过真机（只重启过容器）。
- **macOS**：程序和安装包在 Apple 芯片的 Mac 上测过，申请加入和打洞也测过；**后台程序和 LaunchDaemon（需要管理员权限的部分）从未在 Mac 上运行过**，只检查过服务文件的格式。
- **Windows**：安装器只在 Wine 中测过，注册服务时用的是代替 `wireguard.exe` 的假程序。**没有在真正的 Windows 上测过**。
- **手机**：只用程序模拟过，**没有用真手机测过**。
