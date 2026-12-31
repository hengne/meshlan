"""Windows program: a helper, not the agent.

The meshlan agent does not run on Windows. A Windows machine joins with the official WireGuard
app and a config made by `meshlan device <name>` on an admin's machine. Without arguments this
program explains that and opens WireGuard. `init` and `export` belong to the static mode.
meshlan.py itself is unchanged and loaded from the path given as the first argument.
"""
import importlib.util, os, subprocess, sys, time, webbrowser

spec = importlib.util.spec_from_file_location('meshlan', sys.argv.pop(1))
meshlan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meshlan)
for f in (sys.stdout, sys.stderr):
    f.reconfigure(errors='replace')

NOTE = """\
meshlan: LIMITED Windows build. The meshlan agent does not run on Windows.
A Windows machine joins with the official WireGuard app. "meshlan connect <file.conf>" makes that
connection a Windows service that starts at every boot; "meshlan disconnect" removes it.
"""
WG = os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), 'WireGuard')
EXE = os.path.join(WG, 'wireguard.exe')
DATA = os.path.join(os.environ.get('ProgramData', r'C:\ProgramData'), 'meshlan')
TUNNEL = os.path.join(DATA, 'meshlan.conf')      # its name is the name of the service: WireGuardTunnel$meshlan


def unavailable(a):
    sys.exit(f'"{a.cmd}" is not available: the meshlan agent does not run on Windows.\n'
             'Run "meshlan device <name>" on an admin\'s machine and "meshlan connect <file.conf>" here.')


def call(*cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, errors='replace')
    if r.returncode:
        sys.exit(f"{' '.join(cmd)}\n{r.stdout}{r.stderr}")


def as_admin(*args):
    """Run this program again as administrator (Windows asks the user) and wait for it"""
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        return False
    quoted = subprocess.list2cmdline(args)
    ps = "exit (Start-Process -Verb RunAs -Wait -PassThru -FilePath $env:MESHLAN_EXE -ArgumentList $env:MESHLAN_ARGS).ExitCode"
    r = subprocess.run(['powershell', '-NoProfile', '-Command', ps],
                       env={**os.environ, 'MESHLAN_EXE': os.environ['SCIE'], 'MESHLAN_ARGS': quoted})
    if r.returncode:
        sys.exit('没有完成（需要管理员权限）。')
    return True


def connect(path):
    if not os.path.exists(EXE):
        sys.exit('还没有安装官方 WireGuard：https://www.wireguard.com/install/')
    path = os.path.abspath(path.strip().strip('"'))
    with open(path, encoding='utf-8') as f:
        conf = f.read()
    # only what `meshlan device` writes: WireGuard could also run commands from a config
    keys = {x.split('=')[0].strip() for x in conf.splitlines() if '=' in x}
    if not {'PrivateKey', 'Address', 'PublicKey', 'Endpoint', 'AllowedIPs'} <= keys <= {
            'PrivateKey', 'Address', 'MTU', 'PublicKey', 'Endpoint', 'AllowedIPs', 'PersistentKeepalive'}:
        sys.exit('这不是 meshlan device 生成的配置文件。')
    if as_admin('connect', path):
        print('✓ 已注册为 Windows 服务，开机自动连接。请删除原来的配置文件（里面有私钥）。')
        return
    if os.path.exists(TUNNEL):
        subprocess.run([EXE, '/uninstalltunnelservice', 'meshlan'], capture_output=True)
        time.sleep(2)
    os.makedirs(DATA, exist_ok=True)
    # administrators and the system only: the file holds the private key
    call('icacls', DATA, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    with open(TUNNEL, 'w', encoding='utf-8') as f:
        f.write(conf)
    call(EXE, '/installtunnelservice', TUNNEL)
    print('✓ 已注册为 Windows 服务 WireGuardTunnel$meshlan，开机自动连接。')


def disconnect():
    if as_admin('disconnect'):
        return
    if os.path.exists(TUNNEL):
        subprocess.run([EXE, '/uninstalltunnelservice', 'meshlan'], capture_output=True)
        os.unlink(TUNNEL)
        os.rmdir(DATA)
    print('已移除 Windows 服务和配置。')


def guide(a):
    print('这台 Windows 通过官方 WireGuard 加入 meshlan 网络：\n\n'
          '1. 在管理员机器上运行：meshlan device <这台机器的名字> --out windows.conf\n'
          '2. 把 windows.conf 传到这台机器（里面有私钥，用完删除）\n'
          '3. 在这里输入它的路径，或把文件拖进这个窗口\n\n'
          '之后它就是一个 Windows 服务，开机自动连接，不用再打开任何程序。\n'
          '注意：meshlan 的后台程序不能在 Windows 上运行，所以不能自动选路，也不能替别人中转。\n')
    if not os.path.exists(EXE):
        input('还没有安装官方 WireGuard。按回车打开它的下载页面，装好后再运行本程序。')
        webbrowser.open('https://www.wireguard.com/install/')
        return
    path = input('配置文件（直接回车则退出）：')
    if path.strip():
        try:
            connect(path)
        except OSError as e:
            print(e)
        input('按回车关闭。')


if sys.argv[1:2] == ['connect'] and len(sys.argv) == 3:
    sys.exit(connect(sys.argv[2]))
if sys.argv[1:] == ['disconnect']:
    sys.exit(disconnect())
for name in meshlan.COMMANDS:
    if name not in ('init', 'export'):
        meshlan.COMMANDS[name] = unavailable
meshlan.cmd_wizard = guide
meshlan.__doc__ = NOTE.replace('\n', ' ')
sys.argv[0] = 'meshlan'
os.environ['PATH'] += os.pathsep + WG
if not any(x == '--dir' or x.startswith('--dir=') for x in sys.argv):
    # private keys: a folder only this user can read, instead of \etc\meshlan
    sys.argv[1:1] = ['--dir', os.path.join(os.environ['LOCALAPPDATA'], 'meshlan')]
if not {'-h', '--help'}.isdisjoint(sys.argv):
    print(NOTE)
meshlan.main()
