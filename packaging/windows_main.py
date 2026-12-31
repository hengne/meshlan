"""Windows program: a helper, not the agent.

The meshlan agent does not run on Windows. A Windows machine joins with the official WireGuard
app and a config made by `meshlan device <name>` on an admin's machine. Without arguments this
program explains that and opens WireGuard. `init` and `export` belong to the static mode.
meshlan.py itself is unchanged and loaded from the path given as the first argument.
"""
import importlib.util, os, sys, webbrowser

spec = importlib.util.spec_from_file_location('meshlan', sys.argv.pop(1))
meshlan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meshlan)
for f in (sys.stdout, sys.stderr):
    f.reconfigure(errors='replace')

NOTE = """\
meshlan: LIMITED Windows build. The meshlan agent does not run on Windows.
A Windows machine joins with the official WireGuard app.
"""
WG = os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), 'WireGuard')


def unavailable(a):
    sys.exit(f'"{a.cmd}" is not available: the meshlan agent does not run on Windows.\n'
             'Run "meshlan device <name>" on an admin\'s machine and import the .conf into WireGuard.')


def guide(a):
    print('这台 Windows 通过官方 WireGuard 加入 meshlan 网络：\n\n'
          '1. 在管理员机器上运行：meshlan device <这台机器的名字> --out windows.conf\n'
          '2. 把 windows.conf 传到这台机器（里面有私钥，用完删除）\n'
          '3. 在 WireGuard 里点“从文件导入隧道”，选它，然后点“连接”\n\n'
          '注意：meshlan 的后台程序不能在 Windows 上运行，所以不能自动选路。\n')
    exe = os.path.join(WG, 'wireguard.exe')
    if os.path.exists(exe):
        input('按回车打开 WireGuard。')
        os.startfile(exe)
    else:
        input('还没有安装官方 WireGuard。按回车打开它的下载页面。')
        webbrowser.open('https://www.wireguard.com/install/')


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
