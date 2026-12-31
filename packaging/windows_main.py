"""Entry point of the Windows build: a config tool, not the agent.

meshlan's agent does not run on Windows. Only `init` and `export` are offered; meshlan.py
itself is unchanged and loaded from the path given as the first argument.
"""
import importlib.util, os, sys

spec = importlib.util.spec_from_file_location('meshlan', sys.argv.pop(1))
meshlan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meshlan)

NOTE = """\
meshlan-config: LIMITED Windows build. The meshlan agent does not run on Windows.
This tool only creates keys (init) and WireGuard configs (export). To join the network,
import the exported .conf into the official WireGuard app. Needs its wg.exe.
"""


def unavailable(a):
    sys.exit(f'"{a.cmd}" is not available: the meshlan agent does not run on Windows.\n'
             'Use "export <name>" and import the .conf into the official WireGuard app.')


for name in meshlan.COMMANDS:
    if name not in ('init', 'export'):
        meshlan.COMMANDS[name] = unavailable
meshlan.cmd_wizard = lambda a: sys.exit(NOTE)
meshlan.__doc__ = NOTE.replace('\n', ' ')
sys.argv[0] = 'meshlan-config'
os.environ['PATH'] += os.pathsep + os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), 'WireGuard')
if not any(x == '--dir' or x.startswith('--dir=') for x in sys.argv):
    # private keys: a folder only this user can read, instead of \etc\meshlan
    sys.argv[1:1] = ['--dir', os.path.join(os.environ['LOCALAPPDATA'], 'meshlan')]
if not {'-h', '--help'}.isdisjoint(sys.argv):
    print(NOTE)
meshlan.main()
