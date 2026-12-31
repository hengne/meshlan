"""PyInstaller runtime hook (Linux).

The onefile bootloader points LD_LIBRARY_PATH at the bundled libraries. The system
tools started by the agent (wg, ip, sysctl) must not load those, so put it back.
"""
import os

_orig = os.environ.pop('LD_LIBRARY_PATH_ORIG', None)
if _orig is None:
    os.environ.pop('LD_LIBRARY_PATH', None)
else:
    os.environ['LD_LIBRARY_PATH'] = _orig
