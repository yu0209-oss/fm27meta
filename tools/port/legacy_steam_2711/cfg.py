"""cfg.py - paths of the old (1129g, GP -> Steam 27.1.1) scripts in this folder. Nothing is hard-coded: give them on the command line or in environment variables.

  --gp-dll       FM27_GP_DLL        Game Pass game_plugin.dll   (the build the PatchKit.cs of --gp-patchkit was written for)
  --steam-dll    FM27_STEAM_DLL     Steam game_plugin.dll        (the build to port to)
  --steam-dll1   FM27_STEAM_DLL1    a second Steam dll (only analyze_port.py compares two Steam builds)
  --gp-patchkit  FM27_GP_PATCHKIT   the Game Pass PatchKit.cs
  --work         FM27_WORK          folder for the json / txt files the scripts write and read between each other (default ./work)
  --out-dir      FM27_OUT_DIR       folder the generated Steam sources go to (test_fw_div.py)

The scripts were written as top-level scripts; importing this module reads these options from sys.argv (unknown arguments are left in place).
The game dlls are only read. Do not put any dll, json or txt output of these scripts into a public repository: they contain game bytes.
"""
import argparse, os, sys

_ap = argparse.ArgumentParser(add_help=False)
for _n, _e in (('gp-dll', 'FM27_GP_DLL'), ('steam-dll', 'FM27_STEAM_DLL'), ('steam-dll1', 'FM27_STEAM_DLL1'), ('gp-patchkit', 'FM27_GP_PATCHKIT'), ('work', 'FM27_WORK'), ('out-dir', 'FM27_OUT_DIR')):
    _ap.add_argument('--' + _n, default=os.environ.get(_e))
_a, _rest = _ap.parse_known_args()
sys.argv = [sys.argv[0]] + _rest

GP_DLL, ST_DLL, ST1_DLL, GP_PATCHKIT, OUT_DIR = _a.gp_dll, _a.steam_dll, _a.steam_dll1, _a.gp_patchkit, _a.out_dir
WORK = _a.work or 'work'


def work(name):
    os.makedirs(WORK, exist_ok=True)
    return os.path.join(WORK, name)


def need(*names):
    """exit with a clear message if a path option the script needs was not given"""
    miss = [n for n in names if getattr(sys.modules[__name__], n) is None]
    opt = {'GP_DLL': '--gp-dll', 'ST_DLL': '--steam-dll', 'ST1_DLL': '--steam-dll1', 'GP_PATCHKIT': '--gp-patchkit', 'OUT_DIR': '--out-dir'}
    if miss: raise SystemExit('missing option(s): ' + ', '.join(opt[m] for m in miss) + '  (see cfg.py)')
