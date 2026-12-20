"""Start monitoring at Windows sign-in (D-018).

An administrator turns this on in the desktop. It writes one value under the
current user's Run key (no elevation, nothing system-wide). At sign-in Windows
runs this file, which starts the monitor with the saved settings, as the
Start monitoring button does. No password is stored: the setting names the
administrator who enabled it, and the start is refused once that account is no
longer an enabled administrator.
"""
import argparse
from pathlib import Path
import subprocess
import sys

RUN_KEY = r'Software\Microsoft\Windows\CurrentVersion\Run'
VALUE_NAME = 'RansomEye'


class RunKey:
    """The current user's Run key."""

    def get(self):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
                return winreg.QueryValueEx(key, VALUE_NAME)[0]
        except FileNotFoundError:
            return None

    def set(self, command):
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_SZ, command)

    def delete(self):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, VALUE_NAME)
        except FileNotFoundError:
            pass


def command(data_dir):
    """The sign-in command: this file run by the windowless interpreter of this environment."""
    interpreter = Path(sys.executable)
    windowless = interpreter.with_name('pythonw.exe')
    return subprocess.list2cmdline([str(windowless if windowless.exists() else interpreter), '-B',
                                    str(Path(__file__).resolve()), '--data-dir', str(Path(data_dir).resolve())])


def main(argv=None):
    parser = argparse.ArgumentParser(description='Start RansomEye monitoring at sign-in (D-018)')
    parser.add_argument('--data-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    from ransom_eye.desktop.service import DesktopService
    service = DesktopService(args.data_dir)
    try:
        result = service.autostart_agent()
    finally:
        service.close()
    return 0 if result['status'] in ('STARTED', 'ALREADY_RUNNING', 'DISABLED') else 1


if __name__ == '__main__':
    # Run by file path at sign-in, without PYTHONPATH: make the package importable.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from ransom_eye.desktop.autostart import main as package_main
    raise SystemExit(package_main(sys.argv[1:]))
