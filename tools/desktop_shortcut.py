r"""Put a RansomEye shortcut on this Windows account's desktop (D-093).

    .\.venv\Scripts\python.exe tools\desktop_shortcut.py

Double-clicking it opens the desktop app as `pythonw -B -m ransom_eye.desktop`, with this repository's src on
PYTHONPATH, exactly as the VM update starts it. That command line matters: the monitor recognises RansomEye's own
desktop by it and never ranks or pauses it (D-034). When a desktop is already open, also hidden in the tray, that one
comes to the front instead of a second one starting. The icon is the tray's eye-in-shield, saved as RansomEye.ico in
RansomEye's data folder. Nothing else is changed; delete the shortcut to undo it.
"""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))


def shortcut(repo):
    """(target, arguments, working folder): cmd.exe sets PYTHONPATH and starts the windowless desktop, then ends."""
    repo = Path(repo)
    pythonw = repo / '.venv' / 'Scripts' / 'pythonw.exe'
    cmd = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'cmd.exe'
    # No space before && keeps it out of the variable; start "" detaches the desktop from the short-lived cmd.
    arguments = f'/c "set PYTHONPATH={repo / "src"}&& start "" /D "{repo}" "{pythonw}" -B -m ransom_eye.desktop"'
    return str(cmd), arguments, str(repo)


def powershell(link, target, arguments, folder, icon):
    """A PowerShell command that writes the shortcut to `link` (a PowerShell expression for its path)."""
    def quote(text):
        return "'" + str(text).replace("'", "''") + "'"
    return (f'$path = {link}; $s = (New-Object -ComObject WScript.Shell).CreateShortcut($path); '
            f'$s.TargetPath = {quote(target)}; $s.Arguments = {quote(arguments)}; $s.WorkingDirectory = {quote(folder)}; '
            f"$s.IconLocation = {quote(str(icon) + ',0')}; $s.WindowStyle = 7; "
            "$s.Description = 'RansomEye local security monitor'; $s.Save(); Write-Output $path")


def make_icon(path):
    """The tray's eye-in-shield mark (accent colour) as a Windows icon."""
    from ransom_eye.desktop.tray import draw_icon
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    draw_icon('accent').save(path, format='ICO', sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)])
    return path


def main():
    from ransom_eye.desktop.first_run import default_data_dir
    icon = make_icon(default_data_dir() / 'RansomEye.ico')
    target, arguments, folder = shortcut(ROOT)
    link = "Join-Path ([Environment]::GetFolderPath('Desktop')) 'RansomEye.lnk'"
    result = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command',
                             powershell(link, target, arguments, folder, icon)], capture_output=True, text=True)
    print(result.stdout.strip() or result.stderr.strip())
    return result.returncode


if __name__ == '__main__':
    sys.exit(main())
