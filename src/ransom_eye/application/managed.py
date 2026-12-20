"""Owned desktop monitor entry point; no restart, training or response authority."""
import argparse
from pathlib import Path
import sys

from .lifecycle import HealthJournal, MonitorLock


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, add_help=False)
    parser.add_argument('--control-dir', type=Path, required=True)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--stop-file', type=Path, required=True)
    args, app_args = parser.parse_known_args(argv)
    folder = args.control_dir.resolve()
    if folder.parent.name != 'application' or not folder.name.startswith('agent_') or not folder.is_dir():
        raise ValueError('Expected a reserved monitor control directory')
    if args.data_dir.resolve() != folder.parent.parent or args.stop_file.resolve() != folder / 'stop':
        raise ValueError('Monitor control directory must match the application data and stop paths')
    app_args += ['--data-dir', str(args.data_dir), '--stop-file', str(args.stop_file)]
    journal = HealthJournal(folder)
    try:
        with MonitorLock(folder.parent / 'monitor.lock'):
            # Imported after the startup receipt so slow imports are visible.
            from .__main__ import main as application_main
            result = application_main(app_args, lifecycle=journal)
            journal.finish(result['status'])
            return 0 if result['status'] in ('STOPPED', 'COMPLETED') else 1
    except BaseException as exc:
        journal.finish('FAILED', type(exc).__name__ + ': ' + str(exc))
        raise


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
