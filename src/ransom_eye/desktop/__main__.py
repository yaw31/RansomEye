"""Launch with: python -m ransom_eye.desktop --data-dir D:\\RansomEyeData"""
import argparse
from pathlib import Path
import json


def main(argv=None):
    parser=argparse.ArgumentParser(description='RansomEye local desktop prototype')
    parser.add_argument('--data-dir',type=Path)
    checks=parser.add_mutually_exclusive_group()
    checks.add_argument('--check-runtime',action='store_true',help='Check desktop dependencies in an isolated process without opening account data or starting monitoring')
    checks.add_argument('--check-deployment',action='store_true',help='Inspect existing Windows data-path metadata without opening account data or changing permissions')
    parser.add_argument('--watch-dir',type=Path,help='Optional monitored path to inspect with --check-deployment')
    parser.add_argument('--no-tray',action='store_true',help='Close exits the desktop instead of hiding to the Windows tray')
    args=parser.parse_args(argv)
    if args.watch_dir is not None and not args.check_deployment:
        parser.error('--watch-dir is only used with --check-deployment')
    if args.check_deployment:
        if args.data_dir is None:parser.error('--data-dir is required for --check-deployment')
        from .deployment_check import check_deployment
        report=check_deployment(args.data_dir,watch_dir=args.watch_dir)
        print(json.dumps(report,indent=2,ensure_ascii=True))
        return 0 if report['status']=='CHECKED_WITH_LIMITATIONS' else 2
    if args.check_runtime:
        from .runtime_check import check_runtime
        report=check_runtime(no_tray=args.no_tray)
        print(json.dumps(report,indent=2,ensure_ascii=True))
        return 2 if report['status']=='NOT_READY' else 0
    if args.data_dir is None:
        from .first_run import default_data_dir
        args.data_dir=default_data_dir()  # D-026: %LOCALAPPDATA%\RansomEye
    from .startup import launch
    return launch(args.data_dir,no_tray=args.no_tray)


if __name__=='__main__':raise SystemExit(main())
