"""GUI by default; CLI for repeatable VM system tests."""
import argparse
import json
import sys

from . import core


def main(argv=None):
    parser = argparse.ArgumentParser(description='New RansomEye system-test emulator (Windows VM only).')
    sub = parser.add_subparsers(dest='command')
    sub.add_parser('gui', help='Open the test controls')
    sub.add_parser('profiles', help='List the new behaviour profiles')
    for command in ('prepare', 'run', 'restore', 'status'):
        p = sub.add_parser(command)
        p.add_argument('root', help=f'A new folder directly under {core.SANDBOX_PARENT}')
        if command == 'prepare':
            p.add_argument('--count', type=int, default=240)
            p.add_argument('--size-kib', type=int, default=64)
            p.add_argument('--seed', type=int, default=1701)
        if command == 'run':
            p.add_argument('--profile', choices=core.PROFILES, default='direct')
            p.add_argument('--seconds', type=float, default=30)
            p.add_argument('--seed', type=int, default=2701)
            p.add_argument('--note', action='store_true', help='Write a clearly labelled test note for corroboration')
    args = parser.parse_args(argv)
    try:
        if args.command in (None, 'gui'):
            from .gui import launch
            launch()
            return 0
        if args.command == 'profiles':
            result = core.PROFILES
        elif args.command == 'prepare':
            result = core.prepare(args.root, count=args.count, size_kib=args.size_kib, seed=args.seed)
        elif args.command == 'run':
            result = core.run(args.root, args.profile, seed=args.seed, seconds=args.seconds, note=args.note)
        elif args.command == 'restore':
            result = core.restore(args.root)
        else:
            result = core.status(args.root)
        print(json.dumps(result, indent=2))
        return 0
    except (core.Refused, OSError, ValueError) as exc:
        print(f'Refused: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('Stopped. Original files remain available through Restore.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
