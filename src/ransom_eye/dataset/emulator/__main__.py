"""CLI entry point: python -m ransom_eye.dataset.emulator <command> [args]

Commands:
    init <root>                     Create a sandbox directory
    corpus <root> [--seed N] [--count N]  Generate decoy files
    run <root> <profile> [--seed N] Run the emulator with a named profile
    decrypt <root> [run_id]         Restore transformed files
    backup <root>                   Keep recovery copies of the sandbox files (D-038)
    profiles                        List available profiles
    status <root>                   Show sandbox and run status
"""
import argparse
import json
import sys


def cmd_init(args):
    from .sandbox import init_sandbox
    marker = init_sandbox(args.root)
    print(f"Sandbox created: {args.root}")
    print(f"  sandbox_id: {marker['sandbox_id']}")


def cmd_corpus(args):
    from .corpus import generate_corpus, corpus_stats
    rows = generate_corpus(args.root, seed=args.seed, count=args.count)
    count, total = corpus_stats(args.root)
    print(f"Generated {count} files ({total:,} bytes) with seed={args.seed}")


def require_vm():
    """D-003: the emulator changes files, so it runs only in a virtual machine. No command-line bypass."""
    from ransom_eye.test_emulator import core
    try:
        core.require_vm()
    except core.Refused as exc:
        print(f'Refused: {exc}', file=sys.stderr)
        sys.exit(2)


def cmd_run(args):
    require_vm()
    from .emulator import run
    manifest = run(args.root, args.profile, seed=args.seed, time_budget=args.time_budget)
    print(f"Run {manifest['run_id']} completed")
    print(f"  profile: {manifest['profile']}")
    print(f"  files transformed: {manifest['files_transformed']}")
    print(f"  started: {manifest['started_at_utc']}")
    print(f"  finished: {manifest['finished_at_utc']}")


def cmd_decrypt(args):
    from .decrypt import restore_run
    restored, skipped, errors = restore_run(args.root, args.run_id)
    print(f"Restored: {restored}, Skipped: {skipped}, Errors: {len(errors)}")
    for path, err in errors:
        print(f"  ERROR {path}: {err}")
    if errors:
        sys.exit(1)


def cmd_backup(args):
    from .recovery import backup_originals
    copied, kept, _ = backup_originals(args.root)
    print(f"Recovery copies: {copied} new, {kept} kept")


def cmd_profiles(args):
    from .profiles import PROFILES
    for name, p in sorted(PROFILES.items()):
        print(f"  {name:30s} strategy={p.strategy:20s} "
              f"partial={p.partial_ratio:.1f} workers={p.workers} "
              f"ext_change={p.change_extension} note={p.drop_note}")


def cmd_status(args):
    from .sandbox import find_run_file, load_sandbox, state_dir
    from .corpus import corpus_stats
    from .manifest import list_emulator_runs
    root, marker = load_sandbox(args.root)
    print(f"Sandbox: {root}")
    print(f"  sandbox_id: {marker['sandbox_id']}")
    print(f"  created: {marker['created_at_utc']}")
    print(f"  state: {state_dir(root)}")
    count, total = corpus_stats(args.root)
    print(f"  corpus: {count} files, {total:,} bytes")
    runs = list_emulator_runs(args.root)
    print(f"  runs: {len(runs)}")
    for rid in runs:
        mpath = find_run_file(root, f'{rid}.json')
        if mpath is None:
            print(f"    {rid} interrupted before its manifest (restorable from journal)")
            continue
        m = json.loads(mpath.read_text(encoding='utf-8'))
        status = 'complete' if m.get('completed') else 'incomplete'
        print(f"    {rid} profile={m.get('profile')} "
              f"files={m.get('files_transformed', '?')} {status}")


def main():
    parser = argparse.ArgumentParser(
        prog='python -m ransom_eye.dataset.emulator',
        description='RansomEye safe training-data emulator (D-003)',
    )
    sub = parser.add_subparsers(dest='command')
    sub.required = True

    p_init = sub.add_parser('init', help='Create a sandbox directory')
    p_init.add_argument('root')
    p_init.set_defaults(func=cmd_init)

    p_corpus = sub.add_parser('corpus', help='Generate decoy files')
    p_corpus.add_argument('root')
    p_corpus.add_argument('--seed', type=int, default=42)
    p_corpus.add_argument('--count', type=int, default=120)
    p_corpus.set_defaults(func=cmd_corpus)

    p_run = sub.add_parser('run', help='Run the emulator')
    p_run.add_argument('root')
    p_run.add_argument('profile')
    p_run.add_argument('--seed', type=int, default=None)
    p_run.add_argument('--time-budget', type=float, default=None,
                       help='Stop starting new files after this many seconds')
    p_run.set_defaults(func=cmd_run)

    p_dec = sub.add_parser('decrypt', help='Restore transformed files')
    p_dec.add_argument('root')
    p_dec.add_argument('run_id', nargs='?', default=None)
    p_dec.set_defaults(func=cmd_decrypt)

    p_back = sub.add_parser('backup', help='Keep recovery copies of the sandbox files')
    p_back.add_argument('root')
    p_back.set_defaults(func=cmd_backup)

    p_prof = sub.add_parser('profiles', help='List behaviour profiles')
    p_prof.set_defaults(func=cmd_profiles)

    p_stat = sub.add_parser('status', help='Show sandbox status')
    p_stat.add_argument('root')
    p_stat.set_defaults(func=cmd_status)

    args = parser.parse_args()
    args.func(args)


if __name__ == '__main__':
    main()
