"""Verify a local application report; this does not authenticate its author."""
import argparse
import json
from .incident_report import verify_bundle


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    args=parser.parse_args(argv)
    try:result=verify_bundle(args.directory)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print(json.dumps({'status':'INVALID','reason':str(exc)}));return 2
    print(json.dumps(result));return 0


if __name__=='__main__':raise SystemExit(main())
