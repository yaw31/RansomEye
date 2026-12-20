"""Isolated native YARA self-check using fixed harmless in-memory fixtures only."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time

from .contracts import Status
from .scanners import YaraScanner

SCHEMA = 'ransomeye-native-yara-check/1'
PURPOSE = 'HARMLESS_NATIVE_ENGINE_SOFTWARE_CHECK'
TIMEOUT_SECONDS = 12
CHECKS = ('native_identity', 'literal_match', 'literal_no_match', 'syntax_error',
          'includes_disabled', 'native_timeout')
MARKER = b'RansomEye harmless native YARA fixture v1'
RULE = '''rule RansomEyeNativeFixture : software_test {
    meta:
        purpose = "harmless-software-test"
    strings:
        $marker = "RansomEye harmless native YARA fixture v1"
    condition:
        $marker
}'''
TIMEOUT_RULE = '''rule RansomEyeTimeoutFixture {
    condition:
        for all i in (1..1000000000) : (i > 0 and uint8(0) == 0)
}'''


def rule_config():
    return {'version': 'native-yara-fixture-1', 'source': RULE}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def describe(exc):
    return type(exc).__name__ + ': ' + ''.join(c if c.isprintable() else ' ' for c in str(exc))[:1000]


def readiness(checks):
    if checks[0]['status'] == 'UNAVAILABLE':
        return 'UNAVAILABLE'
    return 'READY' if all(check['status'] == 'PASS' for check in checks) else 'NOT_READY'


def probe():
    """Run only in the diagnostic child; the parent enforces the overall deadline."""
    started = time.monotonic(); checks = []; identity = None
    try:
        yara = importlib.import_module('yara')
        path = Path(yara.__file__).resolve()
        identity = {'distribution': 'yara-python', 'distribution_version': importlib.metadata.version('yara-python'),
                    'engine_version': yara.__version__, 'module_path': str(path),
                    'module_sha256': digest(path.read_bytes())}
        require(identity['distribution_version'] == identity['engine_version'], 'Engine/distribution version mismatch')
        checks.append({'name': 'native_identity', 'status': 'PASS', 'detail': 'Loaded native module and recorded its hash.'})
    except (ImportError, OSError, importlib.metadata.PackageNotFoundError) as exc:
        checks.append({'name': 'native_identity', 'status': 'UNAVAILABLE', 'detail': describe(exc)})
    except Exception as exc:
        checks.append({'name': 'native_identity', 'status': 'FAIL', 'detail': describe(exc)})

    def check(name, callback):
        if checks[0]['status'] != 'PASS':
            checks.append({'name': name, 'status': 'SKIPPED', 'detail': 'Native engine identity unavailable.'})
            return
        try:
            detail = callback(); status = 'PASS'
        except Exception as exc:
            detail = describe(exc); status = 'FAIL'
        checks.append({'name': name, 'status': status, 'detail': detail})

    def literal(expected):
        scanner = YaraScanner(rule_config(), True)
        require(scanner.status == Status.OK, scanner.error)
        data = MARKER if expected else b'ordinary harmless content without the marker'
        result = scanner.scan(data, 'fixture://native-yara')
        require(result.status == Status.OK, '; '.join(result.errors))
        require(len(result.findings) == int(expected), 'Unexpected fixture match count')
        if expected:
            finding = result.findings[0]
            require(finding.fixture is True and finding.details == {
                'rule': 'RansomEyeNativeFixture', 'namespace': 'default', 'tags': ['software_test'],
                'metadata': {'purpose': 'harmless-software-test'}}, 'Match metadata or fixture marker changed')
        return 'Native match with fixture metadata.' if expected else 'Native non-match; no benignness inference.'

    def compile_failure(source):
        scanner = YaraScanner({'version': 'invalid-software-fixture', 'source': source}, True)
        require(scanner.status == Status.ERROR and scanner.rules is None, 'Invalid rules unexpectedly compiled')
        require(scanner.error.startswith('SyntaxError:'), scanner.error)
        require(not scanner.scan(MARKER, 'fixture://invalid-rules').findings, 'Failed rules produced a finding')
        return scanner.error

    def timeout():
        scanner = YaraScanner({'version': 'bounded-timeout-fixture', 'source': TIMEOUT_RULE}, True)
        require(scanner.status == Status.OK, scanner.error)
        result = scanner.scan(b'\x00', 'fixture://timeout')
        require(result.status == Status.ERROR and not result.findings
                and any(error.startswith('TimeoutError:') for error in result.errors), 'Native scan did not report its timeout')
        return 'Native one-second timeout reached; adapter preserved ERROR with no findings.'

    check('literal_match', lambda: literal(True))
    check('literal_no_match', lambda: literal(False))
    check('syntax_error', lambda: compile_failure('rule InvalidFixture { condition: }'))
    check('includes_disabled', lambda: compile_failure('include "ransomeye-forbidden-include.yar"\n' + RULE))
    check('native_timeout', timeout)
    return {'schema': SCHEMA, 'purpose': PURPOSE, 'status': readiness(checks), 'checks': checks,
            'checked_at': datetime.now(timezone.utc).isoformat(), 'duration_seconds': round(time.monotonic() - started, 6),
            'python_executable': sys.executable, 'python_version': sys.version.split()[0], 'engine': identity,
            'fixture_sha256': {'match_bytes': digest(MARKER), 'rule_source': digest(RULE.encode()),
                               'timeout_rule_source': digest(TIMEOUT_RULE.encode())},
            'training_release': False, 'response_authorized': False, 'monitor_started': False,
            'scope': 'Fixed harmless fixtures only. Not malware effectiveness, rule coverage or deployment readiness.'}


def failed(detail):
    return {'schema': SCHEMA, 'purpose': PURPOSE, 'status': 'NOT_READY',
            'checks': [{'name': 'probe_process', 'status': 'FAIL', 'detail': detail}],
            'training_release': False, 'response_authorized': False, 'monitor_started': False}


def check_native():
    command = [sys.executable, '-B', '-m', 'ransom_eye.detection.yara_check', '--probe']
    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace',
                                timeout=TIMEOUT_SECONDS, env={**os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[2])},
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return failed(describe(exc))
    if result.returncode != 0:
        return failed('Probe process failed: ' + result.stderr.strip()[:1000])
    try:
        require(len(result.stdout) <= 65536, 'Oversized native probe result')
        report = json.loads(result.stdout)
        require(report['schema'] == SCHEMA and report['purpose'] == PURPOSE, 'Unexpected native probe schema')
        require(tuple(item['name'] for item in report['checks']) == CHECKS, 'Incomplete native checks')
        for index, item in enumerate(report['checks']):
            allowed = ('PASS', 'FAIL', 'UNAVAILABLE') if index == 0 else (
                ('PASS', 'FAIL') if report['checks'][0]['status'] == 'PASS' else ('SKIPPED',))
            require(item['status'] in allowed and isinstance(item['detail'], str), 'Invalid native check result')
        require(report['status'] == readiness(report['checks']), 'Invalid native readiness')
        require(all(report[key] is False for key in ('training_release', 'response_authorized', 'monitor_started')),
                'Unexpected action claim')
        require(report['python_executable'] == sys.executable, 'Different probe interpreter')
        require(type(report['duration_seconds']) in (int, float) and math.isfinite(report['duration_seconds'])
                and report['duration_seconds'] >= 0, 'Invalid probe duration')
        require(report['fixture_sha256'] == {'match_bytes': digest(MARKER), 'rule_source': digest(RULE.encode()),
                                             'timeout_rule_source': digest(TIMEOUT_RULE.encode())}, 'Different probe fixtures')
        if report['status'] == 'READY':
            require(report['engine']['distribution'] == 'yara-python'
                    and isinstance(report['engine']['engine_version'], str) and bool(report['engine']['engine_version'])
                    and report['engine']['engine_version'] == report['engine']['distribution_version'], 'Version mismatch')
            value = report['engine']['module_sha256']
            require(isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value),
                    'Native module hash missing')
        return report
    except (ValueError, KeyError, TypeError):
        return failed('Probe process returned an invalid result')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    report = probe() if args.probe else check_native()
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 0 if args.probe or report['status'] == 'READY' else 2


if __name__ == '__main__':
    raise SystemExit(main())
