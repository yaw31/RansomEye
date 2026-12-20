"""Five documented file effects, not implementations of the named malware.

Only v3 uses this catalogue. All writes use local AES-GCM and generated files;
the families' intrusion, evasion, spreading and recovery sabotage are excluded.
V3.1's five optional laboratory clues are independent controls shared by all
profiles, not additional behaviours attributed to a particular family.
"""
from .profiles import REFERENCES, write_ranges

REVIEWED = '2026-11-04'
FAMILIES = {
    'akira-inspired': {
        **REFERENCES['akira-inspired'],
        'family': 'Akira',
        'reason': 'Compare full encryption of small files with partial writes in larger files.',
        'summary': 'Full up to 64 KiB; above that, encrypt 16 KiB per 64 KiB, then rename.',
    },
    'qilin-inspired': {
        **REFERENCES['qilin-inspired'],
        'family': 'Qilin',
        'reason': 'Observe full encryption with a different test extension on each run.',
        'summary': 'Full encryption, then a run-specific .reye-test-<id> extension.',
    },
    'gentlemen-inspired': {
        **REFERENCES['gentlemen-inspired'],
        'family': 'The Gentlemen',
        'reason': 'Compare full encryption with three separated encrypted regions.',
        'summary': 'Full up to 1 MiB; above that, encrypt three 3% regions, then rename.',
    },
    'lockbit2-inspired': {
        'family': 'LockBit 2.0',
        'source': 'https://www.sophos.com/en-us/blog/lockfile-ransomwares-box-of-tricks-intermittent-encryption-and-evasion',
        'behaviour': 'The reported LockBit 2.0 pattern encrypts the first 4,096 bytes.',
        'approximation': 'First 4 KiB only, local AES-GCM, test suffix and fixed laboratory pacing; no malware footer.',
        'reason': 'Test a small changed region while most of a large file stays readable.',
        'summary': 'Encrypt only the first 4 KiB, preserve the remaining bytes, then rename.',
    },
    'dearcry-inspired': {
        'family': 'DearCry',
        'source': 'https://www.sophos.com/en-us/blog/dearcry-ransomware-attacks-exploit-exchange-server-vulnerabilities',
        'behaviour': 'Create an encrypted copy, overwrite the original, then delete the original.',
        'approximation': 'Local AES-GCM output is also written over the generated original before deletion; preserved recovery copies are never touched.',
        'reason': 'Observe creation, modification and deletion instead of a rename-only sequence.',
        'summary': 'Write an encrypted copy, overwrite the generated original, then delete it.',
    },
}


def reference(profile):
    """A fresh serialisable description for the saved plan and its report."""
    return dict(FAMILIES[profile], reviewed=REVIEWED)


def ranges(profile, size):
    if profile in ('akira-inspired', 'gentlemen-inspired'):
        return write_ranges(profile, size)
    if profile == 'lockbit2-inspired':
        return [(0, min(4096, size))]
    return None
