"""Research-backed filesystem approximations, reviewed 27 October 2026.

Names identify inspiration, not malware compatibility. Parameters, ciphers,
timing and test filenames belong to this bounded emulator. No attack-chain code.
"""

REVIEW_DATE = '2026-10-27'
TREND_PROFILES = {
    'akira-inspired': 'Akira-inspired: size-dependent sparse writes (lab-scaled), then rename',
    'qilin-inspired': 'Qilin-inspired: full encryption with a different test extension each run',
    'gentlemen-inspired': 'Gentlemen-inspired: full <=1 MiB; three 3% regions above 1 MiB, then rename',
}
REFERENCES = {
    'akira-inspired': {
        'source': 'https://www.fbi.gov/file-repository/cyber-alerts/stopransomware-akira-ransomware.pdf',
        'published': '2025-11-13',
        'behaviour': 'File-size-dependent full/partial encryption and extension changes',
        'approximation': 'Lab choice: full <=64 KiB; one 16 KiB region per 64 KiB above that; AES-GCM',
    },
    'qilin-inspired': {
        'source': 'https://areteir.com/resources/malware-spotlight-qilin-ransomware',
        'published': '2026-08-19',
        'behaviour': 'Encrypted files receive an incident-specific extension',
        'approximation': 'Local AES-GCM, .reye-test-<run-id> suffix; common labelled test note',
    },
    'gentlemen-inspired': {
        'source': 'https://www.microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor/',
        'published': '2026-05-28',
        'behaviour': 'Full encryption <=1 MiB; distributed partial encryption above 1 MiB',
        'approximation': 'Three 3% regions at start/middle/end; local AES-GCM, no malware footer',
    },
}


def write_ranges(profile, size):
    """Fixed, bounded coverage plans; unchanged gaps must never be rewritten."""
    if profile == 'akira-inspired':
        if size <= 64 * 1024:
            return [(0, size)]
        return [(offset, min(16 * 1024, size - offset)) for offset in range(0, size, 64 * 1024)]
    if profile == 'gentlemen-inspired':
        if size <= 1024 * 1024:
            return [(0, size)]
        length = max(1, size * 3 // 100)
        return [(0, length), ((size - length) // 2, length), (size - length, length)]
    raise ValueError('This profile does not use sparse writes.')
