"""Generate a decoy file corpus inside the sandbox for the emulator to work on.

The corpus is a reproducible set of files whose content and tree structure are
controlled by a seed. File types span the categories typically present on a
user workstation: documents, images, spreadsheets, source code, and small
binaries. All content is synthetic — no real user data.
"""
import hashlib
import os
import random
from pathlib import Path

from .sandbox import contained, load_sandbox

FILE_SPECS = [
    ('documents/report_{i}.docx', (4_096, 32_768)),
    ('documents/notes_{i}.txt', (512, 4_096)),
    ('documents/readme_{i}.md', (256, 2_048)),
    ('spreadsheets/data_{i}.xlsx', (8_192, 65_536)),
    ('spreadsheets/budget_{i}.csv', (1_024, 8_192)),
    ('images/photo_{i}.jpg', (16_384, 131_072)),
    ('images/diagram_{i}.png', (8_192, 65_536)),
    ('images/icon_{i}.bmp', (1_024, 8_192)),
    ('source/main_{i}.py', (512, 4_096)),
    ('source/utils_{i}.js', (256, 2_048)),
    ('source/style_{i}.css', (256, 2_048)),
    ('media/clip_{i}.mp4', (32_768, 262_144)),
    ('backups/archive_{i}.zip', (16_384, 131_072)),
    ('misc/config_{i}.json', (128, 1_024)),
    ('misc/log_{i}.log', (2_048, 16_384)),
]

DEFAULT_COUNT = 120


def generate_corpus(sandbox_root, *, seed=42, count=DEFAULT_COUNT):
    """Create *count* synthetic files in the sandbox.

    Returns a list of (relative_path, sha256_hex, size) tuples for the
    manifest. Files are deterministic given the same seed and count.
    """
    root, _ = load_sandbox(sandbox_root)
    rng = random.Random(seed)
    manifest_rows = []

    for i in range(count):
        spec = FILE_SPECS[i % len(FILE_SPECS)]
        template, (lo, hi) = spec
        rel = template.format(i=i)
        size = rng.randint(lo, hi)
        content = _deterministic_content(seed, i, size)
        dest = root / rel
        contained(root, dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        manifest_rows.append((rel, digest, size))

    return manifest_rows


def _deterministic_content(seed, index, size):
    """Produce *size* bytes seeded by (seed, index).

    Uses a hash chain so every file is unique but reproducible.
    """
    buf = bytearray(size)
    block = hashlib.sha256(f'{seed}:{index}'.encode()).digest()
    pos = 0
    while pos < size:
        chunk = min(len(block), size - pos)
        buf[pos:pos + chunk] = block[:chunk]
        pos += chunk
        block = hashlib.sha256(block).digest()
    return bytes(buf)


def corpus_stats(sandbox_root):
    """Return (file_count, total_bytes) for the corpus in the sandbox."""
    root, _ = load_sandbox(sandbox_root)
    from .sandbox import iter_corpus_files
    count = 0
    total = 0
    for path in iter_corpus_files(root):
        count += 1
        total += path.stat().st_size
    return count, total
