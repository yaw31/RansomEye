"""Benign workload driver.

Runs one or more workload functions in a target directory while the collector
records the file-system activity. Each workload function takes (root, rng) and
performs a sequence of real file operations.

Usage: python -m ransom_eye.dataset.workloads <target_dir> [--workload NAME] [--seed N] [--duration N]
"""
import argparse
from contextlib import closing
import io
import os
import random
import shutil
import time
import zipfile
import zlib
from pathlib import Path


WORKLOADS = {}


def workload(name):
    def decorator(fn):
        WORKLOADS[name] = fn
        return fn
    return decorator


@workload('text_edits')
def text_edits(root, rng, duration=30):
    """Simulate a user editing text files: create, append, overwrite, rename."""
    end = time.monotonic() + duration
    files = []
    i = 0
    while time.monotonic() < end:
        action = rng.choice(['create', 'append', 'overwrite', 'rename', 'delete'])
        if action == 'create' or not files:
            name = f'document_{i}.txt'
            path = root / name
            content = f'Draft {i}: ' + ''.join(
                rng.choices('abcdefghijklmnopqrstuvwxyz \n', k=rng.randint(100, 2000))
            )
            path.write_text(content, encoding='utf-8')
            files.append(path)
            i += 1
        elif action == 'append' and files:
            target = rng.choice(files)
            if target.exists():
                with target.open('a', encoding='utf-8') as f:
                    f.write('\n' + ''.join(
                        rng.choices('abcdefghijklmnopqrstuvwxyz \n', k=rng.randint(50, 500))
                    ))
        elif action == 'overwrite' and files:
            target = rng.choice(files)
            if target.exists():
                target.write_text(
                    'Revised: ' + ''.join(
                        rng.choices('abcdefghijklmnopqrstuvwxyz \n', k=rng.randint(100, 2000))
                    ),
                    encoding='utf-8',
                )
        elif action == 'rename' and files:
            target = rng.choice(files)
            if target.exists():
                new_name = target.with_name(f'renamed_{target.name}')
                target.rename(new_name)
                files.remove(target)
                files.append(new_name)
        elif action == 'delete' and len(files) > 3:
            target = rng.choice(files)
            if target.exists():
                target.unlink()
                files.remove(target)
        time.sleep(rng.uniform(0.1, 0.5))


@workload('zip_compress')
def zip_compress(root, rng, duration=30):
    """Create files then zip them, simulating backup/archive behaviour."""
    end = time.monotonic() + duration
    source_dir = root / 'to_archive'
    source_dir.mkdir(exist_ok=True)
    archive_dir = root / 'archives'
    archive_dir.mkdir(exist_ok=True)

    batch = 0
    while time.monotonic() < end:
        for j in range(rng.randint(3, 8)):
            fp = source_dir / f'batch{batch}_file{j}.dat'
            fp.write_bytes(os.urandom(rng.randint(1024, 16384)))
            time.sleep(rng.uniform(0.05, 0.2))
        zip_path = archive_dir / f'archive_{batch}.zip'
        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            for f in source_dir.iterdir():
                if f.is_file():
                    zf.write(f, f.name)
        for f in source_dir.iterdir():
            if f.is_file():
                f.unlink()
        batch += 1
        time.sleep(rng.uniform(0.2, 1.0))


@workload('file_copy')
def file_copy(root, rng, duration=30):
    """Copy files between subdirectories, simulating file management."""
    end = time.monotonic() + duration
    src = root / 'source'
    dst = root / 'destination'
    src.mkdir(exist_ok=True)
    dst.mkdir(exist_ok=True)

    for i in range(rng.randint(5, 15)):
        fp = src / f'data_{i}.bin'
        fp.write_bytes(os.urandom(rng.randint(4096, 65536)))

    while time.monotonic() < end:
        sources = [f for f in src.iterdir() if f.is_file()]
        if not sources:
            break
        chosen = rng.choice(sources)
        dest = dst / chosen.name
        shutil.copy2(chosen, dest)
        time.sleep(rng.uniform(0.1, 0.5))
        if rng.random() < 0.3 and dest.exists():
            dest.unlink()
            time.sleep(rng.uniform(0.05, 0.2))


@workload('random_binary_write')
def random_binary_write(root, rng, duration=30):
    """Write random binary data to files, simulating application output."""
    end = time.monotonic() + duration
    i = 0
    while time.monotonic() < end:
        path = root / f'output_{i}.bin'
        size = rng.randint(1024, 131072)
        with path.open('wb') as f:
            remaining = size
            while remaining > 0:
                chunk = min(remaining, 8192)
                f.write(os.urandom(chunk))
                remaining -= chunk
                time.sleep(rng.uniform(0.01, 0.05))
        i += 1
        time.sleep(rng.uniform(0.2, 1.0))


@workload('log_rotation')
def log_rotation(root, rng, duration=30):
    """Simulate a service writing and rotating log files."""
    end = time.monotonic() + duration
    log_dir = root / 'logs'
    log_dir.mkdir(exist_ok=True)
    log_file = log_dir / 'app.log'
    rotation = 0

    while time.monotonic() < end:
        with log_file.open('a', encoding='utf-8') as f:
            for _ in range(rng.randint(5, 20)):
                line = f'[INFO] {time.time():.3f} ' + ''.join(
                    rng.choices('abcdefghijklmnopqrstuvwxyz0123456789 ', k=rng.randint(40, 120))
                ) + '\n'
                f.write(line)
                time.sleep(rng.uniform(0.02, 0.1))
        if log_file.stat().st_size > rng.randint(8192, 32768):
            rotated = log_dir / f'app.log.{rotation}'
            log_file.rename(rotated)
            rotation += 1
        time.sleep(rng.uniform(0.1, 0.5))


@workload('spreadsheet_save')
def spreadsheet_save(root, rng, duration=30):
    """Simulate repeated saves of a CSV (spreadsheet-like) file."""
    end = time.monotonic() + duration
    csv_path = root / 'data.csv'
    rows = [['id', 'value', 'label']]
    i = 0

    while time.monotonic() < end:
        rows.append([str(i), str(rng.uniform(0, 100)), rng.choice(['A', 'B', 'C'])])
        content = '\n'.join(','.join(row) for row in rows) + '\n'
        tmp = csv_path.with_suffix('.tmp')
        tmp.write_text(content, encoding='utf-8')
        tmp.replace(csv_path)
        i += 1
        time.sleep(rng.uniform(0.3, 1.5))


def _pixels(rng, size):
    """Smooth synthetic image rows: compressible like a real photo, not noise."""
    rows = []
    for _ in range(32):
        value, row = rng.randrange(256), bytearray()
        for _ in range(256):
            value = (value + rng.randint(-6, 6)) % 256
            row.append(value)
        rows.append(bytes(row))
    shifts = [bytes((b + s) % 256 for b in range(256)) for s in range(0, 256, 8)]
    out = bytearray()
    while len(out) < size:
        out += rng.choice(rows).translate(rng.choice(shifts))
    return bytes(out[:size])


@workload('photo_export')
def photo_export(root, rng, duration=30):
    """Export compressed images (high-entropy output) and replace thumbnails."""
    end = time.monotonic() + duration
    exports = root / 'exports'
    thumbs = root / 'thumbnails'
    exports.mkdir(exist_ok=True)
    thumbs.mkdir(exist_ok=True)
    i = 0
    while time.monotonic() < end:
        image = zlib.compress(_pixels(rng, rng.randint(65_536, 524_288)), 9)
        (exports / f'IMG_{1000 + i}.jpg').write_bytes(image)
        (thumbs / f'IMG_{1000 + i}_thumb.jpg').write_bytes(image[: max(1024, len(image) // 16)])
        i += 1
        time.sleep(rng.uniform(0.2, 0.8))


def _docx_bytes(rng, paragraphs):
    buffer = io.BytesIO()
    body = ''.join(f'<w:p><w:r><w:t>{p}</w:t></w:r></w:p>' for p in paragraphs)
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('[Content_Types].xml', '<Types/>')
        zf.writestr('word/document.xml', f'<w:document><w:body>{body}</w:body></w:document>')
        zf.writestr('docProps/core.xml', f'<cp:coreProperties rev="{rng.randint(1, 999)}"/>')
    return buffer.getvalue()


@workload('document_autosave')
def document_autosave(root, rng, duration=30):
    """Office-style autosave: lock file, temp save, rename .tmp -> .docx."""
    end = time.monotonic() + duration
    docs = [f'report_{n}' for n in range(rng.randint(2, 5))]
    paragraphs = {d: [] for d in docs}
    while time.monotonic() < end:
        doc = rng.choice(docs)
        lock = root / f'~${doc}.docx'
        lock.write_bytes(b'owner ' + doc.encode())
        paragraphs[doc].append(''.join(rng.choices('abcdefghij klmnopqrst uvwxyz', k=rng.randint(80, 600))))
        temp = root / f'~WRL{rng.randint(1000, 9999)}.tmp'
        temp.write_bytes(_docx_bytes(rng, paragraphs[doc]))
        temp.replace(root / f'{doc}.docx')
        if rng.random() < 0.4:
            lock.unlink()
        time.sleep(rng.uniform(0.3, 1.2))


@workload('encrypted_vault')
def encrypted_vault(root, rng, duration=30):
    """Password-manager style: re-encrypt one vault file on every save."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    end = time.monotonic() + duration
    key = AESGCM(rng.randbytes(32))
    vault = root / 'passwords.kdbx'
    entries = []
    saves = 0
    while time.monotonic() < end:
        entries.append({'site': f'site{len(entries)}.example', 'user': f'user{rng.randint(1, 99)}',
                        'secret': rng.randbytes(16).hex()})
        nonce = rng.randbytes(12)
        temp = vault.with_suffix('.tmp')
        temp.write_bytes(nonce + key.encrypt(nonce, repr(entries).encode() * 8, None))
        temp.replace(vault)
        saves += 1
        if saves % 5 == 0:
            shutil.copy2(vault, root / f'passwords.kdbx.bak{saves // 5 % 3}')
        time.sleep(rng.uniform(0.4, 1.5))


@workload('sqlite_updates')
def sqlite_updates(root, rng, duration=30):
    """Application database: batched inserts, updates and deletes."""
    import sqlite3

    end = time.monotonic() + duration
    with closing(sqlite3.connect(root / 'app.db')) as db:
        db.execute('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER, note TEXT)')
        while time.monotonic() < end:
            with db:
                for _ in range(rng.randint(5, 40)):
                    db.execute('INSERT INTO items (name, qty, note) VALUES (?, ?, ?)',
                               (f'item{rng.randint(1, 10**6)}', rng.randint(0, 500),
                                ''.join(rng.choices('abcdefghijklmnop ', k=rng.randint(20, 300)))))
                db.execute('UPDATE items SET qty = qty + 1 WHERE id % ? = 0', (rng.randint(2, 9),))
                if rng.random() < 0.2:
                    db.execute('DELETE FROM items WHERE id % 17 = ?', (rng.randint(0, 16),))
            time.sleep(rng.uniform(0.2, 1.0))


@workload('source_build')
def source_build(root, rng, duration=30):
    """Developer loop: edit modules, byte-compile them, package a build."""
    import py_compile

    end = time.monotonic() + duration
    src = root / 'src'
    dist = root / 'dist'
    src.mkdir(exist_ok=True)
    build = 0
    while time.monotonic() < end:
        for n in range(rng.randint(1, 4)):
            module = src / f'module_{rng.randint(0, 9)}.py'
            lines = [f'def f{k}(x):\n    return x * {rng.randint(1, 99)} + {k}\n' for k in range(rng.randint(5, 60))]
            module.write_text(''.join(lines), encoding='utf-8')
            py_compile.compile(str(module), doraise=True)
        if rng.random() < 0.5:
            shutil.rmtree(dist, ignore_errors=True)
            dist.mkdir()
            with zipfile.ZipFile(dist / f'app-0.{build}.whl', 'w', zipfile.ZIP_DEFLATED) as zf:
                for module in src.glob('*.py'):
                    zf.write(module, module.name)
            build += 1
        time.sleep(rng.uniform(0.3, 1.2))


@workload('bulk_download')
def bulk_download(root, rng, duration=30):
    """Browser-style downloads: write .part chunks, then rename to the final type."""
    end = time.monotonic() + duration
    downloads = root / 'Downloads'
    downloads.mkdir(exist_ok=True)
    i = 0
    while time.monotonic() < end:
        final = downloads / f'download_{i}.{rng.choice(["zip", "pdf", "mp4", "exe", "iso"])}'
        part = final.with_name(final.name + '.part')
        with part.open('wb') as f:
            for _ in range(rng.randint(4, 32)):
                f.write(rng.randbytes(16_384))
                f.flush()
                time.sleep(rng.uniform(0.01, 0.08))
        part.replace(final)
        old = sorted(downloads.iterdir())
        if len(old) > 12:
            rng.choice(old).unlink()
        i += 1
        time.sleep(rng.uniform(0.2, 1.0))


# Legitimate-encryption hard negatives. Each encrypts plaintext it generated
# itself into files it created; none modifies a file it did not write.

def _aes_gcm(rng):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(rng.randbytes(32))


def _seal(key, rng, data):
    nonce = rng.randbytes(12)
    return nonce + key.encrypt(nonce, data, None)


def _plain_file(rng, low=2_000, high=40_000):
    return ''.join(rng.choices('abcdefghij klmnopqrst uvwxyz,.\n', k=rng.randint(low, high))).encode()


@workload('encrypted_backup')
def encrypted_backup(root, rng, duration=30):
    """Backup tool: encrypt copies of edited source files into snapshot folders."""
    end = time.monotonic() + duration
    key = _aes_gcm(rng)
    sources = root / 'Documents'
    backups = root / 'Backup'
    sources.mkdir(exist_ok=True)
    backups.mkdir(exist_ok=True)
    files = [sources / f'file_{n}.{rng.choice(["txt", "csv", "md", "xml"])}' for n in range(rng.randint(8, 20))]
    for path in files:
        path.write_bytes(_plain_file(rng))
    snapshot = 0
    while time.monotonic() < end:
        edited = rng.sample(files, rng.randint(1, 3))
        for path in edited:
            path.write_bytes(_plain_file(rng))
        target = backups / f'snapshot_{snapshot:04d}'
        target.mkdir()
        # Full backup every fourth snapshot, otherwise the edited files.
        for path in files if snapshot % 4 == 0 else edited:
            temp = target / f'{path.name}.aes.tmp'
            temp.write_bytes(_seal(key, rng, path.read_bytes()))
            temp.replace(target / f'{path.name}.aes')
            time.sleep(rng.uniform(0.01, 0.06))
        if snapshot >= 6:
            shutil.rmtree(backups / f'snapshot_{snapshot - 6:04d}')
        snapshot += 1
        time.sleep(rng.uniform(0.5, 2.0))


@workload('encrypted_archive')
def encrypted_archive(root, rng, duration=30):
    """Archiver export: zip a project folder, encrypt it, write it via a .part file."""
    end = time.monotonic() + duration
    key = _aes_gcm(rng)
    project = root / 'project'
    exports = root / 'exports'
    project.mkdir(exist_ok=True)
    exports.mkdir(exist_ok=True)
    files = [project / f'notes_{n}.txt' for n in range(rng.randint(3, 8))]
    files += [project / f'figure_{n}.bmp' for n in range(rng.randint(1, 4))]
    for path in files:
        path.write_bytes(_pixels(rng, rng.randint(16_384, 131_072)) if path.suffix == '.bmp' else _plain_file(rng))
    written = []
    i = 0
    while time.monotonic() < end:
        for path in rng.sample(files, rng.randint(1, 2)):
            with path.open('ab') as f:
                f.write(_plain_file(rng, 200, 4_000))
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
            for path in files:
                zf.write(path, path.name)
        sealed = _seal(key, rng, buffer.getvalue())
        final = exports / f'project_{i:03d}.{rng.choice(["zip.enc", "7z", "gpg"])}'
        part = final.with_name(final.name + '.part')
        with part.open('wb') as f:
            for offset in range(0, len(sealed), 65_536):
                f.write(sealed[offset:offset + 65_536])
                time.sleep(rng.uniform(0.005, 0.03))
        part.replace(final)
        written.append(final)
        if len(written) > 5:
            written.pop(0).unlink()
        i += 1
        time.sleep(rng.uniform(0.4, 1.5))


@workload('encrypted_sync')
def encrypted_sync(root, rng, duration=30):
    """Sync client: store changed files as encrypted, deduplicated chunk files."""
    import hashlib

    end = time.monotonic() + duration
    key = _aes_gcm(rng)
    synced = root / 'Sync'
    chunks = root / '.sync' / 'chunks'
    synced.mkdir(exist_ok=True)
    chunks.mkdir(parents=True, exist_ok=True)
    files = [synced / f'shared_{n}.txt' for n in range(rng.randint(4, 10))]
    for path in files:
        path.write_bytes(_plain_file(rng, 20_000, 250_000))
    pending = list(files)
    by_file, created = {}, set()
    while time.monotonic() < end:
        for path in pending:
            data = path.read_bytes()
            names = []
            for offset in range(0, len(data), 65_536):
                piece = data[offset:offset + 65_536]
                name = hashlib.sha256(piece).hexdigest()[:32] + '.chunk'
                if name not in created:
                    (chunks / name).write_bytes(_seal(key, rng, piece))
                    created.add(name)
                    time.sleep(rng.uniform(0.005, 0.03))
                names.append(name)
            by_file[path.name] = names
        live = {name for names in by_file.values() for name in names}
        for name in created - live:
            (chunks / name).unlink()
        created &= live
        manifest = root / '.sync' / 'manifest.db'
        temp = manifest.with_suffix('.tmp')
        temp.write_bytes(_seal(key, rng, repr(sorted(by_file.items())).encode()))
        temp.replace(manifest)
        time.sleep(rng.uniform(0.4, 1.5))
        # The user edits a region of a few files; only their changed chunks re-upload.
        pending = rng.sample(files, rng.randint(1, 3))
        for path in pending:
            data = bytearray(path.read_bytes())
            start = rng.randrange(len(data))
            data[start:start + rng.randint(100, 8_000)] = _plain_file(rng, 100, 8_000)
            path.write_bytes(bytes(data))


def _sector_plain(rng, size):
    kind = rng.random()
    if kind < 0.3:
        return bytes(size)
    if kind < 0.7:
        return _plain_file(rng, size, size)
    return rng.randbytes(size)


@workload('encrypted_container')
def encrypted_container(root, rng, duration=30):
    """Encrypted volume (VeraCrypt-style): rewrite AES-XTS sectors of one large file in place."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    end = time.monotonic() + duration
    key = rng.randbytes(64)
    sector = 4_096
    sectors = rng.randint(1_024, 2_048)
    container = root / 'volume.hc'
    with container.open('wb') as f:
        for _ in range(sectors // 64):
            f.write(rng.randbytes(sector * 64))
    sectors = sectors // 64 * 64

    def encrypt(number, data):
        encryptor = Cipher(algorithms.AES(key), modes.XTS(number.to_bytes(16, 'little'))).encryptor()
        return encryptor.update(data) + encryptor.finalize()

    while time.monotonic() < end:
        with container.open('r+b') as f:
            for _ in range(rng.randint(1, 4)):
                start = rng.randrange(1, sectors - 64)
                f.seek(start * sector)
                for number in range(start, start + rng.randint(1, 64)):
                    f.write(encrypt(number, _sector_plain(rng, sector)))
            if rng.random() < 0.1:
                f.seek(0)
                f.write(encrypt(0, _sector_plain(rng, sector)))
            f.flush()
            os.fsync(f.fileno())
        time.sleep(rng.uniform(0.1, 0.6))


def run_workload(name, target_dir, *, seed=42, duration=30):
    """Run a single named workload."""
    if name not in WORKLOADS:
        raise ValueError(f'Unknown workload: {name}. '
                         f'Available: {", ".join(sorted(WORKLOADS))}')
    target = Path(target_dir)
    target.mkdir(parents=True, exist_ok=True)
    work_dir = target / name
    work_dir.mkdir(exist_ok=True)
    rng = random.Random(seed)
    WORKLOADS[name](work_dir, rng, duration=duration)


def list_workloads():
    return sorted(WORKLOADS.keys())


def main():
    parser = argparse.ArgumentParser(
        prog='python -m ransom_eye.dataset.workloads',
        description='Run benign workloads for RansomEye training data',
    )
    parser.add_argument('target_dir', help='Directory to write files into')
    parser.add_argument('--workload', '-w', default=None,
                        help='Specific workload to run (default: all)')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--duration', type=int, default=30,
                        help='Duration in seconds per workload')
    args = parser.parse_args()

    if args.workload:
        names = [args.workload]
    else:
        names = list_workloads()

    for name in names:
        print(f'Running workload: {name}')
        run_workload(name, args.target_dir, seed=args.seed, duration=args.duration)
        print(f'  Done: {name}')


if __name__ == '__main__':
    main()
