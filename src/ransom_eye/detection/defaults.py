"""The default detection configuration for first-run setup (D-026).

The bundled public static set (config/phase5_static, D-012) plus the decoys
setup planted: in the protected folder, or in the decoy folders when the
whole computer is protected (D-030). Ransom-note names, the recovery-command
rule and the scan scope (D-025) keep the engine defaults. Static matches
remain evidence only (D-008).
"""
import json
from pathlib import Path

from ransom_eye.monitoring.scope import as_scope
from .config import load_config

STATIC_DIR = Path(__file__).resolve().parents[3]/'config'/'phase5_static'
STATIC_VERSION = 'phase5-static-1'
VERSION = 'default-1'


def default_config(decoys=(), *, static_dir=STATIC_DIR):
    static_dir = Path(static_dir)
    config = {'schema': 1, 'version': VERSION, 'fixture': False,
              'yara': {'version': STATIC_VERSION, 'source': (static_dir/'rules.yar').read_text(encoding='utf-8')},
              'hashes': json.loads((static_dir/'hashes.json').read_text(encoding='utf-8'))}
    if decoys:
        config['decoys'] = sorted(set(decoys))
    return config


def write_default(watch, decoys, output, *, static_dir=STATIC_DIR):
    """Write the default configuration to a new file and validate it as the application does."""
    config = default_config(decoys, static_dir=static_dir)
    with Path(output).open('x', encoding='utf-8') as stream:
        json.dump(config, stream, indent=1)
    load_config(output, as_scope(watch))  # the folder or the whole computer (D-030)
    return config
