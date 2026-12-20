"""Behaviour profiles for the RansomEye training-data emulator.

Each profile defines HOW the emulator transforms files: the strategy
(in-place vs rename vs write-new-then-delete), timing, partial-transform
ratio, parallelism, and whether a ransom note is dropped. Profiles are
designed to exercise different feature signatures in the six-feature window
so the ML models learn diverse patterns rather than a single archetype.

The ten profiles cover the range described in D-001/D-002 and D-038. Each profile
is a frozen dataclass for easy serialisation and deterministic replay.
"""
from dataclasses import dataclass, field
from typing import Literal


# Since D-038 each strategy leaves its own file-system pattern:
# in_place overwrites the file through its own handle (then renames it if the
# extension changes); rename renames first, then overwrites; write_new_delete
# writes a new file and deletes the original; atomic_replace writes a temporary
# file and replaces the target, the pattern every profile had before D-038.
Strategy = Literal['in_place', 'rename', 'write_new_delete', 'atomic_replace']
STRATEGIES = ('in_place', 'rename', 'write_new_delete', 'atomic_replace')


@dataclass(frozen=True)
class Profile:
    """One emulator behaviour configuration."""
    name: str
    strategy: Strategy
    partial_ratio: float = 1.0
    delay_ms: tuple[int, int] = (0, 0)
    workers: int = 1
    drop_note: bool = False
    change_extension: bool = True
    note_filename: str = 'README_RESTORE.txt'
    note_content: str = (
        'This file was created by the RansomEye training-data emulator.\n'
        'Use the decrypt tool to restore the original files.\n'
    )

    def delay_range_seconds(self):
        lo, hi = self.delay_ms
        return lo / 1000.0, hi / 1000.0


PROFILES = {
    'in_place_fast': Profile(
        name='in_place_fast',
        strategy='in_place',
        partial_ratio=1.0,
        delay_ms=(0, 10),
        workers=1,
        drop_note=True,
        change_extension=True,
    ),
    'rename_then_transform': Profile(
        name='rename_then_transform',
        strategy='rename',
        partial_ratio=1.0,
        delay_ms=(5, 50),
        workers=1,
        drop_note=True,
        change_extension=True,
    ),
    'write_new_then_delete': Profile(
        name='write_new_then_delete',
        strategy='write_new_delete',
        partial_ratio=1.0,
        delay_ms=(10, 100),
        workers=1,
        drop_note=True,
        change_extension=True,
    ),
    'partial_intermittent': Profile(
        name='partial_intermittent',
        strategy='in_place',
        partial_ratio=0.3,
        delay_ms=(200, 2000),
        workers=1,
        drop_note=False,
        change_extension=False,
    ),
    'throttled_slow': Profile(
        name='throttled_slow',
        strategy='in_place',
        partial_ratio=1.0,
        delay_ms=(500, 3000),
        workers=1,
        drop_note=True,
        change_extension=True,
    ),
    'multithreaded': Profile(
        name='multithreaded',
        strategy='in_place',
        partial_ratio=1.0,
        delay_ms=(0, 20),
        workers=4,
        drop_note=True,
        change_extension=True,
    ),
    'ransom_note_drop': Profile(
        name='ransom_note_drop',
        strategy='rename',
        partial_ratio=1.0,
        delay_ms=(10, 100),
        workers=1,
        drop_note=True,
        change_extension=True,
    ),
    'no_extension_change': Profile(
        name='no_extension_change',
        strategy='in_place',
        partial_ratio=0.7,
        delay_ms=(50, 500),
        workers=1,
        drop_note=False,
        change_extension=False,
    ),
    # D-038: fast full overwrites that never rename, the pattern the Phase 3
    # model missed in the D-037 VM run.
    'overwrite_fast': Profile(
        name='overwrite_fast',
        strategy='in_place',
        partial_ratio=1.0,
        delay_ms=(0, 20),
        workers=1,
        drop_note=False,
        change_extension=False,
    ),
    # D-038: keeps the temporary-file-and-replace pattern, which real tools use too.
    'atomic_replace': Profile(
        name='atomic_replace',
        strategy='atomic_replace',
        partial_ratio=1.0,
        delay_ms=(5, 50),
        workers=1,
        drop_note=True,
        change_extension=True,
    ),
}


def get_profile(name):
    if name not in PROFILES:
        raise ValueError(f'UNKNOWN_PROFILE:{name}. '
                         f'Available: {", ".join(sorted(PROFILES))}')
    return PROFILES[name]


def list_profiles():
    return sorted(PROFILES.keys())
