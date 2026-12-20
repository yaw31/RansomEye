# Phase 5 static set: where it came from and what was checked (D-012)

A small public ransomware rule and hash set for Phase 5's static-indicator
check. It is a curated subset, not a whole rule set, and it is evidence
only: a static match never authorizes suspension (D-008), so these files
cannot change the response results.

| File | Contents |
| --- | --- |
| `rules.yar` | 42 YARA rules from 25 signature-base files, 44,752 bytes, SHA-256 `7284d2268d37c5524eb6b9d9b8d818df8d201f31476ebf724174edad63bb706c` |
| `hashes.json` | 417 SHA-256 entries with per-entry provenance: 55 from rule metadata, 362 from MalwareBazaar |
| `report.json` | which rules were kept or dropped, and why |

## Rules: signature-base

- Source: <https://github.com/Neo23x0/signature-base>, path `yara/`,
  latest commit on that path `c0599df8793d` (2026-09-13), retrieved
  2026-10-19 over HTTPS. Rule text only; no samples were downloaded.
- Licence: **Detection Rule License 1.1** (`LICENSE` in that repository),
  which permits redistribution provided the author attribution, a link to
  the rule set and the licence are kept. Each rule keeps its own `author`
  metadata here, and RansomEye's findings carry a rule's metadata through
  to the incident record, so matches stay attributed.
- Selection: the 25 ransomware-related files (`crime_ransom_*`,
  `crime_*_ransom*`, `mal_ransom_*`, `apt_ransom_*`,
  `apt_lazarus_vhd_ransomware`, `crime_maze_ransomware`,
  `crime_ryuk_ransomware`, `mal_inc_ransomware`). Wipers, miners and
  crypters were left out as out of scope.
- Every rule is compiled on its own exactly as the detector compiles it
  (`yara.compile(includes=False)`, no external variables). None of the 42
  was dropped, and the concatenated set fits the 64 KiB the detection
  configuration allows.

## Hashes: rule metadata and MalwareBazaar

- 55 come from the `hash` metadata of the rules above, so they carry the
  same provenance and licence.
- 362 come from MalwareBazaar's `get_siginfo` query on 2026-10-19, up to 20
  per family across 21 ransomware signatures (Akira, Babuk, BlackBasta,
  BlackCat, Chaos, Clop, Conti, Dharma, Hive, LockBit, Mallox, Maze,
  Medusa, Phobos, PLAY, Play, Royal, Ryuk, Sodinokibi, Stop, WannaCry).
  **Only metadata was requested; no sample was ever downloaded.**
  abuse.ch publishes these datasets for free use (CC0) with no warranty.
- The query needs an operator Auth-Key. It is not stored in this
  repository, and the saved API responses are not committed; the hash set
  is rebuilt from them with the command below.

## What was checked (2026-10-19, host)

1. All 42 rules compile in RansomEye's own scanner (yara-python 4.5.4).
2. A fresh 600-file sandbox corpus (seed 505, as Phase 5 uses) and the
   output of all 16 benign workloads were scanned: **754 files, 0 matches.**
3. Loaded through `DetectionEngine` in a merged configuration (417 hashes,
   real decoys, `fixture: false`): rules compile, no finding on benign
   files, about 0.6 ms of YARA time per file. A window reports `PARTIAL`
   once its 16-target scan budget is used, which is the existing per-window
   limit, not a rule problem.

## Rebuilding

```bash
# rules + report (the download directory holds the .yar files, read as data only)
python -m tools.phase5_static build <download dir> --out config/phase5_static --commit c0599df8793d --retrieved 2026-10-19
# hashes (rule metadata, plus saved MalwareBazaar responses if present)
python -m tools.phase5_static hashes --rules config/phase5_static/rules.yar --bazaar-dir <saved responses> --out config/phase5_static/hashes.json
# check: expect zero matches
python -m tools.phase5_static scan --rules config/phase5_static/rules.yar <sandbox> <benign outputs>
```
