# Laboratory indicators for demos (D-053)

These files let a demo show **Known ransomware file** and **Ransomware pattern**
with harmless files. Neither lab entry is malware or a real malware hash: say so
in the demo (D-001). Rebuild them with `python tools/lab_indicators.py`.

| File | What it is |
| --- | --- |
| `hashes_with_lab.json` | The 417 Phase 5 known-bad hashes plus `RANSOMEYE-LAB-STAND-IN-D053` |
| `rules_with_lab.yar` | The 42 Phase 5 YARA rules plus `RansomEye_Lab_Marker_D053` |
| `lab_known_file` | The harmless file whose SHA-256 is the lab hash (122 bytes of text) |

The lists **replace** the saved ones, so these keep every Phase 5 entry.

## Load them (administrator, in the VM)

1. **Protection → Detection indicators.**
2. **Known-bad hashes:** `C:\RansomEyeLab\fyp\config\lab_indicators\hashes_with_lab.json`
3. **YARA rules:** `C:\RansomEyeLab\fyp\config\lab_indicators\rules_with_lab.yar`
4. Leave **Ransom-note names** empty, then press **Update indicators…** and
   **Update**. The preview should say hashes 417 → 418 and YARA 42 → 43.
5. Stop and start monitoring: the new lists apply at the next start.

## What a simulator must do

Hash and YARA checks scan only programs and scripts (`.exe .dll .ps1 .bat .cmd
.js .vbs .py .hta …`) or files **without an extension**, up to 2 MiB, when they
are created or changed. A `.txt`, `.docx` or `.pdf` is never hash- or
YARA-scanned. Work only inside `C:\RansomEyeSandbox` and delete the lab files
afterwards.

| Clue | Simulator action | Pauses by itself? |
| --- | --- | --- |
| Known ransomware file | Copy `lab_known_file` byte for byte into the sandbox, named without an extension (for example `LAB_KNOWN_FILE`) or with a scanned extension | No (a static match) |
| Ransomware pattern | Write a file with a scanned extension or none (for example `lab_marker.ps1`) that contains the text `RANSOMEYE-LAB-YARA-MARKER-D053` | No (a static match) |
| Decoy changed | Change, rename or delete a hidden decoy in `C:\RansomEyeSandbox\d026` (keep a copy, restore it) | Yes, with ML ≥ 0.5 |
| Ransom note | Write a known note name (for example `README_RESTORE.txt`) whose text has "files", "encrypted" and "decrypt" or "bitcoin" | Yes, with ML ≥ 0.5 |
| Backup deletion | Run a harmless stand-in named `vssadmin.exe` with `delete shadows /all /quiet` that only waits about 5 s. **Never run the real vssadmin, wbadmin or bcdedit.** | Yes, with ML ≥ 0.5 |

**Keep the marker out of your simulator's source:** build it from two halves at
run time (`'RANSOMEYE-LAB-' + 'YARA-MARKER-D053'`). Otherwise saving the script
inside the VM raises the YARA clue on the script itself. (This `.md` file is
not scanned.)
