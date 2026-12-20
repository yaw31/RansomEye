# RansomEye

Machine Learning-Based Ransomware Detection Using Entropy-Driven File System
Behaviour Monitoring and Automated Response on Windows.

RansomEye watches how files change on a Windows computer and stops
ransomware early. Every second it turns the last five seconds of file
activity into six behavioural features (entropy, modification, rename and
extension-change rates, files affected and write volume), scores them with
a Random Forest and XGBoost soft-voting ensemble, combines the score with
five rule-based clues into one of four states (Benign, Suspicious,
Malicious, Unknown), and can pause the program responsible. It records
every incident, has role-based accounts with two-step sign-in, sends
alerts, and includes a local Assistant. It runs entirely on the computer
and works offline.

## Contents

| Folder | What it holds |
| --- | --- |
| `src/ransom_eye/` | The system's source code (see the table below) |
| `config/` | Detection indicators (YARA rules, known ransomware hashes) and the laboratory test indicators |
| `models/detection/d038/` | The trained detection model: Random Forest and XGBoost files with their manifest |
| `models/qwen3-1.7b-lock.json` | The exact version of the Assistant's local language model (Qwen3 1.7B); the model itself (about 3 GB) is not in this repository, see below |
| `tools/` | The Test Lab, the safe ransomware emulator windows, and demonstration and evaluation helpers |
| `requirements*.txt` | The Python packages |

| Package | Function |
| --- | --- |
| `monitoring` | File activity monitoring and entropy sampling |
| `features` | The six behavioural features of each five-second window |
| `models` | Model inference, training and retraining |
| `detection` | Decoy files, ransom notes, backup deletion, hash and YARA rules, four-state fusion |
| `response` | The automatic pause gate, its verification, resume and end |
| `application` | The background monitor and the incident records |
| `notify` | Alerts: pop-ups, email and Telegram |
| `desktop` | The desktop application, sign-in, roles and the audit record |
| `chatbot` | The Assistant |
| `dataset` | The data collector, labelling and dataset splits |
| `evaluation` | The evaluation and stress-test runners |
| `test_emulator` | The safe ransomware emulator and the Test Lab |

## Requirements

- Windows 10 or 11, 64-bit.
- Python 3.12 or later.

## Install

From this folder, in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
.\.venv\Scripts\python.exe -m pip install -r requirements-yara.txt
```

The YARA engine (`requirements-yara.txt`) is optional; without it the YARA
rules are reported as unavailable and everything else works.

## Run

```powershell
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -m ransom_eye.desktop --data-dir C:\RansomEyeData
```

On the first start RansomEye asks for the first administrator account and
sets up two-step sign-in with an authenticator app. In the guided setup,
choose what to protect, and under **Detection model** choose the folder
`models\detection\d038`. Then start monitoring. Automatic pausing is
switched on by an administrator on the Response page.

## The Assistant's language model (optional)

The Assistant's model is too large for GitHub. Without it, monitoring,
detection, response, alerts and the Assistant's answers from the records
all work; only its written answers to help questions are unavailable.
To add it, put the Ollama 0.34.3 runtime in `models\ollama-v0.34.3\`
(so that `models\ollama-v0.34.3\ollama.exe` exists) and download the model
into `models\ollama-models\`:

```powershell
$env:OLLAMA_MODELS = "$PWD\models\ollama-models"
.\models\ollama-v0.34.3\ollama.exe serve   # in one window
.\models\ollama-v0.34.3\ollama.exe pull qwen3:1.7b   # in another
```

`models\qwen3-1.7b-lock.json` records the model digest it was tested with.

## Test safely

Never run real ransomware. The Test Lab runs a safe emulator that changes
only files in its own sandbox folder and restores them afterwards. Use it
inside a virtual machine:

```powershell
.\.venv\Scripts\python.exe tools\test_lab.py
```

Pick a test, press **Prepare files** with monitoring stopped, start
monitoring, press **Start test**, watch RansomEye, then stop monitoring and
press **Restore files**.

All results produced with the emulator are emulated ransomware behaviour,
not live ransomware.
