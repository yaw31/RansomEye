"""Open the RansomEye Test Lab (D-079): the safe simulator and the benign program in one window, in the Windows VM."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from ransom_eye.test_emulator.lab import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())
