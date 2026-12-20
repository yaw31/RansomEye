"""Open the harmless compression / pause-resume demonstration in the Windows VM."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from ransom_eye.test_emulator.benign_demo import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())
