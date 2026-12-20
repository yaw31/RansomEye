"""Launch the v3.1 five-family / optional-clue demo GUI or CLI using .venv."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from ransom_eye.test_emulator.v3 import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())
