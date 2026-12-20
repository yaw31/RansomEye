from contextlib import ExitStack
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time

import numpy as np
from scipy.stats import entropy as scipy_entropy

from ransom_eye.monitoring.file_access import open_shared_reader


DEFAULT_BLOCK_SIZE = 4096
DEFAULT_MAX_SAMPLES = 5
ENTROPY_MAX_RETRIES = 1
ENTROPY_RETRY_DELAY_SECONDS = 0.025


def calculate_block_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy of a byte block.

    Result range:
        0.0 = very predictable
        8.0 = very random/high entropy
    """

    if not data:
        return 0.0

    byte_values = np.frombuffer(data, dtype=np.uint8)

    counts = np.bincount(
        byte_values,
        minlength=256
    )

    probabilities = counts[counts > 0] / len(byte_values)

    return float(
        scipy_entropy(
            probabilities,
            base=2
        )
    )


def get_sample_offsets(
    file_size: int,
    block_size: int,
    max_samples: int
):
    """
    Produce evenly distributed sample locations.
    """

    if file_size <= block_size:
        return [0]

    maximum_offset = file_size - block_size

    number_of_samples = min(
        max_samples,
        max(1, file_size // block_size)
    )

    offsets = np.linspace(
        0,
        maximum_offset,
        num=number_of_samples,
        dtype=int
    )

    return sorted(set(offsets.tolist()))


def calculate_sampled_file_entropy(
    file_path,
    block_size=DEFAULT_BLOCK_SIZE,
    max_samples=DEFAULT_MAX_SAMPLES
):
    """
    Calculate mean entropy from sampled blocks
    distributed across a file.

    Returns:
        mean_entropy,
        sample_count
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(path)

    if not path.is_file():
        raise ValueError(
            f"Not a file: {path}"
        )

    with open_shared_reader(path) as file:
        file_size = os.fstat(file.fileno()).st_size
        blocks = _read_blocks(file, file_size, block_size, max_samples)
    return _entropy_of(blocks)


def _read_blocks(file, file_size, block_size, max_samples):
    """The non-empty sample blocks; only this part needs the file open."""
    if file_size == 0:
        return []
    blocks = []
    for offset in get_sample_offsets(file_size, block_size, max_samples):
        file.seek(offset)
        block = file.read(block_size)
        if block:
            blocks.append(block)
    return blocks


def _entropy_of(blocks):
    if not blocks:
        return 0.0, 0
    return float(np.mean([calculate_block_entropy(block) for block in blocks])), len(blocks)


def _sample_open_file(file, file_size, block_size, max_samples):
    return _entropy_of(_read_blocks(file, file_size, block_size, max_samples))


@dataclass(frozen=True)
class EntropyAttempt:
    started_at: str
    ended_at: str
    elapsed_ms: float
    status: str
    file_size_bytes: int | None
    sample_count: int
    mean_entropy: float | None


@dataclass(frozen=True)
class EntropySamplingResult:
    mean_entropy: float | None
    sample_count: int
    status: str
    attempts: tuple[EntropyAttempt, ...]
    elapsed_ms: float

    def as_event_fields(self):
        return {
            "sampled_entropy": self.mean_entropy if self.mean_entropy is not None else "",
            "entropy_sample_count": self.sample_count if self.status in {"SUCCESS", "NO_SAMPLES"} else "",
            "entropy_status": self.status,
            "entropy_initial_status": self.attempts[0].status,
            "entropy_attempt_count": len(self.attempts),
            "entropy_retry_count": len(self.attempts) - 1,
            "entropy_elapsed_ms": self.elapsed_ms,
            "entropy_attempts_json": json.dumps([asdict(a) for a in self.attempts], separators=(",", ":")),
        }


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _sampling_error_status(error):
    if isinstance(error, FileNotFoundError):
        return "FILE_NOT_FOUND"
    if isinstance(error, PermissionError):
        return "PERMISSION_DENIED"
    if isinstance(error, OSError):
        return "OS_ERROR"
    return f"ERROR_{type(error).__name__}"


def sample_file_entropy(file_path, block_size=DEFAULT_BLOCK_SIZE, max_samples=DEFAULT_MAX_SAMPLES):
    """Sample once; retry only zero-block results once on the SAME open handle.

    Errors are recorded without retry. A measured zero entropy remains distinct
    from no readable blocks. Actual timestamps/durations include delayed reads;
    this is not an atomic snapshot or an event-time content measurement.
    """
    started = time.monotonic()
    attempts = []
    with ExitStack() as stack:
        file = None
        for attempt_index in range(ENTROPY_MAX_RETRIES + 1):
            attempt_started = time.monotonic()
            started_at = _utc_now()
            file_size = None
            blocks = []
            try:
                if file is None:
                    file = stack.enter_context(open_shared_reader(file_path))
                file_size = os.fstat(file.fileno()).st_size
                blocks = _read_blocks(file, file_size, block_size, max_samples)
                status = "SUCCESS" if blocks else "NO_SAMPLES"
            except Exception as error:
                blocks = []
                status = _sampling_error_status(error)
            if status != "NO_SAMPLES" or attempt_index == ENTROPY_MAX_RETRIES:
                break
            attempts.append(EntropyAttempt(
                started_at, _utc_now(), (time.monotonic() - attempt_started) * 1000,
                status, file_size, 0, None,
            ))
            time.sleep(ENTROPY_RETRY_DELAY_SECONDS)
    # The file is closed before entropy is computed, so it is held open only
    # while it is read: a writer's next save can replace it sooner.
    mean, count = _entropy_of(blocks) if blocks else (None, 0)
    attempts.append(EntropyAttempt(
        started_at, _utc_now(), (time.monotonic() - attempt_started) * 1000,
        status, file_size, count, mean,
    ))
    return EntropySamplingResult(mean, count, status, tuple(attempts),
                                 (time.monotonic() - started) * 1000)
