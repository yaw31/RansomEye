"""CPU and resident memory of a process and its descendants, sampled every second (D-012).

The monitor is measured as a process tree because on Windows a venv's
python.exe is a launcher whose child runs the interpreter. CPU percent is
psutil's per-process figure (100 = one full core), summed over the tree, and
also divided by the core count. A process seen for the first time is primed
and contributes no CPU in that sample, so the first row of a new process is
a lower bound. Processes that end between listing and reading are skipped.
machine_cpu_percent is the whole machine's CPU use (100 = every core busy),
so a run on a machine slowed by other work can be told apart (stress v3).

Usage: python -m ransom_eye.evaluation.resources --pid N --out resources.csv [--interval 1] [--duration S]
"""
import argparse
import csv
from datetime import datetime, timezone
import math
import threading
import time

import psutil

FIELDS = ('elapsed_s', 'utc', 'processes', 'cpu_percent', 'cpu_percent_of_machine', 'rss_bytes', 'threads',
          'machine_cpu_percent')


class ResourceSampler:
    def __init__(self, pid, path, *, interval=1.0, process_factory=psutil.Process, clock=time.monotonic,
                 cpu_count=None, machine_cpu=psutil.cpu_percent):
        if not math.isfinite(interval) or interval <= 0:
            raise ValueError('interval must be positive')
        self.root = process_factory(pid)
        self.path, self.interval, self.clock = path, interval, clock
        self.cpu_count = cpu_count or psutil.cpu_count() or 1
        self.machine_cpu = machine_cpu
        machine_cpu(None)  # Prime, as for processes.
        self.known = {}  # (pid, create_time) -> process, primed for cpu_percent
        self.started = clock()
        self.rows = 0
        self._stop = threading.Event()
        self._thread = None

    def _tree(self):
        try:
            return [self.root, *self.root.children(recursive=True)]
        except psutil.NoSuchProcess:
            return []
        except psutil.AccessDenied:
            return [self.root]

    def sample(self):
        """One row, or None once the root process has ended."""
        tree, seen = self._tree(), {}
        if not tree:
            return None
        cpu = rss = threads = 0
        for process in tree:
            try:
                key = (process.pid, process.create_time())
                if key not in self.known:
                    process.cpu_percent(None)  # Prime: psutil reports CPU since the previous call.
                    self.known[key] = process
                else:
                    cpu += self.known[key].cpu_percent(None)
                rss += process.memory_info().rss
                threads += process.num_threads()
                seen[key] = self.known[key]
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self.known = seen
        if not seen:
            return None
        return {'elapsed_s': round(self.clock() - self.started, 3),
                'utc': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
                'processes': len(seen), 'cpu_percent': round(cpu, 1),
                'cpu_percent_of_machine': round(cpu / self.cpu_count, 2), 'rss_bytes': rss, 'threads': threads,
                'machine_cpu_percent': round(self.machine_cpu(None), 1)}

    def run(self, duration=None):
        """Write rows until stopped, the duration passes or the process ends."""
        deadline = None if duration is None else self.clock() + duration
        with open(self.path, 'w', newline='', encoding='utf-8') as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            while not self._stop.is_set() and (deadline is None or self.clock() < deadline):
                row = self.sample()
                if row is None:
                    break
                writer.writerow(row)
                stream.flush()
                self.rows += 1
                self._stop.wait(self.interval)
        return self.rows

    def start(self):
        self._thread = threading.Thread(target=self.run, name='resource-sampler', daemon=True)
        self._thread.start()
        return self

    def stop(self, timeout=5):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
        return self.rows


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ransom_eye.evaluation.resources', description=__doc__.splitlines()[0])
    parser.add_argument('--pid', type=int, required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--interval', type=float, default=1.0)
    parser.add_argument('--duration', type=float)
    args = parser.parse_args(argv)
    rows = ResourceSampler(args.pid, args.out, interval=args.interval).run(args.duration)
    print(f'{rows} samples written to {args.out}')
    return rows


if __name__ == '__main__':
    main()
