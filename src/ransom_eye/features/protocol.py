"""Collection protocols: how the six features are measured (D-023).

0.8.0 samples entropy on MODIFIED events only. 0.9.1 also samples the
destination of a rename whose source was written within the history without
any of those writes being sampled, so temporary-file-then-rename writing is
observed and each file's content counts at most once. It reads the
destination on a background thread SETTLE_SECONDS after the rename and only
if nothing touched the file in between, so a file saved again within that
time is never opened. 0.9.0 sampled the destination at once in the event
handler; it failed both pilot gates and is kept only so its evidence can
still be read.

A model is trained on one protocol and the live monitor measures the way the
active model expects; models without a recorded protocol are 0.8.0 (Phase 3).
"""

LEGACY = "0.8.0"
RENAME_ENTROPY = "0.9.0"      # pilot evidence only; the monitor no longer offers it
SETTLED = "0.9.1"
PROTOCOLS = (LEGACY, RENAME_ENTROPY, SETTLED)
MONITOR_PROTOCOLS = (LEGACY, SETTLED)

SETTLE_SECONDS = 2.0
RENAME_RULE = ("RENAMED destination sampled when the source was created or modified within the history "
               "and none of its writes since creation was sampled")
SETTLED_RULE = (RENAME_RULE + f"; read on a background thread {SETTLE_SECONDS:g} s after the rename unless the "
                "file was touched again, and not if the read would start more than one history late")


def require(protocol):
    if protocol not in PROTOCOLS:
        raise ValueError(f"Unknown collection protocol: {protocol}")
    return protocol


def of_configuration(configuration):
    """The protocol a run or dataset configuration was measured with (0.8.0 when unrecorded)."""
    return require((configuration or {}).get("collection_protocol", LEGACY))
