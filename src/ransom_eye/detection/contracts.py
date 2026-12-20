"""Evidence availability is separate from findings and from ML labels."""
from dataclasses import asdict, dataclass, field
from enum import StrEnum
import json


class Status(StrEnum):
    OK = 'OK'
    PARTIAL = 'PARTIAL'
    UNCONFIGURED = 'UNCONFIGURED'
    UNAVAILABLE = 'UNAVAILABLE'
    UNSUPPORTED = 'UNSUPPORTED'
    ERROR = 'ERROR'


@dataclass(frozen=True)
class Finding:
    kind: str
    target: str
    confidence: str  # HIGH means an exact indicator, not a calibrated probability.
    fixture: bool
    details: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.confidence not in ('HIGH', 'INDICATOR') or type(self.fixture) is not bool:
            raise ValueError('Invalid finding confidence or fixture marker')


@dataclass(frozen=True)
class Evidence:
    status: Status
    findings: tuple[Finding, ...] = ()
    errors: tuple[str, ...] = ()
    provenance: dict = field(default_factory=dict)
    elapsed_ms: float = 0.0

    def __post_init__(self):
        if not isinstance(self.status, Status):
            raise ValueError('Evidence requires a typed status')
        if self.findings and self.status not in (Status.OK, Status.PARTIAL):
            raise ValueError('Unavailable sources cannot contain verified findings')

    def as_dict(self):
        return json.loads(json.dumps(asdict(self), allow_nan=False))
