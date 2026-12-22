"""Parser for the native (serial) ModSecurity audit log format.

A ModSecurity audit log is a sequence of transactions. Each transaction is made
up of sections delimited by boundary lines of the form ``--<id>-<LETTER>--``
where ``<id>`` is a per-transaction hex string and ``<LETTER>`` identifies the
section:

    A  audit log header      B  request headers        C  request body
    E  response body         F  response headers        H  audit log trailer
    I  reduced request body  K  matched rules           Z  terminator
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, Iterator, List, Optional

# --<boundary>-<section>--
_BOUNDARY_RE = re.compile(r"^--([0-9A-Fa-f]+)-([A-Z])--\s*$")

# [key "value"] pairs inside a Message/Apache-Error line.
_KV_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')

# First line of section A, e.g.
# [22/Dec/2026:00:00:40.342661 +0000] unique_id 1.2.3.4 34812 5.6.7.8 443
_A_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\]\s+"
    r"(?P<uid>\S+)\s+"
    r"(?P<src_ip>\S+)\s+(?P<src_port>\d+)\s+"
    r"(?P<dst_ip>\S+)\s+(?P<dst_port>\d+)"
)

# Response status line, e.g. "HTTP/1.1 403 Forbidden"
_STATUS_RE = re.compile(r"^HTTP/\d\.\d\s+(?P<code>\d{3})")

_TS_FORMAT = "%d/%b/%Y:%H:%M:%S.%f %z"


@dataclass
class RuleMatch:
    """A single rule that fired, parsed from a ``Message:`` trailer line."""

    rule_id: str = ""
    msg: str = ""
    severity: str = ""
    rule_file: str = ""
    line: str = ""
    data: str = ""
    ver: str = ""
    tags: List[str] = field(default_factory=list)


@dataclass
class Transaction:
    """A single ModSecurity transaction."""

    tx_id: str = ""
    timestamp: Optional[datetime] = None
    timestamp_raw: str = ""
    unique_id: str = ""
    src_ip: str = ""
    src_port: str = ""
    dst_ip: str = ""
    dst_port: str = ""

    method: str = ""
    uri: str = ""
    protocol: str = ""
    host: str = ""
    user_agent: str = ""
    country: str = ""

    status: Optional[int] = None
    rules: List[RuleMatch] = field(default_factory=list)

    @property
    def rule_ids(self) -> List[str]:
        return [r.rule_id for r in self.rules if r.rule_id]

    @property
    def blocked(self) -> bool:
        """True if the response was a 403 (CRS default deny status)."""
        return self.status == 403

    @property
    def max_severity(self) -> str:
        """Highest severity among matched rules, or '' if none."""
        order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
        best, best_rank = "", -1
        for r in self.rules:
            rank = order.get(r.severity.upper(), -1)
            if rank > best_rank:
                best, best_rank = r.severity.upper(), rank
        return best


SEVERITY_ORDER = [
    "NOTICE",
    "WARNING",
    "ERROR",
    "CRITICAL",
    "EMERGENCY",
]


def _unescape(value: str) -> str:
    return value.replace('\\"', '"').replace("\\\\", "\\")


def _parse_message(text: str) -> RuleMatch:
    """Parse a single ``Message:`` line into a RuleMatch."""
    rm = RuleMatch()
    tags: List[str] = []
    for key, raw in _KV_RE.findall(text):
        value = _unescape(raw)
        if key == "id":
            rm.rule_id = value
        elif key == "msg":
            rm.msg = value
        elif key == "severity":
            rm.severity = value
        elif key == "file":
            rm.rule_file = value
        elif key == "line":
            rm.line = value
        elif key == "data":
            rm.data = value
        elif key == "ver":
            rm.ver = value
        elif key == "tag":
            tags.append(value)
    rm.tags = tags
    return rm


def _build_transaction(tx_id: str, sections: Dict[str, List[str]]) -> Transaction:
    tx = Transaction(tx_id=tx_id)

    # Section A: audit header.
    a_lines = sections.get("A", [])
    if a_lines:
        m = _A_RE.match(a_lines[0])
        if m:
            tx.timestamp_raw = m.group("ts")
            tx.unique_id = m.group("uid")
            tx.src_ip = m.group("src_ip")
            tx.src_port = m.group("src_port")
            tx.dst_ip = m.group("dst_ip")
            tx.dst_port = m.group("dst_port")
            try:
                tx.timestamp = datetime.strptime(tx.timestamp_raw, _TS_FORMAT)
            except ValueError:
                tx.timestamp = None

    # Section B: request headers (first line is the request line).
    b_lines = sections.get("B", [])
    if b_lines:
        parts = b_lines[0].split()
        if len(parts) >= 2:
            tx.method = parts[0]
            tx.uri = parts[1]
        if len(parts) >= 3:
            tx.protocol = parts[2]
        for line in b_lines[1:]:
            lower = line.lower()
            if lower.startswith("host:"):
                tx.host = line.split(":", 1)[1].strip()
            elif lower.startswith("user-agent:"):
                tx.user_agent = line.split(":", 1)[1].strip()
            elif line.startswith("GEOIP_COUNTRY_NAME:"):
                tx.country = line.split(":", 1)[1].strip()

    # Section F: response headers (first line is the status line).
    f_lines = sections.get("F", [])
    if f_lines:
        m = _STATUS_RE.match(f_lines[0])
        if m:
            tx.status = int(m.group("code"))

    # Section H: trailer, containing Message: lines for each rule that fired.
    for line in sections.get("H", []):
        if line.startswith("Message:"):
            tx.rules.append(_parse_message(line))

    return tx


def parse_stream(lines: Iterable[str]) -> Iterator[Transaction]:
    """Yield :class:`Transaction` objects from an iterable of log lines."""
    current_id: Optional[str] = None
    section: Optional[str] = None
    sections: Dict[str, List[str]] = {}

    for raw in lines:
        line = raw.rstrip("\n")
        m = _BOUNDARY_RE.match(line)
        if m:
            boundary_id, letter = m.group(1), m.group(2)
            if letter == "A":
                # Start of a new transaction; emit the previous one.
                if current_id is not None and sections:
                    yield _build_transaction(current_id, sections)
                current_id = boundary_id
                sections = {"A": []}
                section = "A"
            else:
                section = letter
                sections.setdefault(letter, [])
            continue
        if section is not None:
            sections[section].append(line)

    if current_id is not None and sections:
        yield _build_transaction(current_id, sections)


def parse_file(path: str, encoding: str = "utf-8", errors: str = "replace") -> Iterator[Transaction]:
    """Yield :class:`Transaction` objects from an audit log file.

    Use ``-`` for *path* to read from standard input.
    """
    if path == "-":
        import sys

        yield from parse_stream(sys.stdin)
        return

    with open(path, "r", encoding=encoding, errors=errors) as fh:
        yield from parse_stream(fh)
