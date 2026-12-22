"""Aggregate parsed transactions into a summary and render it."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .parser import Transaction


@dataclass
class Summary:
    total: int = 0
    with_rules: int = 0
    blocked: int = 0
    first_time: Optional[str] = None
    last_time: Optional[str] = None

    src_ips: Counter = field(default_factory=Counter)
    countries: Counter = field(default_factory=Counter)
    hosts: Counter = field(default_factory=Counter)
    uris: Counter = field(default_factory=Counter)
    methods: Counter = field(default_factory=Counter)
    status_codes: Counter = field(default_factory=Counter)
    severities: Counter = field(default_factory=Counter)
    user_agents: Counter = field(default_factory=Counter)
    tags: Counter = field(default_factory=Counter)

    # "YYYY-MM-DD HH:00" -> number of transactions in that hour
    timeline: Counter = field(default_factory=Counter)

    # rule_id -> (count, message)
    rules: Counter = field(default_factory=Counter)
    rule_msgs: Dict[str, str] = field(default_factory=dict)


def build_summary(transactions: Iterable[Transaction]) -> Summary:
    s = Summary()
    for tx in transactions:
        s.total += 1
        if tx.rules:
            s.with_rules += 1
        if tx.blocked:
            s.blocked += 1

        if tx.timestamp is not None:
            iso = tx.timestamp.isoformat()
            if s.first_time is None or iso < s.first_time:
                s.first_time = iso
            if s.last_time is None or iso > s.last_time:
                s.last_time = iso
            s.timeline[tx.timestamp.strftime("%Y-%m-%d %H:00")] += 1

        if tx.src_ip:
            s.src_ips[tx.src_ip] += 1
        if tx.country:
            s.countries[tx.country] += 1
        if tx.host:
            s.hosts[tx.host] += 1
        if tx.uri:
            s.uris[tx.uri] += 1
        if tx.method:
            s.methods[tx.method] += 1
        if tx.status is not None:
            s.status_codes[str(tx.status)] += 1
        if tx.user_agent:
            s.user_agents[tx.user_agent] += 1

        # Count each distinct rule once per transaction.
        seen_rules = set()
        for rule in tx.rules:
            if rule.rule_id and rule.rule_id not in seen_rules:
                seen_rules.add(rule.rule_id)
                s.rules[rule.rule_id] += 1
                if rule.rule_id not in s.rule_msgs and rule.msg:
                    s.rule_msgs[rule.rule_id] = rule.msg
            if rule.severity:
                s.severities[rule.severity.upper()] += 1
            for tag in rule.tags:
                s.tags[tag] += 1

    return s


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

_RESET = "\033[0m"
_BOLD = "\033[1m"
_CYAN = "\033[36m"
_YELLOW = "\033[33m"
_RED = "\033[31m"
_DIM = "\033[2m"

_SEVERITY_COLOR = {
    "CRITICAL": _RED,
    "EMERGENCY": _RED,
    "ERROR": _RED,
    "WARNING": _YELLOW,
    "NOTICE": _CYAN,
}


class _Painter:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, *codes: str) -> str:
        if not self.enabled or not codes:
            return text
        return "".join(codes) + text + _RESET


def _bar(count: int, total: int, width: int = 20) -> str:
    if total <= 0:
        return ""
    filled = int(round(width * count / total))
    return "█" * filled + " " * (width - filled)


def _render_table(
    paint: _Painter,
    title: str,
    counter: Counter,
    top: int,
    labeller=None,
) -> List[str]:
    items = counter.most_common(top)
    if not items:
        return []
    total = sum(counter.values())
    label_width = max((len(labeller(k) if labeller else str(k)) for k, _ in items), default=0)
    label_width = min(label_width, 60)
    count_width = max(len(str(c)) for _, c in items)

    lines = [paint(title, _BOLD, _CYAN)]
    for key, count in items:
        label = labeller(key) if labeller else str(key)
        if len(label) > 60:
            label = label[:57] + "..."
        pct = 100.0 * count / total if total else 0.0
        bar = paint(_bar(count, items[0][1]), _DIM)
        lines.append(
            f"  {label:<{label_width}}  {count:>{count_width}}  "
            f"{pct:5.1f}%  {bar}"
        )
    return lines


def render(summary: Summary, top: int = 10, color: bool = True) -> str:
    paint = _Painter(color)
    out: List[str] = []

    out.append(paint("ModSecurity Audit Log Summary", _BOLD, _CYAN))
    out.append(paint("=" * 60, _DIM))

    out.append(f"Transactions       : {summary.total}")
    out.append(
        f"With rule matches   : {summary.with_rules} "
        f"({_pct(summary.with_rules, summary.total)})"
    )
    out.append(
        f"Blocked (403)       : {summary.blocked} "
        f"({_pct(summary.blocked, summary.total)})"
    )
    if summary.first_time:
        out.append(f"First event         : {summary.first_time}")
    if summary.last_time:
        out.append(f"Last event          : {summary.last_time}")
    out.append("")

    def severity_label(sev: str) -> str:
        color_code = _SEVERITY_COLOR.get(sev, "")
        return paint(sev, color_code) if color_code else sev

    sections: List[Tuple[str, Counter, object]] = [
        ("Severities", summary.severities, severity_label),
        ("Top rules", summary.rules, lambda rid: f"{rid}  {summary.rule_msgs.get(rid, '')}"),
        ("Response status codes", summary.status_codes, None),
        ("Top source IPs", summary.src_ips, None),
        ("Top countries", summary.countries, None),
        ("Top target hosts", summary.hosts, None),
        ("Top request URIs", summary.uris, None),
        ("Request methods", summary.methods, None),
        ("Top attack tags", summary.tags, None),
    ]

    for title, counter, labeller in sections:
        block = _render_table(paint, title, counter, top, labeller)
        if block:
            out.extend(block)
            out.append("")

    return "\n".join(out).rstrip() + "\n"


def _pct(part: int, whole: int) -> str:
    if whole <= 0:
        return "0.0%"
    return f"{100.0 * part / whole:.1f}%"


def to_dict(summary: Summary, top: int = 10) -> dict:
    """Return a JSON-serialisable representation of the summary."""

    def top_items(counter: Counter) -> List[dict]:
        return [{"value": k, "count": c} for k, c in counter.most_common(top)]

    return {
        "transactions": summary.total,
        "with_rule_matches": summary.with_rules,
        "blocked": summary.blocked,
        "first_event": summary.first_time,
        "last_event": summary.last_time,
        "severities": top_items(summary.severities),
        "rules": [
            {
                "id": rid,
                "count": count,
                "msg": summary.rule_msgs.get(rid, ""),
            }
            for rid, count in summary.rules.most_common(top)
        ],
        "status_codes": top_items(summary.status_codes),
        "source_ips": top_items(summary.src_ips),
        "countries": top_items(summary.countries),
        "hosts": top_items(summary.hosts),
        "uris": top_items(summary.uris),
        "methods": top_items(summary.methods),
        "tags": top_items(summary.tags),
    }
