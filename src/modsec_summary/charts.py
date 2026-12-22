"""Optional terminal chart rendering for modsec-summary.

Requires the ``charts`` extra (plotext). Everything is drawn as text directly in
the terminal -- no image files are ever written. This keeps the tool
command-line and text only.
"""

from __future__ import annotations

from collections import Counter
from typing import List, Tuple

from .summary import Summary


class ChartsUnavailable(RuntimeError):
    """Raised when plotext is not installed."""


def _require_plotext():
    try:
        import plotext as plt
    except ImportError as exc:  # pragma: no cover - exercised via CLI message
        raise ChartsUnavailable(
            "plotext is required for chart output. "
            "Install it with: pip install 'modsec-summary[charts]'"
        ) from exc
    return plt


def _truncate(label: str, width: int = 44) -> str:
    return label if len(label) <= width else label[: width - 3] + "..."


def _category_panels(summary: Summary) -> List[Tuple[str, Counter, object]]:
    candidates: List[Tuple[str, Counter, object]] = [
        ("Top rules", summary.rules,
         lambda rid: f"{rid} {summary.rule_msgs.get(rid, '')}"),
        ("Response status codes", summary.status_codes, None),
        ("Severities", summary.severities, None),
        ("Top source IPs", summary.src_ips, None),
        ("Top countries", summary.countries, None),
        ("Top target hosts", summary.hosts, None),
        ("Top request URIs", summary.uris, None),
        ("Top attack tags", summary.tags, None),
    ]
    return [(t, c, lab) for t, c, lab in candidates if c]


def render_charts(summary: Summary, top: int = 10, width: int = 0) -> None:
    """Draw the summary as text charts in the terminal.

    Raises :class:`ChartsUnavailable` if plotext is not installed.
    """
    plt = _require_plotext()

    # Timeline of transactions over time (chronological).
    if summary.timeline:
        hours = sorted(summary.timeline)
        counts = [summary.timeline[h] for h in hours]
        labels = [h[5:] for h in hours]  # drop the year to keep ticks short
        plt.clear_figure()
        if width:
            plt.plotsize(width, 18)
        plt.bar(labels, counts, color="orange")
        plt.title("Transactions over time (per hour)")
        plt.xlabel("time")
        plt.ylabel("count")
        plt.theme("pro")
        plt.show()
        print()

    # One horizontal bar chart per populated category.
    for title, counter, labeller in _category_panels(summary):
        items = counter.most_common(top)
        labels = [
            _truncate(labeller(k) if labeller else str(k)) for k, _ in items
        ]
        values = [c for _, c in items]
        plt.clear_figure()
        if width:
            plt.plotsize(width, max(7, len(items) + 4))
        plt.simple_bar(labels, values, title=title, color="red")
        plt.show()
        print()
