from dataclasses import dataclass, field

# Severity levels, lowest to highest
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}
SEVERITY_COLORS = {"info": "cyan", "low": "yellow", "medium": "dark_orange", "high": "red"}


def higher(a, b):
    """Return the more severe of two severity names."""
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b


@dataclass
class Alert:
    """One finding, written so a non-expert can act on it."""
    kind: str       # which detector raised it, e.g. "traffic_anomaly"
    severity: str   # info, low, medium or high
    host: str       # the device the alert is about
    what: str       # what happened, in plain English
    normal: str     # what normal looks like, for comparison
    check: str      # what to look at next
    details: dict = field(default_factory=dict)  # raw numbers, for tests and reports later

    def render(self):
        """Format the alert as Rich markup for the terminal summary."""
        color = SEVERITY_COLORS.get(self.severity, "white")
        return (
            f"  [{color}]• {self.severity.upper()} — {self.host}[/{color}]\n"
            f"      What: {self.what}\n"
            f"      Normal: {self.normal}\n"
            f"      Check: {self.check}"
        )