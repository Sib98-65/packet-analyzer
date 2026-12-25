import ipaddress
import json
from pathlib import Path

from alerts import Alert

ZONES_FILE = Path(__file__).with_name("zones.json")


def load_config(path=ZONES_FILE):
    """Read zones and forbidden rules. A typo in a zone name raises an error,
    because a rule that can never match would fail silently."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    zones = {name: [ipaddress.ip_network(n, strict=False) for n in nets]
             for name, nets in data["zones"].items()}
    known = set(zones) | {"internet", "unzoned"}
    for rule in data["rules"]:
        for side in ("from", "to"):
            if rule[side] not in known:
                raise ValueError(f"rule uses unknown zone '{rule[side]}'")
    return zones, data["rules"]


def zone_of(ip_str, zones, is_local):
    """Name of the zone an address belongs to. The most specific network wins."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return None
    matches = [(net.prefixlen, name) for name, nets in zones.items()
               for net in nets if addr in net]
    if matches:
        return max(matches)[1]
    return "unzoned" if is_local(ip_str) else "internet"


def check_zone_rules(packets, zones, rules, is_local):
    """One Alert per (rule, source, destination), however many packets matched."""
    hits = {}
    for pkt in packets:
        src_zone = zone_of(pkt["source_ip"], zones, is_local)
        dst_zone = zone_of(pkt["destination_ip"], zones, is_local)
        for number, rule in enumerate(rules):
            if src_zone != rule["from"] or dst_zone != rule["to"]:
                continue
            if rule.get("ports") and pkt["destination_port"] not in rule["ports"]:
                continue
            key = (number, pkt["source_ip"], pkt["destination_ip"])
            hit = hits.setdefault(key, {"count": 0, "ports": set()})
            hit["count"] += 1
            hit["ports"].add(str(pkt["destination_port"]))

    alerts = []
    for (number, src, dst), hit in hits.items():
        rule = rules[number]
        alerts.append(Alert(
            kind="zone_violation",
            severity=rule.get("severity", "medium"),
            host=src,
            what=(f"{rule['from']} reached {rule['to']} ({dst}), destination port(s) "
                  f"{', '.join(sorted(hit['ports']))}, {hit['count']} packet(s)"),
            normal=rule.get("reason", "this path is forbidden by your zone rules"),
            check="confirm whether this device should be making this connection",
            details={"destination": dst, "packets": hit["count"]},
        ))
    return alerts


def report_zone_violations(packets, is_local, console, path=ZONES_FILE):
    """Load zones.json and print the Zone Rules section."""
    console.print("\n[bold magenta]Zone Rules:[/bold magenta]")
    try:
        zones, rules = load_config(path)
    except FileNotFoundError:
        console.print("  [yellow]Skipped: no zones.json found.[/yellow]")
        return
    except (ValueError, KeyError, TypeError) as e:
        console.print(f"  [red]zones.json is invalid, rules NOT checked: {e}[/red]")
        return
    alerts = check_zone_rules(packets, zones, rules, is_local)
    for alert in alerts:
        console.print(alert.render())
    if not alerts:
        console.print(f"  [green]No violations ({len(rules)} rules checked).[/green]")
