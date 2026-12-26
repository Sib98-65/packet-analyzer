import ipaddress

from alerts import Alert

MIN_UPLOAD_BYTES = 1_000_000    # large upload: at least 1 MB sent to one destination
MIN_TRICKLE_BYTES = 200_000     # slow upload: at least 200 KB ...
MIN_TRICKLE_WINDOWS = 6         # ... spread over at least 6 separate 10-second windows
WINDOW_SECONDS = 10
MIN_RATIO = 3.0                 # sent must be at least 3x received
APPROVED_DESTINATIONS = set()   # e.g. networks of your backup provider: {"203.0.113.0/24"}


def is_approved(address):
    ip = ipaddress.ip_address(address.split("%")[0])
    return any(ip in ipaddress.ip_network(net, strict=False) for net in APPROVED_DESTINATIONS)


def find_exfiltration(packets):
    """Uses only sizes, direction and timing, so it also works on encrypted traffic."""
    flows = {}
    for pkt in packets:
        if pkt["direction"] == "outbound":
            device, remote = pkt["source_ip"], pkt["destination_ip"]
        elif pkt["direction"] == "inbound":
            device, remote = pkt["destination_ip"], pkt["source_ip"]
        else:
            continue
        flow = flows.setdefault((device, remote), {"sent": 0, "received": 0, "windows": set()})
        if pkt["direction"] == "outbound":
            flow["sent"] += pkt["size"]
            flow["windows"].add(int(pkt["epoch_time"] // WINDOW_SECONDS))
        else:
            flow["received"] += pkt["size"]

    alerts = []
    for (device, remote), flow in flows.items():
        ratio = flow["sent"] / max(flow["received"], 1)
        if ratio < MIN_RATIO or is_approved(remote):
            continue
        if flow["sent"] >= MIN_UPLOAD_BYTES:
            severity, pattern = "high", "large upload"
        elif flow["sent"] >= MIN_TRICKLE_BYTES and len(flow["windows"]) >= MIN_TRICKLE_WINDOWS:
            severity, pattern = "medium", "slow, steady upload"
        else:
            continue
        alerts.append(Alert(
            kind="exfiltration",
            severity=severity,
            host=device,
            what=(f"{pattern} to {remote}: sent {flow['sent'] / 1024:.0f} KB, "
                  f"received {flow['received'] / 1024:.0f} KB"),
            normal="most devices download more than they upload",
            check="find out which program sent this and whether that destination is expected",
            details={"destination": remote, "sent": flow["sent"], "received": flow["received"]},
        ))
    return alerts


def report_exfiltration(packets, console):
    """Print the Exfiltration Watch section."""
    console.print("\n[bold magenta]Exfiltration Watch:[/bold magenta]")
    alerts = find_exfiltration(packets)
    for alert in alerts:
        console.print(alert.render())
    if not alerts:
        console.print("  [green]No unusual uploads detected.[/green]")
