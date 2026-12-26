"""Unit tests. Run with:  python -m unittest -v
They use made-up packets, so no network or Administrator rights are needed."""
import unittest

import sniffer
from alerts import higher
from exfil import find_exfiltration
from health import SensorHealthMonitor
from zones import check_zone_rules, load_config


def packet(src="192.168.0.103", dst="8.8.8.8", direction="outbound",
           size=100, port=443, time=1000.0):
    """A captured packet in the same dictionary shape that sniffer.py builds."""
    return {"timestamp": "10:00:00", "epoch_time": time, "source_ip": src,
            "destination_ip": dst, "protocol": "TCP", "source_port": 50000,
            "destination_port": port, "size": size, "direction": direction,
            "from_this_machine": False}


class DirectionTests(unittest.TestCase):
    def test_four_directions(self):
        c = sniffer.classify_direction
        self.assertEqual(c("192.168.0.5", "8.8.8.8"), "outbound")
        self.assertEqual(c("8.8.8.8", "192.168.0.5"), "inbound")
        self.assertEqual(c("192.168.0.5", "239.255.255.250"), "internal")
        self.assertEqual(c("8.8.8.8", "1.1.1.1"), "external")

    def test_non_ip_packet(self):
        self.assertEqual(sniffer.classify_direction("N/A", "N/A"), "n/a")


class AlertTests(unittest.TestCase):
    def test_higher_severity_wins(self):
        self.assertEqual(higher("low", "high"), "high")
        self.assertEqual(higher("medium", "low"), "medium")

    def test_port_scan_is_high(self):
        alert = sniffer.build_anomaly_alert("10.0.0.5", (10, 30, 500, 5.0), (10, 3, 500, 5.0), True)
        self.assertEqual(alert.severity, "high")
        self.assertIn("port scan", alert.what)

    def test_large_packets_from_outside_are_not_called_exfiltration(self):
        alert = sniffer.build_anomaly_alert("8.8.8.8", (10, 1, 1400, 5.0), (10, 1, 500, 5.0), False)
        self.assertIn("download", alert.what)
        self.assertNotIn("exfiltration", alert.what)


class AnomalyGuardTests(unittest.TestCase):
    def test_one_packet_hosts_are_not_judged(self):
        packets = [packet(src=f"10.0.0.{i}") for i in range(1, 9)]
        with sniffer.console.capture() as output:
            sniffer.show_summary_and_export(packets, detect_anomalies=True)
        self.assertIn("More data needed", output.get())


class HealthTests(unittest.TestCase):
    def test_silence_raises_one_alert(self):
        monitor = SensorHealthMonitor("test", stall_seconds=15)
        start = monitor._last_packet
        self.assertIsNone(monitor.check(now=start + 5))
        self.assertEqual(monitor.check(now=start + 20).severity, "high")
        self.assertIsNone(monitor.check(now=start + 30))

    def test_zero_turns_it_off(self):
        monitor = SensorHealthMonitor("test", stall_seconds=0)
        self.assertIsNone(monitor.check(now=monitor._last_packet + 999))


class ZoneTests(unittest.TestCase):
    def setUp(self):
        self.zones, _ = load_config()
        self.rules = [{"from": "lan", "to": "router", "ports": [23], "severity": "high"}]

    def check(self, packets):
        return check_zone_rules(packets, self.zones, self.rules, sniffer.is_local)

    def test_repeat_packets_make_one_alert(self):
        alerts = self.check([packet(dst="192.168.0.1", port=23)] * 3)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].details["packets"], 3)

    def test_allowed_port_is_quiet(self):
        self.assertEqual(self.check([packet(dst="192.168.0.1", port=443)]), [])


class ExfiltrationTests(unittest.TestCase):
    def test_large_upload(self):
        alerts = find_exfiltration([packet(size=1500)] * 800)
        self.assertEqual(alerts[0].severity, "high")

    def test_slow_upload(self):
        alerts = find_exfiltration([packet(size=30000, time=1000 + i * 12) for i in range(8)])
        self.assertEqual(alerts[0].severity, "medium")

    def test_download_is_quiet(self):
        packets = [packet(src="8.8.8.8", dst="192.168.0.103", direction="inbound", size=1500)] * 2000
        self.assertEqual(find_exfiltration(packets), [])


if __name__ == "__main__":
    unittest.main()
