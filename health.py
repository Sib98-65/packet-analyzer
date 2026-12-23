import threading
import time

from alerts import Alert


class SensorHealthMonitor:
    """Watches the sniffer itself, so a silent sensor doesn't look like a quiet network."""

    def __init__(self, interface_name, stall_seconds=15, filtered=False, on_alert=None):
        self.interface_name = interface_name
        self.stall_seconds = stall_seconds
        self.filtered = filtered      # with a protocol filter, silence can be normal
        self.on_alert = on_alert      # called the moment a stall is noticed
        self.alerts = []
        self._packets = 0
        self._stalled = False
        self._last_packet = time.monotonic()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)

    def packet_seen(self):
        """Call this for every captured packet."""
        self._packets += 1
        self._last_packet = time.monotonic()
        self._stalled = False

    def check(self, now=None):
        """Return an Alert if capture has just gone silent, otherwise None."""
        if self.stall_seconds <= 0 or self._stalled:
            return None
        now = time.monotonic() if now is None else now
        silent_for = now - self._last_packet
        if silent_for < self.stall_seconds:
            return None
        self._stalled = True   # one alert per silent period, not one per second

        if self.filtered:
            severity = "low"
        elif self._packets == 0:
            severity = "high"
        else:
            severity = "medium"

        alert = Alert(
            kind="sensor_stall",
            severity=severity,
            host=f"sensor ({self.interface_name})",
            what=f"no packets for {silent_for:.0f} seconds after {self._packets} captured",
            normal=f"a connected network rarely stays silent for {self.stall_seconds:.0f} seconds",
            check="check the Wi-Fi or cable, the chosen interface, the Npcap service and any protocol filter",
        )
        self.alerts.append(alert)
        return alert

    def record_error(self, error):
        """Capture stopped because of an error, so the sensor is now blind."""
        alert = Alert(
            kind="sensor_error",
            severity="high",
            host=f"sensor ({self.interface_name})",
            what=f"capture stopped with an error: {error}",
            normal="capture runs until the packet count is reached or you stop it",
            check="run as Administrator and check that the interface and Npcap are working",
        )
        self.alerts.append(alert)

    def _watch(self):
        while not self._stop.wait(1.0):
            alert = self.check()
            if alert and self.on_alert:
                self.on_alert(alert)

    def start(self):
        self._last_packet = time.monotonic()
        self._thread.start()

    def stop(self):
        self._stop.set()