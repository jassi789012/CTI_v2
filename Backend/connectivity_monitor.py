"""
Connectivity Monitor — Internet Health Check Daemon
=====================================================
Background daemon thread that continuously monitors internet connectivity
by attempting TCP socket connections to reliable DNS servers.

When connectivity drops:
  - All running engines are auto-paused
  - Status is set to "offline"

When connectivity returns:
  - Only internet-paused engines auto-resume
  - Status is set to "online"

Usage:
    from connectivity_monitor import ConnectivityMonitor

    monitor = ConnectivityMonitor()
    monitor.start()         # starts daemon thread
    monitor.is_online()     # True / False
    monitor.stop()          # stops daemon thread
"""

import socket
import threading
import time


class ConnectivityMonitor:
    """Thread-safe internet connectivity monitor with auto-pause/resume."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._online = True
            cls._instance._lock = threading.Lock()
            cls._instance._stop_event = threading.Event()
            cls._instance._thread = None
            cls._instance._auto_paused_engines: list[str] = []
            cls._instance._just_resumed_engines: list[str] = []
            cls._instance._fail_count = 0
            cls._instance._success_count = 0
            cls._instance._OFFLINE_THRESHOLD = 3   # failures before offline
            cls._instance._ONLINE_THRESHOLD = 2    # successes before online
            cls._instance._CHECK_INTERVAL = 5.0    # seconds between checks
        return cls._instance

    # ─── Public API ──────────────────────────────────────────────────────────

    def start(self):
        """Start the connectivity monitor daemon thread."""
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._monitor_loop,
            daemon=True,
            name="connectivity-monitor",
        )
        self._thread.start()
        print("[Connectivity] Monitor started (checking every 5s)")

    def stop(self):
        """Stop the monitor thread."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=10)
        print("[Connectivity] Monitor stopped")

    def is_online(self) -> bool:
        """Return current connectivity status."""
        with self._lock:
            return self._online

    def get_status(self) -> dict:
        """Return full status dict for the API endpoint."""
        with self._lock:
            result = {
                "online": self._online,
                "auto_paused_engines": list(self._auto_paused_engines),
                "just_resumed": list(self._just_resumed_engines),
            }
            # Clear the just_resumed list after reading (one-shot)
            self._just_resumed_engines = []
            return result

    # ─── Internal ────────────────────────────────────────────────────────────

    def _check_connectivity(self) -> bool:
        """Try TCP connect to DNS servers. Returns True if internet is up."""
        targets = [
            ("1.1.1.1", 53),    # Cloudflare DNS
            ("8.8.8.8", 53),    # Google DNS
        ]
        for host, port in targets:
            try:
                sock = socket.create_connection((host, port), timeout=3)
                sock.close()
                return True
            except (socket.timeout, socket.error, OSError):
                continue
        return False

    def _monitor_loop(self):
        """Main loop — runs in daemon thread."""
        while not self._stop_event.is_set():
            reachable = self._check_connectivity()

            action = None  # "disconnect" | "reconnect" | None
            engines_to_resume = []

            with self._lock:
                was_online = self._online

                if reachable:
                    self._fail_count = 0
                    self._success_count += 1

                    if not was_online and self._success_count >= self._ONLINE_THRESHOLD:
                        # ── RECONNECTED ──────────────────────────────────
                        self._online = True
                        self._success_count = 0
                        engines_to_resume = list(self._auto_paused_engines)
                        self._auto_paused_engines = []
                        action = "reconnect"
                else:
                    self._success_count = 0
                    self._fail_count += 1

                    if was_online and self._fail_count >= self._OFFLINE_THRESHOLD:
                        # ── DISCONNECTED ─────────────────────────────────
                        self._online = False
                        self._fail_count = 0
                        action = "disconnect"

            # Actions outside the lock to avoid deadlocks with EngineManager
            if action == "reconnect":
                self._handle_reconnect(engines_to_resume)
            elif action == "disconnect":
                self._handle_disconnect()

            self._stop_event.wait(self._CHECK_INTERVAL)

    def _handle_disconnect(self):
        """Pause all running engines when internet goes down."""
        print("[Connectivity] ⚠ Internet DISCONNECTED — pausing all running engines")
        try:
            from engine_manager import EngineManager
            mgr = EngineManager()

            paused_ids = []
            with mgr._lock:
                for eid, rec in mgr._engines.items():
                    if rec.status == "running":
                        paused_ids.append((eid, rec))

            for eid, rec in paused_ids:
                try:
                    mgr.pause_engine(eid)
                    rec.status = "auto_paused"
                    print(f"  [auto-pause] Engine {eid}")
                except Exception as e:
                    print(f"  [auto-pause] Failed to pause {eid}: {e}")

            with self._lock:
                self._auto_paused_engines = [eid for eid, _ in paused_ids]

        except Exception as e:
            print(f"[Connectivity] Error during disconnect handling: {e}")

    def _handle_reconnect(self, engine_ids: list[str]):
        """Resume auto-paused engines when internet comes back."""
        if not engine_ids:
            print("[Connectivity] ✓ Internet RECONNECTED — no engines to resume")
            return

        print(f"[Connectivity] ✓ Internet RECONNECTED — resuming {len(engine_ids)} engine(s)")
        resumed = []
        try:
            from engine_manager import EngineManager
            mgr = EngineManager()

            for eid in engine_ids:
                rec = mgr._engines.get(eid)
                if rec and rec.status == "auto_paused":
                    try:
                        mgr.resume_engine(eid, rec.chat_thread_id)
                        resumed.append(eid)
                        print(f"  [auto-resume] Engine {eid}")
                    except Exception as e:
                        print(f"  [auto-resume] Failed to resume {eid}: {e}")

            with self._lock:
                self._just_resumed_engines = resumed

        except Exception as e:
            print(f"[Connectivity] Error during reconnect handling: {e}")


# ─── Module-level singleton ──────────────────────────────────────────────────

_monitor = ConnectivityMonitor()

def get_monitor() -> ConnectivityMonitor:
    """Get the singleton connectivity monitor."""
    return _monitor
