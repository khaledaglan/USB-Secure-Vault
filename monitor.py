"""
monitor.py - Real-time USB monitoring with background polling thread.

Provides the USBMonitor class that runs an independent background thread
to poll for USB device presence, detect state transitions (inserted/removed),
and fire registered callbacks. Designed to be thread-safe and resilient.

Usage:
    monitor = USBMonitor(usb_detector, poll_interval=2.0)
    monitor.on_inserted(lambda: print("USB plugged in"))
    monitor.on_removed(lambda: print("USB removed"))
    monitor.start()
    # ... later ...
    monitor.stop()
"""

import threading
import time
import logging
from typing import Callable, Optional, List
from enum import Enum


class USBState(Enum):
    """Represents the current USB device connection state."""
    INSERTED = "inserted"
    REMOVED = "removed"
    UNKNOWN = "unknown"


class USBMonitor:
    """
    Real-time USB monitoring using a background polling thread.

    Runs independently from the GUI via threading. Polls the USBDetector
    at a configurable interval to detect state transitions and fires
    the appropriate callbacks.

    Thread Safety:
        - All shared state is protected by ``_lock``.
        - Callbacks are invoked from the monitor thread; if they update
          the GUI they should use thread-safe mechanisms (e.g. Qt signals).

    Args:
        usb_detector: An instance of ``USBDetector`` from ``usb_detector.py``.
        poll_interval: Seconds between each USB presence check (default 2.0).
    """

    def __init__(self, usb_detector, poll_interval: float = 2.0) -> None:
        self._detector = usb_detector
        self._poll_interval: float = max(poll_interval, 0.5)
        self._running: bool = False
        self._thread: Optional[threading.Thread] = None
        self._state: USBState = USBState.UNKNOWN
        self._callbacks: dict[str, List[Callable]] = {
            'inserted': [],
            'removed': [],
            'error': [],
        }
        self._lock: threading.Lock = threading.Lock()
        self._logger: logging.Logger = logging.getLogger(__name__)

    # ------------------------------------------------------------------
    # Public callback registration
    # ------------------------------------------------------------------

    def on_inserted(self, callback: Callable) -> None:
        """Register a callback that fires when the target USB is inserted."""
        with self._lock:
            self._callbacks['inserted'].append(callback)
        self._logger.debug("Registered inserted callback: %s", callback)

    def on_removed(self, callback: Callable) -> None:
        """Register a callback that fires when the target USB is removed."""
        with self._lock:
            self._callbacks['removed'].append(callback)
        self._logger.debug("Registered removed callback: %s", callback)

    def on_error(self, callback: Callable) -> None:
        """Register a callback that fires on monitoring errors."""
        with self._lock:
            self._callbacks['error'].append(callback)
        self._logger.debug("Registered error callback: %s", callback)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the monitoring thread. Non-blocking — returns immediately."""
        with self._lock:
            if self._running:
                self._logger.warning("USB monitor is already running")
                return
            self._running = True
            self._thread = threading.Thread(
                target=self._monitor_loop,
                name="USBMonitorThread",
                daemon=True,
            )
            self._thread.start()
        self._logger.info(
            "USB monitor started (poll interval=%.1fs)", self._poll_interval
        )

    def stop(self) -> None:
        """Stop monitoring and join the background thread."""
        with self._lock:
            if not self._running:
                return
            self._running = False

        thread: Optional[threading.Thread] = self._thread
        if thread is not None:
            thread.join(timeout=self._poll_interval * 3 + 2.0)
            if thread.is_alive():
                self._logger.warning("USB monitor thread did not join in time")
            else:
                self._logger.info("USB monitor stopped")

    def is_running(self) -> bool:
        """Return whether the monitor is currently active."""
        with self._lock:
            return self._running

    @property
    def state(self) -> USBState:
        """Return the last known USB connection state."""
        with self._lock:
            return self._state

    # ------------------------------------------------------------------
    # Immediate check
    # ------------------------------------------------------------------

    def check_now(self) -> bool:
        """
        Force an immediate USB presence check *without* firing callbacks.

        Returns:
            ``True`` if the target USB is present, ``False`` otherwise.
        """
        try:
            present = self._detector.is_usb_present()
        except Exception as exc:
            self._logger.error("Immediate USB check failed: %s", exc)
            return False
        with self._lock:
            self._state = USBState.INSERTED if present else USBState.REMOVED
        return present

    # ------------------------------------------------------------------
    # Internal: monitor loop (runs in background thread)
    # ------------------------------------------------------------------

    def _monitor_loop(self) -> None:
        """
        Main monitoring loop executed in the background thread.

        Continuously polls the USB detector at the configured interval,
        detects state transitions, and fires the appropriate callbacks.
        All exceptions are caught so the thread never crashes silently.
        """
        self._logger.info("Monitor loop started")

        # Perform an initial state check before entering the loop so we
        # have a known baseline on the very first iteration.
        try:
            initial_present: bool = self._detector.is_usb_present()
            with self._lock:
                self._state = (
                    USBState.INSERTED if initial_present else USBState.REMOVED
                )
            self._logger.info(
                "Initial USB state: %s", self._state.value
            )
        except Exception as exc:
            self._logger.error("Initial USB check failed: %s", exc)
            with self._lock:
                self._state = USBState.UNKNOWN
            self._fire_callbacks('error', exc)

        while self._running:
            try:
                present: bool = self._detector.is_usb_present()
                new_state: USBState = (
                    USBState.INSERTED if present else USBState.REMOVED
                )

                with self._lock:
                    old_state: USBState = self._state
                    self._state = new_state

                # Detect transitions (ignore UNKNOWN → REMOVED at startup
                # to avoid a spurious removal event).
                if new_state != old_state:
                    if not (
                        old_state == USBState.UNKNOWN
                        and new_state == USBState.REMOVED
                    ):
                        self._logger.info(
                            "USB state changed: %s → %s",
                            old_state.value,
                            new_state.value,
                        )
                        event: str = (
                            'inserted' if new_state == USBState.INSERTED
                            else 'removed'
                        )
                        self._fire_callbacks(event)

            except Exception as exc:
                self._logger.error("USB check error: %s", exc)
                self._fire_callbacks('error', exc)

            # Sleep in small increments so we can react to stop() quickly.
            self._sleep_interruptible(self._poll_interval)

        self._logger.info("Monitor loop ended")

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _sleep_interruptible(self, seconds: float) -> None:
        """Sleep for *seconds* but wake every 0.2 s to check ``_running``."""
        end_time: float = time.monotonic() + seconds
        while self._running and time.monotonic() < end_time:
            time.sleep(min(0.2, end_time - time.monotonic()))

    def _fire_callbacks(self, event: str, *args: object) -> None:
        """
        Safely invoke every callback registered for *event*.

        Each callback is called inside its own try/except so that a
        failing callback never prevents other callbacks from running.
        """
        with self._lock:
            callbacks = list(self._callbacks.get(event, []))

        for cb in callbacks:
            try:
                cb(*args)
            except Exception as exc:
                self._logger.error(
                    "Callback %s for event '%s' raised: %s", cb, event, exc
                )

    # ------------------------------------------------------------------
    # Dunder helpers
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"USBMonitor(running={self._running}, "
            f"state={self._state.value}, "
            f"interval={self._poll_interval}s)"
        )
