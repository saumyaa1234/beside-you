import threading
import time
from pynput import mouse

class CursorGuard:
    def __init__(self, smoothing: float = 0.35):
        self.smoothing = smoothing  # Lower = smoother against hand tremors
        self.active = False
        self.block_clicks = False
        self.controller = mouse.Controller()
        self.smooth_x, self.smooth_y = self.controller.position
        self._internal_move = False
        self.listener = None

    def start(self):
        if self.active:
            return
        self.active = True
        self.listener = mouse.Listener(
            on_move=self._on_move,
            on_click=self._on_click
        )
        self.listener.start()

    def stop(self):
        self.active = False
        if self.listener:
            self.listener.stop()

    def _on_move(self, x, y):
        if not self.active or self._internal_move:
            return
        # Exponential Moving Average (EMA) to filter hand tremor jitter
        self.smooth_x = self.smooth_x + self.smoothing * (x - self.smooth_x)
        self.smooth_y = self.smooth_y + self.smoothing * (y - self.smooth_y)

        self._internal_move = True
        self.controller.position = (int(self.smooth_x), int(self.smooth_y))
        self._internal_move = False

    def _on_click(self, x, y, button, pressed):
        # Stop user from clicking when a scam warning is active
        if self.block_clicks and pressed:
            print("[Kindred Guard] Blocked unsafe click while scam warning is active!")
            return False  # Cancels the click event