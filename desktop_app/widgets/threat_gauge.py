"""
Animated circular threat level gauge using QPainter.
Shows 0-100% threat with smooth color transitions: green → amber → red.
"""
from __future__ import annotations
import math
from PyQt6.QtCore import Qt, QTimer, QPropertyAnimation, QEasingCurve, pyqtProperty
from PyQt6.QtGui import QColor, QPainter, QPen, QBrush, QFont, QConicalGradient, QPainterPath
from PyQt6.QtWidgets import QWidget


class ThreatGauge(QWidget):
    """
    Beautiful circular gauge. Value: 0.0–1.0 (maps to 0–100%).
    Arc sweeps from 225° CW to 315° (270° total). Animated on value change.
    """

    def __init__(self, parent=None, title: str = "Threat Level"):
        super().__init__(parent)
        self._title = title
        self._target = 0.0
        self._current = 0.0
        self.setMinimumSize(180, 180)

        # Smooth animation timer
        self._anim_timer = QTimer()
        self._anim_timer.setInterval(16)  # ~60 fps
        self._anim_timer.timeout.connect(self._step_animation)

    def set_value(self, value: float):
        """Set new threat level (0.0–1.0). Animates smoothly."""
        self._target = max(0.0, min(1.0, value))
        if not self._anim_timer.isActive():
            self._anim_timer.start()

    def _step_animation(self):
        diff = self._target - self._current
        if abs(diff) < 0.002:
            self._current = self._target
            self._anim_timer.stop()
        else:
            self._current += diff * 0.12  # ease-out
        self.update()

    def _get_color(self, value: float) -> QColor:
        """Interpolate: green (0) → amber (0.5) → red (1.0)."""
        if value < 0.5:
            t = value / 0.5
            r = int(16 + t * (245 - 16))
            g = int(185 - t * (185 - 158))
            b = int(16 + t * 0)
            return QColor(r, g, b)
        else:
            t = (value - 0.5) / 0.5
            r = int(245 - t * 10)
            g = int(158 - t * (158 - 68))
            b = 16
            return QColor(r, g, b)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        side = min(w, h) - 20
        x0 = (w - side) // 2
        y0 = (h - side) // 2

        # Background circle
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(QColor("#111827")))
        p.drawEllipse(x0, y0, side, side)

        # Track arc (dark gray)
        track_pen = QPen(QColor("#1e293b"), 14, Qt.PenStyle.SolidLine,
                         Qt.PenCapStyle.RoundCap)
        p.setPen(track_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        start_angle = 225 * 16  # Qt uses 1/16 of a degree
        span_angle = -270 * 16  # negative = clockwise
        p.drawArc(x0 + 12, y0 + 12, side - 24, side - 24, start_angle, span_angle)

        # Colored value arc
        color = self._get_color(self._current)
        value_pen = QPen(color, 14, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        p.setPen(value_pen)
        value_span = int(-270 * 16 * self._current)
        p.drawArc(x0 + 12, y0 + 12, side - 24, side - 24, start_angle, value_span)

        # Glow effect at tip
        if self._current > 0.02:
            tip_angle_deg = 225 - 270 * self._current
            tip_rad = math.radians(tip_angle_deg)
            cx = x0 + 12 + (side - 24) / 2
            cy = y0 + 12 + (side - 24) / 2
            r = (side - 24) / 2
            tip_x = cx + r * math.cos(tip_rad)
            tip_y = cy - r * math.sin(tip_rad)
            glow = QColor(color)
            glow.setAlpha(80)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(glow))
            p.drawEllipse(int(tip_x - 8), int(tip_y - 8), 16, 16)

        # Center value text
        pct = int(self._current * 100)
        p.setPen(QPen(color))
        font = QFont("Segoe UI", int(side * 0.18), QFont.Weight.Bold)
        p.setFont(font)
        p.drawText(x0, y0 + int(side * 0.3), side, int(side * 0.45),
                   Qt.AlignmentFlag.AlignCenter, f"{pct}")

        # "%" label
        p.setPen(QPen(QColor("#94a3b8")))
        pct_font = QFont("Segoe UI", int(side * 0.09))
        p.setFont(pct_font)
        p.drawText(x0, y0 + int(side * 0.52), side, int(side * 0.18),
                   Qt.AlignmentFlag.AlignCenter, "%")

        # Title
        p.setPen(QPen(QColor("#64748b")))
        title_font = QFont("Segoe UI", int(side * 0.08))
        p.setFont(title_font)
        p.drawText(x0, y0 + int(side * 0.72), side, int(side * 0.18),
                   Qt.AlignmentFlag.AlignCenter, self._title)

        # Severity label ring segments
        self._draw_severity_marks(p, x0, y0, side)

    def _draw_severity_marks(self, p: QPainter, x0: int, y0: int, side: int):
        """Draw small tick marks at LOW/MEDIUM/HIGH boundaries."""
        cx = x0 + side / 2
        cy = y0 + side / 2
        r_outer = (side - 24) / 2 + 18
        r_inner = r_outer - 8
        tick_pen = QPen(QColor("#2d3748"), 2)
        p.setPen(tick_pen)
        for pct in [0.33, 0.67]:
            angle_deg = 225 - 270 * pct
            rad = math.radians(angle_deg)
            x1 = cx + r_inner * math.cos(rad)
            y1 = cy - r_inner * math.sin(rad)
            x2 = cx + r_outer * math.cos(rad)
            y2 = cy - r_outer * math.sin(rad)
            p.drawLine(int(x1), int(y1), int(x2), int(y2))
