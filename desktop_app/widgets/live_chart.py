"""
Real-time event timeline chart using pyqtgraph.
Three lines: safe (green), suspicious (amber), malicious (red).
Auto-scrolls to show the last 30 data points.
"""
from __future__ import annotations
from collections import deque
from typing import Deque
import numpy as np

try:
    import pyqtgraph as pg
    from PyQt6.QtWidgets import QWidget, QVBoxLayout, QLabel
    from PyQt6.QtGui import QFont
    from PyQt6.QtCore import Qt
    _PYQTGRAPH_AVAILABLE = True
except ImportError:
    _PYQTGRAPH_AVAILABLE = False


class LiveEventChart(QWidget):
    """
    Live scrolling line chart showing events per tick:
    - Safe (green line)
    - Suspicious (amber line)
    - Malicious (red line)
    """

    MAX_POINTS = 60

    def __init__(self, parent=None):
        super().__init__(parent)
        self._safe: Deque[int] = deque([0] * self.MAX_POINTS, maxlen=self.MAX_POINTS)
        self._suspicious: Deque[int] = deque([0] * self.MAX_POINTS, maxlen=self.MAX_POINTS)
        self._malicious: Deque[int] = deque([0] * self.MAX_POINTS, maxlen=self.MAX_POINTS)
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        if not _PYQTGRAPH_AVAILABLE:
            lbl = QLabel("pyqtgraph unavailable\npip install pyqtgraph")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lbl.setStyleSheet("color: #64748b;")
            layout.addWidget(lbl)
            return

        pg.setConfigOption("background", "#111827")
        pg.setConfigOption("foreground", "#94a3b8")

        self._plot = pg.PlotWidget()
        self._plot.setTitle("Events / Tick", color="#94a3b8", size="10pt")
        self._plot.showGrid(x=False, y=True, alpha=0.15)
        self._plot.setLabel("left", "Count", color="#64748b")
        self._plot.getAxis("bottom").setStyle(showValues=False)
        self._plot.setYRange(0, 10, padding=0.1)
        self._plot.getAxis("left").setTextPen("#64748b")

        # Remove border / set background
        self._plot.setStyleSheet("border: none;")
        self._plot.getPlotItem().hideButtons()

        # Legend
        legend = self._plot.addLegend(offset=(10, 10))
        legend.setLabelTextColor("#94a3b8")

        x = np.arange(self.MAX_POINTS)

        self._line_safe = self._plot.plot(
            x, np.zeros(self.MAX_POINTS),
            pen=pg.mkPen("#10b981", width=2),
            name="Safe",
        )
        self._line_susp = self._plot.plot(
            x, np.zeros(self.MAX_POINTS),
            pen=pg.mkPen("#f59e0b", width=2),
            name="Suspicious",
        )
        self._line_mal = self._plot.plot(
            x, np.zeros(self.MAX_POINTS),
            pen=pg.mkPen("#ef4444", width=2.5),
            name="Malicious",
        )

        # Fill under malicious line
        fill = pg.FillBetweenItem(
            self._line_mal,
            self._plot.plot(x, np.zeros(self.MAX_POINTS), pen=None),
            brush=pg.mkBrush((239, 68, 68, 30)),
        )
        self._plot.addItem(fill)

        layout.addWidget(self._plot)

    def add_tick(self, safe: int, suspicious: int, malicious: int):
        """Add one tick of data. Call every polling interval."""
        self._safe.append(safe)
        self._suspicious.append(suspicious)
        self._malicious.append(malicious)
        if not _PYQTGRAPH_AVAILABLE:
            return

        x = np.arange(self.MAX_POINTS)
        s = np.array(self._safe)
        su = np.array(self._suspicious)
        m = np.array(self._malicious)

        self._line_safe.setData(x, s)
        self._line_susp.setData(x, su)
        self._line_mal.setData(x, m)

        max_y = max(s.max(), su.max(), m.max(), 5)
        self._plot.setYRange(0, max_y + 1, padding=0.05)

    def reset(self):
        self._safe = deque([0] * self.MAX_POINTS, maxlen=self.MAX_POINTS)
        self._suspicious = deque([0] * self.MAX_POINTS, maxlen=self.MAX_POINTS)
        self._malicious = deque([0] * self.MAX_POINTS, maxlen=self.MAX_POINTS)
        if _PYQTGRAPH_AVAILABLE:
            z = np.zeros(self.MAX_POINTS)
            x = np.arange(self.MAX_POINTS)
            self._line_safe.setData(x, z)
            self._line_susp.setData(x, z)
            self._line_mal.setData(x, z)
