"""
Process tree visualization widget.
Shows parent → child process relationships as a tree.
"""

from __future__ import annotations

from typing import Dict, List, Optional
import psutil

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor, QBrush, QIcon
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTreeWidget, QTreeWidgetItem, QGroupBox, QLineEdit,
)


class ProcessTreeWidget(QWidget):
    """
    Interactive process tree view.
    Highlights suspicious processes (from alert data).
    """

    process_selected = pyqtSignal(dict)  # emits process info dict

    def __init__(self, parent=None):
        super().__init__(parent)
        self._suspicious_pids: set = set()
        self._setup_ui()

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)

        # Filter bar
        filter_row = QHBoxLayout()
        self._search = QLineEdit()
        self._search.setPlaceholderText("Filter by process name…")
        self._search.textChanged.connect(self._apply_filter)

        self._btn_refresh = QPushButton("Refresh")
        self._btn_refresh.clicked.connect(self.refresh)
        self._btn_expand = QPushButton("Expand All")
        self._btn_expand.clicked.connect(lambda: self._tree.expandAll())

        filter_row.addWidget(self._search)
        filter_row.addWidget(self._btn_refresh)
        filter_row.addWidget(self._btn_expand)
        root.addLayout(filter_row)

        # Tree widget
        self._tree = QTreeWidget()
        self._tree.setHeaderLabels(["Process", "PID", "User", "CPU%", "Status"])
        self._tree.setColumnWidth(0, 260)
        self._tree.setColumnWidth(1, 60)
        self._tree.setColumnWidth(2, 100)
        self._tree.setColumnWidth(3, 60)
        self._tree.setAlternatingRowColors(True)
        self._tree.itemClicked.connect(self._on_item_clicked)
        root.addWidget(self._tree)

    def refresh(self):
        """Rebuild the process tree from the current system state."""
        self._tree.clear()
        try:
            processes = {p.pid: p.info for p in psutil.process_iter(
                ["pid", "name", "ppid", "username", "cpu_percent", "status"]
            )}
        except Exception:
            return

        items: Dict[int, QTreeWidgetItem] = {}
        root_items: List[QTreeWidgetItem] = []

        for pid, info in sorted(processes.items()):
            item = QTreeWidgetItem([
                info.get("name", "?"),
                str(pid),
                info.get("username", "?") or "?",
                f"{info.get('cpu_percent', 0.0):.1f}",
                info.get("status", "?"),
            ])
            item.setData(0, Qt.ItemDataRole.UserRole, info)

            if pid in self._suspicious_pids:
                for col in range(5):
                    item.setForeground(col, QBrush(QColor("#f44336")))
                item.setFont(0, QFont("Segoe UI", 10, QFont.Weight.Bold))

            items[pid] = item

        # Build tree
        for pid, item in items.items():
            ppid = processes.get(pid, {}).get("ppid", 0)
            if ppid and ppid in items and ppid != pid:
                items[ppid].addChild(item)
            else:
                root_items.append(item)

        self._tree.addTopLevelItems(root_items)

    def highlight_suspicious(self, pids: set):
        """Mark a set of PIDs as suspicious (red highlight)."""
        self._suspicious_pids = set(pids)
        self.refresh()

    def _on_item_clicked(self, item: QTreeWidgetItem, _column: int):
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if data:
            self.process_selected.emit(data)

    def _apply_filter(self, text: str):
        """Show/hide items based on process name filter."""
        text = text.lower().strip()
        for i in range(self._tree.topLevelItemCount()):
            self._filter_item(self._tree.topLevelItem(i), text)

    def _filter_item(self, item: QTreeWidgetItem, text: str) -> bool:
        name = item.text(0).lower()
        match = not text or text in name

        child_match = False
        for i in range(item.childCount()):
            if self._filter_item(item.child(i), text):
                child_match = True

        visible = match or child_match
        item.setHidden(not visible)
        if child_match:
            item.setExpanded(True)
        return visible
