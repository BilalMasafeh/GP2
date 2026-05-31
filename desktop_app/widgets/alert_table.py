"""
Enhanced sortable, filterable alert table with search bar and severity filter chips.
"""
from __future__ import annotations
import json
from PyQt6.QtCore import Qt, pyqtSignal, QSortFilterProxyModel, QTimer
from PyQt6.QtGui import QColor, QFont, QBrush, QStandardItemModel, QStandardItem
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableView, QHeaderView, QLineEdit, QFrame,
)

COL_HEADERS = ["Time", "Severity", "Process", "Event", "Score", "RF", "QSVM", "Action"]
COL_TIME, COL_SEV, COL_PROC, COL_EVT, COL_SCORE, COL_RF, COL_QSVM, COL_ACTION = range(8)

SEVERITY_BG = {
    "HIGH":   QColor("#ef444420"),
    "MEDIUM": QColor("#f59e0b20"),
    "LOW":    QColor("#10b98118"),
}
SEVERITY_FG = {
    "HIGH":   QColor("#ef4444"),
    "MEDIUM": QColor("#f59e0b"),
    "LOW":    QColor("#10b981"),
}


class AlertTableWidget(QWidget):
    """
    Sortable, searchable, filterable alert table.
    Emits `alert_selected(dict)` on row double-click.
    """

    alert_selected = pyqtSignal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._all_alerts: list = []
        self._active_filter: str | None = None
        self._model = QStandardItemModel()
        self._model.setHorizontalHeaderLabels(COL_HEADERS)
        self._proxy = QSortFilterProxyModel()
        self._proxy.setSourceModel(self._model)
        self._proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._proxy.setFilterKeyColumn(-1)  # search all columns
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        # Toolbar
        toolbar = QHBoxLayout()
        toolbar.setSpacing(6)

        self._search = QLineEdit()
        self._search.setPlaceholderText("  Search alerts…")
        self._search.setFixedHeight(32)
        self._search.setStyleSheet("""
            QLineEdit {
                background: #1e293b;
                border: 1px solid #334155;
                border-radius: 6px;
                color: #f1f5f9;
                padding-left: 8px;
                font-size: 12px;
            }
            QLineEdit:focus { border-color: #3b82f6; }
        """)
        self._search.textChanged.connect(self._on_search)
        toolbar.addWidget(self._search, stretch=1)

        # Severity filter chips
        self._btns: dict[str, QPushButton] = {}
        for sev, color in [("ALL", "#94a3b8"), ("HIGH", "#ef4444"),
                            ("MEDIUM", "#f59e0b"), ("LOW", "#10b981")]:
            btn = QPushButton(sev)
            btn.setFixedSize(60, 28)
            btn.setCheckable(True)
            btn.setChecked(sev == "ALL")
            btn.setStyleSheet(f"""
                QPushButton {{
                    background: #1e293b;
                    color: {color};
                    border: 1px solid {color}40;
                    border-radius: 6px;
                    font-size: 11px;
                    font-weight: 600;
                }}
                QPushButton:checked {{
                    background: {color}25;
                    border-color: {color};
                }}
                QPushButton:hover {{
                    background: {color}18;
                }}
            """)
            btn.clicked.connect(lambda checked, s=sev: self._on_filter(s))
            self._btns[sev] = btn
            toolbar.addWidget(btn)

        self._clear_btn = QPushButton("Clear")
        self._clear_btn.setFixedSize(55, 28)
        self._clear_btn.setStyleSheet("""
            QPushButton {
                background: #1e293b; color: #64748b;
                border: 1px solid #334155; border-radius: 6px;
                font-size: 11px;
            }
            QPushButton:hover { color: #94a3b8; }
        """)
        self._clear_btn.clicked.connect(self.clear)
        toolbar.addWidget(self._clear_btn)

        self._count_lbl = QLabel("0 alerts")
        self._count_lbl.setStyleSheet("color: #64748b; font-size: 11px;")
        toolbar.addWidget(self._count_lbl)

        layout.addLayout(toolbar)

        # Table view
        self._table = QTableView()
        self._table.setModel(self._proxy)
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.setSortingEnabled(True)
        self._table.horizontalHeader().setHighlightSections(False)
        self._table.horizontalHeader().setSectionResizeMode(COL_EVT, QHeaderView.ResizeMode.Stretch)
        self._table.horizontalHeader().setSectionResizeMode(COL_PROC, QHeaderView.ResizeMode.ResizeToContents)
        self._table.setColumnWidth(COL_TIME, 130)
        self._table.setColumnWidth(COL_SEV, 70)
        self._table.setColumnWidth(COL_SCORE, 60)
        self._table.setColumnWidth(COL_RF, 55)
        self._table.setColumnWidth(COL_QSVM, 55)
        self._table.setColumnWidth(COL_ACTION, 110)
        self._table.setRowHeight(0, 28)
        self._table.setStyleSheet("""
            QTableView {
                background: #0f172a;
                alternate-background-color: #111827;
                gridline-color: #1e293b;
                border: none;
                color: #e2e8f0;
                font-size: 12px;
            }
            QTableView::item:selected {
                background: #1e40af40;
                color: #f1f5f9;
            }
            QHeaderView::section {
                background: #111827;
                color: #64748b;
                border: none;
                border-bottom: 2px solid #1e293b;
                padding: 6px 8px;
                font-size: 11px;
                font-weight: 600;
                letter-spacing: 0.5px;
            }
        """)
        self._table.doubleClicked.connect(self._on_row_double_click)
        layout.addWidget(self._table)

    def add_alerts(self, alerts: list):
        """Add a batch of alerts to the table."""
        for alert in alerts:
            self._all_alerts.insert(0, alert)
            if self._active_filter in (None, "ALL") or alert.get("severity") == self._active_filter:
                self._insert_row(alert)
        self._count_lbl.setText(f"{self._proxy.rowCount()} alerts")

    def _insert_row(self, alert: dict):
        sev = alert.get("severity", "LOW")
        bg = SEVERITY_BG.get(sev, QColor("#1e293b"))
        fg = SEVERITY_FG.get(sev, QColor("#94a3b8"))

        ts = alert.get("timestamp", "")
        if "T" in ts:
            ts = ts[11:19]  # HH:MM:SS

        data = json.dumps(alert)
        cells = [
            ts,
            sev,
            alert.get("process_info", {}).get("name", alert.get("description", ""))[:25],
            alert.get("title", "")[:50],
            f"{alert.get('score', 0):.3f}",
            f"{alert.get('rf_score', 0):.3f}",
            f"{alert.get('qsvm_score', 0):.3f}",
            alert.get("action_taken", "Logged"),
        ]

        row_items = []
        for i, text in enumerate(cells):
            item = QStandardItem(text)
            item.setData(data, Qt.ItemDataRole.UserRole)
            item.setBackground(QBrush(bg))
            if i == COL_SEV:
                item.setForeground(QBrush(fg))
                item.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
            elif i == COL_SCORE:
                item.setForeground(QBrush(fg))
                item.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
            else:
                item.setForeground(QBrush(QColor("#cbd5e1")))
            row_items.append(item)

        self._model.insertRow(0, row_items)
        if self._model.rowCount() > 5000:
            self._model.removeRow(self._model.rowCount() - 1)

    def _on_search(self, text: str):
        self._proxy.setFilterFixedString(text)
        self._count_lbl.setText(f"{self._proxy.rowCount()} alerts")

    def _on_filter(self, severity: str):
        for s, btn in self._btns.items():
            btn.setChecked(s == severity)
        self._active_filter = None if severity == "ALL" else severity
        self._rebuild_from_cache()

    def _rebuild_from_cache(self):
        self._model.removeRows(0, self._model.rowCount())
        for alert in self._all_alerts:
            if self._active_filter is None or alert.get("severity") == self._active_filter:
                self._insert_row(alert)
        self._count_lbl.setText(f"{self._proxy.rowCount()} alerts")

    def clear(self):
        self._all_alerts.clear()
        self._model.removeRows(0, self._model.rowCount())
        self._count_lbl.setText("0 alerts")

    def _on_row_double_click(self, proxy_index):
        source_index = self._proxy.mapToSource(proxy_index)
        item = self._model.item(source_index.row(), 0)
        if item:
            try:
                data = json.loads(item.data(Qt.ItemDataRole.UserRole))
                self.alert_selected.emit(data)
            except Exception:
                pass
