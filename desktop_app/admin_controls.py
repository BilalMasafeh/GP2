"""
Admin Controls panel:
- Approve/reject policy-violation files
- Manual response actions (kill, quarantine, unblock)
- View quarantine list
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, pyqtSignal, QThread, pyqtSlot
from PyQt6.QtGui import QFont, QColor, QBrush
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView, QGroupBox,
    QLineEdit, QMessageBox, QSplitter,
)


class AdminControlsWidget(QWidget):
    """Manual override and quarantine management panel."""

    action_executed = pyqtSignal(str, bool)  # (description, success)

    def __init__(self, response_engine=None, quarantine=None, network=None, parent=None):
        super().__init__(parent)
        self._response_engine = response_engine
        self._quarantine = quarantine
        self._network = network
        self._setup_ui()

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)

        splitter = QSplitter(Qt.Orientation.Vertical)
        root.addWidget(splitter)

        # ── Pending Approvals ────────────────────────────
        approvals_group = QGroupBox("Pending Admin Approvals (MEDIUM severity)")
        approvals_layout = QVBoxLayout(approvals_group)

        self._approvals_table = QTableWidget()
        self._approvals_table.setColumnCount(5)
        self._approvals_table.setHorizontalHeaderLabels(
            ["Timestamp", "Process", "File", "Score", "Actions"]
        )
        self._approvals_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._approvals_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._approvals_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._approvals_table.verticalHeader().setVisible(False)

        approvals_layout.addWidget(self._approvals_table)

        # Approval action buttons
        approval_btns = QHBoxLayout()
        self._btn_approve = QPushButton("Approve (Mark Safe)")
        self._btn_approve.setObjectName("btn_approve")
        self._btn_kill_approve = QPushButton("Kill Process")
        self._btn_kill_approve.setObjectName("btn_kill")
        self._btn_refresh_approvals = QPushButton("Refresh")

        for btn in [self._btn_approve, self._btn_kill_approve, self._btn_refresh_approvals]:
            approval_btns.addWidget(btn)
        approvals_layout.addLayout(approval_btns)

        self._btn_refresh_approvals.clicked.connect(self._refresh_approvals)
        self._btn_approve.clicked.connect(self._approve_selected)
        self._btn_kill_approve.clicked.connect(self._kill_selected)

        splitter.addWidget(approvals_group)

        # ── Quarantine List ──────────────────────────────
        quarantine_group = QGroupBox("Quarantine List")
        q_layout = QVBoxLayout(quarantine_group)

        self._q_table = QTableWidget()
        self._q_table.setColumnCount(5)
        self._q_table.setHorizontalHeaderLabels(
            ["Timestamp", "Original Path", "SHA256", "Score", "Status"]
        )
        self._q_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._q_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._q_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._q_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._q_table.verticalHeader().setVisible(False)

        q_layout.addWidget(self._q_table)

        q_btns = QHBoxLayout()
        self._btn_restore = QPushButton("Restore Selected")
        self._btn_delete = QPushButton("Delete Permanently")
        self._btn_delete.setObjectName("btn_kill")
        self._btn_refresh_q = QPushButton("Refresh")

        for btn in [self._btn_restore, self._btn_delete, self._btn_refresh_q]:
            q_btns.addWidget(btn)
        q_layout.addLayout(q_btns)

        self._btn_restore.clicked.connect(self._restore_selected)
        self._btn_delete.clicked.connect(self._delete_selected)
        self._btn_refresh_q.clicked.connect(self._refresh_quarantine)

        splitter.addWidget(quarantine_group)

        # ── Manual Actions ───────────────────────────────
        manual_group = QGroupBox("Manual Actions")
        manual_layout = QVBoxLayout(manual_group)

        pid_row = QHBoxLayout()
        pid_row.addWidget(QLabel("PID:"))
        self._pid_input = QLineEdit()
        self._pid_input.setPlaceholderText("Enter PID")
        self._pid_input.setFixedWidth(100)
        self._btn_manual_kill = QPushButton("Kill Process")
        self._btn_manual_kill.setObjectName("btn_kill")
        pid_row.addWidget(self._pid_input)
        pid_row.addWidget(self._btn_manual_kill)
        pid_row.addStretch()
        manual_layout.addLayout(pid_row)

        ip_row = QHBoxLayout()
        ip_row.addWidget(QLabel("IP:"))
        self._ip_input = QLineEdit()
        self._ip_input.setPlaceholderText("e.g. 192.168.1.100")
        self._ip_input.setFixedWidth(160)
        self._btn_block_ip = QPushButton("Block IP")
        self._btn_unblock_ip = QPushButton("Unblock IP")
        ip_row.addWidget(self._ip_input)
        ip_row.addWidget(self._btn_block_ip)
        ip_row.addWidget(self._btn_unblock_ip)
        ip_row.addStretch()
        manual_layout.addLayout(ip_row)

        self._btn_manual_kill.clicked.connect(self._manual_kill)
        self._btn_block_ip.clicked.connect(self._manual_block_ip)
        self._btn_unblock_ip.clicked.connect(self._manual_unblock_ip)

        splitter.addWidget(manual_group)

        # Initial load
        self._refresh_approvals()
        self._refresh_quarantine()

    def _refresh_approvals(self):
        self._approvals_table.setRowCount(0)
        if not self._response_engine:
            return
        pending = self._response_engine.get_pending_approvals()
        for item in pending:
            event = item.get("event", {})
            row = self._approvals_table.rowCount()
            self._approvals_table.insertRow(row)
            cells = [
                item.get("pending_since", "")[-19:].replace("T", " "),
                event.get("process_image", "?")[-50:],
                item.get("file_path", "?")[-60:] if item.get("file_path") else "N/A",
                f"{item.get('score', 0.0):.3f}",
                "Pending",
            ]
            for col, text in enumerate(cells):
                self._approvals_table.setItem(row, col, QTableWidgetItem(text))
                self._approvals_table.item(row, col).setData(
                    Qt.ItemDataRole.UserRole, json.dumps(item, default=str)
                )

    def _refresh_quarantine(self):
        self._q_table.setRowCount(0)
        if not self._quarantine:
            return
        for entry in self._quarantine.list_quarantined():
            row = self._q_table.rowCount()
            self._q_table.insertRow(row)
            cells = [
                entry.get("timestamp", "")[-19:].replace("T", " "),
                entry.get("original_path", "?"),
                entry.get("hashes", {}).get("sha256", "N/A")[:32] + "…",
                f"{entry.get('score', 0.0):.3f}",
                "Quarantined",
            ]
            for col, text in enumerate(cells):
                it = QTableWidgetItem(text)
                it.setData(Qt.ItemDataRole.UserRole, json.dumps(entry, default=str))
                self._q_table.setItem(row, col, it)

    def _approve_selected(self):
        row = self._approvals_table.currentRow()
        if row < 0:
            return
        item = self._approvals_table.item(row, 0)
        if item:
            data = json.loads(item.data(Qt.ItemDataRole.UserRole))
            event_id = data.get("event", {}).get("_id", "")
            if self._response_engine and event_id:
                result = self._response_engine.admin_approve(event_id, "mark_safe", "admin")
                self.action_executed.emit(f"Approved event {event_id}", True)
        self._refresh_approvals()

    def _kill_selected(self):
        row = self._approvals_table.currentRow()
        if row < 0:
            return
        item = self._approvals_table.item(row, 0)
        if item:
            data = json.loads(item.data(Qt.ItemDataRole.UserRole))
            event_id = data.get("event", {}).get("_id", "")
            if self._response_engine:
                self._response_engine.admin_approve(event_id, "kill", "admin")
                self.action_executed.emit(f"Killed process for event {event_id}", True)
        self._refresh_approvals()

    def _restore_selected(self):
        row = self._q_table.currentRow()
        if row < 0:
            return
        item = self._q_table.item(row, 0)
        if item and self._quarantine:
            data = json.loads(item.data(Qt.ItemDataRole.UserRole))
            q_path = data.get("quarantine_path", "")
            if q_path:
                reply = QMessageBox.question(
                    self, "Confirm Restore",
                    f"Restore {data.get('original_path', '')} from quarantine?\n"
                    "Only restore if you are sure the file is safe.",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                if reply == QMessageBox.StandardButton.Yes:
                    result = self._quarantine.restore(q_path, "admin")
                    success = result.get("success", False)
                    self.action_executed.emit(f"Restored {q_path}", success)
                    self._refresh_quarantine()

    def _delete_selected(self):
        row = self._q_table.currentRow()
        if row < 0:
            return
        item = self._q_table.item(row, 0)
        if item and self._quarantine:
            data = json.loads(item.data(Qt.ItemDataRole.UserRole))
            q_path = data.get("quarantine_path", "")
            if q_path:
                reply = QMessageBox.question(
                    self, "Confirm Delete",
                    f"Permanently delete quarantined file?\n{q_path}\nThis cannot be undone.",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                if reply == QMessageBox.StandardButton.Yes:
                    try:
                        Path(q_path).unlink(missing_ok=True)
                        self.action_executed.emit(f"Deleted {q_path}", True)
                    except Exception as e:
                        self.action_executed.emit(f"Delete failed: {e}", False)
                    self._refresh_quarantine()

    def _manual_kill(self):
        pid_str = self._pid_input.text().strip()
        try:
            pid = int(pid_str)
        except ValueError:
            QMessageBox.warning(self, "Invalid PID", "Enter a valid integer PID")
            return
        if self._response_engine:
            result = self._response_engine._process_mgr.kill_process(pid, "Manual admin kill")
            self.action_executed.emit(f"Kill PID {pid}", result.get("success", False))

    def _manual_block_ip(self):
        ip = self._ip_input.text().strip()
        if ip and self._network:
            result = self._network.block_ip(ip)
            self.action_executed.emit(f"Block IP {ip}", result.get("success", False))

    def _manual_unblock_ip(self):
        ip = self._ip_input.text().strip()
        if ip and self._network:
            result = self._network.unblock_ip(ip)
            self.action_executed.emit(f"Unblock IP {ip}", result.get("success", False))
