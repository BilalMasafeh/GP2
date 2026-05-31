"""Tests for file quarantine module."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
import tempfile
import os


class TestFileQuarantine:
    def test_quarantine_existing_file(self, tmp_path):
        from response.file_quarantine import FileQuarantine
        q_dir = tmp_path / "quarantine"
        quar = FileQuarantine(quarantine_dir=q_dir)

        # Create a test file
        test_file = tmp_path / "malware.exe"
        test_file.write_bytes(b"fake malware content 12345")

        result = quar.quarantine(str(test_file), reason="test detection", score=0.92)
        assert result["success"] is True
        assert not test_file.exists(), "Original file should be moved"
        assert Path(result["quarantine_path"]).exists(), "Quarantined file should exist"
        assert "hashes" in result
        assert "md5" in result["hashes"]
        assert "sha256" in result["hashes"]

    def test_quarantine_nonexistent_file(self, tmp_path):
        from response.file_quarantine import FileQuarantine
        q_dir = tmp_path / "quarantine"
        quar = FileQuarantine(quarantine_dir=q_dir)

        result = quar.quarantine("/nonexistent/file.exe", reason="test")
        assert result["success"] is False
        assert "error" in result

    def test_restore_quarantined_file(self, tmp_path):
        from response.file_quarantine import FileQuarantine
        q_dir = tmp_path / "quarantine"
        quar = FileQuarantine(quarantine_dir=q_dir)

        test_file = tmp_path / "suspicious.dll"
        original_content = b"original dll content"
        test_file.write_bytes(original_content)
        original_path = str(test_file)

        q_result = quar.quarantine(original_path, reason="test")
        assert q_result["success"] is True

        restore_result = quar.restore(q_result["quarantine_path"], admin_user="test_admin")
        assert restore_result["success"] is True
        restored = Path(original_path)
        assert restored.exists()
        assert restored.read_bytes() == original_content

    def test_manifest_persistence(self, tmp_path):
        from response.file_quarantine import FileQuarantine
        q_dir = tmp_path / "quarantine"

        # First instance
        quar1 = FileQuarantine(quarantine_dir=q_dir)
        f = tmp_path / "test.bat"
        f.write_bytes(b"batch script")
        quar1.quarantine(str(f), reason="test")

        # Second instance — should load from manifest
        quar2 = FileQuarantine(quarantine_dir=q_dir)
        listed = quar2.list_quarantined()
        assert len(listed) == 1
        assert "hashes" in listed[0]

    def test_list_quarantined(self, tmp_path):
        from response.file_quarantine import FileQuarantine
        q_dir = tmp_path / "quarantine"
        quar = FileQuarantine(quarantine_dir=q_dir)

        for i in range(3):
            f = tmp_path / f"file{i}.exe"
            f.write_bytes(f"content {i}".encode())
            quar.quarantine(str(f))

        listed = quar.list_quarantined()
        assert len(listed) == 3

    def test_hash_accuracy(self, tmp_path):
        import hashlib
        from response.file_quarantine import FileQuarantine
        q_dir = tmp_path / "quarantine"
        quar = FileQuarantine(quarantine_dir=q_dir)

        content = b"known content for hash test"
        expected_sha256 = hashlib.sha256(content).hexdigest()
        expected_md5 = hashlib.md5(content).hexdigest()

        f = tmp_path / "hash_test.exe"
        f.write_bytes(content)

        result = quar.quarantine(str(f))
        assert result["hashes"]["sha256"] == expected_sha256
        assert result["hashes"]["md5"] == expected_md5


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
