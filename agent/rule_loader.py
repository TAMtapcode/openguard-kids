"""Nạp file luật cục bộ (tên miền & tên file .exe) từ thư mục cấu hình OGK.
Định dạng mặc định (UTF-8, mỗi dòng 1 mục, dòng bắt đầu bằng # là ghi chú):
- %ProgramData%\OpenGuardKids\rules\domains_allow.txt  (whitelist tên miền)
- %ProgramData%\OpenGuardKids\rules\domains_block.txt  (blacklist tên miền)
- %ProgramData%\OpenGuardKids\rules\apps_block.txt     (blacklist tên .exe)
- %ProgramData%\OpenGuardKids\rules\apps_allow.txt     (whitelist tên .exe)
Tên miền không khớp luật chặn cụ thể sẽ tiếp tục đi qua bộ phân loại/chính sách; allowlist chỉ ghi đè luật chặn tương ứng.
"""
from __future__ import annotations

from pathlib import Path


def load_lines(path: Path) -> set[str]:
    if not path or not path.exists():
        return set()
    out: set[str] = set()
    try:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = raw.strip().lower()
            if not s or s.startswith("#"):
                continue
            out.add(s)
    except OSError:
        return set()
    return out


class LocalRules:
    def __init__(self, home: Path):
        self.rules_dir = Path(home) / "rules"
        self.domains_allow: set[str] = set()
        self.domains_block: set[str] = set()
        self.apps_block: set[str] = set()
        self.apps_allow: set[str] = set()
        self._mtimes: dict[str, int] = {}

    def reload_if_changed(self) -> bool:
        if not self.rules_dir.exists():
            return False
        changed = False
        mapping = {
            "domains_allow.txt": "domains_allow",
            "domains_block.txt": "domains_block",
            "apps_block.txt": "apps_block",
            "apps_allow.txt": "apps_allow",
        }
        for fname, attr in mapping.items():
            p = self.rules_dir / fname
            try:
                mt = p.stat().st_mtime_ns if p.exists() else -1
            except OSError:
                mt = -1
            if self._mtimes.get(fname) != mt:
                self._mtimes[fname] = mt
                setattr(self, attr, load_lines(p))
                changed = True
        return changed
