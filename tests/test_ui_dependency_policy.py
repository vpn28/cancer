from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
UI_DIR = ROOT / "apps" / "web" / "cancer-ui"


def test_no_tanstack_in_package_json() -> None:
    package_json = (UI_DIR / "package.json").read_text(encoding="utf-8")
    assert "@tanstack" not in package_json


def test_no_tanstack_in_package_lock() -> None:
    package_lock = (UI_DIR / "package-lock.json").read_text(encoding="utf-8")
    assert "@tanstack" not in package_lock
