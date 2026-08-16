"""Cross-platform smoke tests for Cancer packaging and release readiness.

The script stays offline, avoids external tools, and exercises the installed
CLI, API, MCP server startup, and a small workspace flow.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


def _cancer_command() -> list[str]:
    executable = shutil.which("cancer")
    if executable:
        return [executable]
    return [sys.executable, "-m", "cancer"]


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    print("$", " ".join(cmd))
    result = subprocess.run(
        cmd,
        cwd=cwd or ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    print(result.stdout)
    if result.returncode != 0:
        raise SystemExit(result.returncode)
    return result


def wait_for_health(url: str, timeout_seconds: int = 20) -> str:
    deadline = time.monotonic() + timeout_seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urlopen(url, timeout=1) as response:
                payload = response.read().decode("utf-8")
                print(f"{url} -> {response.status} {payload[:200]}")
                return payload
        except Exception as error:  # noqa: BLE001
            last_error = error
            time.sleep(0.25)
    raise RuntimeError(f"Health check failed for {url}: {last_error}")


def parse_artifact_id(output: str) -> str:
    match = re.search(r"Ingested artifact\s+([0-9a-fA-F-]+):", output)
    if not match:
        raise RuntimeError(f"Could not parse artifact id from output:\n{output}")
    return match.group(1)


def main() -> None:
    run([sys.executable, "-m", "pip", "install", "-e", "."])
    run(_cancer_command() + ["--help"])
    run(_cancer_command() + ["version"])

    with tempfile.TemporaryDirectory(prefix="cancer-smoke-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        run(_cancer_command() + ["init", "demo"], cwd=tmp_root)

        workspace_root = tmp_root / "demo"
        sample_path = workspace_root / "sample.bin"
        sample_path.write_bytes(b"\x7fELF cancer smoke test\n")

        ingest_result = run(_cancer_command() + ["ingest", str(sample_path)], cwd=workspace_root)
        artifact_id = parse_artifact_id(ingest_result.stdout)

        run(_cancer_command() + ["analyze", "--artifact", artifact_id], cwd=workspace_root)
        run(_cancer_command() + ["agent", "plan", "--artifact", artifact_id], cwd=workspace_root)

        mcp_process = subprocess.Popen(
            _cancer_command() + ["mcp", "serve"],
            cwd=workspace_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE,
            text=True,
        )
        try:
            time.sleep(1.0)
            if mcp_process.poll() is not None:
                output = mcp_process.stdout.read() if mcp_process.stdout else ""
                raise RuntimeError(f"MCP server exited early:\n{output}")
        finally:
            mcp_process.terminate()
            try:
                mcp_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                mcp_process.kill()
                mcp_process.wait(timeout=10)

        api_process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "apps.api.main:app", "--host", "127.0.0.1", "--port", "8001"],
            cwd=workspace_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            payload = wait_for_health("http://127.0.0.1:8001/health")
            if "cancer-api" not in payload:
                raise RuntimeError(f"Unexpected health payload: {payload}")

            # ------------------------------------------------------------------
            # Phase 16 smoke: chat thread persistence
            # ------------------------------------------------------------------
            import json
            from urllib.request import Request

            def api(method: str, path: str, body: dict | None = None) -> dict:
                url = f"http://127.0.0.1:8001{path}"
                data = json.dumps(body).encode() if body is not None else None
                req = Request(url, data=data, method=method,
                              headers={"Content-Type": "application/json"})
                with urlopen(req, timeout=5) as resp:
                    raw = resp.read().decode()
                    print(f"{method} {path} -> {resp.status} {raw[:120]}")
                    return json.loads(raw) if raw.strip() else {}

            thread = api("POST", "/chat/threads", {"title": "smoke test thread"})
            assert thread["id"], "thread must have an id"
            tid = thread["id"]

            msg = api("POST", f"/chat/threads/{tid}/messages",
                      {"role": "user", "kind": "user_message", "content": "What is this binary?"})
            assert msg["id"], "message must have an id"

            msgs = api("GET", f"/chat/threads/{tid}/messages")
            assert isinstance(msgs, list) and len(msgs) == 1, "should have 1 message"

            archived = api("POST", f"/chat/threads/{tid}/archive")
            assert archived["status"] == "archived", "thread should be archived"

            active = api("GET", "/chat/threads")
            assert not any(t["id"] == tid for t in active), "archived thread should not appear in active list"

        finally:
            api_process.terminate()
            try:
                api_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                api_process.kill()
                api_process.wait(timeout=10)


if __name__ == "__main__":
    main()
