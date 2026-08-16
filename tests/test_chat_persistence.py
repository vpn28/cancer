"""Tests for chat thread persistence (Phase 16)."""
from __future__ import annotations

import importlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cancer.core.chat import (
    add_message,
    append_messages,
    archive_thread,
    create_thread,
    create_tool_record,
    delete_thread,
    get_message,
    get_thread,
    list_messages,
    list_threads,
    list_tool_records,
    update_thread,
    update_tool_record,
)
from cancer.core.config import Settings
from cancer.core.workspace import initialize_workspace


def _make_workspace(tmp_path: Path) -> Settings:
    initialize_workspace(tmp_path, "demo")
    return Settings(workspace_root=tmp_path)


# ---------------------------------------------------------------------------
# Thread service tests
# ---------------------------------------------------------------------------


def test_create_thread_default_title(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    assert t.id
    assert t.title == "New Research Thread"
    assert t.status == "active"


def test_create_thread_custom_title(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings, title="CVE-2024-1234 investigation")
    assert t.title == "CVE-2024-1234 investigation"


def test_list_threads_active_only(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t1 = create_thread(settings, title="Active thread")
    t2 = create_thread(settings, title="To archive")
    archive_thread(settings, t2.id)

    threads = list_threads(settings, include_archived=False)
    ids = [t.id for t in threads]
    assert t1.id in ids
    assert t2.id not in ids


def test_list_threads_include_archived(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    archive_thread(settings, t.id)

    all_threads = list_threads(settings, include_archived=True)
    assert any(x.id == t.id for x in all_threads)


def test_list_threads_search(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    create_thread(settings, title="heap overflow research")
    create_thread(settings, title="stack pivot analysis")

    results = list_threads(settings, search="heap")
    assert len(results) == 1
    assert "heap" in results[0].title.lower()


def test_get_thread_not_found(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    with pytest.raises(LookupError):
        get_thread(settings, "nonexistent-id")


def test_update_thread_fields(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    updated = update_thread(settings, t.id, title="Updated title", summary="Some summary")
    assert updated.title == "Updated title"
    assert updated.summary == "Some summary"


def test_archive_thread(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    archived = archive_thread(settings, t.id)
    assert archived.status == "archived"


def test_delete_thread_removes_messages(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    add_message(settings, t.id, role="user", kind="user_message", content="test")

    delete_thread(settings, t.id)

    with pytest.raises(LookupError):
        get_thread(settings, t.id)


def test_delete_thread_not_found(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    with pytest.raises(LookupError):
        delete_thread(settings, "ghost-thread")


# ---------------------------------------------------------------------------
# Message service tests
# ---------------------------------------------------------------------------


def test_add_message_basic(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    msg = add_message(settings, t.id, role="user", kind="user_message", content="Hello cancer")
    assert msg.id
    assert msg.thread_id == t.id
    assert msg.content == "Hello cancer"


def test_add_message_auto_titles_thread(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    assert t.title == "New Research Thread"
    add_message(settings, t.id, role="user", kind="user_message", content="Analyze this binary for RCE")
    thread_after = get_thread(settings, t.id)
    assert thread_after.title != "New Research Thread"
    assert "Analyze" in thread_after.title


def test_add_message_invalid_role(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    with pytest.raises(ValueError, match="Invalid role"):
        add_message(settings, t.id, role="bot", kind="user_message", content="x")


def test_add_message_invalid_kind(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    with pytest.raises(ValueError, match="Invalid kind"):
        add_message(settings, t.id, role="user", kind="random_kind", content="x")


def test_add_message_thread_not_found(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    with pytest.raises(LookupError):
        add_message(settings, "bad-id", role="user", kind="user_message", content="x")


def test_list_messages_ordered(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    add_message(settings, t.id, role="user", kind="user_message", content="first")
    add_message(settings, t.id, role="assistant", kind="assistant_message", content="second")
    msgs = list_messages(settings, t.id)
    assert len(msgs) == 2
    assert msgs[0].content == "first"
    assert msgs[1].content == "second"


def test_get_message(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    msg = add_message(settings, t.id, role="user", kind="user_message", content="find me")
    fetched = get_message(settings, msg.id)
    assert fetched.id == msg.id
    assert fetched.content == "find me"


def test_get_message_not_found(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    with pytest.raises(LookupError):
        get_message(settings, "ghost-msg")


def test_add_message_with_structured_data(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    sd = {"hypothesis": "buffer overflow", "confidence": "high"}
    msg = add_message(
        settings, t.id,
        role="assistant",
        kind="evidence_summary",
        content="Summary text",
        structured_data=sd,
        linked_object_type="artifact",
        linked_object_id="art-123",
    )
    assert msg.structured_data == sd
    assert msg.linked_object_type == "artifact"
    assert msg.linked_object_id == "art-123"


def test_append_messages_batch(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    batch = [
        {"role": "user", "kind": "user_message", "content": "batch 1"},
        {"role": "assistant", "kind": "assistant_message", "content": "batch 2"},
    ]
    result = append_messages(settings, t.id, batch)
    assert len(result) == 2
    assert list_messages(settings, t.id)


# ---------------------------------------------------------------------------
# Tool record service tests
# ---------------------------------------------------------------------------


def test_create_tool_record(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    rec = create_tool_record(settings, t.id, tool_name="run_analysis", input_data={"artifact_id": "abc"})
    assert rec.id
    assert rec.status == "pending"
    assert rec.tool_name == "run_analysis"
    assert not rec.approval_required


def test_create_tool_record_approval_required(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    rec = create_tool_record(settings, t.id, tool_name="run_fuzzer", input_data={}, approval_required=True)
    assert rec.status == "approval_required"
    assert rec.approval_required


def test_update_tool_record(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    rec = create_tool_record(settings, t.id, tool_name="run_analysis", input_data={})
    updated = update_tool_record(settings, rec.id, status="completed", output={"findings": 3})
    assert updated.status == "completed"
    assert updated.output == {"findings": 3}


def test_update_tool_record_invalid_status(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    rec = create_tool_record(settings, t.id, tool_name="tool", input_data={})
    with pytest.raises(ValueError, match="Invalid status"):
        update_tool_record(settings, rec.id, status="unknown_status")


def test_list_tool_records(tmp_path: Path) -> None:
    settings = _make_workspace(tmp_path)
    t = create_thread(settings)
    create_tool_record(settings, t.id, tool_name="tool_a", input_data={})
    create_tool_record(settings, t.id, tool_name="tool_b", input_data={})
    records = list_tool_records(settings, t.id)
    assert len(records) == 2
    names = {r.tool_name for r in records}
    assert names == {"tool_a", "tool_b"}


# ---------------------------------------------------------------------------
# API route tests
# ---------------------------------------------------------------------------


def _make_api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, str]:
    """Return (TestClient, artifact_id)."""
    initialize_workspace(tmp_path, "demo")
    settings = Settings(workspace_root=tmp_path)
    monkeypatch.setenv("CANCER_WORKSPACE_ROOT", str(settings.workspace_root))

    import apps.api.deps as api_deps
    api_deps.get_settings.cache_clear()
    api_main = importlib.reload(importlib.import_module("apps.api.main"))
    return TestClient(api_main.app), settings.workspace_root


def test_api_create_and_get_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)

    resp = client.post("/chat/threads", json={"title": "API test thread"})
    assert resp.status_code == 201
    body = resp.json()
    assert body["title"] == "API test thread"
    thread_id = body["id"]

    get_resp = client.get(f"/chat/threads/{thread_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == thread_id


def test_api_list_threads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    client.post("/chat/threads", json={"title": "thread 1"})
    client.post("/chat/threads", json={"title": "thread 2"})
    resp = client.get("/chat/threads")
    assert resp.status_code == 200
    assert len(resp.json()) >= 2


def test_api_update_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    resp = client.post("/chat/threads", json={})
    thread_id = resp.json()["id"]

    patch_resp = client.patch(f"/chat/threads/{thread_id}", json={"title": "Patched title"})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["title"] == "Patched title"


def test_api_archive_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    resp = client.post("/chat/threads", json={})
    thread_id = resp.json()["id"]

    arch = client.post(f"/chat/threads/{thread_id}/archive")
    assert arch.status_code == 200
    assert arch.json()["status"] == "archived"

    # Should not appear in default list
    list_resp = client.get("/chat/threads")
    ids = [t["id"] for t in list_resp.json()]
    assert thread_id not in ids


def test_api_delete_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    resp = client.post("/chat/threads", json={})
    thread_id = resp.json()["id"]

    del_resp = client.delete(f"/chat/threads/{thread_id}")
    assert del_resp.status_code == 204

    get_resp = client.get(f"/chat/threads/{thread_id}")
    assert get_resp.status_code == 404


def test_api_add_and_list_messages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    resp = client.post("/chat/threads", json={})
    thread_id = resp.json()["id"]

    msg_resp = client.post(
        f"/chat/threads/{thread_id}/messages",
        json={"role": "user", "kind": "user_message", "content": "What is the vulnerability?"},
    )
    assert msg_resp.status_code == 201
    assert msg_resp.json()["content"] == "What is the vulnerability?"

    list_resp = client.get(f"/chat/threads/{thread_id}/messages")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1


def test_api_append_messages_batch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    resp = client.post("/chat/threads", json={})
    thread_id = resp.json()["id"]

    append_resp = client.post(
        f"/chat/threads/{thread_id}/append",
        json={
            "messages": [
                {"role": "user", "kind": "user_message", "content": "user msg"},
                {"role": "assistant", "kind": "assistant_message", "content": "assistant msg"},
            ]
        },
    )
    assert append_resp.status_code == 201
    assert len(append_resp.json()) == 2


def test_api_add_message_invalid_role(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    resp = client.post("/chat/threads", json={})
    thread_id = resp.json()["id"]

    bad_resp = client.post(
        f"/chat/threads/{thread_id}/messages",
        json={"role": "robot", "kind": "user_message", "content": "x"},
    )
    assert bad_resp.status_code == 400


def test_api_tool_records(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    resp = client.post("/chat/threads", json={})
    thread_id = resp.json()["id"]

    create_rec = client.post(
        f"/chat/threads/{thread_id}/tool-records",
        json={"tool_name": "run_analysis", "input": {"artifact_id": "art-1"}},
    )
    assert create_rec.status_code == 201
    record_id = create_rec.json()["id"]

    update_rec = client.patch(
        f"/chat/tool-records/{record_id}",
        json={"status": "completed", "output": {"result": "ok"}},
    )
    assert update_rec.status_code == 200
    assert update_rec.json()["status"] == "completed"

    list_rec = client.get(f"/chat/threads/{thread_id}/tool-records")
    assert list_rec.status_code == 200
    assert len(list_rec.json()) == 1


def test_api_thread_not_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_api_client(tmp_path, monkeypatch)
    assert client.get("/chat/threads/nope").status_code == 404
    assert client.delete("/chat/threads/nope").status_code == 404
    assert client.post("/chat/threads/nope/archive").status_code == 404
