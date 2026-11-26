"""Tests for multi-source storage, merging, caching and legacy migration."""

from __future__ import annotations

import pytest

from xray2socks import cli, sources
from xray2socks.errors import SourceError, SubscriptionError

UUID_A = "11111111-2222-3333-4444-555555555555"
UUID_B = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
PUBLIC_KEY = "z4L4kZ1s3J0bW1uV2pRc2k5Yk5GdE1oQ2V4YW1wbGU"


def link(address: str, user_id: str = UUID_A, remark: str = "node") -> str:
    return (
        f"vless://{user_id}@{address}:443?encryption=none&flow=xtls-rprx-vision"
        f"&type=tcp&security=reality&sni=cdn.example.com&fp=chrome&pbk={PUBLIC_KEY}&sid=ab12"
        f"#{remark}"
    )


LINK_A = link("203.0.113.1", remark="NL")
LINK_B = link("203.0.113.2", UUID_B, "DE")
LINK_C = link("203.0.113.3", remark="FI")


def test_add_inline_is_idempotent(tmp_path):
    source, created = sources.add_source(tmp_path, LINK_A, name="Основной")

    assert created is True
    assert source.name == "Основной"
    assert source.node_count == 1
    assert sources.cache_path(tmp_path, source).exists()

    same, created_again = sources.add_source(tmp_path, LINK_A)
    assert created_again is False
    assert same.id == source.id
    assert len(sources.load_sources(tmp_path)) == 1


def test_merge_files_links_and_deduplicate(tmp_path):
    sources.add_source(tmp_path, LINK_A, name="one")
    sources.add_source(tmp_path, LINK_B, name="two")

    payload = tmp_path / "links.txt"
    payload.write_text(LINK_A + "\n" + LINK_C + "\n", encoding="utf-8")
    sources.add_source(tmp_path, str(payload), name="file")

    collection = sources.load_collection(tmp_path)

    assert collection.source_count == 3
    assert collection.healthy_sources == 3
    assert len(collection.nodes) == 3
    assert collection.duplicates == 1
    assert {node.origin for node in collection.nodes} == {"one", "two", "file"}
    assert all(node.origin_id.startswith("src-") for node in collection.nodes)


def test_remove_by_name_and_index(tmp_path):
    sources.add_source(tmp_path, LINK_A, name="first")
    sources.add_source(tmp_path, LINK_B, name="second")

    removed = sources.remove_source(tmp_path, "FIRST")
    assert removed.name == "first"
    assert len(sources.load_sources(tmp_path)) == 1

    sources.remove_source(tmp_path, "1")
    assert sources.load_sources(tmp_path) == []
    with pytest.raises(SubscriptionError):
        sources.load_collection(tmp_path)


def test_remove_unknown_source(tmp_path):
    sources.add_source(tmp_path, LINK_A)
    with pytest.raises(SourceError):
        sources.remove_source(tmp_path, "missing")


def test_refresh_falls_back_to_source_cache(tmp_path, monkeypatch):
    url = "https://user:secret@example.com/private-token"

    def online(_url):
        return LINK_A + "\n" + LINK_B

    monkeypatch.setattr(sources.subscription, "fetch", online)
    source, _ = sources.add_source(tmp_path, url)
    assert source.node_count == 2

    def offline(_url):
        raise SubscriptionError("сервер недоступен")

    monkeypatch.setattr(sources.subscription, "fetch", offline)
    collection = sources.load_collection(tmp_path, refresh=True)

    assert len(collection.nodes) == 2
    assert collection.reports[0].stale is True
    assert collection.reports[0].status == "устаревший кэш"
    assert "сервер недоступен" in collection.reports[0].error
    # Neither table output nor JSON metadata may leak userinfo or URL tokens.
    assert source.display_location == "example.com"
    assert "secret" not in str(cli._source_json(source))
    assert "private-token" not in str(cli._source_json(source))


def test_local_file_is_reread_and_cached_when_deleted(tmp_path):
    payload = tmp_path / "nodes.txt"
    payload.write_text(LINK_A, encoding="utf-8")
    sources.add_source(tmp_path, str(payload), name="local")

    payload.write_text(LINK_B, encoding="utf-8")
    collection = sources.load_collection(tmp_path)
    assert collection.nodes[0].address == "203.0.113.2"

    payload.unlink()
    collection = sources.load_collection(tmp_path, refresh=True)
    assert collection.nodes[0].address == "203.0.113.2"
    assert collection.reports[0].status == "устаревший кэш"


def test_file_uri_source_uses_platform_correct_path(tmp_path):
    payload = tmp_path / "uri links.txt"
    payload.write_text(LINK_A, encoding="utf-8")

    source, created = sources.add_source(tmp_path, payload.as_uri(), name="uri")

    assert created is True
    assert source.kind == sources.KIND_FILE
    assert source.node_count == 1
    assert sources.load_collection(tmp_path).nodes[0].address == "203.0.113.1"
    assert sources.subscription.fetch(payload.as_uri()).strip() == LINK_A


def test_legacy_single_subscription_is_migrated(tmp_path):
    (tmp_path / "subscription.txt").write_text(LINK_A + "\n" + LINK_B, encoding="utf-8")
    (tmp_path / "subscription.url").write_text("https://example.com/secret-token\n", encoding="utf-8")

    saved = sources.load_sources(tmp_path)
    assert len(saved) == 1
    assert saved[0].kind == sources.KIND_URL
    assert saved[0].node_count == 2

    collection = sources.load_collection(tmp_path)
    assert len(collection.nodes) == 2
    assert (tmp_path / "sources.json").exists()


def test_clear_sources_removes_metadata_and_caches(tmp_path):
    first, _ = sources.add_source(tmp_path, LINK_A)
    second, _ = sources.add_source(tmp_path, LINK_B)

    assert sources.clear_sources(tmp_path) == 2
    assert sources.load_sources(tmp_path) == []
    assert not sources.cache_path(tmp_path, first).exists()
    assert not sources.cache_path(tmp_path, second).exists()


def test_shared_node_is_visible_through_every_source(tmp_path):
    sources.add_source(tmp_path, LINK_A, name="one")
    second = tmp_path / "second.txt"
    second.write_text(LINK_A, encoding="utf-8")
    sources.add_source(tmp_path, str(second), name="two")

    collection = sources.load_collection(tmp_path)
    assert len(collection.nodes) == 1
    assert collection.duplicates == 1
    assert collection.nodes[0].source_names == ["one", "two"]
    assert collection.nodes[0].origin_label == "one +1"

    from xray2socks import config

    rendered = config.build(collection.nodes, config.Options())
    plan = cli._endpoint_payload(rendered, collection.description)["endpoints"]
    assert len(cli._filter_plan(plan, "two")) == 1
    assert cli._filter_plan(plan, "two")[0]["port"] == 1080


def test_cli_source_json_has_no_inline_credentials():
    source = sources.Source(id="src-1", name="inline", kind="inline", location=LINK_A)
    exported = str(cli._source_json(source))

    assert UUID_A not in exported
    assert PUBLIC_KEY not in exported
    assert exported.count("inline") >= 1
