"""Smoke tests for the CLI parser and helpers."""

from __future__ import annotations

import pytest

from xray2socks import __version__, cli, config, ui
from xray2socks.errors import Xray2SocksError
from xray2socks.models import Node


def test_up_defaults():
    parser = cli.build_parser()
    args = parser.parse_args(["up", "https://example.com/sub"])

    assert args.handler is cli.cmd_up
    assert args.urls == ["https://example.com/sub"]
    assert args.auto_port == 1080
    assert args.port_base == 1081
    assert args.strategy == "leastLoad"
    assert args.no_auto is False


def test_home_is_accepted_before_and_after_subcommand():
    parser = cli.build_parser()

    assert parser.parse_args(["--home", "/tmp/a", "list"]).home == "/tmp/a"
    assert parser.parse_args(["list", "--home", "/tmp/b"]).home == "/tmp/b"


def test_global_quiet_after_subcommand():
    parser = cli.build_parser()
    args = parser.parse_args(["up", "-q"])

    assert args.quiet is True


def test_aliases_resolve_to_handlers():
    parser = cli.build_parser()

    assert parser.parse_args(["start"]).handler is cli.cmd_up
    assert parser.parse_args(["stop"]).handler is cli.cmd_down
    assert parser.parse_args(["ls"]).handler is cli.cmd_list
    assert parser.parse_args(["check"]).handler is cli.cmd_test


def test_default_home_from_environment(monkeypatch):
    from pathlib import Path

    monkeypatch.setenv("XRAY2SOCKS_HOME", "/custom/home")
    assert cli.default_home() == Path("/custom/home")


def test_parse_auth():
    assert cli._parse_auth("user:secret") == ("user", "secret")
    assert cli._parse_auth(None) == (None, None)

    with pytest.raises(Xray2SocksError):
        cli._parse_auth("without-password")


def test_allow_lan_switches_listen_address():
    parser = cli.build_parser()

    lan = parser.parse_args(["up", "--allow-lan"])
    assert cli._resolve_listen(lan) == "0.0.0.0"

    local = parser.parse_args(["up"])
    assert cli._resolve_listen(local) == "127.0.0.1"

    explicit = parser.parse_args(["up", "--listen", "192.0.2.5", "--allow-lan"])
    assert cli._resolve_listen(explicit) == "192.0.2.5"


def test_version_string_is_exposed():
    assert __version__.count(".") == 2


def test_up_accepts_multiple_sources():
    parser = cli.build_parser()
    args = parser.parse_args(["up", "https://one.example/sub", "./links.txt", "vless://abc"])

    assert args.urls == ["https://one.example/sub", "./links.txt", "vless://abc"]


def test_source_management_commands():
    parser = cli.build_parser()

    adding = parser.parse_args(["add", "https://one.example/sub", "./links.txt", "--name", ""])
    assert adding.handler is cli.cmd_add
    assert len(adding.locations) == 2

    listing = parser.parse_args(["configs", "--json"])
    assert listing.handler is cli.cmd_sources

    removing = parser.parse_args(["rm", "src-123"])
    assert removing.handler is cli.cmd_remove
    assert removing.identifier == "src-123"


def test_source_filters_and_verbose_probe():
    parser = cli.build_parser()

    listing = parser.parse_args(["list", "--source", "main"])
    testing = parser.parse_args(["test", "--source", "main", "--verbose"])

    assert listing.source == "main"
    assert testing.source == "main"
    assert testing.verbose is True


def test_warp_and_user_agent_options():
    parser = cli.build_parser()
    args = parser.parse_args(["up", "--warp", "--user-agent", "incy"])
    options = cli._fetch_options(args)

    assert options.warp_enabled is True
    assert options.warp_host == "127.0.0.1"
    assert options.warp_port == 40000
    assert options.resolved_user_agent == "INCY/1.0.0/Android"

    # A non-default endpoint also implies WARP without a separate boolean flag.
    custom = parser.parse_args(["up", "--warp-port", "40001", "--user-agent", "koalaclash"])
    custom_options = cli._fetch_options(custom)
    assert custom_options.warp_enabled is True
    assert custom_options.warp_port == 40001
    assert custom_options.resolved_user_agent == "koalaclash"


def test_warp_is_disabled_by_default_and_ua_is_happ():
    args = cli.build_parser().parse_args(["up"])
    options = cli._fetch_options(args)

    assert options.warp_enabled is False
    assert options.resolved_user_agent == "Happ/1.0.0 (Android)"


def test_public_mode_requires_auth_and_listens_on_all_interfaces():
    parser = cli.build_parser()
    args = parser.parse_args(["up", "--public", "--auth", "user:secret"])

    assert cli._resolve_listen(args) == "0.0.0.0"
    cli._validate_public_mode(args, "user")

    without_auth = parser.parse_args(["up", "--public"])
    with pytest.raises(Xray2SocksError, match="требует --auth"):
        cli._validate_public_mode(without_auth, None)


def test_public_usage_uses_external_host_and_hides_password(capsys):
    node = Node(scheme="vless", address="203.0.113.10", port=443, uuid="11111111-2222-3333-4444-555555555555")
    options = config.Options(listen="0.0.0.0", username="user", password="very-secret-password")
    rendered = config.build([node], options)
    ui.configure(color=False, quiet=False)

    cli._print_usage(rendered, options, public_host="198.51.100.20")
    output = capsys.readouterr().out

    assert "socks5h://198.51.100.20:1080" in output
    assert "very-secret-password" not in output
    assert "firewall" in output


def test_warp_native_option_and_mode_conflict():
    parser = cli.build_parser()
    args = parser.parse_args(["up", "--warp-native", "--user-agent", "incy"])
    options = cli._fetch_options(args)

    assert options.native_enabled is True
    assert options.warp_enabled is False
    assert options.warp_interface == "warp"
    assert options.resolved_user_agent == "INCY/1.0.0/Android"

    both = parser.parse_args(["up", "--warp", "--warp-native"])
    with pytest.raises(Xray2SocksError, match="только один"):
        cli._fetch_options(both)

    native_check = parser.parse_args(["warp", "--native"])
    assert native_check.handler is cli.cmd_warp
    assert native_check.warp_native is True


def test_require_warp_has_actionable_error(monkeypatch):
    from xray2socks import subscription
    from xray2socks.errors import ProcessError

    options = subscription.FetchOptions(warp_host="127.0.0.1", warp_port=40000)
    monkeypatch.setattr(cli.runner, "port_open", lambda *args, **kwargs: False)
    with pytest.raises(ProcessError, match="Local proxy mode"):
        cli._require_warp(options)


def test_random_hwid_is_generated_once_and_reused(tmp_path):
    parser = cli.build_parser()
    args = parser.parse_args(["up", "--hwid", "random"])

    first = cli._fetch_options(args, tmp_path)
    second = cli._fetch_options(args, tmp_path)

    assert first.hwid == second.hwid
    assert (tmp_path / "hwid").read_text(encoding="ascii").strip() == first.hwid
    assert first.request_headers["x-device-os"] == "Android"


def test_usage_never_prints_socks_password(capsys):
    node = Node(scheme="vless", address="203.0.113.10", port=443, uuid="11111111-2222-3333-4444-555555555555")
    options = config.Options(username="user", password="very-secret-password")
    rendered = config.build([node], options)
    ui.configure(color=False, quiet=False)

    cli._print_usage(rendered, options)
    output = capsys.readouterr().out

    assert "very-secret-password" not in output
    assert "ВАШ_ПАРОЛЬ" in output
    assert "user" in output
