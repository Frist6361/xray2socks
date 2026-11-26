"""WireGuard bootstrap profile translation and reuse tests."""

from __future__ import annotations

from xray2socks import runner, warp_bootstrap

PRIVATE = "cGVyc29uYWxfcHJpdmF0ZS1rZXlfZm9yLXRlc3Rpbmc="
PUBLIC = "cHVibGljLWtleS1mb3ItdGVzdGluZw=="


def make_profile(tmp_path):
    profile = tmp_path / "wgcf-profile.conf"
    profile.write_text(
        "[Interface]\n"
        f"PrivateKey = {PRIVATE}\n"
        "Address = 172.16.0.2/32, 2606:4700:110:abcd::1/128\n"
        "MTU = 1280\n"
        "[Peer]\n"
        f"PublicKey = {PUBLIC}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "Endpoint = engage.cloudflareclient.com:2408\n",
        encoding="utf-8",
    )
    return profile


def test_build_bootstrap_config(tmp_path):
    profile = make_profile(tmp_path)
    config = warp_bootstrap.build_config(profile, 40001, tmp_path / "error.log")

    inbound = config["inbounds"][0]
    assert inbound["listen"] == "127.0.0.1"
    assert inbound["port"] == 40001

    outbound = config["outbounds"][0]
    assert outbound["protocol"] == "wireguard"
    assert outbound["settings"]["secretKey"] == PRIVATE
    assert outbound["settings"]["address"] == ["172.16.0.2/32", "2606:4700:110:abcd::1/128"]
    assert outbound["settings"]["peers"][0]["publicKey"] == PUBLIC
    assert config["routing"]["rules"][0]["outboundTag"] == "warp"


def test_existing_profile_does_not_trigger_registration(tmp_path):
    directory = tmp_path / "wgcf"
    directory.mkdir()
    make_profile(directory)

    assert warp_bootstrap.ensure_profile(tmp_path) == directory / "wgcf-profile.conf"


def test_start_reuses_running_bootstrap(tmp_path, monkeypatch):
    state = runner.State(pid=1234, core="xray", config="config.json", ports=[40001])
    monkeypatch.setattr(runner, "running_state", lambda _home: state)

    assert warp_bootstrap.start_bootstrap(tmp_path) is state
