"""Command line interface for xray2socks."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from . import __version__, config, core, probe, runner, sources, subscription, ui, warp_bootstrap, warp_native
from .errors import ProcessError, SubscriptionError, Xray2SocksError

PROGRAM = "xray2socks"

CONFIG_FILE = "config.json"
PLAN_FILE = "plan.json"

EPILOG = """\
примеры:
  xray2socks up https://sub.example.com/AbCdEf   # добавить подписку и запустить
  xray2socks add https://other.example.com/XyZ   # добавить ещё одну подписку
  xray2socks add ./links.txt 'vless://…'         # файл и отдельная ссылка
  xray2socks sources                             # все сохранённые источники
  xray2socks up --refresh                        # обновить все и перезапустить
  xray2socks list --source other.example.com     # узлы одного источника
  xray2socks test --source src-1234567890        # проверить только его порты
  xray2socks remove src-1234567890               # убрать источник
  xray2socks status                              # что запущено и как долго
  xray2socks down                                # остановить
  xray2socks up --warp --refresh                 # подписка и узлы через WARP
  sudo -E xray2socks warp --install              # Debian/Ubuntu: warp-native без аккаунта
  sudo -E xray2socks up --warp-native --refresh  # WireGuard interface + kill-switch
  xray2socks add URL --warp --user-agent incy    # WARP + User-Agent подписки
  xray2socks warp                                # проверить WARP SOCKS5
  xray2socks up --public --public-host IP --auth user:pass  # публичный VDS
  xray2socks up --allow-lan --auth user:pass     # доступ из локальной сети
  xray2socks install-core                        # скачать/обновить Xray-core
"""


# ------------------------------------------------------------------ little bits
def default_home() -> Path:
    """Platform-appropriate directory for configs, logs and the Xray binary."""
    override = os.environ.get("XRAY2SOCKS_HOME")
    if override:
        return Path(override).expanduser()

    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home())
        return Path(base) / PROGRAM

    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / PROGRAM

    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / PROGRAM


def prepare_home(args, create: bool = True) -> Path:
    home = Path(args.home).expanduser() if getattr(args, "home", None) else default_home()
    if create:
        home.mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(exist_ok=True)
        (home / "core").mkdir(exist_ok=True)
    return home


def _prepare_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        with contextlib.suppress(ValueError, OSError):  # закрытый поток
            reconfigure(encoding="utf-8", errors="replace")


def _register_up_sources(
    args,
    home: Path,
    fetch_options: subscription.FetchOptions,
) -> List[Tuple[sources.Source, bool]]:
    """Add locations passed to ``up`` and return ``(source, created)`` pairs."""
    locations = list(getattr(args, "urls", None) or [])
    locations.extend(getattr(args, "sub_file", None) or [])

    env_url = os.environ.get("XRAY2SOCKS_SUB")
    if env_url and not locations:
        locations.append(env_url)

    registered = []
    for location in locations:
        registered.append(sources.add_source(home, location, fetch_options=fetch_options))
    return registered


def _parse_auth(raw: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    if not raw:
        return None, None
    user, separator, password = raw.partition(":")
    if not separator or not user or not password:
        raise Xray2SocksError("--auth ожидает формат ЛОГИН:ПАРОЛЬ")
    return user, password


def _public_mode(args) -> bool:
    return bool(getattr(args, "public", False) or getattr(args, "public_host", ""))


def _validate_public_mode(args, username: Optional[str]) -> None:
    if _public_mode(args) and not username:
        raise Xray2SocksError("--public требует --auth ЛОГИН:ПАРОЛЬ — открытый публичный SOCKS5 небезопасен")


def _resolve_listen(args) -> str:
    if _public_mode(args):
        return "0.0.0.0"
    listen = getattr(args, "listen", None) or "127.0.0.1"
    if getattr(args, "allow_lan", False) and listen in ("127.0.0.1", "localhost"):
        listen = "0.0.0.0"
    return listen


def _resolve_hwid(args, home: Optional[Path]) -> str:
    requested = (getattr(args, "hwid", "") or "").strip()
    if requested.casefold() not in ("random", "auto"):
        return requested
    if home is None:
        return subscription.generate_hwid()

    path = Path(home) / "hwid"
    try:
        existing = path.read_text(encoding="ascii").strip()
        if existing:
            return existing
    except OSError:
        pass
    generated = subscription.generate_hwid()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(generated + "\n", encoding="ascii")
    return generated


def _fetch_options(args, home: Optional[Path] = None) -> subscription.FetchOptions:
    warp_host = getattr(args, "warp_host", subscription.DEFAULT_WARP_HOST)
    warp_port = getattr(args, "warp_port", subscription.DEFAULT_WARP_PORT)
    warp_enabled = bool(getattr(args, "warp", False))
    warp_enabled = warp_enabled or warp_host != subscription.DEFAULT_WARP_HOST or warp_port != subscription.DEFAULT_WARP_PORT
    options = subscription.FetchOptions(
        user_agent=getattr(args, "user_agent", subscription.DEFAULT_USER_AGENT),
        warp_host=warp_host if warp_enabled else "",
        warp_port=warp_port,
        warp_interface=getattr(args, "warp_interface", warp_native.DEFAULT_INTERFACE)
        if getattr(args, "warp_native", False)
        else "",
        hwid=_resolve_hwid(args, home),
    )
    options.validate()
    return options


def _require_warp(options: subscription.FetchOptions, timeout: float = 2.0) -> None:
    if options.native_enabled:
        ip, latency = warp_native.egress_ip(options.warp_interface, timeout=10)
        ui.line("WARP native", f"интерфейс {options.warp_interface} · {ip} · {latency} мс")
        return
    if not options.warp_enabled:
        return
    if not runner.port_open(options.warp_host, options.warp_port, timeout=timeout):
        raise ProcessError(
            f"WARP SOCKS5 недоступен на {options.warp_host}:{options.warp_port}.\n"
            "В Cloudflare One Client включите Local proxy mode (порт 40000) "
            "или укажите --warp-host/--warp-port. Проверка: xray2socks warp"
        )
    ui.line("WARP", f"{options.warp_host}:{options.warp_port} · первый hop для подписки и узлов")


def _detect_public_host() -> str:
    """Best-effort VDS address discovery; never blocks startup for long."""
    import ipaddress
    import urllib.request

    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=4) as response:
            candidate = response.read(128).decode("ascii", "ignore").strip()
        return str(ipaddress.ip_address(candidate))
    except (OSError, ValueError):
        return ""


# ----------------------------------------------------------------------- plan
def _endpoint_payload(rendered: config.Rendered, source: str) -> Dict[str, object]:
    entries = []
    for endpoint in rendered.endpoints:
        node = endpoint.node
        entries.append(
            {
                "port": endpoint.port,
                "role": endpoint.role,
                "label": endpoint.title,
                "server": node.server if node else "",
                "scheme": node.scheme if node else "",
                "transport": node.transport if node else "",
                "sni": (node.sni if node else "") or "",
                "source": (node.origin if node else "") or "",
                "source_id": (node.origin_id if node else "") or "",
                "sources": node.source_names if node else [],
                "source_ids": node.source_ids if node else [],
                "outbound": endpoint.outbound or "auto",
            }
        )
    return {"generated_at": time.time(), "source": source, "endpoints": entries}


def _write_plan(home: Path, rendered: config.Rendered, source: str) -> None:
    payload = _endpoint_payload(rendered, source)
    (home / PLAN_FILE).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def _read_plan(home: Path) -> List[dict]:
    path = home / PLAN_FILE
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(payload, dict):
        return []
    endpoints = payload.get("endpoints")
    return [item for item in endpoints if isinstance(item, dict)] if isinstance(endpoints, list) else []


def _plan_ports(home: Path) -> List[int]:
    ports: List[int] = []
    for item in _read_plan(home):
        port = item.get("port")
        if isinstance(port, int):
            ports.append(port)
    return sorted(set(ports))


def _config_network(home: Path) -> Tuple[List[int], str]:
    """Read actual listener ports/address from the generated Xray config."""
    try:
        payload = json.loads((home / CONFIG_FILE).read_text(encoding="utf-8"))
        inbounds = payload.get("inbounds", [])
        ports = sorted({int(item["port"]) for item in inbounds if int(item["port"]) > 0})
        listen = str(inbounds[0].get("listen") or "127.0.0.1") if inbounds else "127.0.0.1"
        return ports, listen
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        return [], "127.0.0.1"


def _filter_plan(plan: List[dict], selector: str, include_auto: bool = False) -> List[dict]:
    """Select endpoints belonging to a source name/id (case-insensitive)."""
    folded = selector.casefold().strip()
    selected = []
    for item in plan:
        names = [str(item.get("source", ""))] + [str(value) for value in item.get("sources", [])]
        source_ids = [str(item.get("source_id", ""))] + [str(value) for value in item.get("source_ids", [])]
        if (include_auto and item.get("role") == "auto") or folded in {
            value.casefold() for value in names + source_ids
        }:
            selected.append(item)
    if not selected:
        raise SubscriptionError(f"для источника «{selector}» нет узлов. Список: {PROGRAM} sources")
    return selected


def _config_credentials(home: Path) -> Tuple[Optional[str], Optional[str]]:
    """Read SOCKS5 credentials back from the generated config."""
    try:
        payload = json.loads((home / CONFIG_FILE).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, None
    if not isinstance(payload, dict):
        return None, None
    for inbound in payload.get("inbounds", []):
        accounts = (inbound.get("settings") or {}).get("accounts") or []
        if accounts and isinstance(accounts[0], dict):
            return accounts[0].get("user"), accounts[0].get("pass")
    return None, None


# ------------------------------------------------------------------ rendering
def _print_endpoints(rendered: config.Rendered) -> None:
    rows = []
    for endpoint in rendered.endpoints:
        node = endpoint.node
        if endpoint.role == "auto":
            rows.append(
                [
                    str(endpoint.port),
                    ui.paint("все", "bcyan"),
                    ui.paint("auto · лучший узел", "bcyan"),
                    "—",
                    "балансировщик",
                ]
            )
        elif node is not None:
            rows.append(
                [
                    str(endpoint.port),
                    ui.truncate(node.origin_label or "—", 18),
                    ui.truncate(node.label, 30),
                    node.server,
                    node.transport,
                ]
            )
    ui.table(
        ["порт", "источник", "узел", "сервер", "транспорт"],
        rows,
        aligns=["right", "left", "left", "left", "left"],
    )


def _print_probe_results(results: Sequence[probe.ProbeResult], verbose: bool = False) -> None:
    rows = []
    for result in results:
        if result.ok:
            rows.append(
                [
                    str(result.port),
                    ui.paint(result.ip, "green"),
                    result.location,
                    f"{result.latency_ms} мс",
                ]
            )
        else:
            error = result.error if verbose else probe.friendly_error(result.error)
            rows.append([str(result.port), ui.paint("недоступен", "red"), ui.truncate(error, 46), "—"])
    ui.table(["порт", "выходной IP", "страна", "задержка"], rows, aligns=["right", "left", "left", "right"])


def _print_usage(rendered: config.Rendered, options: config.Options, public_host: str = "") -> None:
    ports = rendered.ports
    first = ports[0]
    span = f"{first}" if len(ports) == 1 else f"{first} … {ports[-1]}"
    auth_note = "с логином и паролем" if options.username else "без авторизации"
    local_host = runner.probe_host(options.listen)
    example_host = public_host or local_host

    ui.blank()
    if public_host or options.listen not in ("127.0.0.1", "localhost", "::1"):
        ui.line("listener", f"{options.listen}:{span} ({auth_note})", label_width=10)
    if public_host:
        ui.line("публичный", f"{ui.paint(f'socks5h://{public_host}:{first}', 'bold')}", label_width=10)
        udp_hint = " и те же порты/udp" if options.udp else ""
        ui.hint(f"на VDS откройте в firewall порты {first}-{ports[-1]}/tcp{udp_hint}")
    elif options.listen not in ("127.0.0.1", "localhost", "::1"):
        ui.line("из сети", f"<IP-этого-компьютера>:{span}", label_width=10)
    else:
        ui.line("SOCKS5", f"{local_host}:{span} ({auth_note})", label_width=10)

    if options.username:
        ui.hint(f"curl --socks5 {options.username}:ВАШ_ПАРОЛЬ@{example_host}:{first} https://ifconfig.me")
        ui.hint(f"браузер: {example_host}:{first} · логин {options.username} · пароль из --auth")
    else:
        ui.hint(f"curl --socks5-hostname {example_host}:{first} https://ifconfig.me")
        ui.hint(f"браузер/Telegram: socks5h://{example_host}:{first} (DNS — через прокси)")


def _print_hints() -> None:
    ui.blank()
    ui.line("дальше", f"{PROGRAM} add <url> · {PROGRAM} sources · {PROGRAM} test · {PROGRAM} down", label_width=8)


def _source_json(source: sources.Source) -> dict:
    """Public source metadata without subscription tokens or proxy UUIDs."""
    return {
        "id": source.id,
        "name": source.name,
        "kind": source.kind,
        "location": source.display_location,
        "nodes": source.node_count,
        "added_at": source.added_at,
        "updated_at": source.updated_at,
    }


def cmd_add(args) -> int:
    home = prepare_home(args)
    ui.banner(__version__)
    ui.blank()

    if args.name and len(args.locations) > 1:
        raise SubscriptionError("--name можно использовать только при добавлении одного источника")

    fetch_options = _fetch_options(args, home)
    _require_warp(fetch_options)
    ui.line("User-Agent", fetch_options.resolved_user_agent)
    if fetch_options.hwid:
        ui.line("HWID", "включён · значение скрыто")

    succeeded = 0
    for location in args.locations:
        try:
            source, created = sources.add_source(home, location, name=args.name or "", fetch_options=fetch_options)
        except Xray2SocksError as exc:
            ui.fail(str(exc))
            continue
        succeeded += 1
        action = "добавлен" if created else "уже существует"
        ui.ok(f"{action}: {source.name} · {source.node_count} узл. · {source.type_label}")

    if succeeded:
        total = len(sources.load_sources(home))
        ui.blank()
        ui.line("всего", f"{total} источник(ов)")
        ui.hint(f"запустить все: {PROGRAM} up --refresh")
        return 0
    return 1


def cmd_warp(args) -> int:
    ui.banner(__version__)
    ui.blank()

    if args.bootstrap:
        port = args.warp_port if args.warp_port != subscription.DEFAULT_WARP_PORT else warp_bootstrap.DEFAULT_BOOTSTRAP_PORT
        state = warp_bootstrap.start_bootstrap(prepare_home(args), port=port)
        ui.ok(f"WireGuard WARP запущен · 127.0.0.1:{port} · pid {state.pid}")
        ui.hint(f"подписка и узлы: {PROGRAM} up --warp --warp-port {port}")
        return 0

    if args.install:
        warp_native.install()
        ui.ok("warp-native установлен")
        ui.hint(f"проверка: {PROGRAM} warp --native · запуск цепочки: {PROGRAM} up --warp-native")
        return 0

    if args.warp_native:
        interface = args.warp_interface
        ui.line("interface", f"{interface} · WireGuard")
        ip, latency = warp_native.egress_ip(interface, timeout=args.timeout)
        location = "—"
        if not args.no_geo:
            details = warp_native.geo(ip, interface)
            location = " / ".join(bit for bit in (details.get("country"), details.get("city")) if bit) or "—"
        ui.ok(f"warp-native работает · выходной IP {ip} · {location} · {latency} мс")
        ui.hint(f"подписка и все узлы через интерфейс: sudo -E {PROGRAM} up --warp-native --refresh")
        return 0

    host, port = args.warp_host, args.warp_port
    ui.line("endpoint", f"{host}:{port} · SOCKS5")

    if not runner.port_open(host, port, timeout=2):
        ui.fail("WARP SOCKS5 недоступен")
        ui.hint("Cloudflare One Client: включите Local proxy mode на 127.0.0.1:40000")
        ui.hint("https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/configure/modes/#local-proxy-mode")
        ui.hint("На Debian/Ubuntu без аккаунта: sudo -E xray2socks warp --install")
        return 1

    result = probe.measure(port, proxy_host=host, timeout=args.timeout, with_geo=not args.no_geo)
    if not result.ok:
        ui.fail(probe.friendly_error(result.error))
        ui.hint("Порт открыт, но это не рабочий SOCKS5 WARP либо у WARP нет выхода в сеть")
        return 1

    ui.ok(f"WARP работает · выходной IP {result.ip} · {result.location} · {result.latency_ms} мс")
    ui.hint(f"подписка и все узлы через WARP: {PROGRAM} up --warp --refresh")
    return 0


def cmd_sources(args) -> int:
    home = prepare_home(args, create=False)
    saved = sources.load_sources(home)

    if getattr(args, "json", False):
        print(json.dumps([_source_json(source) for source in saved], ensure_ascii=False, indent=2))
        return 0

    ui.banner(__version__)
    ui.blank()
    if not saved:
        ui.warn("источники не добавлены")
        ui.hint(f"{PROGRAM} add <url|файл|vless://…>")
        return 1

    rows = []
    for index, source in enumerate(saved, start=1):
        updated = time.strftime("%d.%m %H:%M", time.localtime(source.updated_at)) if source.updated_at else "—"
        rows.append(
            [
                str(index),
                source.id,
                ui.truncate(source.name, 26),
                source.type_label,
                str(source.node_count),
                ui.truncate(source.display_location, 34),
                updated,
            ]
        )
    ui.table(
        ["#", "id", "имя", "тип", "узлов", "адрес", "обновлён"],
        rows,
        aligns=["right", "left", "left", "left", "right", "left", "left"],
    )
    ui.blank()
    ui.hint(f"удалить: {PROGRAM} remove <id|имя|#> · запустить все: {PROGRAM} up --refresh")
    return 0


def cmd_remove(args) -> int:
    home = prepare_home(args, create=False)
    ui.banner(__version__)
    ui.blank()

    if args.all:
        count = sources.clear_sources(home)
        ui.ok(f"удалено источников: {count}")
    else:
        if not args.identifier:
            raise SubscriptionError("укажите id/имя источника или --all")
        source = sources.remove_source(home, args.identifier)
        ui.ok(f"удалён: {source.name} ({source.id})")

    remaining = len(sources.load_sources(home))
    ui.line("осталось", f"{remaining} источник(ов)")
    if runner.running_state(home):
        ui.hint(f"применить к работающему прокси: {PROGRAM} up")
    return 0


# ------------------------------------------------------------------ the verbs
def cmd_up(args) -> int:
    home = prepare_home(args)
    ui.banner(__version__)
    ui.blank()

    fetch_options = _fetch_options(args, home)
    _require_warp(fetch_options)
    ui.line("User-Agent", fetch_options.resolved_user_agent)
    if fetch_options.hwid:
        ui.line("HWID", "включён · значение скрыто")

    for source, created in _register_up_sources(args, home, fetch_options):
        action = "добавлен" if created else "уже есть"
        ui.line(action, f"{source.name} · {source.node_count} узл. · {source.display_location}")

    collection = sources.load_collection(home, refresh=args.refresh, fetch_options=fetch_options)
    nodes = collection.nodes
    ui.line(
        "источники",
        f"{collection.healthy_sources}/{collection.source_count} · {len(nodes)} уникальных узл.",
    )
    if collection.duplicates:
        ui.line("дедупликация", f"убрано повторов: {collection.duplicates}")
    if collection.skipped_links:
        ui.warn(f"пропущено неподдерживаемых ссылок: {collection.skipped_links}")

    for report in collection.reports:
        if report.error:
            suffix = " — используется сохранённый кэш" if report.nodes else ""
            ui.warn(f"{report.source.name}: {report.error}{suffix}")

    if collection.source_count > 1:
        ui.blank()
        ui.table(
            ["источник", "тип", "узлов", "статус"],
            [
                [report.source.name, report.source.type_label, str(report.nodes), report.status]
                for report in collection.reports
            ],
            aligns=["left", "left", "right", "left"],
        )

    username, password = _parse_auth(getattr(args, "auth", None) or os.environ.get("XRAY2SOCKS_AUTH"))
    listen = _resolve_listen(args)
    public_mode = _public_mode(args)
    _validate_public_mode(args, username)
    if listen not in ("127.0.0.1", "localhost", "::1") and not username:
        ui.warn("прокси смотрит в сеть без пароля — добавьте --auth логин:пароль")

    options = config.Options(
        listen=listen,
        auto_port=args.auto_port,
        port_base=args.port_base,
        auto=not args.no_auto,
        udp=not args.no_udp,
        username=username,
        password=password,
        sniff=args.sniff,
        strategy=args.strategy,
        log_level=args.log_level,
        access_log=args.access_log,
        log_dir=home / "logs",
        warp_host=fetch_options.warp_host or None,
        warp_port=fetch_options.warp_port,
        warp_interface=fetch_options.warp_interface or None,
    )
    rendered = config.build(nodes, options)

    if args.dry_run:
        ui.line("порты", ", ".join(str(port) for port in rendered.ports))
        print()
        print(rendered.dumps())
        return 0

    config_path = rendered.write(home / CONFIG_FILE)
    ui.blank()
    ui.line("конфиг", str(config_path))

    progress = ui.Progress("xray")
    try:
        core_info = core.resolve(
            home,
            explicit=args.core,
            version=args.core_version,
            progress=progress,
        )
    finally:
        progress.finish()
    ui.line("ядро", core_info.display)

    valid, output = runner.check_config(core_info.path, config_path)
    if not valid:
        raise ProcessError("Xray отверг конфигурацию:\n" + (output or "без подробностей"))

    previous = runner.running_state(home)
    if previous:
        runner.stop(home)
        ui.line("перезапуск", f"pid {previous.pid} → новый процесс")

    state = runner.start(
        core_info.path,
        config_path,
        home,
        rendered.ports,
        listen=options.listen,
        version=core_info.version,
    )
    ui.line(
        "прокси",
        f"{ui.paint('запущен', 'green')} · pid {state.pid} · {len(rendered.ports)} порт(ов)",
    )
    _write_plan(home, rendered, collection.description)
    public_host = ""
    if public_mode:
        public_host = getattr(args, "public_host", "") or _detect_public_host() or "<IP-VDS>"

    ui.blank()
    _print_endpoints(rendered)

    if args.no_test:
        _print_usage(rendered, options, public_host=public_host)
        _print_hints()
        return 0

    ui.blank()
    ui.rule("проверка выходного IP")
    results = probe.measure_many(
        [endpoint.port for endpoint in rendered.endpoints],
        timeout=args.timeout,
        proxy_host=runner.probe_host(options.listen),
        auth=(username, password),
        with_geo=not args.no_geo,
    )
    _print_probe_results(results)

    good = [result for result in results if result.ok]
    ui.blank()
    if not good:
        ui.fail("ни один порт не ответил — смотрите logs/error.log")
        ui.hint(str(home / "logs" / "error.log"))
        return 1
    if len(good) < len(results):
        ui.warn(f"работают {len(good)} из {len(results)} портов")
    else:
        ui.ok(f"все {len(results)} портов отвечают")

    _print_usage(rendered, options, public_host=public_host)
    _print_hints()
    return 0


def cmd_down(args) -> int:
    home = prepare_home(args, create=False)
    ui.banner(__version__)
    ui.blank()
    if runner.stop(home):
        ui.ok("Xray остановлен")
    else:
        ui.warn("Xray не запущен")
    return 0


def cmd_restart(args) -> int:
    home = prepare_home(args, create=False)
    ui.banner(__version__)
    ui.blank()

    config_path = home / CONFIG_FILE
    if not config_path.exists():
        raise ProcessError(f"конфиг не найден ({config_path}) — запустите: {PROGRAM} up <url>")

    state = runner.running_state(home)
    if state:
        runner.stop(home)

    core_path = state.core if state and Path(state.core).exists() else None
    core_info = core.resolve(home, explicit=core_path, auto_install=True)
    config_ports, config_listen = _config_network(home)
    ports = config_ports or _plan_ports(home) or (state.ports if state else [])
    if not ports:
        raise ProcessError("неизвестны порты — запустите: " + PROGRAM + " up")

    listen = config_listen or (state.listen if state else "127.0.0.1")
    new_state = runner.start(core_info.path, config_path, home, ports, listen=listen, version=core_info.version)
    ui.line("ядро", core_info.display)
    ui.ok(f"перезапущен · pid {new_state.pid} · порты {', '.join(str(port) for port in ports)}")
    return 0


def cmd_status(args) -> int:
    home = prepare_home(args, create=False)
    ui.banner(__version__)
    ui.blank()

    state = runner.running_state(home)
    if state is None:
        stale = runner.load_state(home)
        if stale:
            ui.warn("процесс из state.json уже не работает (остановлен вручную?)")
        else:
            ui.warn("не запущен")
        ui.hint(f"поднять: {PROGRAM} up")
        return 1

    ui.ok(f"работает · {ui.human_duration(state.uptime)} · pid {state.pid}")
    if state.version:
        ui.line("ядро", f"Xray {state.version}")
    ui.line("конфиг", state.config)
    ui.line("логи", str(home / "logs"))

    rows = []
    for port in state.ports:
        alive = runner.port_open(state.listen, port)
        status = ui.paint("слушает", "green") if alive else ui.paint("молчит", "red")
        rows.append([str(port), status, f"socks5h://127.0.0.1:{port}"])
    ui.blank()
    ui.table(["порт", "статус", "адрес"], rows, aligns=["right", "left", "left"])

    errors = runner.tail_log(home / "logs" / "error.log", 5)
    if getattr(args, "logs", False) and errors:
        ui.blank()
        ui.rule("последние строки error.log")
        for entry in errors:
            print(f"  {ui.paint(entry, 'grey')}")
    return 0


def cmd_list(args) -> int:
    home = prepare_home(args, create=False)
    plan = _read_plan(home)

    if not plan:
        collection = sources.load_collection(home, refresh=False)
        rendered = config.build(collection.nodes, config.Options())
        plan = _endpoint_payload(rendered, collection.description)["endpoints"]  # type: ignore[assignment]

    selector = getattr(args, "source", "")
    if selector:
        plan = _filter_plan(plan, selector)

    if getattr(args, "json", False):
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return 0

    ui.banner(__version__)
    ui.blank()
    rows = []
    for index, item in enumerate(plan, start=1):
        label = str(item.get("label", ""))
        if item.get("role") == "auto":
            label = ui.paint("auto", "bcyan")
        source_label = str(item.get("source", "")) or ("все" if item.get("role") == "auto" else "—")
        source_count = len(item.get("sources", []))
        if source_count > 1:
            source_label += f" +{source_count - 1}"
        rows.append(
            [
                str(index),
                str(item.get("port", "")),
                ui.truncate(label, 30),
                ui.truncate(source_label, 18),
                str(item.get("server", "")) or "—",
                str(item.get("transport", "")) or "—",
            ]
        )
    ui.table(
        ["#", "порт", "узел", "источник", "сервер", "транспорт"],
        rows,
        aligns=["right", "right", "left", "left", "left", "left"],
    )
    ui.blank()
    if selector:
        ui.hint(f"показан источник: {selector} · полный список: {PROGRAM} list")
    else:
        ui.hint(f"SOCKS5: 127.0.0.1:{plan[0].get('port')} — «auto», остальные порты — конкретные узлы")
    return 0


def cmd_test(args) -> int:
    home = prepare_home(args, create=False)
    state = runner.running_state(home)
    config_ports, config_listen = _config_network(home)
    listen = config_listen if config_ports else (state.listen if state else "127.0.0.1")

    ports = list(getattr(args, "port", None) or [])
    if not ports:
        plan = _read_plan(home)
        selector = getattr(args, "source", "")
        if selector:
            plan = _filter_plan(plan, selector)
        ports = [int(item["port"]) for item in plan if isinstance(item.get("port"), int)]
    if not ports:
        ports = config_ports or (state.ports if state else [config.DEFAULT_AUTO_PORT])

    username, password = _parse_auth(os.environ.get("XRAY2SOCKS_AUTH"))
    if username is None:
        username, password = _config_credentials(home)
    timeout = float(getattr(args, "timeout", 12.0))

    results = probe.measure_many(
        ports,
        timeout=timeout,
        proxy_host=runner.probe_host(listen),
        auth=(username, password),
        with_geo=not getattr(args, "no_geo", False),
    )

    if getattr(args, "json", False):
        print(json.dumps([result.__dict__ for result in results], indent=2, ensure_ascii=False))
    else:
        if not getattr(args, "quiet", False):
            ui.banner(__version__)
            ui.blank()
        _print_probe_results(results, verbose=bool(getattr(args, "verbose", False)))

    return 0 if any(result.ok for result in results) else 1


def cmd_config(args) -> int:
    home = prepare_home(args, create=False)
    path = home / CONFIG_FILE
    if not path.exists():
        raise ProcessError(f"конфиг ещё не создан ({path}) — запустите: {PROGRAM} up <url>")

    if getattr(args, "show", False):
        print(path.read_text(encoding="utf-8"))
    else:
        ui.banner(__version__)
        ui.blank()
        ui.line("файл", str(path))
        ui.hint(f"посмотреть: {PROGRAM} config --show")
    return 0


def cmd_install_core(args) -> int:
    home = prepare_home(args)
    ui.banner(__version__)
    ui.blank()
    progress = ui.Progress("xray")
    try:
        info = core.install(
            home / "core",
            version=getattr(args, "version", None),
            progress=progress,
            force=bool(getattr(args, "force", False)),
        )
    finally:
        progress.finish()
    ui.ok(f"{info.display} → {info.path}")
    return 0


def cmd_version(args) -> int:
    print(f"{PROGRAM} {__version__}")
    print(f"  python {platform.python_version()} · {platform.system()} {platform.release()} · {platform.machine()}")
    print(f"  данные: {default_home()}")
    return 0


# ---------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description="Превращает подписку Xray/V2Ray (VLESS/VMess/Trojan) в локальные SOCKS5-прокси.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"{PROGRAM} {__version__}")
    parser.add_argument("--home", metavar="DIR", help="каталог данных (по умолчанию системный)")
    parser.add_argument("--no-color", action="store_true", help="отключить цвета")
    parser.add_argument("-q", "--quiet", action="store_true", help="только ошибки")

    subparsers = parser.add_subparsers(dest="command", metavar="команда")

    def add(name: str, aliases: Sequence[str], help_text: str, function) -> argparse.ArgumentParser:
        sub = subparsers.add_parser(
            name,
            aliases=list(aliases),
            help=help_text,
            description=help_text,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        # Global switches are also accepted after the subcommand. SUPPRESS keeps
        # the value parsed before the subcommand when they are not repeated.
        sub.add_argument("--home", metavar="DIR", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        sub.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        sub.add_argument("-q", "--quiet", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        sub.set_defaults(handler=function)
        return sub

    up = add(
        "up",
        ["start"],
        "подтянуть подписку, собрать конфиг и запустить SOCKS5",
        cmd_up,
    )
    up.add_argument("urls", nargs="*", metavar="URL", help="одна или несколько подписков/файлов/ссылок — добавятся в коллекцию")
    up.add_argument("--sub-file", metavar="PATH", action="append", help="файл со ссылками (можно несколько раз)")
    up.add_argument("--listen", metavar="ADDR", default=os.environ.get("XRAY2SOCKS_LISTEN", "127.0.0.1"),
                    help="адрес прослушивания (по умолчанию 127.0.0.1)")
    up.add_argument("--allow-lan", action="store_true", help="слушать 0.0.0.0 (нужен --auth!)")
    up.add_argument("--public", action="store_true", help="публичный VDS-режим: 0.0.0.0 + обязательный --auth")
    up.add_argument("--public-host", metavar="HOST", default="", help="внешний IP/домен VDS для подсказок клиентам")
    up.add_argument("--auto-port", type=int, default=config.DEFAULT_AUTO_PORT,
                    help="порт «авто» с балансировщиком (по умолчанию 1080)")
    up.add_argument("--port-base", type=int, default=config.DEFAULT_PORT_BASE,
                    help="первый порт конкретного узла (по умолчанию 1081)")
    up.add_argument("--no-auto", action="store_true", help="без порта-балансировщика")
    up.add_argument("--strategy", choices=config.STRATEGIES, default="leastLoad",
                    help="стратегия выбора узла для «авто» (по умолчанию leastLoad)")
    up.add_argument("--auth", metavar="USER:PASS", help="включить авторизацию SOCKS5")
    up.add_argument("--no-udp", action="store_true", help="не проксировать UDP")
    up.add_argument("--sniff", action="store_true", help="включить sniffing (HTTP/TLS/QUIC)")
    up.add_argument("--log-level", choices=config.LOG_LEVELS, default="warning")
    up.add_argument("--access-log", action="store_true", help="писать access.log")
    up.add_argument("--core", metavar="PATH", help="путь к своему бинарнику Xray")
    up.add_argument("--core-version", metavar="VER", help="скачать конкретную версию Xray")
    up.add_argument("--warp", action="store_true", help="подписка и узлы через WARP SOCKS5, затем через прокси")
    up.add_argument("--warp-native", action="store_true", help="Debian/Ubuntu: WARP через WireGuard-интерфейс без аккаунта")
    up.add_argument("--warp-interface", default=warp_native.DEFAULT_INTERFACE, metavar="IFACE", help=argparse.SUPPRESS)
    up.add_argument("--warp-host", default=subscription.DEFAULT_WARP_HOST, metavar="HOST", help="адрес WARP SOCKS5")
    up.add_argument("--warp-port", type=int, default=subscription.DEFAULT_WARP_PORT, metavar="PORT", help="порт WARP SOCKS5")
    up.add_argument("--user-agent", choices=list(subscription.USER_AGENT_PROFILES), default=subscription.DEFAULT_USER_AGENT,
                    help="User-Agent загрузки подписки: happ, incy, koalaclash или xray2socks")
    up.add_argument("--hwid", metavar="UUID|random", default="", help="x-hwid для Happ/Incy; random — создать и сохранить новый")
    up.add_argument("--refresh", action="store_true", help="перекачать все сохранённые подписки")
    up.add_argument("--no-test", action="store_true", help="не проверять выходной IP")
    up.add_argument("--no-geo", action="store_true", help="не запрашивать геоданные при проверке")
    up.add_argument("--timeout", type=float, default=12.0, help="таймаут проверки каждого порта")
    up.add_argument("--dry-run", action="store_true", help="только напечатать конфиг")

    adding = add("add", ["add-source"], "добавить одну или несколько подписок/файлов/ссылок", cmd_add)
    adding.add_argument("locations", nargs="+", metavar="SOURCE", help="URL, путь к файлу или vless/vmess/trojan-ссылка")
    adding.add_argument("--name", metavar="NAME", help="понятное имя (только для одного источника)")
    adding.add_argument("--warp", action="store_true", help="загрузить подписку через WARP SOCKS5")
    adding.add_argument("--warp-native", action="store_true", help="загрузить подписку через WireGuard-интерфейс warp")
    adding.add_argument("--warp-interface", default=warp_native.DEFAULT_INTERFACE, metavar="IFACE", help=argparse.SUPPRESS)
    adding.add_argument("--warp-host", default=subscription.DEFAULT_WARP_HOST, metavar="HOST", help=argparse.SUPPRESS)
    adding.add_argument("--warp-port", type=int, default=subscription.DEFAULT_WARP_PORT, metavar="PORT", help=argparse.SUPPRESS)
    adding.add_argument("--user-agent", choices=list(subscription.USER_AGENT_PROFILES), default=subscription.DEFAULT_USER_AGENT,
                        help="User-Agent: happ, incy, koalaclash или xray2socks")
    adding.add_argument("--hwid", metavar="UUID|random", default="", help="x-hwid для Happ/Incy; random — создать и сохранить новый")

    warp = add("warp", [], "проверить WARP или установить account-free warp-native", cmd_warp)
    warp.add_argument("--bootstrap", action="store_true", help="поднять account-free WireGuard SOCKS5 на 127.0.0.1:40001")
    warp.add_argument("--install", action="store_true", help="Debian/Ubuntu: установить distillium/warp-native (нужен root)")
    warp.add_argument("--warp-native", "--native", action="store_true", help="проверить выход через WireGuard-интерфейс warp")
    warp.add_argument("--warp-interface", default=warp_native.DEFAULT_INTERFACE, metavar="IFACE", help="имя WARP-интерфейса")
    warp.add_argument("--warp-host", default=subscription.DEFAULT_WARP_HOST, metavar="HOST", help="адрес WARP SOCKS5")
    warp.add_argument("--warp-port", type=int, default=subscription.DEFAULT_WARP_PORT, metavar="PORT", help="порт WARP SOCKS5")
    warp.add_argument("--timeout", type=float, default=12.0, help="таймаут проверки")
    warp.add_argument("--no-geo", action="store_true", help="не запрашивать геоданные")

    listing_sources = add("sources", ["configs"], "показать сохранённые источники", cmd_sources)
    listing_sources.add_argument("--json", action="store_true", help="машиночитаемый вывод без секретов")

    removing = add("remove", ["rm", "delete"], "удалить источник из коллекции", cmd_remove)
    removing.add_argument("identifier", nargs="?", help="id, имя или номер из `sources`")
    removing.add_argument("--all", action="store_true", help="удалить все источники")

    down = add("down", ["stop"], "остановить прокси", cmd_down)
    down.add_argument("-n", "--lines", type=int, default=0, help=argparse.SUPPRESS)

    restart = add("restart", [], "перезапустить на текущем конфиге", cmd_restart)
    restart.add_argument("-n", "--lines", type=int, default=0, help=argparse.SUPPRESS)

    status = add("status", ["st"], "показать состояние прокси", cmd_status)
    status.add_argument("--logs", action="store_true", help="показать хвост error.log")

    listing = add("list", ["ls"], "показать узлы и их локальные порты", cmd_list)
    listing.add_argument("--source", metavar="NAME", help="только узлы указанного источника")
    listing.add_argument("--json", action="store_true", help="машиночитаемый вывод")

    testing = add("test", ["check"], "проверить выходной IP на портах", cmd_test)
    testing.add_argument("--port", type=int, action="append", help="порт (можно несколько раз)")
    testing.add_argument("--source", metavar="NAME", help="проверить порты указанного источника")
    testing.add_argument("--timeout", type=float, default=12.0, help="таймаут проверки, секунды")
    testing.add_argument("--no-geo", action="store_true", help="не запрашивать геоданные")
    testing.add_argument("--verbose", action="store_true", help="полные тексты ошибок")
    testing.add_argument("--json", action="store_true", help="машиночитаемый вывод")

    cfg = add("config", ["cfg"], "путь к сгенерированному конфигу", cmd_config)
    cfg.add_argument("--show", action="store_true", help="напечатать JSON")

    install = add("install-core", ["install"], "скачать или обновить Xray-core", cmd_install_core)
    install.add_argument("--version", metavar="VER", help="конкретная версия, например 26.11.9")
    install.add_argument("--force", action="store_true", help="переустановить принудительно")

    add("version", [], "версия и окружение", cmd_version)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    _prepare_streams()
    parser = build_parser()
    args = parser.parse_args(argv)

    ui.configure(color=False if getattr(args, "no_color", False) else None, quiet=bool(getattr(args, "quiet", False)))

    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 2

    try:
        return int(handler(args) or 0)
    except KeyboardInterrupt:
        ui.blank()
        ui.warn("прервано")
        return 130
    except Xray2SocksError as exc:
        ui.blank()
        ui.fail(str(exc))
        return 1
    except BrokenPipeError:  # pragma: no cover - piped output
        return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
