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
from urllib.parse import urlsplit

from . import __version__, config, core, probe, runner, subscription, ui
from .errors import ProcessError, SubscriptionError, Xray2SocksError
from .models import Node

PROGRAM = "xray2socks"

CONFIG_FILE = "config.json"
PLAN_FILE = "plan.json"
SUB_FILE = "subscription.txt"
SUB_URL_FILE = "subscription.url"
LINKS_FILE = "subscription.links.txt"

EPILOG = """\
примеры:
  xray2socks up https://sub.example.com/AbCdEf   # подписка → локальные SOCKS5
  xray2socks up                                 # поднять из сохранённой подписки
  xray2socks up --refresh                       # перекачать подписку и перезапустить
  xray2socks list                               # узлы и порты
  xray2socks test                               # выходной IP на каждом порту
  xray2socks status                             # что запущено и как долго
  xray2socks down                               # остановить
  xray2socks up --allow-lan --auth user:pass    # доступ из локальной сети с паролем
  xray2socks install-core                       # скачать/обновить Xray-core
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


def _host_of(url: str) -> str:
    if not url:
        return ""
    if "://" not in url:
        return url
    return urlsplit(url).hostname or url


def _read_cached_url(home: Path) -> str:
    path = home / SUB_URL_FILE
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _cache_body(home: Path, body: str, url: str = "") -> None:
    (home / SUB_FILE).write_text(body, encoding="utf-8")
    if url:
        (home / SUB_URL_FILE).write_text(url + "\n", encoding="utf-8")
    with contextlib.suppress(SubscriptionError):
        (home / LINKS_FILE).write_text(subscription.decode(body) + "\n", encoding="utf-8")


def _load_nodes(args, home: Path) -> Tuple[List[Node], List[Tuple[str, str]], str]:
    """Return ``(nodes, skipped, source_description)``."""
    url = getattr(args, "url", None) or os.environ.get("XRAY2SOCKS_SUB")
    sub_file = getattr(args, "sub_file", None)
    refresh = bool(getattr(args, "refresh", False))

    if sub_file:
        path = Path(sub_file).expanduser()
        try:
            body = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise SubscriptionError(f"не удалось прочитать {path}: {exc}") from exc
        _cache_body(home, body)
        nodes, skipped = subscription.parse_links(body)
        return nodes, skipped, f"файл {path.name}"

    if not url and refresh:
        url = _read_cached_url(home)
        if not url:
            raise SubscriptionError("нечего обновлять: сначала укажите ссылку на подписку")

    if url:
        body = subscription.fetch(url)
        _cache_body(home, body, url)
        nodes, skipped = subscription.parse_links(body)
        return nodes, skipped, _host_of(url)

    cached = home / SUB_FILE
    if cached.exists():
        body = cached.read_text(encoding="utf-8", errors="replace")
        nodes, skipped = subscription.parse_links(body)
        host = _host_of(_read_cached_url(home))
        return nodes, skipped, f"кэш{f' · {host}' if host else ''}"

    raise SubscriptionError(
        "подписка не найдена. Укажите ссылку, например:\n"
        f"    {PROGRAM} up https://sub.example.com/XXXXXX"
    )


def _parse_auth(raw: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    if not raw:
        return None, None
    user, separator, password = raw.partition(":")
    if not separator or not user or not password:
        raise Xray2SocksError("--auth ожидает формат ЛОГИН:ПАРОЛЬ")
    return user, password


def _resolve_listen(args) -> str:
    listen = getattr(args, "listen", None) or "127.0.0.1"
    if getattr(args, "allow_lan", False) and listen in ("127.0.0.1", "localhost"):
        listen = "0.0.0.0"
    return listen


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
    endpoints = payload.get("endpoints")
    return [item for item in endpoints if isinstance(item, dict)] if isinstance(endpoints, list) else []


def _plan_ports(home: Path) -> List[int]:
    ports: List[int] = []
    for item in _read_plan(home):
        port = item.get("port")
        if isinstance(port, int):
            ports.append(port)
    return sorted(set(ports))


def _config_credentials(home: Path) -> Tuple[Optional[str], Optional[str]]:
    """Read SOCKS5 credentials back from the generated config."""
    try:
        payload = json.loads((home / CONFIG_FILE).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, None
    for inbound in payload.get("inbounds", []):
        accounts = (inbound.get("settings") or {}).get("accounts") or []
        if accounts and isinstance(accounts[0], dict):
            return accounts[0].get("user"), accounts[0].get("pass")
    return None, None


# ------------------------------------------------------------------ rendering
def _print_endpoints(rendered: config.Rendered, home: Path) -> None:
    rows = []
    for endpoint in rendered.endpoints:
        node = endpoint.node
        if endpoint.role == "auto":
            rows.append(
                [
                    str(endpoint.port),
                    ui.paint("auto", "bcyan"),
                    ui.paint("самый быстрый из узлов", "grey"),
                    "—",
                    "—",
                ]
            )
        elif node is not None:
            rows.append(
                [
                    str(endpoint.port),
                    ui.truncate(node.label, 30),
                    node.server,
                    node.transport,
                    node.sni or "—",
                ]
            )
    ui.table(["порт", "узел", "сервер", "транспорт", "SNI"], rows, aligns=["right", "left", "left", "left", "left"])


def _print_probe_results(results: Sequence[probe.ProbeResult]) -> None:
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
            rows.append([str(result.port), ui.paint("недоступен", "red"), ui.truncate(result.error, 40), "—"])
    ui.table(["порт", "выходной IP", "страна", "задержка"], rows, aligns=["right", "left", "left", "right"])


def _print_usage(rendered: config.Rendered, options: config.Options) -> None:
    ports = rendered.ports
    first = ports[0]
    span = f"{first}" if len(ports) == 1 else f"{first} … {ports[-1]}"
    auth_note = "с логином и паролем" if options.username else "без авторизации"
    ui.blank()
    ui.line("SOCKS5", f"{ui.paint('127.0.0.1', 'bold')}:{span} ({auth_note})", label_width=8)
    if options.listen not in ("127.0.0.1", "localhost"):
        ui.line("из сети", f"{options.listen}:{span}", label_width=8)

    if options.username:
        credentials = f"{options.username}:{options.password}@"
        ui.hint(f"curl --socks5 {credentials}127.0.0.1:{first} https://ifconfig.me")
        ui.hint(f"браузер: 127.0.0.1:{first} · логин {options.username} · пароль {options.password}")
    else:
        ui.hint(f"curl --socks5-hostname 127.0.0.1:{first} https://ifconfig.me")
        ui.hint(f"браузер/Telegram: socks5h://127.0.0.1:{first} (DNS — через прокси)")


def _print_hints() -> None:
    ui.blank()
    ui.line("дальше", f"{PROGRAM} status · {PROGRAM} test · {PROGRAM} down", label_width=8)


# ------------------------------------------------------------------ the verbs
def cmd_up(args) -> int:
    home = prepare_home(args)
    ui.banner(__version__)
    ui.blank()

    nodes, skipped, source = _load_nodes(args, home)
    ui.line("подписка", f"{len(nodes)} узл. · {source}")

    if skipped:
        ui.warn(f"пропущено неподдерживаемых ссылок: {len(skipped)}")

    username, password = _parse_auth(getattr(args, "auth", None))
    listen = _resolve_listen(args)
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
    )
    rendered = config.build(nodes, options)

    if args.dry_run:
        ui.line("порты", ", ".join(str(port) for port in rendered.ports))
        print()
        print(rendered.dumps())
        return 0

    config_path = rendered.write(home / CONFIG_FILE)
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
    _write_plan(home, rendered, source)

    ui.blank()
    _print_endpoints(rendered, home)

    if args.no_test:
        _print_usage(rendered, options)
        _print_hints()
        return 0

    ui.blank()
    ui.rule("проверка выходного IP")
    results = probe.measure_many(
        [endpoint.port for endpoint in rendered.endpoints],
        auth=(username, password),
        with_geo=True,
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

    _print_usage(rendered, options)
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

    core_info = core.resolve(home, explicit=state.core if state else None, auto_install=True)
    ports = _plan_ports(home) or (state.ports if state else [])
    if not ports:
        raise ProcessError("неизвестны порты — запустите: " + PROGRAM + " up")

    listen = state.listen if state else "127.0.0.1"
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
        cached = home / SUB_FILE
        if not cached.exists():
            raise SubscriptionError(f"нет данных. Запустите: {PROGRAM} up <url>")
        nodes, _, _ = _load_nodes(argparse.Namespace(url=None, sub_file=None, refresh=False), home)
        rendered = config.build(nodes, config.Options())
        plan = _endpoint_payload(rendered, "кэш")["endpoints"]  # type: ignore[assignment]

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
        rows.append(
            [
                str(index),
                str(item.get("port", "")),
                ui.truncate(label, 34),
                str(item.get("server", "")) or "—",
                str(item.get("transport", "")) or "—",
            ]
        )
    ui.table(["#", "порт", "узел", "сервер", "транспорт"], rows, aligns=["right", "right", "left", "left", "left"])
    ui.blank()
    ui.hint(f"SOCKS5: 127.0.0.1:{plan[0].get('port')} — «auto», остальные порты — конкретные узлы")
    return 0


def cmd_test(args) -> int:
    home = prepare_home(args, create=False)
    ports = list(getattr(args, "port", None) or [])
    if not ports:
        ports = _plan_ports(home)
    if not ports:
        state = runner.running_state(home)
        ports = state.ports if state else [config.DEFAULT_AUTO_PORT]

    username, password = _parse_auth(os.environ.get("XRAY2SOCKS_AUTH"))
    if username is None:
        username, password = _config_credentials(home)
    timeout = float(getattr(args, "timeout", 12.0))

    results = probe.measure_many(
        ports,
        timeout=timeout,
        auth=(username, password),
        with_geo=not getattr(args, "no_geo", False),
    )

    if getattr(args, "json", False):
        print(json.dumps([result.__dict__ for result in results], indent=2, ensure_ascii=False))
    else:
        if not getattr(args, "quiet", False):
            ui.banner(__version__)
            ui.blank()
        _print_probe_results(results)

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
    up.add_argument("url", nargs="?", help="ссылка на подписку (http/https/file)")
    up.add_argument("--sub-file", metavar="PATH", help="файл со ссылками вместо подписки")
    up.add_argument("--listen", metavar="ADDR", default=os.environ.get("XRAY2SOCKS_LISTEN", "127.0.0.1"),
                    help="адрес прослушивания (по умолчанию 127.0.0.1)")
    up.add_argument("--allow-lan", action="store_true", help="слушать 0.0.0.0 (нужен --auth!)")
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
    up.add_argument("--refresh", action="store_true", help="перекачать сохранённую подписку")
    up.add_argument("--no-test", action="store_true", help="не проверять выходной IP")
    up.add_argument("--dry-run", action="store_true", help="только напечатать конфиг")

    down = add("down", ["stop"], "остановить прокси", cmd_down)
    down.add_argument("-n", "--lines", type=int, default=0, help=argparse.SUPPRESS)

    restart = add("restart", [], "перезапустить на текущем конфиге", cmd_restart)
    restart.add_argument("-n", "--lines", type=int, default=0, help=argparse.SUPPRESS)

    status = add("status", ["st"], "показать состояние прокси", cmd_status)
    status.add_argument("--logs", action="store_true", help="показать хвост error.log")

    listing = add("list", ["ls"], "показать узлы и их локальные порты", cmd_list)
    listing.add_argument("--json", action="store_true", help="машиночитаемый вывод")

    testing = add("test", ["check"], "проверить выходной IP на портах", cmd_test)
    testing.add_argument("--port", type=int, action="append", help="порт (можно несколько раз)")
    testing.add_argument("--timeout", type=float, default=12.0, help="таймаут проверки, секунды")
    testing.add_argument("--no-geo", action="store_true", help="не запрашивать геоданные")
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
