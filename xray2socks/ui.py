"""Small terminal UI layer: colours, tables, banners, progress."""

from __future__ import annotations

import os
import shutil
import sys
import unicodedata
from typing import Iterable, Optional, Sequence

RESET = "\033[0m"

STYLES = {
    "bold": "\033[1m",
    "dim": "\033[2m",
    "italic": "\033[3m",
    "underline": "\033[4m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "white": "\033[37m",
    "grey": "\033[90m",
    "bred": "\033[91m",
    "bgreen": "\033[92m",
    "byellow": "\033[93m",
    "bcyan": "\033[96m",
    "bmagenta": "\033[95m",
}

GLYPH_OK = "✓"
GLYPH_WARN = "!"
GLYPH_FAIL = "✗"
GLYPH_STEP = "›"
GLYPH_DOT = "·"

_REGIONAL_FIRST = 0x1F1E6
_REGIONAL_LAST = 0x1F1FF


class Theme:
    """Global rendering switches."""

    color = False
    quiet = False


# --------------------------------------------------------------------- colour
def _supports_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if os.name == "nt":
        return _enable_windows_ansi()
    return True


def _enable_windows_ansi() -> bool:
    if not sys.platform.startswith("win"):
        return True
    if os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM"):
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        for handle_id in (-11, -12):  # stdout, stderr
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                return False
            if not kernel32.SetConsoleMode(handle, mode.value | 0x0004):  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
                return False
        return True
    except Exception:  # pragma: no cover - non-console stdout
        return False


def configure(color: Optional[bool] = None, quiet: bool = False) -> None:
    """Configure the module-wide theme."""
    Theme.quiet = quiet
    Theme.color = _supports_color(sys.stdout) if color is None else bool(color)


def paint(text: str, *styles: str) -> str:
    """Wrap ``text`` in ANSI styles (no-op when colour is disabled)."""
    if not Theme.color or not styles:
        return text
    prefix = "".join(STYLES.get(style, "") for style in styles)
    if not prefix:
        return text
    return f"{prefix}{text}{RESET}"


def strip_ansi(text: str) -> str:
    out = []
    skip = False
    for char in text:
        if skip:
            if char == "m":
                skip = False
            continue
        if char == "\033":
            skip = True
            continue
        out.append(char)
    return "".join(out)


# ---------------------------------------------------------------------- width
def cell_width(text: str) -> int:
    """Display width of ``text``, counting emoji and wide glyphs as two columns."""
    plain = strip_ansi(text)
    width = 0
    index = 0
    length = len(plain)
    while index < length:
        char = plain[index]
        code = ord(char)
        if code == 0x200D:  # zero width joiner
            index += 1
            continue
        if 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:  # variation selectors
            index += 1
            continue
        if unicodedata.combining(char):
            index += 1
            continue
        if (
            _REGIONAL_FIRST <= code <= _REGIONAL_LAST
            and index + 1 < length
            and _REGIONAL_FIRST <= ord(plain[index + 1]) <= _REGIONAL_LAST
        ):
            width += 2  # a flag emoji is two regional indicators, still two columns
            index += 2
            continue
        if code >= 0x1F000 or 0x2600 <= code <= 0x27BF or 0x2B00 <= code <= 0x2BFF or unicodedata.east_asian_width(char) in ("W", "F"):
            width += 2
        else:
            width += 1
        index += 1
    return width


def pad(text: str, width: int, align: str = "left") -> str:
    gap = width - cell_width(text)
    if gap <= 0:
        return text
    if align == "right":
        return " " * gap + text
    if align == "center":
        left = gap // 2
        return " " * left + text + " " * (gap - left)
    return text + " " * gap


def truncate(text: str, width: int, ellipsis: str = "…") -> str:
    if cell_width(text) <= width:
        return text
    plain = strip_ansi(text)
    if width <= 1:
        return ellipsis
    kept = ""
    for char in plain:
        if cell_width(kept + char) > width - 1:
            break
        kept += char
    return kept + ellipsis


# --------------------------------------------------------------------- output
def echo(text: str = "") -> None:
    if not Theme.quiet:
        print(text)


def line(label: str, value: str = "", label_width: int = 12) -> None:
    """``label   value`` with a dim label column."""
    if Theme.quiet:
        return
    painted_label = paint(pad(label + " ", label_width), "grey")
    print(f"  {painted_label}{value}")


def step(text: str) -> None:
    if not Theme.quiet:
        print(f"  {paint(GLYPH_STEP, 'cyan')} {text}")


def ok(text: str) -> None:
    if not Theme.quiet:
        print(f"  {paint(GLYPH_OK, 'green')} {text}")


def warn(text: str) -> None:
    if not Theme.quiet:
        print(f"  {paint(GLYPH_WARN, 'yellow')} {text}")


def fail(text: str) -> None:
    """Errors always go to stderr, even in quiet mode."""
    print(f"  {paint(GLYPH_FAIL, 'red')} {text}", file=sys.stderr)


def hint(text: str) -> None:
    if not Theme.quiet:
        print(f"    {paint(text, 'grey')}")


def rule(title: str = "", width: int = 58) -> None:
    if Theme.quiet:
        return
    if title:
        caption = f" {title} "
        remaining = max(0, width - cell_width(caption) - 2)
        print(f"  {paint('─' * 2, 'grey')}{paint(caption, 'grey')}{paint('─' * remaining, 'grey')}")
    else:
        print(f"  {paint('─' * width, 'grey')}")


def blank() -> None:
    if not Theme.quiet:
        print()


# ---------------------------------------------------------------------- table
def table(
    headers: Sequence[str],
    rows: Iterable[Sequence[str]],
    aligns: Optional[Sequence[str]] = None,
    indent: str = "  ",
) -> None:
    """Render a simple aligned table with a dim header rule."""
    if Theme.quiet:
        return
    rows = [list(row) for row in rows]
    columns = len(headers)
    aligns = list(aligns or ["left"] * columns)

    widths = [cell_width(headers[i]) for i in range(columns)]
    for row in rows:
        for i in range(columns):
            cell = row[i] if i < len(row) else ""
            widths[i] = max(widths[i], cell_width(cell))

    header = indent + "  ".join(
        paint(pad(headers[i], widths[i], aligns[i]), "grey") for i in range(columns)
    )
    print(header.rstrip())
    print(indent + paint("─" * (sum(widths) + 2 * (columns - 1)), "grey"))
    for row in rows:
        cells = []
        for i in range(columns):
            cell = row[i] if i < len(row) else ""
            cells.append(pad(cell, widths[i], aligns[i]))
        print((indent + "  ".join(cells)).rstrip())


# --------------------------------------------------------------------- banner
def banner(version: str) -> None:
    if Theme.quiet:
        return
    print()
    print(f"  {paint('◆', 'bcyan')} {paint('xray2socks', 'bold', 'cyan')} {paint(version, 'grey')}")
    print(f"    {paint('подписка → локальные SOCKS5-прокси', 'grey')}")
    print(f"  {paint('─' * 54, 'grey')}")


# ------------------------------------------------------------------ utilities
def human_size(size: float) -> str:
    units = ("Б", "КБ", "МБ", "ГБ")
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == "Б" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} ГБ"


def human_duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds} с"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} мин {sec:02d} с"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} ч {minutes:02d} мин"
    days, hours = divmod(hours, 24)
    return f"{days} д {hours:02d} ч"


def terminal_width(default: int = 80) -> int:
    try:
        return shutil.get_terminal_size((default, 24)).columns
    except OSError:  # pragma: no cover
        return default


class Progress:
    """Single-line progress bar used while downloading Xray.

    Outside a real terminal (pipes, CI) it stays silent and prints one summary
    line instead of a wall of carriage returns.
    """

    def __init__(self, label: str = "загрузка", width: int = 26) -> None:
        self.label = label
        self.width = width
        self._active = False
        self._interactive = bool(getattr(sys.stdout, "isatty", lambda: False)()) and not Theme.quiet
        self._done = 0
        self._total = 0

    def __call__(self, done: int, total: int) -> None:
        self._done, self._total = done, total
        if not self._interactive:
            return
        ratio = (done / total) if total else 0.0
        ratio = min(1.0, max(0.0, ratio))
        filled = round(ratio * self.width)
        bar = paint("█" * filled, "cyan") + paint("░" * (self.width - filled), "grey")
        sizes = f"{human_size(done)}" if not total else f"{human_size(done)} / {human_size(total)}"
        sys.stdout.write(f"\r  {self.label} {bar} {ratio * 100:5.1f}%  {paint(sizes, 'grey')} ")
        sys.stdout.flush()
        self._active = True

    def finish(self) -> None:
        if self._active:
            sys.stdout.write("\r" + " " * 72 + "\r")
            sys.stdout.flush()
            self._active = False
        elif self._done and not Theme.quiet:
            print(f"  {paint(self.label, 'grey')} {paint('скачан', 'grey')} · {human_size(self._done)}")

