"""Tests for the pure-python terminal layer (widths, padding, formatting)."""

from __future__ import annotations

from xray2socks import ui


def test_cell_width_ascii():
    assert ui.cell_width("abc") == 3
    assert ui.cell_width("") == 0


def test_cell_width_flags():
    # A flag is two regional indicators but occupies two terminal columns.
    assert ui.cell_width("🇳🇱") == 2
    assert ui.cell_width("🇳🇱 NL") == 5


def test_cell_width_emoji_and_wide():
    assert ui.cell_width("⚡") == 2
    assert ui.cell_width("日本語") == 6


def test_pad_uses_display_width():
    assert ui.pad("🇳🇱", 4) == "🇳🇱  "
    assert ui.pad("abc", 5) == "abc  "
    assert ui.pad("abc", 5, "right") == "  abc"
    assert ui.pad("abc", 3) == "abc"


def test_truncate():
    assert ui.truncate("abcdef", 4) == "abc…"
    assert ui.truncate("abc", 10) == "abc"


def test_paint_and_strip():
    ui.Theme.color = True
    try:
        painted = ui.paint("hello", "red", "bold")
        assert painted != "hello"
        assert ui.strip_ansi(painted) == "hello"
        assert ui.cell_width(painted) == 5
    finally:
        ui.Theme.color = False


def test_paint_without_color():
    ui.Theme.color = False
    assert ui.paint("hello", "red") == "hello"


def test_human_size():
    assert ui.human_size(0) == "0 Б"
    assert ui.human_size(1536) == "1.5 КБ"
    assert ui.human_size(3 * 1024 * 1024) == "3.0 МБ"


def test_human_duration():
    assert ui.human_duration(45) == "45 с"
    assert ui.human_duration(65) == "1 мин 05 с"
    assert ui.human_duration(3700) == "1 ч 01 мин"
    assert ui.human_duration(90000) == "1 д 01 ч"


def test_table_layout(capsys):
    ui.configure(color=False, quiet=False)
    ui.table(["номер", "узел"], [["1", "🇳🇱 Нидерланды"], ["2", "Германия"]])

    lines = capsys.readouterr().out.rstrip("\n").splitlines()
    assert len(lines) == 4  # header + rule + two rows
    assert lines[0].strip().startswith("номер")
    assert lines[1].strip().startswith("─")
    # Обе строки данных начинают вторую колонку в одной позиции,
    # несмотря на разную ширину emoji-флага и текста.
    assert lines[2].index("🇳🇱") == lines[3].index("Германия")
    assert lines[2].index("🇳🇱") == lines[0].index("узел")
