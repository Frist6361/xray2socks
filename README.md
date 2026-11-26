# xray2socks

**Подписка → локальные SOCKS5-прокси. Одна команда, ноль зависимостей.**

`xray2socks` забирает вашу подписку Xray/V2Ray, поднимает [Xray-core](https://github.com/XTLS/Xray-core)
и открывает локальные SOCKS5-порты: один «умный» порт, который сам выбирает самый быстрый узел,
и отдельный порт на каждый сервер из подписки.

```
pip install xray2socks
xray2socks up https://sub.example.com/AbCdEf
# → SOCKS5 127.0.0.1:1080 (авто) · 1081, 1082, … (конкретные узлы)
```

---

## Возможности

- **VLESS + Reality / TLS / XTLS-Vision**, **VMess**, **Trojan**; транспорты `tcp`, `ws`, `grpc`, `httpupgrade`, `xhttp`.
- **Порт на каждый узел** — переключайте страну простой сменой порта в приложении.
- **Порт `auto`** — балансировщик Xray (`leastLoad` или `random`) с фоновым мониторингом узлов.
- **Xray скачивается сам**: Windows / Linux / macOS, x86_64 / ARM64, проверка SHA-256 архива.
- **Проверка выходного IP** и геолокации на каждом порту — собственная реализация SOCKS5 + HTTPS на stdlib, даже `curl` не нужен.
- **UDP-over-SOCKS5**, опциональная авторизация логином/паролем, sniffing по желанию.
- **Только стандартная библиотека Python** (3.9+). Ни одной обязательной зависимости.
- Красивая таблица узлов, флаги стран, цвета, `--json` для скриптов, `--quiet` для cron.

## Быстрый старт

Нужен **Python 3.9+**. Xray ставить не нужно — утилита скачает его сама при первом запуске.

```bash
# вариант 1: из PyPI
pip install xray2socks

# вариант 2: из репозитория
git clone https://github.com/your-name/xray2socks.git
cd xray2socks
pip install .

# вариант 3: вообще без установки
python -m xray2socks --help
```

Запуск:

```bash
xray2socks up https://sub.example.com/AbCdEf
```

Вывод:

```
  ◆ xray2socks 0.1.0
    подписка → локальные SOCKS5-прокси
  ──────────────────────────────────────────────────────

  подписка    4 узл. · sub.example.com
  конфиг      …\xray2socks\config.json
  ядро        Xray 26.11.9
  прокси      запущен · pid 20000 · 5 порт(ов)

  порт  узел              сервер              транспорт      SNI
  ────────────────────────────────────────────────────────────────────────
  1080  auto              самый быстрый из узлов
  1081  🇳🇱 Нидерланды    203.0.113.10:443    TCP · Reality  cdn.example.com
  1082  🇵🇱 Польша        203.0.113.10:8443   TCP · Reality  cdn.example.com
  1083  🇩🇪 Германия      203.0.113.10:10443  TCP · Reality  cdn.example.com
  1084  🇫🇮 Финляндия     203.0.113.10:12443  TCP · Reality  cdn.example.com

  порт  выходной IP      страна                    задержка
  ──────────────────────────────────────────────────────────
  1080  198.51.100.122  Germany / Frankfurt        963 мс
  1081  198.51.100.111    Netherlands / Amsterdam    938 мс

  SOCKS5  127.0.0.1:1080 … 1084 (без авторизации)
    curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

Прокси работает в фоне. Остановка: `xray2socks down`.

## Порты

| Порт | Что это |
|------|---------|
| `1080` | **auto** — Xray сам выбирает узел (стратегия `leastLoad`, мониторинг каждые 3 мин) |
| `1081` | первый узел подписки |
| `1082` | второй узел подписки |
| … | и так далее |

Порты меняются флагами `--auto-port` и `--port-base`. Если в подписке один узел — он слушает сразу `1080`, без балансировщика.

## Команды

| Команда | Назначение |
|---------|------------|
| `up [URL]` (`start`) | подтянуть подписку, собрать конфиг, запустить прокси |
| `down` (`stop`) | остановить |
| `restart` | перезапустить на текущем конфиге |
| `status` (`st`) | состояние, аптайм, порты; `--logs` — хвост error.log |
| `list` (`ls`) | таблица узлов и портов; `--json` |
| `test` (`check`) | выходной IP / страна / задержка по портам; `--port`, `--json` |
| `config` (`cfg`) | путь к сгенерированному конфигу; `--show` — печать JSON |
| `install-core` | скачать / обновить Xray (`--version`, `--force`) |
| `version` | версия и окружение |

Повторный `up` без аргументов использует сохранённую подписку; `up --refresh` — перекачивает её по сохранённой ссылке.

## Полезные сценарии

**Обновить подписку и перезапустить:**

```bash
xray2socks up --refresh
```

**Свои порты, без «авто», с авторизацией:**

```bash
xray2socks up https://sub.example.com/AbCdEf \
  --no-auto --port-base 1091 --auth user:secret
```

**Доступ с телефона / другого компьютера в локальной сети:**

```bash
xray2socks up --allow-lan --auth user:secret
# на другом устройстве: socks5://<IP-этого-компьютера>:1080
```

> ⚠️ Не выставляйте прокси в сеть без `--auth`. Открытый SOCKS5 на `0.0.0.0` — это публичный прокси.

**Подписка из файла, только посмотреть конфиг:**

```bash
xray2socks up --sub-file links.txt --dry-run
```

**Свой бинарник Xray:**

```bash
xray2socks up --core /opt/xray/xray        # или переменная XRAY2SOCKS_XRAY
```

**JSON для автоматизации:**

```bash
xray2socks list --json
xray2socks test --json --no-geo
```

## Подключение приложений

SOCKS5-хост `127.0.0.1`, порт `1080` (или порт нужного узла).

```bash
# curl — DNS тоже через прокси (socks5-hostname):
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me

# с авторизацией:
curl --socks5 user:secret@127.0.0.1:1080 https://ifconfig.me
```

```python
# Python: pip install requests[socks]
import requests
proxies = {"http": "socks5h://127.0.0.1:1080", "https": "socks5h://127.0.0.1:1080"}
print(requests.get("https://ifconfig.me", proxies=proxies).text)
```

- **Telegram Desktop**: Настройки → Продвинутые → Тип соединения → SOCKS5 → `127.0.0.1`, `1080`.
- **Браузер**: SOCKS5 `127.0.0.1:1080`, включить «проксировать DNS» (это и есть `socks5h`).
- **Любой другой софт**: указывайте `socks5h://127.0.0.1:1080`, чтобы домены резолвились на удалённой стороне.

## Где лежат файлы

| | Каталог данных |
|---|---|
| Windows | `%LOCALAPPDATA%\xray2socks` |
| Linux | `~/.local/share/xray2socks` (или `$XDG_DATA_HOME`) |
| macOS | `~/Library/Application Support/xray2socks` |

Внутри: `config.json`, `plan.json`, `state.json`, `subscription.*`, `logs/`, `core/` (бинарник Xray).
Переопределяется флагом `--home DIR` или переменной `XRAY2SOCKS_HOME`.

Переменные окружения: `XRAY2SOCKS_SUB` (ссылка), `XRAY2SOCKS_HOME`, `XRAY2SOCKS_XRAY` (путь к ядру),
`XRAY2SOCKS_AUTH` (`user:pass` для `test`), `NO_COLOR` / `FORCE_COLOR`.

## Если что-то не работает

1. **`xray2socks status --logs`** — аптайм, порты и последние ошибки Xray.
2. **`xray2socks test`** — какие узлы реально отвечают. Узел из подписки может быть просто мёртв —
   это видно в таблице, и «auto»-порт такие узлы обходит.
3. **Логи**: `<каталог данных>/logs/error.log`; подробнее — `up --log-level debug`.
4. **Порты заняты** — смените `--auto-port` / `--port-base`.
5. Проверка (`test`) ходит через `api.ipify.org`, `ipv4.icanhazip.com`, `ifconfig.me`;
   геоданные — `ipwho.is` / `ip-api.com`. Если они заблокированы, сам прокси при этом может быть в порядке —
   проверьте `curl`-ом любой другой сайт.

## Разработка

```bash
git clone https://github.com/your-name/xray2socks.git
cd xray2socks
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest            # тесты: парсинг, генерация конфига, UI, CLI
ruff check .      # линтер
```

Структура пакета:

```
xray2socks/
├── cli.py           # argparse-команды, оркестрация
├── subscription.py  # base64 → vless:// / vmess:// / trojan:// → Node
├── models.py        # Node → Xray outbound (VLESS/VMess/Trojan, Reality, транспорты)
├── config.py        # SOCKS5-inbounds, правила маршрутизации, балансировщик, observatory
├── core.py          # поиск/скачивание Xray-core, проверка SHA-256
├── runner.py        # запуск в фоне, state.json, остановка, проверка конфига
├── probe.py         # SOCKS5 + HTTPS на stdlib: выходной IP, гео, задержка
└── ui.py            # цвета, таблицы, ширина emoji, прогресс-бар
```

CI: тесты на Windows / Linux / macOS, Python 3.9–3.13, плюс Ruff — см. `.github/workflows/ci.yml`.

## Лицензия и дисклеймер

[MIT](LICENSE). Xray-core скачивается из официального репозитория XTLS и распространяется по своей лицензии (MPL-2.0).

Инструмент предназначен для использования **с вашими собственными серверами и подписками**.
Автор не несёт ответственности за использование в нарушение законодательства или условий сервисов.
