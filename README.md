# xray2socks

[![CI](https://github.com/your-name/xray2socks/actions/workflows/ci.yml/badge.svg)](https://github.com/your-name/xray2socks/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Подписки и отдельные конфиги → локальные SOCKS5-прокси. Одна команда, ноль зависимостей.**

`xray2socks` объединяет любое количество подписок Xray/V2Ray, локальных файлов и отдельных ссылок,
сам устанавливает [Xray-core](https://github.com/XTLS/Xray-core) и открывает SOCKS5-порт для каждого узла.
Дополнительный порт `auto` выбирает лучший узел через балансировщик Xray.

```bash
xray2socks add https://sub-one.example.com/AbCdEf
xray2socks add https://sub-two.example.com/XyZaQw ./links.txt
xray2socks up
# → SOCKS5 127.0.0.1:1080 (auto) + отдельный порт для каждого узла из всех источников
```

---

## Возможности

### Прокси и конфиги

- **Несколько источников одновременно**: URL-подписки, файлы со ссылками и отдельные `vless://` / `vmess://` / `trojan://`.
- **VLESS + Reality / TLS / XTLS-Vision**, **VMess**, **Trojan**; транспорты `tcp`, `ws`, `grpc`, `httpupgrade`, `xhttp`.
- **Порт на каждый узел** — страна/сервер переключается простой сменой порта в приложении.
- **Дедупликация**: одинаковые узлы из разных подписок не занимают лишние порты, но остаются доступны через фильтр каждого источника (`+N` у имени означает общий узел).
- **Порт `auto`** — стратегия `leastLoad` или `random`, фоновая проверка узлов через Xray Observatory.
- UDP-over-SOCKS5, авторизация логином/паролем, доступ из LAN и sniffing — опционально.

### Надёжность

- Xray скачивается для Windows / Linux / macOS (x86_64 и ARM64), **SHA-256 обязателен**.
- Обновление ядра атомарное: сначала проверяется новый binary, старый не затирается при ошибке.
- Каждая подписка имеет **свой кэш**: недоступный сервер не мешает остальным источникам.
- Конфиг проверяется через `xray run -test` до перезапуска.
- При ошибке запуска не остаются фоновые процессы-«сироты».
- `down` проверяет PID **и путь к executable**, поэтому не завершит чужой процесс при reuse PID.

### Удобство

- Проверка **выходного IP, страны и задержки** на каждом порту — собственный SOCKS5 + HTTPS клиент на stdlib.
- Фильтры узлов и проверок по источнику: `list --source`, `test --source`.
- Цветные таблицы, флаги стран, корректная ширина emoji, `--json`, `--quiet`, `--no-color`.
- Только **Python 3.9+**, без обязательных pip-зависимостей. Даже `curl` не нужен.

## Установка

Из репозитория:

```bash
git clone https://github.com/your-name/xray2socks.git
cd xray2socks
pip install .
```

Или напрямую из GitHub:

```bash
pip install git+https://github.com/your-name/xray2socks.git
```

Без установки, из каталога репозитория:

```bash
python -m xray2socks --help
```

Xray ставить вручную не нужно — при первом `up` утилита сама скачает подходящий релиз.

## Быстрый старт

Одна подписка:

```bash
xray2socks up https://sub.example.com/AbCdEf
```

Ссылка сохраняется в коллекцию. Повторный запуск не требует аргументов:

```bash
xray2socks up           # использовать сохранённые кэши
xray2socks up --refresh # обновить все подписки и перезапустить
xray2socks down         # остановить
```

Пример вывода:

```
  ◆ xray2socks 0.2.0
    подписка → локальные SOCKS5-прокси
  ──────────────────────────────────────────────────────

  источники   2/2 · 8 уникальных узл.
  дедупликация убрано повторов: 2
  конфиг      …/xray2socks/config.json
  ядро        Xray 26.11.9
  прокси      запущен · pid 25100 · 9 порт(ов)

  порт  источник       узел             сервер              транспорт
  ──────────────────────────────────────────────────────────────────────
  1080  все            auto · лучший узел                   балансировщик
  1081  sub-one        🇳🇱 Нидерланды   203.0.113.10:443    TCP · Reality
  1082  sub-one        🇩🇪 Германия     203.0.113.10:10443  TCP · Reality
  1083  sub-two        🇫🇮 Финляндия    203.0.113.20:443    TCP · Reality

  SOCKS5  127.0.0.1:1080 … 1088 (без авторизации)
    curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

## Несколько подписок и конфигов

### Добавить источники

```bash
# По одному:
xray2socks add https://sub-one.example.com/AbCdEf --name "Основная"

# Несколько за раз:
xray2socks add https://sub-two.example.com/XyZaQw https://sub-three.example.com/123456

# Локальный файл с любыми поддерживаемыми ссылками (текст или base64):
xray2socks add ./links.txt --name "Резерв"

# Отдельный VLESS/VMess/Trojan-конфиг:
xray2socks add 'vless://uuid@example.com:443?security=reality&...' --name "Мой сервер"
```

`add` сразу загружает и проверяет источник, но не перезапускает прокси. Применить всё:

```bash
xray2socks up --refresh
```

Можно и без `add`: каждый `up URL...` добавляет переданные источники в коллекцию и запускает **все** сохранённые источники.

### Посмотреть коллекцию

```bash
xray2socks sources          # алиас: configs
xray2socks sources --json   # метаданные без токенов и UUID
```

### Узлы и порты одного источника

```bash
xray2socks list --source "Резерв"
xray2socks test --source "Резерв"
xray2socks test --source src-1a2b3c4d5e --json
```

### Удалить

```bash
xray2socks remove "Резерв"       # по имени
xray2socks remove src-1a2b3c4d5e # по id
xray2socks remove 2              # по номеру из sources
xray2socks remove --all          # очистить коллекцию
xray2socks up                    # применить изменения к прокси
```

### Если один сервер подписки недоступен

При `up --refresh` ошибка одного URL не отменяет запуск остальных. Если для него есть старый кэш,
утилита использует его и покажет предупреждение `устаревший кэш`; если кэша нет — пропустит только этот источник.
Если не осталось ни одного валидного узла, запуск отменяется с понятной ошибкой.

## Порты

| Порт | Назначение |
|------|------------|
| `1080` | **auto** — лучший узел по данным балансировщика Xray |
| `1081` | первый уникальный узел первого источника |
| `1082` | следующий уникальный узел |
| … | все остальные узлы из всех источников |

Порты назначаются последовательно и пропускают занятый порт балансировщика. Изменить диапазон:

```bash
xray2socks up --auto-port 9080 --port-base 9081
```

Если в коллекции только один узел, он слушает сразу `1080`, без отдельного балансировщика.

## Все команды

| Команда | Назначение |
|---------|------------|
| `add SOURCE...` | добавить URL/файл/ссылку; `--name` для одного источника |
| `sources` (`configs`) | список источников; `--json` |
| `remove ID` (`rm`) | удалить по id/имени/номеру; `--all` |
| `up [SOURCE...]` (`start`) | добавить переданные источники, собрать общий конфиг и запустить |
| `up --refresh` | обновить все URL-подписки и перезапустить |
| `down` (`stop`) | остановить прокси |
| `restart` | перезапустить на текущем сгенерированном конфиге |
| `status` (`st`) | процесс, аптайм, порты; `--logs` — хвост error.log |
| `list` (`ls`) | узлы и порты; `--source`, `--json` |
| `test` (`check`) | выходной IP/страна/задержка; `--port`, `--source`, `--verbose`, `--json` |
| `config` (`cfg`) | путь к конфигу; `--show` — напечатать JSON |
| `install-core` | установить/обновить Xray; `--version`, `--force` |
| `version` | версия, Python, ОС и каталог данных |

## Полезные сценарии

**Свои порты, без auto, с авторизацией:**

```bash
xray2socks up --no-auto --port-base 1091 --auth user:secret
```

**Доступ с телефона или другого компьютера в LAN:**

```bash
xray2socks up --allow-lan --auth user:secret
# SOCKS5 на другом устройстве: <IP-этого-компьютера>:1080
```

> ⚠️ Не выставляйте прокси в сеть без `--auth`. Открытый SOCKS5 на `0.0.0.0` становится публичным прокси.

**IPv6 loopback:**

```bash
xray2socks up --listen ::1
```

Readiness и проверки используют фактический `--listen`, включая `::1` и конкретный IP компьютера.

**Только посмотреть общий Xray-конфиг:**

```bash
xray2socks up ./links.txt --dry-run
```

**Свой Xray или конкретная версия:**

```bash
xray2socks up --core /opt/xray/xray
xray2socks up --core-version 26.11.9
```

**Быстрая проверка без геоданных / с полными ошибками:**

```bash
xray2socks test --no-geo --timeout 8
xray2socks test --verbose
```

## Подключение приложений

Хост `127.0.0.1`, порт `1080` (auto) или порт конкретного узла.

```bash
# DNS тоже через прокси:
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me

# С авторизацией:
curl --socks5 user:secret@127.0.0.1:1080 https://ifconfig.me
```

```python
# pip install requests[socks]
import requests
proxies = {"http": "socks5h://127.0.0.1:1080", "https": "socks5h://127.0.0.1:1080"}
print(requests.get("https://ifconfig.me", proxies=proxies).text)
```

- **Telegram Desktop**: Настройки → Продвинутые → Тип соединения → SOCKS5 → `127.0.0.1`, `1080`.
- **Браузер**: SOCKS5 `127.0.0.1:1080`, включить проксирование DNS.
- В других программах предпочитайте `socks5h://`, чтобы домены резолвились на удалённой стороне.

## Файлы и переменные

| ОС | Каталог данных |
|---|---|
| Windows | `%LOCALAPPDATA%\xray2socks` |
| Linux | `~/.local/share/xray2socks` или `$XDG_DATA_HOME` |
| macOS | `~/Library/Application Support/xray2socks` |

```
config.json       # итоговый Xray-конфиг со всеми узлами
plan.json         # соответствие порт → узел → источник
state.json        # PID и параметры запущенного Xray
sources.json      # коллекция источников
sources/          # независимый кэш каждого источника
logs/
core/             # скачанный Xray-core
```

Каталог меняется через `--home DIR` или `XRAY2SOCKS_HOME`.

Переменные: `XRAY2SOCKS_SUB`, `XRAY2SOCKS_HOME`, `XRAY2SOCKS_XRAY`,
`XRAY2SOCKS_AUTH` (`user:pass` для `test`), `NO_COLOR`, `FORCE_COLOR`.

> Подписки и отдельные ссылки — секреты. Они хранятся только в локальном каталоге данных.
> Команды `sources`/`sources --json` показывают хост, но не токен URL, UUID или пароль.
> Не публикуйте `sources.json`, `sources/`, `config.json` и `subscription.*`.

При переходе с **0.1.x** старая `subscription.txt` автоматически мигрирует в коллекцию источников.

## Диагностика

1. `xray2socks status --logs` — процесс, порты и последние ошибки Xray.
2. `xray2socks sources` — сколько узлов даёт каждый источник.
3. `xray2socks test --verbose` — какие узлы реально работают и полные ошибки.
4. `xray2socks up --log-level debug` — подробный `logs/error.log`.
5. Мёртвый узел в подписке — не ошибка генератора: проверка покажет его отдельно, а `auto` постепенно исключит его благодаря Observatory.
6. Проверки используют `api.ipify.org`, `ipv4.icanhazip.com`, `ifconfig.me`; геоданные — `ipwho.is` / `ip-api.com`. Их недоступность не обязательно означает нерабочий прокси — проверьте любой другой HTTPS-сайт.

## Разработка

```bash
git clone https://github.com/your-name/xray2socks.git
cd xray2socks
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
ruff check .
```

```text
xray2socks/
├── cli.py           # команды, фильтры, оркестрация
├── sources.py       # коллекция источников, кэши, миграция, объединение
├── subscription.py  # base64 → vless/vmess/trojan → Node, валидация
├── models.py        # Node → Xray outbound, дедупликация
├── config.py        # SOCKS5 inbounds, порты, balancer, observatory
├── core.py          # безопасная установка Xray-core
├── runner.py        # detached process, PID identity, start/stop
├── probe.py         # SOCKS5 + HTTPS на stdlib, IP/geo/latency
└── ui.py            # цвета, emoji-width, таблицы, прогресс
```

CI: Ruff, тесты на Windows / Linux / macOS и Python 3.9–3.13, сборка sdist/wheel.
Изменения: [CHANGELOG.md](CHANGELOG.md).

## Лицензия и дисклеймер

[MIT](LICENSE). Xray-core загружается из официального репозитория XTLS и использует свою лицензию (MPL-2.0).

Используйте инструмент **с собственными серверами и подписками** и соблюдайте законодательство и правила сервисов.
