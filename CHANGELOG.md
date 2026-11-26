# Changelog

## 0.3.1 — 2026-11-26

### Добавлено

- Полные Xray JSON-подписки (объект или массив конфигов), включая base64 JSON и Hysteria outbounds без потери настроек.
- `--hwid random` и `--hwid UUID`: Incy-совместимая генерация UUID v4, `x-hwid` + `X-Device-ID`, сохранение ID между запусками.
- Вымышленная легенда Android/Pixel 7 вместо реальной платформы и hardware data.
- `warp --bootstrap`: account-free WireGuard SOCKS5 на `127.0.0.1:40001` из wgcf-профиля, с повторным использованием процесса и проверкой SHA-256 wgcf.

### Исправлено

- User-Agent профили Happ/Incy соответствуют реальным форматам клиентов.
- WARP HTTP helper принимает дополнительные заголовки, включая HWID, для прямых, SOCKS5 и native-запросов.

## 0.3.0 — 2026-11-26

### Добавлено

- `--warp-native` для account-free [distillium/warp-native](https://github.com/distillium/warp-native) на Debian/Ubuntu: узлы через `interface=warp` и `mark=51888` с fail-closed kill-switch.
- `warp --native` для проверки выходного IP через WireGuard-интерфейс.
- `warp --install`: установка pinned warp-native 3.0 с обязательной проверкой SHA-256 перед запуском.
- Загрузка подписки через `curl --interface warp` с выбранным User-Agent.
- `--warp`: загрузка подписки через WARP SOCKS5 и цепочка `WARP → VLESS/VMess/Trojan` через `streamSettings.sockopt.dialerProxy`.
- Команда `warp` для проверки endpoint, выходного IP, геолокации и задержки.
- Поддержка `--warp-host`/`--warp-port` для официального Cloudflare One Client или другого SOCKS5 WARP.
- `--user-agent happ|incy|koalaclash|xray2socks` для прямых и WARP-запросов подписки; по умолчанию `happ`.
- HTTP(S) fetch через SOCKS5: редиректы, gzip, нестандартные порты и удалённый DNS.
- `--public` и `--public-host` для публичного VDS-режима на `0.0.0.0` с обязательной авторизацией и подсказками клиентам/firewall.
- `XRAY2SOCKS_AUTH` теперь работает и для `up`, не только для `test`.
- Тесты WARP-цепочки, загрузки через WARP, User-Agent и публичного режима.

### Исправлено

- `warp --install` гарантированно устанавливает `curl` и `ca-certificates` до запуска upstream.
- Вместо неподписанного `wgcf latest` используется pinned **wgcf 2.3.1** с SHA-256 для `amd64`, `arm64`, `armv7`; upstream-скрипт запускается только с preloaded и проверенным binary.
- Геозапросы при проверке выполняются через проверяемый прокси, а не напрямую с реального IP.
- Malformed `Location` в WARP-редиректе превращается в `SubscriptionError` и позволяет использовать кэш.
- SOCKS5 HTTP helper поддерживает кастомный destination port и возвращает заголовки ответа.

## 0.2.0 — 2026-11-26

### Добавлено

- Коллекция источников: несколько URL-подписок, локальных файлов и отдельных VLESS/VMess/Trojan-ссылок.
- Команды `add`, `sources`/`configs`, `remove`/`rm`; `up` принимает несколько источников и объединяет все сохранённые.
- Независимый кэш каждого источника и fallback при ошибке обновления.
- Дедупликация одинаковых узлов из разных подписок с сохранением всех source memberships для фильтров.
- Фильтры `list --source` и `test --source`; безопасный `sources --json` без секретов.
- Автоматическая миграция одиночной подписки из 0.1.x.
- Тесты для sources, runner, core и byte-level SOCKS5.

### Исправлено

- `file://` источники корректно преобразуются в путь на POSIX, Windows и UNC shares.
- Trojan Reality/XHTTP: сохраняются `pbk`, `sid`, `spx` и правильный `mode`.
- Валидация UUID и диапазона портов у VLESS/VMess/Trojan; битая ссылка не ломает остальные.
- SOCKS5 IPv4/IPv6 literal теперь отправляется в binary packed form по RFC 1928.
- Проверки учитывают `--listen`, включая `::1`, `::` и non-loopback адреса.
- При ошибке запуска или записи `state.json` новый Xray завершается, а не остаётся без управления.
- `stop` проверяет фактическое завершение; PID reuse не приводит к завершению чужого процесса.
- `up --core-version` больше не игнорируется при наличии cached/PATH binary.
- Обновление Xray проверяет staged binary и атомарно заменяет рабочий.
- SHA-256 релиза Xray обязателен; zip-slip и symlink entries в архиве отклоняются.
- Порты узлов последовательно выделяются без скрытых коллизий с auto-портом.
- Дедупликация узлов работает за O(n) и учитывает полный outbound fingerprint.

## 0.1.0 — 2026-11-26

- Первый релиз: VLESS/VMess/Trojan, SOCKS5-порты, auto-балансировщик, установка Xray, CLI и проверка выходного IP.
