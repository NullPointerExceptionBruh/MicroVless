# MicroVless

[English](./README.md)

Лёгкая библиотека VLESS-клиента для ESP32 (Arduino). Принимает `vless://`
ссылку, открывает VLESS-туннель до вашего сервера и получает HTTP/HTTPS-ответы
через него. Никаких правил маршрутизации и конфигов — только
подключиться → отправить запрос → прочитать ответ.

```cpp
#include <WiFi.h>
#include <MicroVless.h>

VlessClient vless;

void setup() {
  Serial.begin(115200);
  WiFi.begin("YOUR_WIFI", "YOUR_PASSWORD");
  while (WiFi.status() != WL_CONNECTED) delay(500);

  if (!vless.begin("vless://00000000-0000-0000-0000-000000000000@server.example.com:443?security=tls&type=ws&path=%2Fws#MyVless")) {
    Serial.println(vless.lastError());
    return;
  }

  String body = vless.httpsGet("https://example.com/");
  Serial.println(body);
}
```

> Для ссылок `security=reality` после подключения к Wi‑Fi и до `begin()`
> вызовите `VlessClient::syncTime()` (см. [REALITY](#reality-securityreality)).

> **Разработка с помощью ИИ:** библиотека разработана при активном участии
> ИИ (парное программирование с языковой моделью). Направление проекта,
> тестовые конфиги и проверка/отладка на реальном ESP32-S3 — за
> мейнтейнером; ИИ помог с реализацией стека TLS 1.3/REALITY и отладкой.

## Возможности

- Разбор ссылок `vless://UUID@host:port?security=...&type=...&path=...#name`
  (IPv4, IPv6 в `[...]`, percent-decoding, дефолтные порты).
- Транспорты: голый TCP, WebSocket (`type=ws`, ручная маскировка клиентских
  фреймов), TLS (`security=tls`) и REALITY (`security=reality`, см. ниже).
- `httpGet(url)` — обычный HTTP внутри туннеля.
- `httpsGet(url)` — HTTPS внутри туннеля (второй TLS-слой через mbedTLS
  с кастомным BIO поверх VLESS-потока).
- Проверка сертификатов с явным CA (`setCACert()`), общий для внешнего TLS
  и для `httpsGet()`.
- SNI из параметра `sni=` (внешний TLS и заголовок `Host` в WS-апгрейде).
- IPv6-адрес цели отправляется как адрес типа VLESS `0x03` (16 байт).
- Фреймирование XTLS Vision при `flow=xtls-rprx-vision`.
- Низкоуровневые `write()` / `read()` / `readAll()` для произвольных протоколов.

`httpGet`/`httpsGet` возвращают **сырой** HTTP-ответ (статус-лайн, заголовки,
тело) с 2-байтовым префиксом VLESS response header (кроме Vision) — парсинг
на стороне вызывающего кода.

## Поддерживаемые комбинации

Проверено end-to-end на ESP32‑S3 против локального Xray 26.11.9
(HTTP 200 через туннель во всех случаях):

| `type` | `security` | `flow` | Статус |
|---|---|---|---|
| `tcp` | `none` | — | ✅ tested |
| `ws` | `none` | — | ✅ tested |
| `tcp` | `tls` | — | ✅ tested |
| `ws` | `tls` | — | ✅ tested |
| `tcp` | `reality` | — | ✅ tested |
| `tcp` | `reality` | `xtls-rprx-vision` | ✅ tested |
| `tcp` | `tls` | `xtls-rprx-vision` | ✅ tested (свой стек TLS 1.3, см. ниже) |
| `xhttp`, `grpc` | любые | любые | ❌ не реализовано |
| любые | любые | UDP-команда (`0x02`) | ❌ только TCP |

## REALITY (`security=reality`)

Реализован как собственноручный TLS 1.3-клиент на примитивах mbedTLS
(не `mbedtls_ssl`, потому что REALITY нужны эфемерные ключи и точные байты
ClientHello): AuthKey через HKDF‑SHA256 (`info="REALITY"`), аутентификация
сервера по `HMAC-SHA512(authKey, ed25519_pubkey)` из предъявленного
сертификата, гибридный key_share `X25519MLKEM768` (вендоренный PQClean
ML‑KEM‑768 в `src/mlkem/`) плюс обычный X25519. Это **не** uTLS-отпечаток —
часть сетей/DPI может такие соединения отсекать, хотя сам REALITY-сервер
их принимает.

Требования:

- **Стек задачи ≥ 32 КБ** для вызывающей задачи (ML‑KEM держит полиномы
  на стеке). PlatformIO: `-DARDUINO_LOOP_STACK_SIZE=32768` в `build_flags`.
- **Синхронизированные часы (NTP)** до `begin()`: в REALITY-метку пишется
  Unix-время, серверы с `maxTimeDiff` отклоняют устаревшие/будущие метки.
  `VlessClient::syncTime()` делает это за вас.

### TLS + Vision (`security=tls` + `flow=xtls-rprx-vision`)

Серверы Xray для Vision требуют, чтобы *внешний* TLS был версии 1.3.
Пребилды `WiFiClientSecure` в Arduino‑ESP32 (и 2.x, и 3.x) собраны с
`CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=n`, то есть умеют только TLS 1.2 — такое
соединение Vision-сервер молча обрывает после handshake. Поэтому для
`security=tls` + `flow` (без WebSocket) библиотека маршрутизирует трафик
через свой стек TLS 1.3 в plain-режиме: полная проверка сертификата при
заданном через `setCACert()` CA, иначе insecure-режим цепочки (подпись
CertificateVerify проверяется всегда). Этот режим также требует стек
задачи ≥ 32 КБ. Проверено на локальном Xray и на боевом `tls+vision`
сервере (HTTP и HTTPS через туннель).

## Платы

Библиотека зависит только от ядра Arduino‑ESP32 (WiFi + mbedTLS), поэтому
работает на любой плате семейства ESP32 с достаточным объёмом RAM/flash:

- **Проверено на железе**: ESP32‑S3 DevKitC‑1 (8 МБ, без PSRAM; для native
  USB нужен `-DARDUINO_USB_CDC_ON_BOOT=1`).
- **Компилируется**: ESP32 DevKit V1, ESP32‑WROOM‑32 DevKitC / NodeMCU‑32S,
  ESP32‑CAM, M5Stack Core2, ESP32‑C3 DevKitM‑1, ESP32‑S2 Saola‑1
  (а также ESP32 на Arduino‑ESP32 3.3.11).
- **Должны работать** (тот же чип/ядро): LOLIN D32, Wemos D1 mini32,
  TTGO T‑Display/T‑Beam, Adafruit Feather ESP32‑S3, Seeed XIAO ESP32‑S3/C3,
  M5Stack Atom/CoreS3, Arduino Nano ESP32 и т.п.
- **Нужно**: flash ≥ 4 МБ (прошивка с REALITY ≈ 880 КБ; модулям с 2 МБ нужна
  партиция приложения ≥ 1.5 МБ), ~140 КБ свободной кучи под буферы REALITY
  (аллоцируются лениво, только для REALITY), стек 32 КБ для REALITY / tls+vision.
  На classic ESP32 без PSRAM куча может быть впритык — надёжнее платы
  с PSRAM или ESP32‑S3.
- **ESP32‑C6**: нужен Arduino‑ESP32 3.x (2.0.17 его не поддерживает).

## API

```cpp
VlessClient vless;

vless.begin("vless://...");            // или begin(VlessConfig::parse(link))
vless.begin(cfg);
vless.setCACert(pem);                  // проверка сертификатов (внешний TLS + httpsGet)
VlessClient::syncTime();               // синхронизация NTP (REALITY / даты сертификатов)

String r = vless.httpGet("http://example.com/");
String s = vless.httpsGet("https://example.com/");
String p = vless.httpPost("http://example.com/api", "a=1&b=2");
String q = vless.httpsPost("https://example.com/api", "{\"k\":1}", "application/json");
String u = vless.httpPut("http://example.com/api/1", "a=2");
String d = vless.httpsDelete("https://example.com/api/1");
String any = vless.httpsRequest("PATCH", "https://example.com/api/1", "{}", "application/json");
vless.write(data, len);                // сырой туннельный поток
int n = vless.read(buf, sizeof(buf));
vless.end();
vless.connected();
vless.lastError();
vless.realityVerified();
```

См. `examples/BasicGet` и `examples/RealityGet`.

### Смена ссылки в рантайме

Чтобы перейти на другую VLESS-ссылку (другой сервер или ссылку,
прочитанную в рантайме из Serial, LittleFS, конфига по сети и т.д.),
просто вызови `begin()` ещё раз с новой ссылкой. `begin()` сам сначала
закрывает текущее соединение, поэтому явный `end()` перед ним не обязателен:

```cpp
vless.end();  // необязательно — begin() закрывает текущее соединение сам
if (!vless.begin("vless://...")) {
  Serial.println(vless.lastError());
}
```

Нюансы:

- Смена ссылки — это **новое соединение**: каждый раз свежий
  TCP/TLS- или REALITY-handshake (секунда-другая; на флапающих серверах
  оборачивай `begin()` в ретрай на уровне приложения). Активный запрос
  в момент смены прерывается.
- CA, заданный через `setCACert()`, сохраняется между вызовами
  `begin()`/`end()`.
- Для двух **одновременно живых** соединений к разным серверам используй
  два экземпляра `VlessClient` — следи за кучей: каждый туннель
  REALITY / plain TLS 1.3 держит ~131 КБ буферов (аллоцируются лениво
  при handshake), два таких туннеля могут не влезть на плату без PSRAM.

## Сборка

- **Arduino IDE**: положить папку в `~/Arduino/libraries/MicroVless`, выбрать
  плату ESP32. Зависимости — только `WiFi` (входит в ядро).
- **PlatformIO**: `lib_deps = nullpointerexceptionbruh/MicroVless` (в Registry
  она также находится по короткому имени `MicroVless`). Для REALITY добавить
  `-DARDUINO_LOOP_STACK_SIZE=32768` в `build_flags` (на ESP32‑S3 с native USB
  также `-DARDUINO_USB_CDC_ON_BOOT=1`).
- Чтобы убрать внутренний mbedTLS-туннель (`httpsGet`), собирать с
  `-DMICROVLESS_DISABLE_TLS`.

## Ограничения

1. **Только TCP** — UDP-команда VLESS (`0x02`) не реализована.
2. **Нет транспортов XHTTP/gRPC**.
3. **Нет uTLS-отпечатка** для REALITY — см. выше; прямые соединения
   из некоторых сетей могут резаться DPI.
4. `readAll()` ждёт почти полной тишины: keep-alive ответы могут
   «висеть» до таймаута. Если это важно — парсите `Content-Length`/chunked
   сами.
5. WebSocket: клиентские фреймы всегда замаскированы, серверные ожидаются
   без маски; ping/pong обрабатываются, compression — нет.
6. Один `VlessClient` = одно соединение. Для параллельных запросов нужно
   несколько экземпляров.
