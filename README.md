# MicroVless

[Русский](./README.ru.md)

A lightweight VLESS client library for ESP32 (Arduino). It takes a `vless://`
share link, opens a VLESS tunnel to your server, and fetches HTTP/HTTPS
responses through it. No routing rules, no config files — just
connect → send request → read response.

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

> For `security=reality` links, call `VlessClient::syncTime()` after Wi-Fi
> connects and before `begin()` (see [REALITY](#reality-securityreality)).

> **AI-assisted development:** this library was developed with heavy AI
> assistance (LLM pair-programming). The project direction, test
> configurations, and hardware testing/debugging on a real ESP32-S3 were
> done by the maintainer; the AI helped with the TLS 1.3/REALITY stack
> implementation and debugging.

## Features

- Parses `vless://UUID@host:port?security=...&type=...&path=...#name` links
  (IPv4, IPv6 in `[...]`, percent-decoding, default ports).
- Transports: raw TCP, WebSocket (`type=ws`, manually masked client frames),
  TLS (`security=tls`), and REALITY (`security=reality`, see below).
- `httpGet(url)` — plain HTTP inside the tunnel.
- `httpsGet(url)` — HTTPS inside the tunnel (second TLS layer via mbedTLS
  with a custom BIO over the VLESS stream).
- Certificate verification with an explicit CA (`setCACert()`), shared by the
  outer TLS and `httpsGet()`.
- SNI from the `sni=` parameter (outer TLS and WebSocket `Host` header).
- IPv6 targets sent as VLESS address type `0x03` (16 bytes).
- XTLS Vision framing when `flow=xtls-rprx-vision` is present.
- Low-level `write()` / `read()` / `readAll()` for arbitrary protocols.

`httpGet`/`httpsGet` return the **raw** HTTP response (status line, headers,
body) with a 2-byte VLESS response header prefix (Vision excepted) — parsing
is up to your code.

## Supported combinations

Verified end-to-end on ESP32‑S3 against a local Xray 26.11.9 server
(HTTP 200 through the tunnel in every case):

| `type` | `security` | `flow` | Status |
|---|---|---|---|
| `tcp` | `none` | — | ✅ tested |
| `ws` | `none` | — | ✅ tested |
| `tcp` | `tls` | — | ✅ tested |
| `ws` | `tls` | — | ✅ tested |
| `tcp` | `reality` | — | ✅ tested |
| `tcp` | `reality` | `xtls-rprx-vision` | ✅ tested |
| `tcp` | `tls` | `xtls-rprx-vision` | ✅ tested (own TLS 1.3 stack, see below) |
| `xhttp`, `grpc` | any | any | ❌ not implemented |
| any | any | UDP command (`0x02`) | ❌ TCP only |

## REALITY (`security=reality`)

Implemented as a hand-written TLS 1.3 client on mbedTLS primitives (not
`mbedtls_ssl`, because REALITY needs access to the ephemeral keys and the
exact ClientHello bytes): AuthKey via HKDF‑SHA256 (`info="REALITY"`), server
authentication by `HMAC-SHA512(authKey, ed25519_pubkey)` from the presented
certificate, hybrid `X25519MLKEM768` key share (vendored PQClean ML‑KEM‑768 in
`src/mlkem/`) plus a plain X25519 share. The client is **not** a uTLS
fingerprint — some ISPs/DPI middleboxes may drop such connections even though
the REALITY server itself accepts them.

Requirements:

- **Task stack ≥ 32 KB** for the calling task (ML‑KEM keeps polynomials on
  the stack). PlatformIO: `-DARDUINO_LOOP_STACK_SIZE=32768` in `build_flags`.
- **Synced clock (NTP)** before `begin()`: the REALITY tag embeds Unix time
  and servers with `maxTimeDiff` reject stale/future tags.
  `VlessClient::syncTime()` does this for you.

### TLS + Vision (`security=tls` + `flow=xtls-rprx-vision`)

Xray servers require the *outer* TLS to be version 1.3 for Vision. The
prebuilt `WiFiClientSecure` in Arduino‑ESP32 (both 2.x and 3.x) is compiled
with `CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=n`, i.e. TLS 1.2 only — such a
connection is silently dropped by a Vision server after the handshake.
For `security=tls` + `flow` (without WebSocket) the library therefore
routes through its own TLS 1.3 stack in plain mode: normal certificate
verification when a CA is set via `setCACert()`, otherwise insecure chain
mode (the `CertificateVerify` signature is always checked). This mode also
needs a ≥ 32 KB task stack. Verified against a local Xray server and a
live `tls+vision` server (HTTP and HTTPS through the tunnel).

## Boards

The library depends only on the Arduino‑ESP32 core (WiFi + mbedTLS), so it
works on any ESP32-family board with enough RAM/flash:

- **Tested on hardware**: ESP32‑S3 DevKitC‑1 (8 MB, no PSRAM; native USB
  needs `-DARDUINO_USB_CDC_ON_BOOT=1`).
- **Builds successfully**: ESP32 DevKit V1, ESP32‑WROOM‑32 DevKitC /
  NodeMCU‑32S, ESP32‑CAM, M5Stack Core2, ESP32‑C3 DevKitM‑1, ESP32‑S2 Saola‑1
  (also ESP32 on Arduino‑ESP32 3.3.11).
- **Should work** (same silicon/core): LOLIN D32, Wemos D1 mini32, TTGO
  T‑Display/T‑Beam, Adafruit Feather ESP32‑S3, Seeed XIAO ESP32‑S3/C3,
  M5Stack Atom/CoreS3, Arduino Nano ESP32, etc.
- **Needs**: flash ≥ 4 MB (REALITY firmware ≈ 880 KB; 2 MB modules need an
  app partition ≥ 1.5 MB), ~140 KB free heap for REALITY buffers (allocated
  lazily, only for REALITY), 32 KB stack for REALITY / tls+vision. On classic ESP32
  without PSRAM the heap can be tight — prefer PSRAM boards or ESP32‑S3.
- **ESP32‑C6** needs Arduino‑ESP32 3.x (2.0.17 does not support it).

## API

```cpp
VlessClient vless;

vless.begin("vless://...");            // or begin(VlessConfig::parse(link))
vless.begin(cfg);
vless.setCACert(pem);                  // verify certs (outer TLS + httpsGet)
VlessClient::syncTime();               // NTP sync (REALITY / cert dates)

String r = vless.httpGet("http://example.com/");
String s = vless.httpsGet("https://example.com/");
String p = vless.httpPost("http://example.com/api", "a=1&b=2");
String q = vless.httpsPost("https://example.com/api", "{\"k\":1}", "application/json");
String u = vless.httpPut("http://example.com/api/1", "a=2");
String d = vless.httpsDelete("https://example.com/api/1");
String any = vless.httpsRequest("PATCH", "https://example.com/api/1", "{}", "application/json");
vless.write(data, len);                // raw tunnel stream
int n = vless.read(buf, sizeof(buf));
vless.end();
vless.connected();
vless.lastError();
vless.realityVerified();
```

See `examples/BasicGet` and `examples/RealityGet`.

### Switching links at runtime

To use a different VLESS link (another server, or a link read at runtime
from Serial, LittleFS, a config fetch, etc.), just call `begin()` again
with the new link. `begin()` closes the current connection first, so an
explicit `end()` beforehand is optional:

```cpp
vless.end();  // optional — begin() ends the current connection itself
if (!vless.begin("vless://...")) {
  Serial.println(vless.lastError());
}
```

Notes:

- Switching means a **new connection**: a fresh TCP/TLS or REALITY
  handshake every time (a second or so; on flapping servers wrap the
  `begin()` in an application-level retry). Any in-flight request is
  aborted by the switch.
- A CA set via `setCACert()` survives `begin()`/`end()` calls.
- For two **simultaneously live** connections to different servers, use
  two `VlessClient` instances — mind the heap: each REALITY / plain
  TLS 1.3 tunnel holds ~131 KB of buffers (allocated lazily on handshake),
  so two such tunnels may not fit on a no-PSRAM board.

## Building

- **Arduino IDE**: copy the folder to `~/Arduino/libraries/MicroVless`,
  pick an ESP32 board. Dependencies: only `WiFi` (bundled with the core).
- **PlatformIO**: `lib_deps = nullpointerexceptionbruh/MicroVless` (it is
  also findable in the Registry by the plain name `MicroVless`). For REALITY add
  `-DARDUINO_LOOP_STACK_SIZE=32768` to `build_flags` (on ESP32‑S3 with native
  USB also `-DARDUINO_USB_CDC_ON_BOOT=1`).
- To drop the inner mbedTLS tunnel (`httpsGet`), build with
  `-DMICROVLESS_DISABLE_TLS`.

## Limitations

1. **TCP only** — VLESS UDP command (`0x02`) is not implemented.
2. **No XHTTP/gRPC** transports yet.
3. **No uTLS fingerprint** for REALITY — see above; direct connections from
   some networks may be blocked by DPI.
4. `readAll()` waits for near-total silence: keep-alive responses can stall
   until timeout. Parse `Content-Length`/chunked yourself if that matters.
5. WebSocket: client frames are always masked, server frames expected
   unmasked; ping/pong handled, compression not.
6. One `VlessClient` = one connection. Use multiple instances in parallel.
