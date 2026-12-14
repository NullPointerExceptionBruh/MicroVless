#include "VlessClient.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#ifdef MICROVLESS_ENABLE_TLS
#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"
#endif

namespace {

String base64Encode(const uint8_t* data, size_t len) {
  static const char* table =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  String out;
  out.reserve(((len + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= len) {
    uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                 (static_cast<uint32_t>(data[i + 1]) << 8) |
                 static_cast<uint32_t>(data[i + 2]);
    out += table[(v >> 18) & 0x3F];
    out += table[(v >> 12) & 0x3F];
    out += table[(v >> 6) & 0x3F];
    out += table[v & 0x3F];
    i += 3;
  }
  size_t left = len - i;
  if (left == 1) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    out += table[(v >> 18) & 0x3F];
    out += table[(v >> 12) & 0x3F];
    out += "==";
  } else if (left == 2) {
    uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                 (static_cast<uint32_t>(data[i + 1]) << 8);
    out += table[(v >> 18) & 0x3F];
    out += table[(v >> 12) & 0x3F];
    out += table[(v >> 6) & 0x3F];
    out += '=';
  }
  return out;
}

// base64url без '=' (используется для pbk в vless-ссылке).
bool base64UrlDecode(const String& s, uint8_t* out, size_t outLen) {
  auto value = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
  };
  uint32_t acc = 0;
  int bits = 0;
  size_t n = 0;
  for (size_t i = 0; i < s.length(); ++i) {
    if (s[i] == '=') break;
    int v = value(s[i]);
    if (v < 0) return false;
    acc = (acc << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (n >= outLen) return false;
      out[n++] = static_cast<uint8_t>(acc >> bits);
      acc &= (1u << bits) - 1;
    }
  }
  return n == outLen;
}

int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool hexBytes(const String& s, uint8_t* out, size_t outLen, size_t maxLen) {
  if (s.length() % 2 != 0 || s.length() / 2 > maxLen) return false;
  size_t n = s.length() / 2;
  for (size_t i = 0; i < n; ++i) {
    int hi = hexNibble(s[2 * i]);
    int lo = hexNibble(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  // Короткий ShortId добивается нулями справа (как в Xray).
  for (size_t i = n; i < outLen; ++i) out[i] = 0;
  return n <= outLen;
}

// Читает группу IPv6 (до 4 hex-цифр) из диапазона [p, end).
bool readIpv6Group(const char*& p, const char* end, uint16_t& value) {
  if (p >= end) return false;
  uint32_t v = 0;
  int digits = 0;
  while (p < end && digits < 4) {
    int d = hexNibble(*p);
    if (d < 0) break;
    v = (v << 4) | static_cast<uint32_t>(d);
    ++p;
    ++digits;
  }
  if (digits == 0) return false;
  value = static_cast<uint16_t>(v);
  return true;
}

// Читает последовательность групп, разделённых ':' (например, "2001:db8").
int readIpv6Groups(const char* p, const char* end, uint16_t* out, int maxGroups) {
  int n = 0;
  while (p < end) {
    uint16_t v = 0;
    if (n >= maxGroups || !readIpv6Group(p, end, v)) return -1;
    out[n++] = v;
    if (p < end) {
      if (*p != ':') return -1;  // мусор после группы
      ++p;
      if (p >= end) return -1;   // висячий ':' (кроме "::", который уже вырезан)
    }
  }
  return n;
}

// Минимальный парсер IPv6: поддерживает "::" и IPv4-суффикс вида ::ffff:1.2.3.4.
bool parseIpv6(const String& text, uint8_t out[16]) {
  String s = text;
  s.trim();
  if (s.length() >= 2 && s[0] == '[' && s[s.length() - 1] == ']') {
    s = s.substring(1, s.length() - 1);
  }
  if (s.length() == 0 || s.length() > 45) return false;

  // Хвост в IPv4-нотации превращаем в две hex-группы.
  int lastColon = s.lastIndexOf(':');
  if (lastColon >= 0 && s.indexOf('.', lastColon + 1) >= 0) {
    String tail = s.substring(lastColon + 1);
    IPAddress ip4;
    if (!ip4.fromString(tail.c_str())) return false;
    char hex[16];
    snprintf(hex, sizeof(hex), "%x:%x",
             static_cast<unsigned>((ip4[0] << 8) | ip4[1]),
             static_cast<unsigned>((ip4[2] << 8) | ip4[3]));
    s = s.substring(0, lastColon + 1) + String(hex);
  }

  const char* begin = s.c_str();
  const char* end = begin + s.length();
  const char* sep = nullptr;
  for (const char* p = begin; p + 1 < end; ++p) {
    if (p[0] == ':' && p[1] == ':') {
      sep = p;
      break;
    }
  }

  uint16_t left[8] = {0};
  uint16_t right[8] = {0};
  int nl = 0;
  int nr = 0;
  if (sep != nullptr) {
    nl = readIpv6Groups(begin, sep, left, 8);
    nr = readIpv6Groups(sep + 2, end, right, 8);
    if (nl < 0 || nr < 0 || nl + nr > 7) return false;  // "::" сжимает хотя бы одну группу
  } else {
    nl = readIpv6Groups(begin, end, left, 8);
    if (nl != 8) return false;
  }

  for (int g = 0; g < 8; ++g) {
    uint16_t v;
    if (g < nl) {
      v = left[g];
    } else if (g >= 8 - nr) {
      v = right[g - (8 - nr)];
    } else {
      v = 0;
    }
    out[2 * g] = static_cast<uint8_t>(v >> 8);
    out[2 * g + 1] = static_cast<uint8_t>(v & 0xFF);
  }
  return true;
}

}  // namespace

VlessClient::VlessClient() : _reality(_tcp) {}

VlessClient::~VlessClient() {
  end();
}

void VlessClient::end() {
  _connected = false;
  _raw = nullptr;
  _tls.stop();
  _tcp.stop();
  _wsNeedHeader = true;
  _wsFrameRemain = 0;
  _wsMasked = false;
  _wsMaskPos = 0;
  _useReality = false;
  _useTls13Stack = false;
  _useVision = false;
  _visionHeaderSent = false;
  _visionRespHeaderDone = false;
  _visionRaw = false;
  _visionInBlock = false;
  _visionFirst = true;
  _visionSentRaw = false;
  _visionNeedUuid = true;
  _visionContent = -1;
  _visionPadding = -1;
  _pushbackLen = 0;
  _pushbackPos = 0;
}

bool VlessClient::begin(const VlessConfig& cfg) {
  end();
  _cfg = cfg;
  _lastError = String();
  _handshakeResponse = String();

  if (!cfg.isValid()) {
    _lastError = "invalid vless config";
    return false;
  }

  _useTls = (cfg.security == "tls");
  _useReality = (cfg.security == "reality");
  _useWs = (cfg.type == "ws" || cfg.type == "websocket");

  if (_useReality) {
    uint8_t pbk[32] = {0};
    uint8_t sid[8] = {0};
    if (!base64UrlDecode(cfg.pbk, pbk, sizeof(pbk)) ||
        !hexBytes(cfg.sid, sid, sizeof(sid), 8)) {
      _lastError = "invalid REALITY pbk/sid";
      return false;
    }
    _tcp.setTimeout(10000);
    if (_tcp.connect(cfg.host.c_str(), cfg.port) != 1) {
      _lastError = "TCP connect failed";
      return false;
    }
    String sni = cfg.sni.length() ? cfg.sni : cfg.host;
    if (!_reality.handshake(sni, pbk, sid)) {
      _lastError = "REALITY: " + _reality.lastError();
      end();
      return false;
    }
    _useVision = (cfg.flow.length() > 0);
    _raw = &_tcp;
    _connected = true;
    return true;
  }

  // security=tls + flow (Vision) без WebSocket: Xray для Vision требует
  // внешний TLS именно 1.3, а WiFiClientSecure в пребилдах Arduino-ESP32
  // собран без TLS 1.3 (CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=n на обоих ядрах).
  // Поэтому такой конфиг идёт через наш TLS 1.3-стек (plain-режим RealityTls).
  if (_useTls && !_useWs && cfg.flow.length() > 0) {
    _tcp.setTimeout(10000);
    if (_tcp.connect(cfg.host.c_str(), cfg.port) != 1) {
      _lastError = "TCP connect failed";
      return false;
    }
    String sni = cfg.sni.length() ? cfg.sni : cfg.host;
    // CA — только явно заданный через setCACert(); без него и с
    // skip-cert-verify=false бандла PEM у стека нет (как draft-поведение
    // библиотеки — insecure, но подпись CertificateVerify проверяется).
    const char* ca = _caCert.length() ? _caCert.c_str() : nullptr;
#ifdef MICROVLESS_DEBUG_REALITY
    Serial.printf("TLS13 remoteIP=%s\n", _tcp.remoteIP().toString().c_str());
#endif
    if (!_reality.handshakePlain(sni, ca)) {
      _lastError = "TLS1.3: " + _reality.lastError();
      end();
      return false;
    }
    _useTls13Stack = true;
    _useVision = true;
    _raw = &_tcp;
    _connected = true;
    return true;
  }

  if (_useTls) {
    _tls.setTimeout(10000);
    // Явно заданный CA имеет приоритет над cfg.skipCertVerify.
    if (_caCert.length()) _tls.setCACert(_caCert.c_str());
    else if (cfg.skipCertVerify) _tls.setInsecure();

    // SNI из конфига: ESP32 WiFiClientSecure использует для SNI имя,
    // переданное в connect(). Если оно отличается от адреса подключения,
    // резолвим cfg.host и передаём cfg.sni отдельным аргументом.
    String sni = cfg.sni.length() ? cfg.sni : cfg.host;
    bool ok = false;
    if (sni != cfg.host) {
      IPAddress ip;
      if (!WiFi.hostByName(cfg.host.c_str(), ip)) {
        _lastError = "DNS resolve failed: " + cfg.host;
        return false;
      }
      ok = (_tls.connect(ip, cfg.port, sni.c_str(),
                         _caCert.length() ? _caCert.c_str() : nullptr,
                         nullptr, nullptr) == 1);
    } else {
      ok = (_tls.connect(cfg.host.c_str(), cfg.port) == 1);
    }
    if (!ok) {
      _lastError = "TLS connect failed";
      return false;
    }
    _raw = &_tls;
  } else {
    _tcp.setTimeout(10000);
    if (_tcp.connect(cfg.host.c_str(), cfg.port) != 1) {
      _lastError = "TCP connect failed";
      return false;
    }
    _raw = &_tcp;
  }

  if (_useWs && !wsHandshake()) {
    _lastError = "WebSocket upgrade failed";
    end();
    return false;
  }

  // XTLS Vision поверх обычного TLS (security=tls + flow): сервер ждёт
  // те же фреймы, что и поверх REALITY. С WebSocket Vision не комбинируется
  // (Xray поддерживает XTLS только напрямую поверх TLS/REALITY).
  _useVision = _useTls && !_useWs && (cfg.flow.length() > 0);

  _connected = true;
  return true;
}

bool VlessClient::syncTime(uint32_t timeoutMs) {
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  uint32_t started = millis();
  while (static_cast<uint32_t>(millis() - started) < timeoutMs) {
    if (time(nullptr) >= 1700000000) return true;
    delay(250);
  }
  return time(nullptr) >= 1700000000;
}

// ---------------------------------------------------------------- TCP raw I/O

int VlessClient::rawReadSome(uint8_t* data, size_t len, uint32_t timeoutMs) {
  if (_raw == nullptr || len == 0) return 0;
  if (timeoutMs == 0) timeoutMs = 1;

  uint32_t started = millis();
  size_t got = 0;
  while (got < len) {
    int avail = _raw->available();
    if (avail > 0) {
      size_t want = len - got;
      if (static_cast<size_t>(avail) < want) want = static_cast<size_t>(avail);
      int n = _raw->read(data + got, want);
      if (n > 0) {
        got += static_cast<size_t>(n);
        started = millis();
        continue;
      }
      if (n < 0) return (got > 0) ? static_cast<int>(got) : -1;
    }
    if (static_cast<uint32_t>(millis() - started) >= timeoutMs) break;
    delay(1);
  }
  return static_cast<int>(got);
}

int VlessClient::rawReadExact(uint8_t* data, size_t len, uint32_t timeoutMs) {
  uint32_t started = millis();
  size_t got = 0;
  while (got < len) {
    uint32_t elapsed = static_cast<uint32_t>(millis() - started);
    uint32_t left = (elapsed >= timeoutMs) ? 1 : (timeoutMs - elapsed);
    int n = rawReadSome(data + got, len - got, left);
    if (n <= 0) break;
    got += static_cast<size_t>(n);
  }
  return static_cast<int>(got);
}

// ---------------------------------------------------------------- WebSocket

bool VlessClient::wsHandshake() {
  uint8_t keyBytes[16];
  for (int i = 0; i < 16; ++i) keyBytes[i] = static_cast<uint8_t>(random(256));

  String path = _cfg.path.length() ? _cfg.path : "/";
  int ed = path.indexOf("?ed=");  // early-data параметр Xray — убираем
  if (ed > 0) path = path.substring(0, ed);

  // SNI из конфига имеет приоритет и для HTTP Host в WS-апгрейде.
  String hostHeader = _cfg.sni.length() ? _cfg.sni
                      : (_cfg.hostHeader.length() ? _cfg.hostHeader : _cfg.host);
  hostHeader += ":" + String(_cfg.port);

  String req = "GET " + path + " HTTP/1.1\r\n";
  req += "Host: " + hostHeader + "\r\n";
  req += "Upgrade: websocket\r\n";
  req += "Connection: Upgrade\r\n";
  req += "Sec-WebSocket-Key: " + base64Encode(keyBytes, sizeof(keyBytes)) + "\r\n";
  req += "Sec-WebSocket-Version: 13\r\n\r\n";

  if (_raw->write(reinterpret_cast<const uint8_t*>(req.c_str()), req.length()) != req.length()) {
    return false;
  }

  uint32_t started = millis();
  while (!_handshakeResponse.endsWith("\r\n\r\n")) {
    int ch = _raw->read();
    if (ch >= 0) {
      _handshakeResponse += static_cast<char>(ch);
      if (_handshakeResponse.length() > 8192) return false;
    } else if (static_cast<uint32_t>(millis() - started) > 10000) {
      return false;
    } else {
      delay(1);
    }
  }

  return _handshakeResponse.startsWith("HTTP/1.1 101") ||
         _handshakeResponse.startsWith("HTTP/1.0 101");
}

bool VlessClient::wsSendFrame(uint8_t opcode, const uint8_t* data, size_t len) {
  if (_raw == nullptr) return false;

  uint8_t mask[4];
  for (int i = 0; i < 4; ++i) mask[i] = static_cast<uint8_t>(random(256));

  uint8_t header[14];
  size_t hn = 0;
  header[hn++] = static_cast<uint8_t>(0x80 | opcode);  // FIN + opcode
  if (len < 126) {
    header[hn++] = static_cast<uint8_t>(0x80 | len);   // MASK bit
  } else if (len <= 0xFFFF) {
    header[hn++] = 0xFE;                               // 0x80 | 126
    header[hn++] = static_cast<uint8_t>(len >> 8);
    header[hn++] = static_cast<uint8_t>(len & 0xFF);
  } else {
    header[hn++] = 0xFF;                               // 0x80 | 127
    for (int i = 7; i >= 0; --i) {
      header[hn++] = static_cast<uint8_t>((static_cast<uint64_t>(len) >> (8 * i)) & 0xFF);
    }
  }
  memcpy(header + hn, mask, 4);
  hn += 4;

  if (_raw->write(header, hn) != hn) return false;

  uint8_t chunk[64];
  size_t sent = 0;
  while (sent < len) {
    size_t n = len - sent;
    if (n > sizeof(chunk)) n = sizeof(chunk);
    for (size_t i = 0; i < n; ++i) {
      chunk[i] = data[sent + i] ^ mask[(sent + i) & 3];
    }
    if (_raw->write(chunk, n) != n) return false;
    sent += n;
  }
  return true;
}

void VlessClient::wsDrain(uint64_t len, uint32_t timeoutMs) {
  uint8_t scratch[128];
  while (len > 0) {
    size_t n = (len > sizeof(scratch)) ? sizeof(scratch) : static_cast<size_t>(len);
    int got = rawReadSome(scratch, n, timeoutMs);
    if (got <= 0) break;
    len -= static_cast<uint64_t>(got);
  }
}

bool VlessClient::wsNextFrame(uint32_t timeoutMs) {
  uint8_t head[2];
  if (rawReadExact(head, 2, timeoutMs) != 2) return false;

  uint8_t opcode = head[0] & 0x0F;
  bool masked = (head[1] & 0x80) != 0;
  uint64_t frameLen = head[1] & 0x7F;

  if (frameLen == 126) {
    uint8_t ext[2];
    if (rawReadExact(ext, 2, timeoutMs) != 2) return false;
    frameLen = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
  } else if (frameLen == 127) {
    uint8_t ext[8];
    if (rawReadExact(ext, 8, timeoutMs) != 8) return false;
    frameLen = 0;
    for (int i = 0; i < 8; ++i) frameLen = (frameLen << 8) | ext[i];
  }
  if (masked) {
    if (rawReadExact(_wsMask, 4, timeoutMs) != 4) return false;
  }
  _wsMasked = masked;
  _wsMaskPos = 0;

  if (opcode == 0x9) {                       // ping -> pong
    wsDrain(frameLen, timeoutMs);
    wsSendFrame(0xA, nullptr, 0);
    return wsNextFrame(timeoutMs);
  }
  if (opcode == 0xA) {                       // pong
    wsDrain(frameLen, timeoutMs);
    return wsNextFrame(timeoutMs);
  }
  if (opcode == 0x8) {                       // close
    wsDrain(frameLen, timeoutMs);
    _connected = false;
    return false;
  }
  // opcode 0x0 (continuation) и 0x1/0x2 воспринимаем как поток данных.

  _wsFrameRemain = frameLen;
  _wsNeedHeader = false;
  return true;
}

// ---------------------------------------------------------------- tunnel I/O

size_t VlessClient::transportWrite(const uint8_t* data, size_t len) {
  if (_useReality || _useTls13Stack) return _reality.write(data, len);
  if (_raw == nullptr) return 0;
  return _raw->write(data, len);
}

int VlessClient::transportReadSome(uint8_t* data, size_t len, uint32_t timeoutMs) {
  if (_useReality || _useTls13Stack) return _reality.read(data, len, timeoutMs);
  return rawReadSome(data, len, timeoutMs);
}

size_t VlessClient::tunnelWrite(const uint8_t* data, size_t len) {
  // visionWrite использует общий статический буфер кадра: при нескольких
  // задачах/клиентах записи нужно сериализовать (один туннель за раз —
  // для релейного трафика это не узкое место).
  static SemaphoreHandle_t s_writeMutex = nullptr;
  if (s_writeMutex == nullptr) s_writeMutex = xSemaphoreCreateMutex();
  if (s_writeMutex != nullptr) xSemaphoreTake(s_writeMutex, portMAX_DELAY);
  size_t result = tunnelWriteLocked(data, len);
  if (s_writeMutex != nullptr) xSemaphoreGive(s_writeMutex);
  return result;
}

size_t VlessClient::tunnelWriteLocked(const uint8_t* data, size_t len) {
  if (!_connected || _raw == nullptr) return 0;
  if (_useVision) {
    // VLESS request header сервер читает ДО VisionReader — он идёт сырым,
    // фреймится только тело (как в Xray outbound: EncodeRequestHeader мимо
    // VisionWriter). Первый tunnelWrite после begin — это заголовок.
    if (!_visionHeaderSent) {
      _visionHeaderSent = true;
      return transportWrite(data, len);
    }
    return visionWrite(data, len);
  }
  if (_useReality || _useTls13Stack) return _reality.write(data, len);
  if (!_useWs) return _raw->write(data, len);

  size_t sent = 0;
  while (sent < len) {
    size_t chunk = len - sent;
    if (chunk > 8192) chunk = 8192;
    uint8_t opcode = _cfg.wsBinary ? 0x2 : 0x1;
    if (!wsSendFrame(opcode, data + sent, chunk)) break;
    sent += chunk;
  }
  return sent;
}

int VlessClient::tunnelRead(uint8_t* data, size_t len, uint32_t timeoutMs) {
  if (!_connected || _raw == nullptr || len == 0) return -1;
  if (timeoutMs == 0) timeoutMs = 1;

  if (_useVision) return visionRead(data, len, timeoutMs);
  if (_useReality || _useTls13Stack) return _reality.read(data, len, timeoutMs);
  if (!_useWs) return rawReadSome(data, len, timeoutMs);

  size_t got = 0;
  uint32_t started = millis();
  while (got < len) {
    uint32_t elapsed = static_cast<uint32_t>(millis() - started);
    uint32_t left = (elapsed >= timeoutMs) ? 1 : (timeoutMs - elapsed);

    if (_wsNeedHeader) {
      if (!wsNextFrame(left)) return (got > 0) ? static_cast<int>(got) : -1;
      continue;
    }
    if (_wsFrameRemain == 0) {
      _wsNeedHeader = true;
      continue;
    }

    size_t want = static_cast<size_t>(_wsFrameRemain);
    if (want > len - got) want = len - got;
    int n = rawReadSome(data + got, want, left);
    if (n <= 0) return (got > 0) ? static_cast<int>(got) : 0;

    if (_wsMasked) {
      for (int i = 0; i < n; ++i) {
        data[got + i] ^= _wsMask[(_wsMaskPos + static_cast<size_t>(i)) & 3];
      }
      _wsMaskPos += static_cast<size_t>(n);
    }
    _wsFrameRemain -= static_cast<uint64_t>(n);
    got += static_cast<size_t>(n);
  }
  return static_cast<int>(got);
}

// ---------------------------------------------------------------- XTLS Vision

size_t VlessClient::visionWrite(const uint8_t* data, size_t len) {
  // Статический буфер: 15 КБ на стеке переполняют loopTask.
  static uint8_t frame[16 + 5 + 14000 + 1400];
  uint8_t uuid[16];
  if (!_cfg.uuidBytes(uuid)) return 0;

  size_t sent = 0;
  while (sent < len) {
    // После первого PaddingEnd-блока серверный VisionReader выходит из
    // padding-режима и ждёт сырые байты. Фреймить дальше нельзя: для
    // обычного HTTP это не проявлялось (один write), а inner-TLS
    // (httpsGet) ломало при втором bioSend (CCS/Finished с лишними
    // UUID+заголовками попадали целевому TLS-серверу как есть).
    if (_visionSentRaw) {
      size_t w = transportWrite(data + sent, len - sent);
      if (w == 0) break;
      sent += w;
      continue;
    }
    size_t chunk = len - sent;
    if (chunk > 14000) chunk = 14000;
    uint32_t padding = _visionFirst
                           ? (900 + (esp_random() % 500))
                           : (esp_random() % 256);
    if (padding > 1400) padding = 1400;
    size_t n = 0;
    memcpy(frame + n, uuid, 16);
    n += 16;                               // Xray ждёт UUID в первом блоке;
    frame[n++] = 0x01;                     // CommandPaddingEnd (без inner TLS)
    frame[n++] = static_cast<uint8_t>(chunk >> 8);
    frame[n++] = static_cast<uint8_t>(chunk & 0xFF);
    frame[n++] = static_cast<uint8_t>(padding >> 8);
    frame[n++] = static_cast<uint8_t>(padding & 0xFF);
    memcpy(frame + n, data + sent, chunk);
    n += chunk;
    memset(frame + n, 0, padding);
    n += padding;

#ifdef MICROVLESS_DEBUG_REALITY
    if (_visionFirst) {
      Serial.printf("VISION first uuid=");
      for (int i = 0; i < 16; ++i) Serial.printf("%02x", uuid[i]);
      Serial.printf(" frameHead=");
      for (int i = 0; i < 24 && i < n; ++i) Serial.printf("%02x", frame[i]);
      Serial.printf(" n=%u pad=%u chunk=%u\n", (unsigned)n, (unsigned)padding,
                    (unsigned)chunk);
    }
#endif
    size_t written = transportWrite(frame, n);
    if (written != n) break;
    sent += chunk;
    _visionFirst = false;
    _visionSentRaw = true;
  }
  return sent;
}

int VlessClient::visionReadSome(uint8_t* data, size_t len, uint32_t timeoutMs) {
  size_t got = 0;
  while (_pushbackPos < _pushbackLen && got < len) {
    data[got++] = _pushback[_pushbackPos++];
  }
  if (_pushbackPos >= _pushbackLen) {
    _pushbackLen = 0;
    _pushbackPos = 0;
  }
  if (got < len) {
    int n = transportReadSome(data + got, len - got, timeoutMs);
    if (n > 0) got += static_cast<size_t>(n);
    else if (n < 0 && got == 0) return -1;
  }
  return static_cast<int>(got);
}

int VlessClient::visionReadExact(uint8_t* data, size_t len, uint32_t timeoutMs) {
  uint32_t started = millis();
  size_t got = 0;
  while (got < len) {
    uint32_t elapsed = static_cast<uint32_t>(millis() - started);
    if (elapsed >= timeoutMs) break;
    int n = visionReadSome(data + got, len - got, timeoutMs - elapsed);
    if (n <= 0) break;
    got += static_cast<size_t>(n);
  }
  return static_cast<int>(got);
}

int VlessClient::visionRead(uint8_t* data, size_t len, uint32_t timeoutMs) {
  uint32_t started = millis();
  size_t got = 0;

  // VLESS response header сервер шлёт сырым до VisionReader:
  // version(1) + addonsLen(1) + addons. Пропускаем его один раз.
  if (!_visionRespHeaderDone) {
    uint8_t rh[2];
    if (visionReadExact(rh, sizeof(rh), timeoutMs) != static_cast<int>(sizeof(rh))) {
      return 0;
    }
    uint8_t scratch[256];
    size_t toSkip = rh[1];
    while (toSkip > 0) {
      size_t want = toSkip < sizeof(scratch) ? toSkip : sizeof(scratch);
      int n = visionReadExact(scratch, want, timeoutMs);
      if (n <= 0) return 0;
      toSkip -= static_cast<size_t>(n);
    }
    _visionRespHeaderDone = true;
  }
  while (got < len) {
    uint32_t elapsed = static_cast<uint32_t>(millis() - started);
    if (elapsed >= timeoutMs) break;
    uint32_t left = timeoutMs - elapsed;

    if (_visionRaw) {
      int n = visionReadSome(data + got, len - got, left);
      if (n <= 0) break;
      got += static_cast<size_t>(n);
      continue;
    }

    if (_visionNeedUuid) {
      uint8_t probe[16];
      int n = visionReadExact(probe, sizeof(probe), left);
      if (n != static_cast<int>(sizeof(probe))) {
        for (int i = 0; i < n; ++i) {
          if (_pushbackLen < sizeof(_pushback)) _pushback[_pushbackLen++] = probe[i];
        }
        break;
      }
      uint8_t uuid[16];
      _cfg.uuidBytes(uuid);
      if (memcmp(probe, uuid, 16) != 0) {
        // Прямые (непакованные) данные после CommandPaddingEnd.
        for (int i = 0; i < 16; ++i) {
          if (_pushbackLen < sizeof(_pushback)) _pushback[_pushbackLen++] = probe[i];
        }
        _visionRaw = true;  // UUID не совпал — поток идёт без фрейминга
        int raw = visionReadSome(data + got, len - got, left);
        if (raw > 0) got += static_cast<size_t>(raw);
        else break;
        continue;
      }
      _visionNeedUuid = false;  // следующий заголовок идёт без UUID
    }

    if (!_visionInBlock) {
      uint8_t head[5];
      if (visionReadExact(head, sizeof(head), left) != 5) break;
      _visionCmd = head[0];
      _visionContent = (static_cast<int32_t>(head[1]) << 8) | head[2];
      _visionPadding = (static_cast<int32_t>(head[3]) << 8) | head[4];
      _visionInBlock = true;
    }

    while (_visionContent > 0 && got < len) {
      size_t want = static_cast<size_t>(_visionContent);
      if (want > len - got) want = len - got;
      int n = visionReadSome(data + got, want, left);
      if (n <= 0) break;
      got += static_cast<size_t>(n);
      _visionContent -= n;
    }
    if (_visionContent > 0) continue;

    uint8_t scratch[128];
    while (_visionPadding > 0) {
      size_t want = static_cast<size_t>(_visionPadding);
      if (want > sizeof(scratch)) want = sizeof(scratch);
      int n = visionReadSome(scratch, want, left);
      if (n <= 0) break;
      _visionPadding -= n;
    }
    if (_visionPadding > 0) break;
    _visionInBlock = false;
    // CmdContinue (0): следующий блок идёт сразу с заголовком, без UUID.
    // PaddingEnd (1) / Direct (2): фрейминг окончен, дальше сырой поток
    // (как XtlsUnpadding у сервера после не-Continue блока).
    if (_visionCmd != 0) _visionRaw = true;
  }
  return (got > 0) ? static_cast<int>(got) : 0;
}

size_t VlessClient::write(const uint8_t* data, size_t len) {
  return tunnelWrite(data, len);
}

int VlessClient::read(uint8_t* data, size_t len, uint32_t timeoutMs) {
  return tunnelRead(data, len, timeoutMs);
}

String VlessClient::readAll(uint32_t timeoutMs) {
  String out;
  uint8_t buf[1024];
  uint32_t lastData = millis();
  while (static_cast<uint32_t>(millis() - lastData) < timeoutMs) {
    int n = read(buf, sizeof(buf), 250);
    if (n > 0) {
      out.concat(reinterpret_cast<const char*>(buf), static_cast<unsigned int>(n));
      lastData = millis();
    } else if (n < 0) {
      break;
    }
  }
  return out;
}

// ---------------------------------------------------------------- VLESS header

bool VlessClient::connectTarget(const String& host, uint16_t port) {
  if (!_connected) {
    _lastError = "client not connected";
    return false;
  }

  uint8_t header[512];
  size_t n = 0;

  header[n++] = 0x00;                       // Version
  if (!_cfg.uuidBytes(header + n)) {
    _lastError = "invalid UUID";
    return false;
  }
  n += 16;                                  // UUID

  if (_cfg.flow.length() > 0) {
    size_t flowLen = _cfg.flow.length();
    if (flowLen > 62) flowLen = 62;
    uint8_t addons[64];
    size_t an = 0;
    // Addons — protobuf: message Addons { string Flow = 1; bytes Seed = 2; }
    // Поле 1, wire type 2 (length-delimited) => тег 0x0A.
    addons[an++] = 0x0A;
    addons[an++] = static_cast<uint8_t>(flowLen);
    memcpy(addons + an, _cfg.flow.c_str(), flowLen);
    an += flowLen;
    header[n++] = static_cast<uint8_t>(an);
    memcpy(header + n, addons, an);
    n += an;
  } else {
    header[n++] = 0x00;                     // Addons length
  }

  header[n++] = 0x01;                       // Command: TCP
  header[n++] = static_cast<uint8_t>(port >> 8);
  header[n++] = static_cast<uint8_t>(port & 0xFF);

  IPAddress ip;
  uint8_t ip6[16];
  // IPv6 проверяем первым: IPAddress::fromString() в ядре ESP32 тоже ест IPv6,
  // и иначе адрес был бы отправлен как IPv4 (только первые 4 байта).
  if (parseIpv6(host, ip6)) {
    header[n++] = 0x03;                     // IPv6 (16 байт)
    memcpy(header + n, ip6, sizeof(ip6));
    n += sizeof(ip6);
  } else if (ip.fromString(host.c_str())) {
    header[n++] = 0x01;                     // IPv4
    for (int i = 0; i < 4; ++i) header[n++] = ip[i];
  } else {
    String domain = host;
    if (domain.startsWith("[") && domain.endsWith("]")) {
      domain = domain.substring(1, domain.length() - 1);
    }
    if (domain.length() > 255) domain = domain.substring(0, 255);
    header[n++] = 0x02;                     // Domain
    header[n++] = static_cast<uint8_t>(domain.length());
    memcpy(header + n, domain.c_str(), domain.length());
    n += domain.length();
  }

  if (tunnelWrite(header, n) != n) {
    _lastError = "failed to send VLESS header";
    return false;
  }
  return true;
}

// ---------------------------------------------------------------- URL helper

VlessClient::UrlParts VlessClient::parseUrl(const String& url, uint16_t defaultPort) {
  UrlParts p;
  int schemeEnd = url.indexOf("://");
  if (schemeEnd < 0) return p;
  String scheme = url.substring(0, schemeEnd);
  if (scheme != "http" && scheme != "https") return p;

  String rest = url.substring(schemeEnd + 3);
  int slash = rest.indexOf('/');
  String authority = (slash >= 0) ? rest.substring(0, slash) : rest;
  p.path = (slash >= 0) ? rest.substring(slash) : "/";

  int at = authority.lastIndexOf('@');
  if (at >= 0) authority = authority.substring(at + 1);

  if (authority.startsWith("[")) {
    int close = authority.indexOf(']');
    if (close < 0) return p;
    p.host = authority.substring(1, close);
    if (close + 1 < static_cast<int>(authority.length()) && authority[close + 1] == ':') {
      p.port = static_cast<uint16_t>(atoi(authority.c_str() + close + 2));
    }
  } else {
    int colon = authority.lastIndexOf(':');
    if (colon >= 0) {
      p.host = authority.substring(0, colon);
      p.port = static_cast<uint16_t>(atoi(authority.c_str() + colon + 1));
    } else {
      p.host = authority;
    }
  }
  if (p.port == 0) p.port = defaultPort;
  p.valid = (p.host.length() > 0);
  return p;
}

// ---------------------------------------------------------------- HTTP helpers

String VlessClient::httpGet(const String& url, uint32_t timeoutMs) {
  UrlParts u = parseUrl(url, 80);
  if (!u.valid) {
    _lastError = "invalid HTTP url";
    return String();
  }
  if (!connectTarget(u.host, u.port)) return String();

  String req = "GET " + u.path + " HTTP/1.1\r\n";
  req += "Host: " + u.host + "\r\n";
  req += "User-Agent: MicroVless/0.1\r\n";
  req += "Accept: */*\r\n";
  req += "Connection: close\r\n\r\n";

  if (tunnelWrite(reinterpret_cast<const uint8_t*>(req.c_str()), req.length()) != req.length()) {
    _lastError = "HTTP request write failed";
    return String();
  }
  return readAll(timeoutMs);
}

String VlessClient::httpPost(const String& url, const String& body,
                             const String& contentType, uint32_t timeoutMs) {
  UrlParts u = parseUrl(url, 80);
  if (!u.valid) {
    _lastError = "invalid HTTP url";
    return String();
  }
  if (!connectTarget(u.host, u.port)) return String();

  String req = "POST " + u.path + " HTTP/1.1\r\n";
  req += "Host: " + u.host + "\r\n";
  req += "User-Agent: MicroVless/0.1\r\n";
  req += "Accept: */*\r\n";
  req += "Content-Type: " + contentType + "\r\n";
  req += "Content-Length: " + String(body.length()) + "\r\n";
  req += "Connection: close\r\n\r\n";

  if (tunnelWrite(reinterpret_cast<const uint8_t*>(req.c_str()), req.length()) != req.length() ||
      (body.length() > 0 &&
       tunnelWrite(reinterpret_cast<const uint8_t*>(body.c_str()), body.length()) != body.length())) {
    _lastError = "HTTP request write failed";
    return String();
  }
  return readAll(timeoutMs);
}

String VlessClient::httpRequest(const String& method, const String& url,
                                const String& body, const String& contentType,
                                uint32_t timeoutMs) {
  UrlParts u = parseUrl(url, 80);
  if (!u.valid) {
    _lastError = "invalid HTTP url";
    return String();
  }
  if (!connectTarget(u.host, u.port)) return String();

  String req = method + " " + u.path + " HTTP/1.1\r\n";
  req += "Host: " + u.host + "\r\n";
  req += "User-Agent: MicroVless/0.1\r\n";
  req += "Accept: */*\r\n";
  const bool withBodyHeaders = body.length() > 0 || method == "POST" ||
                               method == "PUT" || method == "PATCH";
  if (withBodyHeaders) {
    req += "Content-Type: " + contentType + "\r\n";
    req += "Content-Length: " + String(body.length()) + "\r\n";
  }
  req += "Connection: close\r\n\r\n";

  if (tunnelWrite(reinterpret_cast<const uint8_t*>(req.c_str()), req.length()) != req.length() ||
      (body.length() > 0 &&
       tunnelWrite(reinterpret_cast<const uint8_t*>(body.c_str()), body.length()) != body.length())) {
    _lastError = "HTTP request write failed";
    return String();
  }
  return readAll(timeoutMs);
}

String VlessClient::httpPut(const String& url, const String& body,
                            const String& contentType, uint32_t timeoutMs) {
  return httpRequest("PUT", url, body, contentType, timeoutMs);
}

String VlessClient::httpPatch(const String& url, const String& body,
                              const String& contentType, uint32_t timeoutMs) {
  return httpRequest("PATCH", url, body, contentType, timeoutMs);
}

String VlessClient::httpDelete(const String& url, const String& body,
                               const String& contentType, uint32_t timeoutMs) {
  return httpRequest("DELETE", url, body, contentType, timeoutMs);
}

#ifdef MICROVLESS_ENABLE_TLS

namespace {

// Вспомогательный держатель mbedTLS-контекстов (RAII для локальной функции).
struct TlsTunnel {
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context drbg;
  mbedtls_ssl_context ssl;
  mbedtls_ssl_config conf;
  mbedtls_x509_crt ca;

  TlsTunnel() {
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);
  }
  ~TlsTunnel() {
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
  }
};

}  // namespace

// Один шаг потребления VLESS response header (2 байта + addons):
// состояние (_rhGot/_rhSkip) сохраняется между вызовами bioRecv.
bool VlessClient::consumeRespHeaderStep(uint32_t timeoutMs) {
  while (!_rhDone) {
    if (_rhGot < sizeof(_rhBuf)) {
      int n = tunnelRead(_rhBuf + _rhGot, sizeof(_rhBuf) - _rhGot, timeoutMs);
      if (n <= 0) return false;
      _rhGot += static_cast<size_t>(n);
      if (_rhGot == sizeof(_rhBuf)) _rhSkip = _rhBuf[1];
      continue;
    }
    if (_rhSkip > 0) {
      uint8_t dummy[32];
      size_t want = _rhSkip < sizeof(dummy) ? _rhSkip : sizeof(dummy);
      int n = tunnelRead(dummy, want, timeoutMs);
      if (n <= 0) return false;
      _rhSkip -= static_cast<size_t>(n);
      continue;
    }
    _rhDone = true;
  }
  return true;
}

int VlessClient::bioSend(void* ctx, const unsigned char* buf, size_t len) {
  VlessClient* self = static_cast<VlessClient*>(ctx);
  if (millis() > self->_sslDeadline) return MBEDTLS_ERR_SSL_TIMEOUT;
  size_t written = self->tunnelWrite(buf, len);
  return (written > 0) ? static_cast<int>(written) : MBEDTLS_ERR_SSL_WANT_WRITE;
}

int VlessClient::bioRecv(void* ctx, unsigned char* buf, size_t len) {
  VlessClient* self = static_cast<VlessClient*>(ctx);
  if (millis() > self->_sslDeadline) return MBEDTLS_ERR_SSL_TIMEOUT;
  if (!self->_rhDone && !self->consumeRespHeaderStep(2000)) {
    return MBEDTLS_ERR_SSL_WANT_READ;
  }
  int n = self->tunnelRead(buf, len, 2000);
  return (n > 0) ? n : MBEDTLS_ERR_SSL_WANT_READ;
}

String VlessClient::httpsGet(const String& url, uint32_t timeoutMs) {
  UrlParts u = parseUrl(url, 443);
  if (!u.valid) {
    _lastError = "invalid HTTPS url";
    return String();
  }
  if (!connectTarget(u.host, u.port)) return String();
  _rhGot = 0;
  _rhSkip = 0;
  _rhDone = _useVision;  // visionRead съедает заголовок сам

  TlsTunnel tunnel;
  int ret = mbedtls_ctr_drbg_seed(&tunnel.drbg, mbedtls_entropy_func, &tunnel.entropy,
                                  reinterpret_cast<const unsigned char*>("microvless"), 10);
  if (ret != 0) {
    _lastError = "DRBG seed failed: " + String(ret);
    return String();
  }
  ret = mbedtls_ssl_config_defaults(&tunnel.conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
  if (ret != 0) {
    _lastError = "SSL config failed: " + String(ret);
    return String();
  }

  // Если CA задан через setCACert(), проверяем сертификат цели.
  // Без CA сохраняем поведение черновика (VERIFY_NONE) — только для тестов.
  if (_caCert.length()) {
    int crtRet = mbedtls_x509_crt_parse(
        &tunnel.ca, reinterpret_cast<const unsigned char*>(_caCert.c_str()),
        _caCert.length() + 1);
    if (crtRet < 0) {
      _lastError = "CA parse failed: " + String(crtRet);
      return String();
    }
    mbedtls_ssl_conf_ca_chain(&tunnel.conf, &tunnel.ca, nullptr);
    mbedtls_ssl_conf_authmode(&tunnel.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  } else {
    mbedtls_ssl_conf_authmode(&tunnel.conf, MBEDTLS_SSL_VERIFY_NONE);
  }
  mbedtls_ssl_conf_rng(&tunnel.conf, mbedtls_ctr_drbg_random, &tunnel.drbg);
  mbedtls_ssl_set_bio(&tunnel.ssl, this, &VlessClient::bioSend, &VlessClient::bioRecv, nullptr);

  ret = mbedtls_ssl_setup(&tunnel.ssl, &tunnel.conf);
  if (ret != 0) {
    _lastError = "SSL setup failed: " + String(ret);
    return String();
  }
  ret = mbedtls_ssl_set_hostname(&tunnel.ssl, u.host.c_str());
  if (ret != 0) {
    _lastError = "SSL SNI failed: " + String(ret);
    return String();
  }

  _sslDeadline = millis() + timeoutMs;
  ret = mbedtls_ssl_handshake(&tunnel.ssl);
  if (ret != 0) {
    if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
      uint32_t flags = mbedtls_ssl_get_verify_result(&tunnel.ssl);
      char msg[64];
      snprintf(msg, sizeof(msg), "certificate verify failed (flags=0x%08lx)",
               static_cast<unsigned long>(flags));
      _lastError = msg;
    } else {
      _lastError = "TLS handshake failed: " + String(ret);
    }
    return String();
  }

  String req = "GET " + u.path + " HTTP/1.1\r\n";
  req += "Host: " + u.host + "\r\n";
  req += "User-Agent: MicroVless/0.1\r\n";
  req += "Accept: */*\r\n";
  req += "Connection: close\r\n\r\n";

  int written = mbedtls_ssl_write(&tunnel.ssl,
                                  reinterpret_cast<const unsigned char*>(req.c_str()),
                                  req.length());
  if (written <= 0) {
    _lastError = "TLS write failed: " + String(written);
    return String();
  }

  String out;
  uint8_t buf[1024];
  uint32_t started = millis();
  while (static_cast<uint32_t>(millis() - started) < timeoutMs) {
    _sslDeadline = millis() + 1000;
    int n = mbedtls_ssl_read(&tunnel.ssl, buf, sizeof(buf));
    if (n > 0) {
      out.concat(reinterpret_cast<const char*>(buf), static_cast<unsigned int>(n));
      started = millis();
      continue;
    }
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
        n == MBEDTLS_ERR_SSL_TIMEOUT) {
      delay(2);
      continue;
    }
    break;  // EOF или ошибка
  }

  mbedtls_ssl_close_notify(&tunnel.ssl);
  return out;
}

String VlessClient::httpsPost(const String& url, const String& body,
                              const String& contentType, uint32_t timeoutMs) {
  UrlParts u = parseUrl(url, 443);
  if (!u.valid) {
    _lastError = "invalid HTTPS url";
    return String();
  }
  if (!connectTarget(u.host, u.port)) return String();
  _rhGot = 0;
  _rhSkip = 0;
  _rhDone = _useVision;  // visionRead съедает заголовок сам

  TlsTunnel tunnel;
  int ret = mbedtls_ctr_drbg_seed(&tunnel.drbg, mbedtls_entropy_func, &tunnel.entropy,
                                  reinterpret_cast<const unsigned char*>("microvless"), 10);
  if (ret != 0) {
    _lastError = "DRBG seed failed: " + String(ret);
    return String();
  }
  ret = mbedtls_ssl_config_defaults(&tunnel.conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
  if (ret != 0) {
    _lastError = "SSL config failed: " + String(ret);
    return String();
  }

  if (_caCert.length()) {
    int crtRet = mbedtls_x509_crt_parse(
        &tunnel.ca, reinterpret_cast<const unsigned char*>(_caCert.c_str()),
        _caCert.length() + 1);
    if (crtRet < 0) {
      _lastError = "CA parse failed: " + String(crtRet);
      return String();
    }
    mbedtls_ssl_conf_ca_chain(&tunnel.conf, &tunnel.ca, nullptr);
    mbedtls_ssl_conf_authmode(&tunnel.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  } else {
    mbedtls_ssl_conf_authmode(&tunnel.conf, MBEDTLS_SSL_VERIFY_NONE);
  }
  mbedtls_ssl_conf_rng(&tunnel.conf, mbedtls_ctr_drbg_random, &tunnel.drbg);
  mbedtls_ssl_set_bio(&tunnel.ssl, this, &VlessClient::bioSend, &VlessClient::bioRecv, nullptr);

  ret = mbedtls_ssl_setup(&tunnel.ssl, &tunnel.conf);
  if (ret != 0) {
    _lastError = "SSL setup failed: " + String(ret);
    return String();
  }
  ret = mbedtls_ssl_set_hostname(&tunnel.ssl, u.host.c_str());
  if (ret != 0) {
    _lastError = "SSL SNI failed: " + String(ret);
    return String();
  }

  _sslDeadline = millis() + timeoutMs;
  ret = mbedtls_ssl_handshake(&tunnel.ssl);
  if (ret != 0) {
    if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
      uint32_t flags = mbedtls_ssl_get_verify_result(&tunnel.ssl);
      char msg[64];
      snprintf(msg, sizeof(msg), "certificate verify failed (flags=0x%08lx)",
               static_cast<unsigned long>(flags));
      _lastError = msg;
    } else {
      _lastError = "TLS handshake failed: " + String(ret);
    }
    return String();
  }

  String req = "POST " + u.path + " HTTP/1.1\r\n";
  req += "Host: " + u.host + "\r\n";
  req += "User-Agent: MicroVless/0.1\r\n";
  req += "Accept: */*\r\n";
  req += "Content-Type: " + contentType + "\r\n";
  req += "Content-Length: " + String(body.length()) + "\r\n";
  req += "Connection: close\r\n\r\n";

  auto writeAll = [&](const uint8_t* data, size_t len) {
    size_t sent = 0;
    uint32_t started = millis();
    while (sent < len) {
      if (static_cast<uint32_t>(millis() - started) >= timeoutMs) return false;
      int w = mbedtls_ssl_write(&tunnel.ssl, data + sent, len - sent);
      if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ ||
          w == MBEDTLS_ERR_SSL_TIMEOUT) {
        delay(2);
        continue;
      }
      if (w <= 0) return false;
      sent += static_cast<size_t>(w);
    }
    return true;
  };

  if (!writeAll(reinterpret_cast<const uint8_t*>(req.c_str()), req.length()) ||
      (body.length() > 0 &&
       !writeAll(reinterpret_cast<const uint8_t*>(body.c_str()), body.length()))) {
    _lastError = "TLS write failed";
    return String();
  }

  String out;
  uint8_t buf[1024];
  uint32_t started = millis();
  while (static_cast<uint32_t>(millis() - started) < timeoutMs) {
    _sslDeadline = millis() + 1000;
    int n = mbedtls_ssl_read(&tunnel.ssl, buf, sizeof(buf));
    if (n > 0) {
      out.concat(reinterpret_cast<const char*>(buf), static_cast<unsigned int>(n));
      started = millis();
      continue;
    }
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
        n == MBEDTLS_ERR_SSL_TIMEOUT) {
      delay(2);
      continue;
    }
    break;  // EOF или ошибка
  }

  mbedtls_ssl_close_notify(&tunnel.ssl);
  return out;
}

String VlessClient::httpsRequest(const String& method, const String& url,
                                 const String& body, const String& contentType,
                                 uint32_t timeoutMs) {
  UrlParts u = parseUrl(url, 443);
  if (!u.valid) {
    _lastError = "invalid HTTPS url";
    return String();
  }
  if (!connectTarget(u.host, u.port)) return String();
  _rhGot = 0;
  _rhSkip = 0;
  _rhDone = _useVision;  // visionRead съедает заголовок сам

  TlsTunnel tunnel;
  int ret = mbedtls_ctr_drbg_seed(&tunnel.drbg, mbedtls_entropy_func, &tunnel.entropy,
                                  reinterpret_cast<const unsigned char*>("microvless"), 10);
  if (ret != 0) {
    _lastError = "DRBG seed failed: " + String(ret);
    return String();
  }
  ret = mbedtls_ssl_config_defaults(&tunnel.conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
  if (ret != 0) {
    _lastError = "SSL config failed: " + String(ret);
    return String();
  }

  if (_caCert.length()) {
    int crtRet = mbedtls_x509_crt_parse(
        &tunnel.ca, reinterpret_cast<const unsigned char*>(_caCert.c_str()),
        _caCert.length() + 1);
    if (crtRet < 0) {
      _lastError = "CA parse failed: " + String(crtRet);
      return String();
    }
    mbedtls_ssl_conf_ca_chain(&tunnel.conf, &tunnel.ca, nullptr);
    mbedtls_ssl_conf_authmode(&tunnel.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  } else {
    mbedtls_ssl_conf_authmode(&tunnel.conf, MBEDTLS_SSL_VERIFY_NONE);
  }
  mbedtls_ssl_conf_rng(&tunnel.conf, mbedtls_ctr_drbg_random, &tunnel.drbg);
  mbedtls_ssl_set_bio(&tunnel.ssl, this, &VlessClient::bioSend, &VlessClient::bioRecv, nullptr);

  ret = mbedtls_ssl_setup(&tunnel.ssl, &tunnel.conf);
  if (ret != 0) {
    _lastError = "SSL setup failed: " + String(ret);
    return String();
  }
  ret = mbedtls_ssl_set_hostname(&tunnel.ssl, u.host.c_str());
  if (ret != 0) {
    _lastError = "SSL SNI failed: " + String(ret);
    return String();
  }

  _sslDeadline = millis() + timeoutMs;
  ret = mbedtls_ssl_handshake(&tunnel.ssl);
  if (ret != 0) {
    if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
      uint32_t flags = mbedtls_ssl_get_verify_result(&tunnel.ssl);
      char msg[64];
      snprintf(msg, sizeof(msg), "certificate verify failed (flags=0x%08lx)",
               static_cast<unsigned long>(flags));
      _lastError = msg;
    } else {
      _lastError = "TLS handshake failed: " + String(ret);
    }
    return String();
  }

  String req = method + " " + u.path + " HTTP/1.1\r\n";
  req += "Host: " + u.host + "\r\n";
  req += "User-Agent: MicroVless/0.1\r\n";
  req += "Accept: */*\r\n";
  const bool withBodyHeaders = body.length() > 0 || method == "POST" ||
                               method == "PUT" || method == "PATCH";
  if (withBodyHeaders) {
    req += "Content-Type: " + contentType + "\r\n";
    req += "Content-Length: " + String(body.length()) + "\r\n";
  }
  req += "Connection: close\r\n\r\n";

  auto writeAll = [&](const uint8_t* data, size_t len) {
    size_t sent = 0;
    uint32_t started = millis();
    while (sent < len) {
      if (static_cast<uint32_t>(millis() - started) >= timeoutMs) return false;
      int w = mbedtls_ssl_write(&tunnel.ssl, data + sent, len - sent);
      if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ ||
          w == MBEDTLS_ERR_SSL_TIMEOUT) {
        delay(2);
        continue;
      }
      if (w <= 0) return false;
      sent += static_cast<size_t>(w);
    }
    return true;
  };

  if (!writeAll(reinterpret_cast<const uint8_t*>(req.c_str()), req.length()) ||
      (body.length() > 0 &&
       !writeAll(reinterpret_cast<const uint8_t*>(body.c_str()), body.length()))) {
    _lastError = "TLS write failed";
    return String();
  }

  String out;
  uint8_t buf[1024];
  uint32_t started = millis();
  while (static_cast<uint32_t>(millis() - started) < timeoutMs) {
    _sslDeadline = millis() + 1000;
    int n = mbedtls_ssl_read(&tunnel.ssl, buf, sizeof(buf));
    if (n > 0) {
      out.concat(reinterpret_cast<const char*>(buf), static_cast<unsigned int>(n));
      started = millis();
      continue;
    }
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
        n == MBEDTLS_ERR_SSL_TIMEOUT) {
      delay(2);
      continue;
    }
    break;  // EOF или ошибка
  }

  mbedtls_ssl_close_notify(&tunnel.ssl);
  return out;
}

String VlessClient::httpsPut(const String& url, const String& body,
                             const String& contentType, uint32_t timeoutMs) {
  return httpsRequest("PUT", url, body, contentType, timeoutMs);
}

String VlessClient::httpsPatch(const String& url, const String& body,
                               const String& contentType, uint32_t timeoutMs) {
  return httpsRequest("PATCH", url, body, contentType, timeoutMs);
}

String VlessClient::httpsDelete(const String& url, const String& body,
                                const String& contentType, uint32_t timeoutMs) {
  return httpsRequest("DELETE", url, body, contentType, timeoutMs);
}

#endif  // MICROVLESS_ENABLE_TLS
