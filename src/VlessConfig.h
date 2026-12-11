#pragma once

#include <Arduino.h>

// Разбор vless:// UUID@host:port?param=value#name
struct VlessConfig {
  String uuid;
  String host;
  uint16_t port = 443;

  String security;    // "tls" или пусто
  String type;        // "ws", "raw", "tcp"
  String path;        // WebSocket path
  String hostHeader;  // param host= (Host header для WS)
  String sni;         // param sni= (переопределяет SNI/Host)
  String flow;        // param flow= (xtls-rprx-vision требует Vision-фреймирования)
  String pbk;         // param pbk= (публичный X25519-ключ REALITY)
  String sid;         // param sid= (ShortId REALITY)
  String fp;          // param fp= (uTLS-отпечаток, сейчас только для информации)

  bool skipCertVerify = true;  // настройка Outer TLS (WiFiClientSecure)
  bool wsBinary = true;        // WS-фреймы binary (0x82) вместо text (0x81)

  String name;        // фрагмент #name

  static VlessConfig parse(const String& shareLink);
  bool isValid() const;
  bool uuidBytes(uint8_t out[16]) const;
  String describe() const;
};

// percent-decoding + '+' -> пробел
String microvlessUrlDecode(const String& s);
