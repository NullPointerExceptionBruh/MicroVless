#pragma once

#include <Arduino.h>
#include <Client.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>

#include "VlessConfig.h"
#include "RealityTls.h"

// Отключить встраиваемый TLS-туннель (mbedTLS) сборкой с -DMICROVLESS_DISABLE_TLS
#ifndef MICROVLESS_DISABLE_TLS
  #define MICROVLESS_ENABLE_TLS 1
#endif

class VlessClient {
 public:
  VlessClient();
  ~VlessClient();

  // Подключиться к VLESS-серверу (внешний TCP/TLS + WebSocket, если type=ws).
  bool begin(const VlessConfig& cfg);
  // Удобные перегрузки: сразу по готовой vless:// ссылке.
  bool begin(const char* link) { return begin(VlessConfig::parse(String(link))); }
  bool begin(const String& link) { return begin(VlessConfig::parse(link)); }

  // NTP-синхронизация часов (нужна REALITY и проверке дат сертификатов).
  // Блокируется до timeoutMs; возвращает true, если время стало разумным.
  static bool syncTime(uint32_t timeoutMs = 20000);
  void end();
  bool connected() const { return _connected; }
  const String& lastError() const { return _lastError; }
  const String& handshakeResponse() const { return _handshakeResponse; }

  // Доступ к внешнему TLS-клиенту (доп. настройки: setCACertBundle и т.п.).
  WiFiClientSecure& secureClient() { return _tls; }

  // CA в PEM-формате для внешнего TLS и для httpsGet() (внутренний TLS).
  // Если CA задан — включается проверка сертификата (VERIFY_REQUIRED).
  // Если CA не задан — используется cfg.skipCertVerify (по умолчанию true).
  void setCACert(const char* caPem) { _caCert = (caPem != nullptr) ? caPem : ""; }
  void setCACert(const String& caPem) { _caCert = caPem; }
  void clearCACert() { _caCert = String(); }
  bool hasCACert() const { return _caCert.length() > 0; }

  // REALITY: удалось ли подтвердить сервер по HMAC его "временного" сертификата.
  bool realityVerified() const { return _useReality && _reality.connected(); }

  // Отправить VLESS request header и открыть TCP-поток до цели.
  bool connectTarget(const String& host, uint16_t port);

  // Сырой туннелированный поток (уже внутри VLESS, WS-фреймы скрыты).
  size_t write(const uint8_t* data, size_t len);
  int read(uint8_t* data, size_t len, uint32_t timeoutMs = 10000);
  String readAll(uint32_t timeoutMs = 5000);

  // Удобные методы: возвращают сырой HTTP-ответ (статус-лайн + заголовки + тело).
  String httpGet(const String& url, uint32_t timeoutMs = 10000);
  String httpPost(const String& url, const String& body,
                  const String& contentType = "application/x-www-form-urlencoded",
                  uint32_t timeoutMs = 10000);
  // Произвольный метод (GET/PUT/PATCH/DELETE/HEAD/...): тело и заголовки
  // Content-Type/Content-Length добавляются, когда есть тело или метод
  // POST/PUT/PATCH. Удобные обёртки под CRUD — ниже.
  String httpRequest(const String& method, const String& url, const String& body = "",
                     const String& contentType = "text/plain",
                     uint32_t timeoutMs = 10000);
  String httpPut(const String& url, const String& body,
                 const String& contentType = "application/x-www-form-urlencoded",
                 uint32_t timeoutMs = 10000);
  String httpPatch(const String& url, const String& body,
                   const String& contentType = "application/x-www-form-urlencoded",
                   uint32_t timeoutMs = 10000);
  String httpDelete(const String& url, const String& body = "",
                    const String& contentType = "application/x-www-form-urlencoded",
                    uint32_t timeoutMs = 10000);
#ifdef MICROVLESS_ENABLE_TLS
  String httpsGet(const String& url, uint32_t timeoutMs = 15000);
  String httpsPost(const String& url, const String& body,
                   const String& contentType = "application/x-www-form-urlencoded",
                   uint32_t timeoutMs = 15000);
  String httpsRequest(const String& method, const String& url, const String& body = "",
                      const String& contentType = "text/plain",
                      uint32_t timeoutMs = 15000);
  String httpsPut(const String& url, const String& body,
                  const String& contentType = "application/x-www-form-urlencoded",
                  uint32_t timeoutMs = 15000);
  String httpsPatch(const String& url, const String& body,
                    const String& contentType = "application/x-www-form-urlencoded",
                    uint32_t timeoutMs = 15000);
  String httpsDelete(const String& url, const String& body = "",
                     const String& contentType = "application/x-www-form-urlencoded",
                     uint32_t timeoutMs = 15000);
#endif

 private:
  VlessConfig _cfg;
  WiFiClient _tcp;
  WiFiClientSecure _tls;
  Client* _raw = nullptr;

  bool _connected = false;
  bool _useTls = false;
  bool _useWs = false;
  bool _useReality = false;
  bool _useVision = false;  // Vision-фреймы нужны только при flow=xtls-rprx-vision
  bool _useTls13Stack = false;  // plain TLS 1.3 своим стеком (tls+vision)
  RealityTls _reality;

  // XTLS Vision: состояние фреймов в uplink/downlink.
  bool _visionHeaderSent = false;      // VLESS request header идёт без фрейминга
  bool _visionRespHeaderDone = false;  // VLESS response header уже прочитан
  bool _visionRaw = false;  // после PaddingEnd/Direct данные идут без фреймов
  bool _visionInBlock = false;  // заголовок текущего блока уже прочитан
  bool _visionFirst = true;
  bool _visionSentRaw = false;  // первый блок ушёл (PaddingEnd) — дальше без фреймов
  bool _visionNeedUuid = true;
  int32_t _visionContent = -1;
  int32_t _visionPadding = -1;
  uint8_t _visionCmd = 0;
  uint8_t _pushback[64] = {0};
  size_t _pushbackLen = 0;
  size_t _pushbackPos = 0;

  String _lastError;
  String _handshakeResponse;
  String _caCert;  // общий CA для внешнего и внутреннего TLS (PEM)

  // WebSocket RX state machine
  bool _wsNeedHeader = true;
  uint64_t _wsFrameRemain = 0;
  uint8_t _wsMask[4] = {0, 0, 0, 0};
  bool _wsMasked = false;
  size_t _wsMaskPos = 0;

  uint32_t _sslDeadline = 0;

  bool wsHandshake();
  bool wsSendFrame(uint8_t opcode, const uint8_t* data, size_t len);
  bool wsNextFrame(uint32_t timeoutMs);
  void wsDrain(uint64_t len, uint32_t timeoutMs);

  size_t tunnelWrite(const uint8_t* data, size_t len);
  size_t tunnelWriteLocked(const uint8_t* data, size_t len);
  int tunnelRead(uint8_t* data, size_t len, uint32_t timeoutMs);
  // Транспорт под Vision: REALITY-писатель либо сырой сокет (TLS/TCP).
  size_t transportWrite(const uint8_t* data, size_t len);
  int transportReadSome(uint8_t* data, size_t len, uint32_t timeoutMs);
  int rawReadSome(uint8_t* data, size_t len, uint32_t timeoutMs);
  int rawReadExact(uint8_t* data, size_t len, uint32_t timeoutMs);

  size_t visionWrite(const uint8_t* data, size_t len);
  int visionRead(uint8_t* data, size_t len, uint32_t timeoutMs);
  int visionReadSome(uint8_t* data, size_t len, uint32_t timeoutMs);
  int visionReadExact(uint8_t* data, size_t len, uint32_t timeoutMs);

#ifdef MICROVLESS_ENABLE_TLS
  static int bioSend(void* ctx, const unsigned char* buf, size_t len);
  static int bioRecv(void* ctx, unsigned char* buf, size_t len);
  // Для не-Vision туннелей сервер шлёт 2-байтный VLESS response header
  // перед потоком цели; inner-TLS съедает его лениво в первом bioRecv
  // (до отправки ClientHello сервер заголовок ещё не прислал — дедлок).
  // Состояние между вызовами bioRecv хранится в этих полях.
  bool consumeRespHeaderStep(uint32_t timeoutMs);
  bool _rhDone = true;
  uint8_t _rhBuf[2] = {0, 0};
  size_t _rhGot = 0;
  size_t _rhSkip = 0;
#endif

  struct UrlParts {
    String host;
    String path;
    uint16_t port = 0;
    bool valid = false;
  };
  static UrlParts parseUrl(const String& url, uint16_t defaultPort);
};
