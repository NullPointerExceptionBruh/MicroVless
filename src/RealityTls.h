#pragma once

// Экспериментальный транспорт Xray REALITY (TLS 1.3 + аутентификация SessionId).
//
// Не использует mbedtls_ssl: REALITY требует доступа к эфемерному X25519-ключу
// и к байтам ClientHello до отправки, чего нет в публичном API mbedtls_ssl.
// Вместо этого здесь собраны только примитивы (HKDF, AES-GCM, X25519, SHA-256).
//
// ВАЖНО: это не эмуляция uTLS-отпечатка. ClientHello собирается в фиксированном
// порядке и отличается от браузеров, поэтому трафик не скрыт от
// TLS-фингерпринтинга: часть сетей/DPI может такие соединения отсекать,
// хотя сам REALITY-сервер их принимает (проверено на локальном Xray 26.11.9).
//
// Требования к окружению:
// - стек задачи, вызывающей handshake(), должен быть не меньше ~32 КБ:
//   PQClean ML-KEM-768 держит рабочие полиномы на стеке (на дефолтных 8 КБ
//   loopTask будет stack overflow). В PlatformIO/Arduino-ESP32 это
//   -DARDUINO_LOOP_STACK_SIZE=32768 или SET_LOOP_TASK_STACK_SIZE(32768).
// - часы должны быть синхронизированы (NTP): в REALITY-метку кладётся
//   Unix-время, серверы с maxTimeDiff старые/будущие метки отклоняют.

#include <Arduino.h>
#include <Client.h>

#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"

// Гибридный key_share X25519MLKEM768 требует Xray >= 26.9.8.
#include "mlkem/api.h"

class RealityTls {
 public:
  explicit RealityTls(Client& tcp);
  ~RealityTls();

  // pbk — 32 байта публичного X25519-ключа сервера, sid — ShortId (до 8 байт).
  bool handshake(const String& sni, const uint8_t pbk[32], const uint8_t sid[8]);

  // Обычный (не REALITY) TLS 1.3 поверх того же стека: нужен там, где
  // WiFiClientSecure не умеет TLS 1.3 (пребилды Arduino-ESP32 всегда
  // собираются с CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=n), а серверу для
  // flow=xtls-rprx-vision требуется именно версия 1.3.
  // caPem == nullptr/"" — без проверки цепочки (insecure), но подпись
  // CertificateVerify проверяется всегда.
  bool handshakePlain(const String& sni, const char* caPem);

  // Прикладные данные внутри внешнего TLS (или raw-байты в direct-режиме).
  size_t write(const uint8_t* data, size_t len, uint32_t timeoutMs = 10000);
  int read(uint8_t* data, size_t len, uint32_t timeoutMs = 10000);

  void setDirect(bool value) { _direct = value; }
  bool direct() const { return _direct; }
  bool connected() const { return _connected; }
  const String& lastError() const { return _lastError; }

  // Доступ к "сырому" сокету нужен Vision-слою для direct-copy (XTLS Vision).
  Client& tcp() { return _tcp; }

 private:
  Client& _tcp;
  bool _connected = false;
  bool _direct = false;
  String _lastError;

  uint8_t _clientRandom[32] = {0};
  uint8_t _priv[32] = {0};
  uint8_t _pub[32] = {0};
  uint8_t _authKey[32] = {0};

  // Эфемерная пара ML-KEM-768: публичный ключ уходит в key_share,
  // секretный нужен для decapsulation ciphertext'а из ServerHello.
  // ML-KEM буферы — в полях класса, а не на стеке.
  uint8_t _mlkemEk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES] = {0};
  uint8_t _mlkemDk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES] = {0};
  uint8_t _mlkemCt[PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES] = {0};
  uint8_t _mlkemSs[PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES] = {0};
  bool _hybrid = false;  // сервер выбрал X25519MLKEM768


  uint8_t _clientHsSecret[32] = {0};
  uint8_t _serverHsSecret[32] = {0};
  uint8_t _clientHsKey[16] = {0};
  uint8_t _clientHsIv[12] = {0};
  uint8_t _serverHsKey[16] = {0};
  uint8_t _serverHsIv[12] = {0};

  uint8_t _clientAppSecret[32] = {0};
  uint8_t _serverAppSecret[32] = {0};
  uint8_t _clientAppKey[16] = {0};
  uint8_t _clientAppIv[12] = {0};
  uint8_t _serverAppKey[16] = {0};
  uint8_t _serverAppIv[12] = {0};

  uint64_t _readSeq = 0;
  uint64_t _writeSeq = 0;
  bool _usingAppKeys = false;
  bool _verified = false;
  bool _plain = false;          // обычный TLS 1.3, без REALITY-метки
  bool _sawCertVerify = false;  // для plain-режима подпись обязательна
  mbedtls_pk_context _leafPk;   // публичный ключ листа (для CertificateVerify)
  bool _leafPkReady = false;

  // Крупные буферы — в куче (malloc в конструкторе), а не BSS/стек:
  // BSS-объект на ~128 КБ не влезает в DRAM у esp32 с ядром 3.x, а на стеке
  // loopTask (8 КБ) 16-килобайтные массивы его рушат.
  static constexpr size_t kRecCap = 16384 + 64;
  uint8_t* _txRec = nullptr;       // 5 + kRecCap
  uint8_t* _recPayload = nullptr;  // kRecCap
  uint8_t* _scratch = nullptr;     // kRecCap
  uint8_t* _msgBody = nullptr;     // 16384

  // Входящий буфер TLS-записей и сборщик handshake-сообщений.
  uint8_t* _rxBuf = nullptr;  // 5 + kRecCap
  size_t _rxLen = 0;
  size_t _rxPos = 0;
  uint8_t* _msgBuf = nullptr;  // 16384 + 4
  size_t _msgLen = 0;

  // Транскрипт рукопожатия (все handshake-сообщения с 4-байтовыми заголовками).
  uint8_t* _transcript = nullptr;  // 16384
  size_t _transcriptLen = 0;

  // Прикладные данные, уже расшифрованные из TLS-записей.
  uint8_t* _appBuf = nullptr;  // 16384
  size_t _appLen = 0;
  size_t _appPos = 0;

  mbedtls_gcm_context _gcm;
  bool _gcmReady = false;

  bool fail(const char* what, int code = 0);
  void resetState();
  bool ensureBuffers();  // ленивая аллокация больших буферов (только для REALITY)

  int fillRx(size_t need, uint32_t timeoutMs);
  int nextRecord(uint8_t header[5], uint8_t& type, uint8_t* payload,
                 size_t& len, uint32_t timeoutMs);
  bool sendRecord(uint8_t outerType, uint8_t innerType, const uint8_t* data,
                  size_t len, const uint8_t* key, const uint8_t* iv,
                  bool encrypt);

  bool decryptRecord(const uint8_t header[5], const uint8_t* payload, size_t len,
                     uint8_t* out, size_t& outLen,
                     const uint8_t* key, const uint8_t* iv,
                     uint8_t* innerTypeOut = nullptr);
  bool nextHandshakeMessage(uint8_t& type, uint8_t* body, size_t& bodyLen,
                            uint32_t timeoutMs);

  void transcriptAdd(const uint8_t* data, size_t len);
  void transcriptHash(uint8_t out[32]) const;
  bool transcriptHashAlg(mbedtls_md_type_t mdType, uint8_t* out, size_t outLen) const;

  bool handshakeInternal(const String& sni, const uint8_t pbk[32],
                         const uint8_t sid[8], const char* caPem);
  bool plainVerifyCertificate(const uint8_t* body, size_t len,
                              const String& sni, const char* caPem);
  bool verifyCertVerify(const uint8_t* body, size_t len);

  bool deriveSecret(const uint8_t* secret, const char* label,
                    const uint8_t* ctx, size_t ctxLen, uint8_t out[32]) const;
  bool deriveKeyIv(const uint8_t* secret, uint8_t key[16], uint8_t iv[12]) const;

  bool computeFinished(const uint8_t* secret, uint8_t out[32]) const;
  bool parseServerHello(const uint8_t* body, size_t len, uint8_t serverShare[32]);
  void buildHybridKeyShare(uint8_t* out) const;  // ML-KEM ek(1184) || X25519 pub(32)

  const char* _xStep = nullptr;
  int _xRet = 0;
  bool x25519(const uint8_t priv[32], const uint8_t peer[32], uint8_t out[32]);
};
