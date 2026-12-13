#include "RealityTls.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "mbedtls/hkdf.h"
#include "mbedtls/sha256.h"
#include "mbedtls/version.h"

namespace {

const size_t kHashLen = 32;
const size_t kKeyLen = 16;  // TLS_AES_128_GCM_SHA256
const size_t kIvLen = 12;

void put16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v >> 8);
  p[1] = static_cast<uint8_t>(v & 0xFF);
}

void put24(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v >> 16);
  p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v & 0xFF);
}

void put32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v >> 24);
  p[1] = static_cast<uint8_t>(v >> 16);
  p[2] = static_cast<uint8_t>(v >> 8);
  p[3] = static_cast<uint8_t>(v & 0xFF);
}

uint32_t random32() {
#if defined(ESP_PLATFORM) || defined(ARDUINO_ARCH_ESP32)
  return esp_random();
#else
  return static_cast<uint32_t>(random(0x7FFFFFFF));
#endif
}

void randomBytes(uint8_t* out, size_t len) {
  for (size_t i = 0; i < len; ++i) out[i] = static_cast<uint8_t>(random32() >> 24);
}

// Чистый HKDF-Expand от готового PRK (RFC 8446 Expand-Label его и использует).
bool hkdfExpandOnly(const uint8_t* prk, size_t prkLen, const uint8_t* info,
                    size_t infoLen, uint8_t* out, size_t outLen) {
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md == nullptr) return false;

  uint8_t t[kHashLen] = {0};
  size_t produced = 0;
  uint8_t counter = 1;
  while (produced < outLen) {
    // T(1) = HMAC(PRK, info || 0x01); T(i) = HMAC(PRK, T(i-1) || info || i)
    uint8_t block[kHashLen + 256 + 1];
    size_t bn = 0;
    if (counter > 1) {
      memcpy(block, t, kHashLen);
      bn = kHashLen;
    }
    if (infoLen > sizeof(block) - bn - 1) return false;
    memcpy(block + bn, info, infoLen);
    bn += infoLen;
    block[bn++] = counter;
    if (mbedtls_md_hmac(md, prk, prkLen, block, bn, t) != 0) return false;
    size_t take = outLen - produced;
    if (take > kHashLen) take = kHashLen;
    memcpy(out + produced, t, take);
    produced += take;
    ++counter;
  }
  return true;
}

// HKDF-Expand-Label из RFC 8446: info = len || "tls13 " || label || ctx.
bool hkdfExpandLabel(const char* label, const uint8_t* secret, size_t secretLen,
                     const uint8_t* ctx, size_t ctxLen, uint8_t* out, size_t outLen) {
  const char prefix[] = "tls13 ";
  size_t labelLen = strlen(label);
  uint8_t info[256];
  size_t n = 0;
  put16(info + n, static_cast<uint16_t>(outLen));
  n += 2;
  info[n++] = static_cast<uint8_t>(sizeof(prefix) - 1 + labelLen);
  memcpy(info + n, prefix, sizeof(prefix) - 1);
  n += sizeof(prefix) - 1;
  memcpy(info + n, label, labelLen);
  n += labelLen;
  info[n++] = static_cast<uint8_t>(ctxLen);
  if (ctxLen) {
    memcpy(info + n, ctx, ctxLen);
    n += ctxLen;
  }
  // Expand-Label: секрет — это уже PRK, Extract здесь не нужен.
  return hkdfExpandOnly(secret, secretLen, info, n, out, outLen);
}

// Полный HKDF (Extract + Expand) — нужен только для AuthKey REALITY.
bool hkdfSha256(const uint8_t* salt, size_t saltLen, const uint8_t* ikm,
                size_t ikmLen, const uint8_t* info, size_t infoLen,
                uint8_t* out, size_t outLen) {
  static const uint8_t zeroSalt[kHashLen] = {0};
  if (salt == nullptr) {
    salt = zeroSalt;
    saltLen = kHashLen;
  }
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md == nullptr) return false;
  uint8_t prk[kHashLen];
  if (mbedtls_md_hmac(md, salt, saltLen, ikm, ikmLen, prk) != 0) return false;
  return hkdfExpandOnly(prk, kHashLen, info, infoLen, out, outLen);
}

bool hkdfExtract(const uint8_t* salt, size_t saltLen, const uint8_t* ikm,
                 size_t ikmLen, uint8_t out[kHashLen]) {
  // Чистый Extract: PRK = HMAC(salt, IKM), без Expand.
  static const uint8_t zeroSalt[kHashLen] = {0};
  static const uint8_t emptyByte = 0;
  if (salt == nullptr) {
    salt = zeroSalt;
    saltLen = kHashLen;
  }
  if (ikm == nullptr) {
    ikm = &emptyByte;
    ikmLen = 0;
  }
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md == nullptr) return false;
  return mbedtls_md_hmac(md, salt, saltLen, ikm, ikmLen, out) == 0;
}

// У ESP-IDF GCM — альтернативная реализация с другим порядком аргументов.
int gcmCryptAndTag(mbedtls_gcm_context* ctx, int mode, size_t length,
                   const uint8_t* iv, size_t ivLen, const uint8_t* aad,
                   size_t aadLen, const uint8_t* input, uint8_t* output,
                   uint8_t* tag) {
#if defined(MBEDTLS_GCM_ALT)
  return mbedtls_gcm_crypt_and_tag(ctx, mode, length, iv, ivLen, aad, aadLen,
                                   input, output, 16, tag);
#else
  return mbedtls_gcm_crypt_and_tag(ctx, mode, length, iv, ivLen, aad, aadLen,
                                   input, output, tag, 16);
#endif
}

void xorNonce(uint8_t nonce[kIvLen], const uint8_t iv[kIvLen], uint64_t seq) {
  memcpy(nonce, iv, kIvLen);
  for (int i = 0; i < 8; ++i) {
    nonce[kIvLen - 1 - i] ^= static_cast<uint8_t>(seq >> (8 * i));
  }
}

struct DerTlv {
  uint8_t tag = 0;
  const uint8_t* value = nullptr;
  size_t len = 0;
};

bool derRead(const uint8_t*& p, const uint8_t* end, DerTlv& out) {
  if (p >= end) return false;
  out.tag = *p++;
  if (p >= end) return false;
  uint8_t b = *p++;
  size_t len = 0;
  if (b < 0x80) {
    len = b;
  } else if (b == 0x81) {
    if (p >= end) return false;
    len = *p++;
  } else if (b == 0x82) {
    if (p + 2 > end) return false;
    len = (static_cast<size_t>(p[0]) << 8) | p[1];
    p += 2;
  } else {
    return false;
  }
  if (p + len > end) return false;
  out.value = p;
  out.len = len;
  p += len;
  return true;
}

// В REALITY-сертификате подпись заменена на HMAC-SHA512(authKey, pubkey).
bool realityCertKeys(const uint8_t* der, size_t derLen,
                     const uint8_t** pub, size_t* pubLen,
                     const uint8_t** sig, size_t* sigLen) {
  const uint8_t* p = der;
  const uint8_t* end = der + derLen;
  DerTlv cert;
  if (!derRead(p, end, cert) || cert.tag != 0x30) return false;

  const uint8_t* cp = cert.value;
  const uint8_t* cend = cert.value + cert.len;
  DerTlv tbs;
  if (!derRead(cp, cend, tbs) || tbs.tag != 0x30) return false;
  DerTlv sigAlg;
  if (!derRead(cp, cend, sigAlg) || sigAlg.tag != 0x30) return false;
  DerTlv sigVal;
  if (!derRead(cp, cend, sigVal) || sigVal.tag != 0x03 || sigVal.len < 2) return false;

  *sig = sigVal.value + 1;  // первый байт BIT STRING — unused bits
  *sigLen = sigVal.len - 1;

  // TBS: [version]? serial signature issuer validity subject SPKI ...
  const uint8_t* tp = tbs.value;
  const uint8_t* tend = tbs.value + tbs.len;
  DerTlv tlv;
  if (!derRead(tp, tend, tlv)) return false;
  if (tlv.tag == 0xA0) {  // explicit version
    if (!derRead(tp, tend, tlv)) return false;
  }
  if (tlv.tag != 0x02) return false;  // serialNumber
  for (int i = 0; i < 4; ++i) {       // signature, issuer, validity, subject
    if (!derRead(tp, tend, tlv)) return false;
  }
  if (!derRead(tp, tend, tlv)) return false;  // subjectPublicKeyInfo
  if (tlv.tag != 0x30) return false;
  const uint8_t* sp = tlv.value;
  const uint8_t* se = tlv.value + tlv.len;
  DerTlv alg;
  DerTlv bitstr;
  if (!derRead(sp, se, alg) || alg.tag != 0x30) return false;
  if (!derRead(sp, se, bitstr) || bitstr.tag != 0x03 || bitstr.len < 2) return false;
  *pub = bitstr.value + 1;
  *pubLen = bitstr.len - 1;
  return true;
}

// Полный DER subjectPublicKeyInfo из сертификата (для mbedtls_pk_parse_public_key,
// который ждёт именно SPKI, а не сертификат целиком). Навигация по TBS —
// та же, что в realityCertKeys выше.
bool certSpki(const uint8_t* der, size_t derLen, const uint8_t** spki,
              size_t* spkiLen) {
  const uint8_t* p = der;
  const uint8_t* end = der + derLen;
  DerTlv cert;
  if (!derRead(p, end, cert) || cert.tag != 0x30) return false;
  const uint8_t* cp = cert.value;
  const uint8_t* cend = cert.value + cert.len;
  DerTlv tbs;
  if (!derRead(cp, cend, tbs) || tbs.tag != 0x30) return false;

  const uint8_t* tp = tbs.value;
  const uint8_t* tend = tbs.value + tbs.len;
  DerTlv tlv;
  if (!derRead(tp, tend, tlv)) return false;
  if (tlv.tag == 0xA0) {  // explicit version
    if (!derRead(tp, tend, tlv)) return false;
  }
  if (tlv.tag != 0x02) return false;  // serialNumber
  for (int i = 0; i < 4; ++i) {       // signature, issuer, validity, subject
    if (!derRead(tp, tend, tlv)) return false;
  }
  const uint8_t* spkiStart = tp;
  if (!derRead(tp, tend, tlv) || tlv.tag != 0x30) return false;
  *spki = spkiStart;
  *spkiLen = static_cast<size_t>(tlv.value - spkiStart) + tlv.len;
  return true;
}

}  // namespace

RealityTls::RealityTls(Client& tcp) : _tcp(tcp) {
  mbedtls_gcm_init(&_gcm);
  mbedtls_pk_init(&_leafPk);
  // Буферы аллоцируются лениво в ensureBuffers() при первом REALITY-handshake:
  // клиентам без REALITY 131 КБ кучи не нужны.
}

bool RealityTls::ensureBuffers() {
  if (!_txRec) _txRec = static_cast<uint8_t*>(calloc(5 + kRecCap, 1));
  if (!_recPayload) _recPayload = static_cast<uint8_t*>(calloc(kRecCap, 1));
  if (!_scratch) _scratch = static_cast<uint8_t*>(calloc(kRecCap, 1));
  if (!_msgBody) _msgBody = static_cast<uint8_t*>(calloc(16384, 1));
  if (!_rxBuf) _rxBuf = static_cast<uint8_t*>(calloc(5 + kRecCap, 1));
  if (!_msgBuf) _msgBuf = static_cast<uint8_t*>(calloc(16384 + 4, 1));
  if (!_transcript) _transcript = static_cast<uint8_t*>(calloc(16384, 1));
  if (!_appBuf) _appBuf = static_cast<uint8_t*>(calloc(16384, 1));
  return _txRec && _recPayload && _scratch && _msgBody && _rxBuf && _msgBuf &&
         _transcript && _appBuf;
}

RealityTls::~RealityTls() {
  if (_gcmReady) mbedtls_gcm_free(&_gcm);
  if (_leafPkReady) mbedtls_pk_free(&_leafPk);
  free(_txRec);
  free(_recPayload);
  free(_scratch);
  free(_msgBody);
  free(_rxBuf);
  free(_msgBuf);
  free(_transcript);
  free(_appBuf);
}

void RealityTls::resetState() {
  _connected = false;
  _direct = false;
  _readSeq = 0;
  _writeSeq = 0;
  _usingAppKeys = false;
  _verified = false;
  _sawCertVerify = false;
  if (_leafPkReady) {
    mbedtls_pk_free(&_leafPk);
    mbedtls_pk_init(&_leafPk);
    _leafPkReady = false;
  }
  _rxLen = 0;
  _rxPos = 0;
  _msgLen = 0;
  _transcriptLen = 0;
  _appLen = 0;
  _appPos = 0;
  memset(_clientHsSecret, 0, sizeof(_clientHsSecret));
  memset(_serverHsSecret, 0, sizeof(_serverHsSecret));
  memset(_clientAppSecret, 0, sizeof(_clientAppSecret));
  memset(_serverAppSecret, 0, sizeof(_serverAppSecret));
}

bool RealityTls::fail(const char* what, int code) {
  _lastError = what;
  if (code != 0) _lastError += ": " + String(code);
  _connected = false;
  return false;
}

void RealityTls::transcriptAdd(const uint8_t* data, size_t len) {
  if (_transcriptLen + len > 16384) return;
  memcpy(_transcript + _transcriptLen, data, len);
  _transcriptLen += len;
}

void RealityTls::transcriptHash(uint8_t out[kHashLen]) const {
  mbedtls_sha256(_transcript, _transcriptLen, out, 0);
}

bool RealityTls::transcriptHashAlg(mbedtls_md_type_t mdType, uint8_t* out,
                                   size_t outLen) const {
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(mdType);
  if (info == nullptr || mbedtls_md_get_size(info) != outLen) return false;
  return mbedtls_md(info, _transcript, _transcriptLen, out) == 0;
}

// Обычный TLS 1.3: разбор Certificate (<1>context + <3>list + entries),
// публичный ключ листа — в _leafPk (для CertificateVerify), цепочка
// проверяется по CA, если он задан; без CA — insecure (как setInsecure()).
bool RealityTls::plainVerifyCertificate(const uint8_t* body, size_t len,
                                        const String& sni, const char* caPem) {
  if (len < 4 || body[0] != 0) return fail("bad Certificate message");
  size_t listLen = (static_cast<size_t>(body[1]) << 16) |
                   (static_cast<size_t>(body[2]) << 8) | body[3];
  size_t listEnd = 4 + listLen;
  if (listEnd > len) return fail("bad Certificate list length");

  const bool checkChain = (caPem != nullptr && caPem[0] != '\0');
  mbedtls_x509_crt chain;
  mbedtls_x509_crt_init(&chain);
  bool haveLeaf = false;
  bool bad = false;
  size_t off = 4;
  while (off + 3 <= listEnd) {
    size_t certLen = (static_cast<size_t>(body[off]) << 16) |
                     (static_cast<size_t>(body[off + 1]) << 8) | body[off + 2];
    const uint8_t* der = body + off + 3;
    if (off + 3 + certLen + 2 > listEnd) {
      bad = true;
      break;
    }
    size_t extLen = (static_cast<size_t>(der[certLen]) << 8) | der[certLen + 1];
    if (off + 3 + certLen + 2 + extLen > listEnd) {
      bad = true;
      break;
    }
    if (!haveLeaf) {
      haveLeaf = true;
      // mbedtls_pk_parse_public_key ждёт SPKI, а не весь сертификат.
      const uint8_t* spki = nullptr;
      size_t spkiLen = 0;
      if (!certSpki(der, certLen, &spki, &spkiLen) ||
          mbedtls_pk_parse_public_key(&_leafPk, spki, spkiLen) != 0) {
        mbedtls_x509_crt_free(&chain);
        return fail("leaf public key parse failed");
      }
      _leafPkReady = true;
    }
    if (checkChain &&
        mbedtls_x509_crt_parse_der(&chain, der, certLen) != 0) {
      bad = true;
      break;
    }
    off += 3 + certLen + 2 + extLen;
  }
  if (bad || !haveLeaf || off != listEnd) {
    mbedtls_x509_crt_free(&chain);
    return fail("bad Certificate entries");
  }

  if (checkChain) {
    mbedtls_x509_crt ca;
    mbedtls_x509_crt_init(&ca);
    int r = mbedtls_x509_crt_parse(&ca, reinterpret_cast<const unsigned char*>(caPem),
                                   strlen(caPem) + 1);
    if (r != 0) {
      mbedtls_x509_crt_free(&ca);
      mbedtls_x509_crt_free(&chain);
      return fail("CA parse failed", r);
    }
    uint32_t flags = 0;
    r = mbedtls_x509_crt_verify(&chain, &ca, nullptr, sni.c_str(), &flags,
                                nullptr, nullptr);
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&chain);
    if (r != 0 || flags != 0) {
      return fail("certificate verify failed", flags != 0 ? static_cast<int>(flags) : r);
    }
  } else {
    mbedtls_x509_crt_free(&chain);
  }
  _verified = true;
  return true;
}

// Подпись CertificateVerify ключом листа по TLS 1.3:
// 64 пробела + "TLS 1.3, server CertificateVerify" + 0x00 + Hash(транскрипт),
// для Ed25519 — чистая подпись по всему контексту (без предхэша).
bool RealityTls::verifyCertVerify(const uint8_t* body, size_t len) {
  if (!_leafPkReady) return fail("CertificateVerify without leaf key");
  if (len < 4) return fail("bad CertificateVerify");
  uint16_t scheme = static_cast<uint16_t>((body[0] << 8) | body[1]);
  size_t sigLen = (static_cast<size_t>(body[2]) << 8) | body[3];
  if (4 + sigLen > len) return fail("bad CertificateVerify signature length");
  const uint8_t* sig = body + 4;

  static const char label[] = "TLS 1.3, server CertificateVerify";  // 33 байта
  uint8_t ctx[64 + 33 + 1 + 64];
  memset(ctx, 0x20, 64);
  memcpy(ctx + 64, label, 33);
  ctx[64 + 33] = 0;
  size_t ctxLen = 64 + 33 + 1;

  if (scheme == 0x0807) {  // ed25519
    int r = mbedtls_pk_verify(&_leafPk, MBEDTLS_MD_NONE, ctx, ctxLen, sig, sigLen);
    return r == 0 ? true : fail("CertificateVerify signature failed", r);
  }

  mbedtls_md_type_t md = MBEDTLS_MD_NONE;
  bool pss = false;
  switch (scheme) {
    case 0x0403: md = MBEDTLS_MD_SHA256; break;  // ecdsa_secp256r1_sha256
    case 0x0503: md = MBEDTLS_MD_SHA384; break;  // ecdsa_secp384r1_sha384
    case 0x0603: md = MBEDTLS_MD_SHA512; break;  // ecdsa_secp521r1_sha512
    case 0x0804: md = MBEDTLS_MD_SHA256; pss = true; break;  // rsa_pss_rsae_sha256
    case 0x0805: md = MBEDTLS_MD_SHA384; pss = true; break;  // rsa_pss_rsae_sha384
    case 0x0806: md = MBEDTLS_MD_SHA512; pss = true; break;  // rsa_pss_rsae_sha512
    default: return fail("unsupported CertificateVerify scheme", scheme);
  }
  uint8_t hash[64];
  size_t hlen = mbedtls_md_get_size(mbedtls_md_info_from_type(md));
  if (hlen > sizeof(hash) || !transcriptHashAlg(md, hash, hlen)) {
    return fail("CertificateVerify transcript hash failed");
  }
  memcpy(ctx + ctxLen, hash, hlen);
  ctxLen += hlen;

  // pk_verify ждёт хэш ПОДПИСЫВАЕМОГО сообщения, а сообщение — это весь
  // контекст (префикс + Hash(транскрипт)), не сам транскрипт-хэш.
  uint8_t digest[64];
  size_t dlen = mbedtls_md_get_size(mbedtls_md_info_from_type(md));
  if (mbedtls_md(mbedtls_md_info_from_type(md), ctx, ctxLen, digest) != 0) {
    return fail("CertificateVerify context hash failed");
  }

  int r;
  if (pss) {
    mbedtls_pk_rsassa_pss_options opts;
    opts.mgf1_hash_id = md;
    // Поле называется expected_salt_len и в mbedTLS 2.28 (IDF 4.4), и в 3.x.
    opts.expected_salt_len = -1;  // любой (реально Go ставит = длине хэша)
    r = mbedtls_pk_verify_ext(MBEDTLS_PK_RSASSA_PSS, &opts, &_leafPk, md,
                              digest, dlen, sig, sigLen);
  } else {
    r = mbedtls_pk_verify(&_leafPk, md, digest, dlen, sig, sigLen);
  }
  return r == 0 ? true : fail("CertificateVerify signature failed", r);
}

bool RealityTls::deriveSecret(const uint8_t* secret, const char* label,
                              const uint8_t* ctx, size_t ctxLen,
                              uint8_t out[kHashLen]) const {
  // ctx == nullptr: контекст — хэш текущего транскрипта (traffic secrets).
  if (ctx != nullptr) {
    return hkdfExpandLabel(label, secret, kHashLen, ctx, ctxLen, out, kHashLen);
  }
  uint8_t hash[kHashLen];
  transcriptHash(hash);
  return hkdfExpandLabel(label, secret, kHashLen, hash, kHashLen, out, kHashLen);
}

bool RealityTls::deriveKeyIv(const uint8_t* secret, uint8_t key[kKeyLen],
                             uint8_t iv[kIvLen]) const {
  if (!hkdfExpandLabel("key", secret, kHashLen, nullptr, 0, key, kKeyLen)) return false;
  return hkdfExpandLabel("iv", secret, kHashLen, nullptr, 0, iv, kIvLen);
}

bool RealityTls::computeFinished(const uint8_t* secret, uint8_t out[kHashLen]) const {
  uint8_t finishedKey[kHashLen];
  if (!hkdfExpandLabel("finished", secret, kHashLen, nullptr, 0,
                       finishedKey, kHashLen)) return false;
  uint8_t hash[kHashLen];
  transcriptHash(hash);
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md == nullptr) return false;
  return mbedtls_md_hmac(md, finishedKey, kHashLen, hash, kHashLen, out) == 0;
}

int RealityTls::fillRx(size_t need, uint32_t timeoutMs) {
  if (_rxLen >= _rxPos + need) return static_cast<int>(need);
  if (_rxPos > 0) {
    memmove(_rxBuf, _rxBuf + _rxPos, _rxLen - _rxPos);
    _rxLen -= _rxPos;
    _rxPos = 0;
  }
  uint32_t started = millis();
  while (_rxLen < need) {
    uint32_t elapsed = static_cast<uint32_t>(millis() - started);
    if (elapsed >= timeoutMs) return -1;
    uint32_t left = static_cast<uint32_t>(need - _rxLen);
    if (left > 2048) left = 2048;
    int avail = _tcp.available();
    if (avail <= 0) {
      delay(1);
      continue;
    }
    if (static_cast<size_t>(avail) > left) avail = static_cast<int>(left);
    int n = _tcp.read(_rxBuf + _rxLen, avail);
    if (n > 0) {
      _rxLen += static_cast<size_t>(n);
      started = millis();
    } else {
      delay(1);
    }
  }
  return static_cast<int>(need);
}

int RealityTls::nextRecord(uint8_t header[5], uint8_t& type,
                           uint8_t* payload, size_t& len, uint32_t timeoutMs) {
  for (;;) {
    if (fillRx(5, timeoutMs) != 5) {
      if (_lastError.length() == 0) fail("timeout waiting for TLS record");
      return -1;
    }
    memcpy(header, _rxBuf + _rxPos, 5);
    size_t recordLen = (static_cast<size_t>(header[3]) << 8) | header[4];
    if (recordLen == 0 || recordLen > 16384 + 64) {
      char msg[96];
      snprintf(msg, sizeof(msg),
               "invalid TLS record len=%u hdr=%02x%02x%02x%02x%02x",
               static_cast<unsigned>(recordLen), header[0], header[1],
               header[2], header[3], header[4]);
      fail(msg);
      return -1;
    }
    if (fillRx(5 + recordLen, timeoutMs) != static_cast<int>(5 + recordLen)) {
      if (_lastError.length() == 0) fail("timeout waiting for TLS record body");
      return -1;
    }
    _rxPos += 5;
    memcpy(payload, _rxBuf + _rxPos, recordLen);
    _rxPos += recordLen;
    type = header[0];
    len = recordLen;

    if (type == 20) continue;  // CCS — игнорируем
    if (type == 21) {
      fail("TLS alert received", payload[1]);
      return -1;
    }
    return 0;
  }
}

bool RealityTls::sendRecord(uint8_t outerType, uint8_t innerType,
                            const uint8_t* data, size_t len,
                            const uint8_t* key, const uint8_t* iv, bool encrypt) {
  if (len > 16384 - 32) return fail("TLS record too large");
  size_t total;
  if (encrypt) {
    if (key == nullptr || iv == nullptr) return fail("missing traffic keys");
    // ESP-IDF ALT: контекст после другого ключа может не переключиться —
    // сбрасываем и ставим ключ явно (как в decryptRecord).
    mbedtls_gcm_free(&_gcm);
    mbedtls_gcm_init(&_gcm);
    if (mbedtls_gcm_setkey(&_gcm, MBEDTLS_CIPHER_ID_AES, key, 128) != 0) {
      return fail("GCM setkey (encrypt) failed");
    }
    uint8_t nonce[kIvLen];
    xorNonce(nonce, iv, _writeSeq);
    memcpy(_scratch, data, len);
    _scratch[len] = innerType;
    size_t cipherLen = len + 1;
    size_t recLen = cipherLen + 16;
    _txRec[0] = 0x17;
    _txRec[1] = 0x03;
    _txRec[2] = 0x03;
    put16(_txRec + 3, static_cast<uint16_t>(recLen));
    int ret = gcmCryptAndTag(&_gcm, MBEDTLS_GCM_ENCRYPT, cipherLen,
                             nonce, kIvLen, _txRec, 5, _scratch,
                             _txRec + 5, _txRec + 5 + cipherLen);
    if (ret != 0) return fail("GCM encrypt failed", ret);
    ++_writeSeq;
    total = 5 + recLen;
  } else {
    _txRec[0] = outerType;
    // Первый ClientHello обычно уходит в записи с legacy-версией TLS 1.0;
    // REALITY-серверы/снифферы могут быть к этому чувствительны.
    _txRec[1] = 0x03;
    _txRec[2] = 0x01;
    put16(_txRec + 3, static_cast<uint16_t>(len));
    memcpy(_txRec + 5, data, len);
    total = 5 + len;
  }
  size_t written = 0;
  while (written < total) {
    size_t chunk = total - written;
    if (chunk > 2048) chunk = 2048;
    int n = _tcp.write(_txRec + written, chunk);
    if (n <= 0) return fail("TLS record write failed");
    written += static_cast<size_t>(n);
  }
  return true;
}

bool RealityTls::decryptRecord(const uint8_t header[5], const uint8_t* payload,
                               size_t len, uint8_t* out, size_t& outLen,
                               const uint8_t* key, const uint8_t* iv,
                               uint8_t* innerTypeOut) {
  if (len < 17) return fail("short encrypted TLS record");
  // ESP-IDF ALT: повторный setkey с другим размером ключа на том же контексте
  // может не применяться — сбрасываем контекст и ставим ключ явно.
  if (key != nullptr) {
    mbedtls_gcm_free(&_gcm);
    mbedtls_gcm_init(&_gcm);
    if (mbedtls_gcm_setkey(&_gcm, MBEDTLS_CIPHER_ID_AES, key, 128) != 0) {
      return fail("GCM setkey (decrypt) failed");
    }
  }
  uint8_t nonce[kIvLen];
  xorNonce(nonce, iv, _readSeq);
  int ret = mbedtls_gcm_auth_decrypt(&_gcm, len - 16, nonce, kIvLen,
                                     header, 5, payload + len - 16, 16,
                                     payload, out);
  if (ret != 0) return fail("GCM decrypt failed", ret);
  ++_readSeq;
  size_t end = len - 16;
  while (end > 0 && out[end - 1] == 0) --end;
  if (end == 0) {
    outLen = 0;
    if (innerTypeOut) *innerTypeOut = 0;
    return true;
  }
  --end;  // inner content type
  if (innerTypeOut) *innerTypeOut = out[end];
  outLen = end;
  return true;
}

bool RealityTls::nextHandshakeMessage(uint8_t& type, uint8_t* body,
                                      size_t& bodyLen, uint32_t timeoutMs) {
  uint8_t header[5];
  for (;;) {
    if (_msgLen >= 4) {
      size_t msglen = (static_cast<size_t>(_msgBuf[1]) << 16) |
                      (static_cast<size_t>(_msgBuf[2]) << 8) | _msgBuf[3];
      if (msglen > 16384) return fail("handshake message too large");
      if (_msgLen >= 4 + msglen) {
        type = _msgBuf[0];
        bodyLen = msglen;
        memcpy(body, _msgBuf + 4, msglen);
        return true;
      }
    }
    uint8_t recType = 0;
    size_t recLen = 0;
    if (nextRecord(header, recType, _recPayload, recLen, timeoutMs) != 0) return false;
    if (recType == 0x17) {
      size_t plainLen = 0;
      const uint8_t* key = _usingAppKeys ? _serverAppKey : _serverHsKey;
      const uint8_t* iv = _usingAppKeys ? _serverAppIv : _serverHsIv;
      if (!decryptRecord(header, _recPayload, recLen, _scratch, plainLen, key, iv)) return false;
      if (plainLen > (16384 + 4) - _msgLen) return fail("handshake buffer overflow");
      memcpy(_msgBuf + _msgLen, _scratch, plainLen);
      _msgLen += plainLen;
    } else if (recType == 0x16) {  // plaintext handshake (ServerHello)
      if (recLen > (16384 + 4) - _msgLen) return fail("handshake buffer overflow");
      memcpy(_msgBuf + _msgLen, _recPayload, recLen);
      _msgLen += recLen;
    }
  }
}

static void shiftHandshakeBuffer(uint8_t* buf, size_t& len, size_t used) {
  if (used >= len) {
    len = 0;
    return;
  }
  memmove(buf, buf + used, len - used);
  len -= used;
}

bool RealityTls::parseServerHello(const uint8_t* body, size_t len,
                                  uint8_t serverShare[32]) {
  if (len < 38) return fail("short ServerHello");
  const uint8_t* p = body + 2;  // legacy_version
  p += 32;                      // random
  size_t sidLen = *p++;
  if (p + sidLen + 5 > body + len) return fail("bad ServerHello session id");
  p += sidLen;
  uint16_t cipher = static_cast<uint16_t>((p[0] << 8) | p[1]);
  p += 2;
  ++p;  // compression
  if (cipher != 0x1301) return fail("unexpected cipher suite", cipher);
  size_t extLen = (static_cast<size_t>(p[0]) << 8) | p[1];
  p += 2;
  const uint8_t* end = p + extLen;
  if (end > body + len) return fail("bad ServerHello extensions");
  bool found = false;
  while (p + 4 <= end) {
    uint16_t type = static_cast<uint16_t>((p[0] << 8) | p[1]);
    size_t elen = (static_cast<size_t>(p[2]) << 8) | p[3];
    p += 4;
    if (p + elen > end) return fail("bad extension length");
    if (type == 0x0033 && elen >= 4) {
      uint16_t group = static_cast<uint16_t>((p[0] << 8) | p[1]);
      size_t keyLen = (static_cast<size_t>(p[2]) << 8) | p[3];
      if (group == 0x001D && keyLen == 32) {
        memcpy(serverShare, p + 4, 32);
        _hybrid = false;
        found = true;
      } else if (group == 0x11EC &&
                 keyLen == PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES + 32) {
        // X25519MLKEM768: ciphertext(1088) || X25519 public(32).
        memcpy(_mlkemCt, p + 4, PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES);
        memcpy(serverShare,
               p + 4 + PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES, 32);
        _hybrid = true;
        found = true;
      }
    }
    p += elen;
  }
  return found ? true : fail("no X25519 key share in ServerHello");
}

void RealityTls::buildHybridKeyShare(uint8_t* out) const {
  memcpy(out, _mlkemEk, PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES);
  memcpy(out + PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES, _pub, 32);
}

bool RealityTls::x25519(const uint8_t priv[32], const uint8_t peer[32],
                        uint8_t out[32]) {
  bool ok = false;
  mbedtls_ecp_group grp;
  mbedtls_ecp_point P;
  mbedtls_ecp_point R;
  mbedtls_mpi d;
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&P);
  mbedtls_ecp_point_init(&R);
  mbedtls_mpi_init(&d);
  _xStep = "group_load";
  _xRet = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
  if (_xRet == 0) {
    _xStep = "read_priv";
    _xRet = mbedtls_mpi_read_binary(&d, priv, 32);
  }
  // mbedTLS для Montgomery-кривых читает/пишет X в little-endian
  // (mpi_read_binary_le / mpi_write_binary_le) — ровно как RFC 7748/TLS.
  // Разворачивать байты НЕ нужно.
  uint8_t leOut[32];
  if (_xRet == 0) {
    _xStep = "read_peer";
    _xRet = mbedtls_ecp_point_read_binary(&grp, &P, peer, 32);
  }
  if (_xRet == 0) {
    _xStep = "ecp_mul";
    _xRet = mbedtls_ecp_mul(&grp, &R, &d, &P, nullptr, nullptr);
  }
  if (_xRet == 0) {
    size_t olen = 0;
    _xStep = "write_point";
    _xRet = mbedtls_ecp_point_write_binary(&grp, &R, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &olen, leOut, 32);
    if (_xRet == 0 && olen != 32) _xRet = -1;
    if (_xRet == 0) {
      memcpy(out, leOut, 32);
      ok = true;
    }
  }
  mbedtls_mpi_free(&d);
  mbedtls_ecp_point_free(&R);
  mbedtls_ecp_point_free(&P);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

bool RealityTls::handshake(const String& sni, const uint8_t pbk[32],
                           const uint8_t sid[8]) {
  return handshakeInternal(sni, pbk, sid, nullptr);
}

bool RealityTls::handshakePlain(const String& sni, const char* caPem) {
  return handshakeInternal(sni, nullptr, nullptr, caPem);
}

bool RealityTls::handshakeInternal(const String& sni, const uint8_t pbk[32],
                                   const uint8_t sid[8], const char* caPem) {
  resetState();
  _plain = (pbk == nullptr);  // plain-вызовы не передают pbk/sid
  _lastError = String();
  if (!ensureBuffers()) return fail("out of memory for TLS buffers");
  if (!_tcp.connected()) return fail("TCP not connected");
  if (sni.length() == 0) return fail("empty SNI");
  if (!_plain && sid == nullptr) return fail("missing pbk or sid");

  mbedtls_gcm_init(&_gcm);
  _gcmReady = true;

  // 1. Эфемерный X25519-ключ и ClientHello random.
  randomBytes(_priv, 32);
  // mbedtls_mpi читает big-endian: бит 254 (старший разрешённый) — в _priv[0],
  // младшие биты — в _priv[31]. RFC 7748 clamp: сбросить бит 255, set 254,
  // сбросить три младших бита.
  _priv[0] &= 127;
  _priv[0] |= 64;
  _priv[31] &= 248;
  static const uint8_t baseU[32] = {9};
  if (!x25519(_priv, baseU, _pub)) return fail(_xStep, _xRet);
  randomBytes(_clientRandom, 32);

  // Эфемерная пара ML-KEM-768 для гибридного key_share (только REALITY:
  // plain-серверу достаточно одного X25519, decaps вживую не проверялся).
  if (!_plain &&
      PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(_mlkemEk, _mlkemDk) != 0) {
    return fail("ML-KEM keypair failed");
  }

  // 2. REALITY AuthKey = HKDF-SHA256(ECDH(priv, pbk), random[:20], "REALITY").
  uint8_t xShared[32];
  uint8_t* shared = xShared;
  if (!_plain) {
    if (!x25519(_priv, pbk, xShared)) return fail(_xStep, _xRet);
    // Toчно как в Xray: hkdf.Key(sha256, shared, random[:20], "REALITY", 32).
    static const uint8_t realityInfo[] = {'R', 'E', 'A', 'L', 'I', 'T', 'Y'};
    if (!hkdfSha256(_clientRandom, 20, xShared, 32, realityInfo,
                    sizeof(realityInfo), _authKey, 32)) {
      return fail("REALITY HKDF failed");
    }
  }
  // 3. ClientHello (SessionId сначала нулевой — он входит в AAD).
  uint8_t hello[2048];
  size_t n = 4;
  hello[n++] = 0x03;  // legacy_version = TLS 1.2
  hello[n++] = 0x03;
  memcpy(hello + n, _clientRandom, 32);
  n += 32;
  hello[n++] = 32;           // session_id length = 32 (AAD требует нулей внутри)
  if (_plain) {
    randomBytes(hello + n, 32);  // обычный legacy session_id
  } else {
    memset(hello + n, 0, 32);
  }
  n += 32;
  put16(hello + n, 0x0002);
  n += 2;
  hello[n++] = 0x13;  // TLS_AES_128_GCM_SHA256
  hello[n++] = 0x01;
  hello[n++] = 0x01;  // compression methods
  hello[n++] = 0x00;

  size_t extLenPos = n;
  n += 2;

  // server_name
  put16(hello + n, 0x0000); n += 2;
  put16(hello + n, static_cast<uint16_t>(sni.length() + 5)); n += 2;
  put16(hello + n, static_cast<uint16_t>(sni.length() + 3)); n += 2;
  hello[n++] = 0x00;  // host_name
  put16(hello + n, static_cast<uint16_t>(sni.length())); n += 2;
  memcpy(hello + n, sni.c_str(), sni.length());
  n += sni.length();

  // signature_algorithms
  put16(hello + n, 0x000D); n += 2;
  if (_plain) {
    // Обычному серверу может понадобиться любая схема под его сертификат.
    static const uint16_t schemes[] = {0x0807, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805};
    put16(hello + n, 14); n += 2;
    put16(hello + n, 12); n += 2;
    for (uint16_t s : schemes) { put16(hello + n, s); n += 2; }
  } else {
    put16(hello + n, 8); n += 2;
    put16(hello + n, 6); n += 2;
    hello[n++] = 0x08; hello[n++] = 0x07;  // ed25519
    hello[n++] = 0x04; hello[n++] = 0x03;  // ecdsa_secp256r1_sha256
    hello[n++] = 0x08; hello[n++] = 0x04;  // rsa_pss_rsae_sha256
  }

  // supported_groups: X25519MLKEM768 и X25519 (plain: только X25519)
  put16(hello + n, 0x000A); n += 2;
  if (_plain) {
    put16(hello + n, 4); n += 2;
    put16(hello + n, 2); n += 2;
    put16(hello + n, 0x001D); n += 2;
  } else {
    put16(hello + n, 6); n += 2;
    put16(hello + n, 4); n += 2;
    put16(hello + n, 0x11EC); n += 2;
    put16(hello + n, 0x001D); n += 2;
  }

  // supported_versions: TLS 1.3 (plain: + TLS 1.2, как браузеры)
  put16(hello + n, 0x002B); n += 2;
  if (_plain) {
    put16(hello + n, 5); n += 2;
    hello[n++] = 4;
    hello[n++] = 0x03; hello[n++] = 0x04;
    hello[n++] = 0x03; hello[n++] = 0x03;
  } else {
    put16(hello + n, 3); n += 2;
    hello[n++] = 2;
    hello[n++] = 0x03;
    hello[n++] = 0x04;
  }

  // key_share: сначала X25519MLKEM768 = ML-KEM ek(1184) || X25519 pub(32),
  // затем тот же X25519 pub отдельным шарингом. Первый нужен Xray >= 26.9.8
  // (иначе authentication failed), второй — dest-сайтам без ML-KEM,
  // иначе они шлют HelloRetryRequest и REALITY-сплайсинг зависает.
  const size_t hybridLen = PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES + 32;
  // entry = group<2>+keyLen<2>+key; plain: только X25519-шаринг.
  const size_t sharesLen = _plain ? (32 + 4) : ((hybridLen + 4) + (32 + 4));
  put16(hello + n, 0x0033); n += 2;
  put16(hello + n, static_cast<uint16_t>(sharesLen + 2)); n += 2;
  put16(hello + n, static_cast<uint16_t>(sharesLen)); n += 2;
  if (!_plain) {
    put16(hello + n, 0x11EC); n += 2;
    put16(hello + n, static_cast<uint16_t>(hybridLen)); n += 2;
    buildHybridKeyShare(hello + n);
    n += hybridLen;
  }
  put16(hello + n, 0x001D); n += 2;
  put16(hello + n, 32); n += 2;
  memcpy(hello + n, _pub, 32);
  n += 32;

  // ALPN: h2, http/1.1
  put16(hello + n, 0x0010); n += 2;
  put16(hello + n, 14); n += 2;
  put16(hello + n, 12); n += 2;
  hello[n++] = 2; memcpy(hello + n, "h2", 2); n += 2;
  hello[n++] = 8; memcpy(hello + n, "http/1.1", 8); n += 8;

  if (_plain) {
    // Дополнительные расширения в духе браузерного ClientHello: ряд
    // терминаторов/DPI режет подозрительно короткие/бедные hello уже
    // после handshake. Порядок и набор не претендуют на точный uTLS.
    // ec_point_formats
    put16(hello + n, 0x000B); n += 2;
    put16(hello + n, 4); n += 2;
    hello[n++] = 3;
    hello[n++] = 0; hello[n++] = 1; hello[n++] = 2;
    // renegotiation_info (пустое)
    put16(hello + n, 0xFF01); n += 2;
    put16(hello + n, 1); n += 2;
    hello[n++] = 0;
    // psk_key_exchange_modes: psk_dhe_ke
    put16(hello + n, 0x002D); n += 2;
    put16(hello + n, 2); n += 2;
    hello[n++] = 1;
    hello[n++] = 1;
    // padding: добиваем ClientHello до 512 байт, как браузеры.
    if (n + 4 < 512) {
      size_t padLen = 512 - (n + 4);
      put16(hello + n, 0x0015); n += 2;
      put16(hello + n, static_cast<uint16_t>(padLen)); n += 2;
      memset(hello + n, 0, padLen);
      n += padLen;
    }
  }

  put16(hello + extLenPos, static_cast<uint16_t>(n - extLenPos - 2));
  hello[0] = 0x01;
  put24(hello + 1, static_cast<uint32_t>(n - 4));

  // 4. Метка REALITY: AES-GCM(authKey, nonce=random[20:], AAD=ClientHello с нулями).
  // В plain-режиме метки нет: session_id уже случайный, серверу он непрозрачен.
  if (!_plain) {
  uint8_t plainTag[16];
  plainTag[0] = 26;  // Version_x (Xray 26.x)
  plainTag[1] = 11;  // Version_y
  plainTag[2] = 9;   // Version_z
  plainTag[3] = 0;  // reserved
  put32(plainTag + 4, static_cast<uint32_t>(time(nullptr)));
  memset(plainTag + 8, 0, 8);
  memcpy(plainTag + 8, sid, 8);
  uint8_t sealed[32];
  int keyRet = mbedtls_gcm_setkey(&_gcm, MBEDTLS_CIPHER_ID_AES, _authKey, 256);
  if (keyRet != 0) return fail("REALITY AES-GCM setkey failed", keyRet);
  int gcmRet = gcmCryptAndTag(&_gcm, MBEDTLS_GCM_ENCRYPT, 16,
                              _clientRandom + 20, 12, hello, n,
                              plainTag, sealed, sealed + 16);
  if (gcmRet != 0) return fail("REALITY AES-GCM failed", gcmRet);
  memcpy(hello + 39, sealed, 32);

#ifdef MICROVLESS_DEBUG_REALITY
  Serial.print("CH(");
  Serial.print(n);
  Serial.print("): ");
  for (size_t i = 0; i < n; ++i) {
    if (i == 39 || i == 71) Serial.print("|");
    Serial.printf("%02x", hello[i]);
  }
  Serial.println();
#endif
  }  // if (!_plain)

  transcriptAdd(hello, n);

  // CCS после ClientHello не отправляем в REALITY: сервер может счесть его
  // данными до завершения рукопожатия и уйти в режим прозрачной передачи.
  // TLS record type handshake = 0x16 (не 0x22 — это handshake message type ClientHello).
  if (!sendRecord(0x16, 0x16, hello, n, nullptr, nullptr, false)) return false;
  if (_plain) {
    // Обычному TLS 1.3 (как OpenSSL) положен legacy CCS compatibility record:
    // ряд серверов/терминаторов без него обрывает соединение после handshake.
    static const uint8_t ccs[] = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
    if (_tcp.write(ccs, sizeof(ccs)) != sizeof(ccs)) {
      return fail("CCS write failed");
    }
  }

  // 5. ServerHello и ключи рукопожатия.
  uint8_t type = 0;
  uint8_t* body = _msgBody;
  size_t bodyLen = 0;
  if (!nextHandshakeMessage(type, body, bodyLen, _plain ? 8000 : 30000)) return false;
  if (type != 0x02) return fail("expected ServerHello", type);
  uint8_t serverShare[32];
  if (!parseServerHello(body, bodyLen, serverShare)) return false;
  uint8_t msgHeader[4] = {0x02,
                          static_cast<uint8_t>(bodyLen >> 16),
                          static_cast<uint8_t>(bodyLen >> 8),
                          static_cast<uint8_t>(bodyLen)};
  shiftHandshakeBuffer(_msgBuf, _msgLen, 4 + bodyLen);
  transcriptAdd(msgHeader, 4);
  transcriptAdd(body, bodyLen);

  // Гибридный секрет TLS 1.3 = ML-KEM ss || X25519 ss (порядок из Go/xray).
  uint8_t hybridSecret[64];
  size_t sharedLen = 32;
  if (_hybrid) {
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(_mlkemSs, _mlkemCt, _mlkemDk) != 0) {
      return fail("ML-KEM decapsulate failed");
    }
    memcpy(hybridSecret, _mlkemSs, PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES);
    if (!x25519(_priv, serverShare, hybridSecret + 32)) return fail(_xStep, _xRet);
    shared = hybridSecret;
    sharedLen = 64;
  } else {
    if (!x25519(_priv, serverShare, hybridSecret)) return fail(_xStep, _xRet);
    shared = hybridSecret;
  }
  static const uint8_t zeroSalt[kHashLen] = {0};
  uint8_t earlySecret[kHashLen];
  uint8_t derived[kHashLen];
  // RFC 8446: early_secret = Extract(0^32, 0^32) — IKM тоже нули, не пустой.
  if (!hkdfExtract(zeroSalt, kHashLen, zeroSalt, kHashLen, earlySecret)) return fail("early secret failed");
  // Derive-Secret(..., "derived", ""): контекст = SHA256("") по RFC 8446 (не пустой!).
  static const uint8_t emptyHash[kHashLen] = {
      0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8,
      0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
      0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
  if (!hkdfExpandLabel("derived", earlySecret, kHashLen, emptyHash, kHashLen,
                       derived, kHashLen)) return fail("derived label failed");
  uint8_t handshakeSecret[kHashLen];
  if (!hkdfExtract(derived, kHashLen, shared, sharedLen, handshakeSecret)) {
    return fail("handshake secret failed");
  }
  uint8_t secretTmp[kHashLen];
  if (!deriveSecret(handshakeSecret, "c hs traffic", nullptr, 0, secretTmp)) {
    return fail("client hs traffic failed");
  }
  memcpy(_clientHsSecret, secretTmp, kHashLen);
  if (!deriveSecret(handshakeSecret, "s hs traffic", nullptr, 0, secretTmp)) {
    return fail("server hs traffic failed");
  }
  memcpy(_serverHsSecret, secretTmp, kHashLen);
  if (!deriveKeyIv(_clientHsSecret, _clientHsKey, _clientHsIv) ||
      !deriveKeyIv(_serverHsSecret, _serverHsKey, _serverHsIv)) {
    return fail("traffic keys failed");
  }
  if (mbedtls_gcm_setkey(&_gcm, MBEDTLS_CIPHER_ID_AES, _serverHsKey, 128) != 0) {
    return fail("GCM setkey (server hs) failed");
  }
  // 6. Зашифрованные handshake-сообщения сервера.
  bool sawFinished = false;
  for (int guard = 0; guard < 16 && !sawFinished; ++guard) {
    if (!nextHandshakeMessage(type, body, bodyLen, _plain ? 5000 : 10000)) return false;
    uint8_t header[4] = {type,
                         static_cast<uint8_t>(bodyLen >> 16),
                         static_cast<uint8_t>(bodyLen >> 8),
                         static_cast<uint8_t>(bodyLen)};
    if (type == 0x04) {  // NewSessionTicket — не входит в транскрипт
      shiftHandshakeBuffer(_msgBuf, _msgLen, 4 + bodyLen);
      continue;
    }
    if (type == 0x0B) {  // Certificate
      if (_plain) {
        if (!plainVerifyCertificate(body, bodyLen, sni, caPem)) return false;
      } else {
      // message: context<1> + list<3> + entry{cert<3> DER}
      if (bodyLen < 8 || body[0] != 0) return fail("bad Certificate message");
      const uint8_t* cert = body + 7;
      size_t certLen = (static_cast<size_t>(body[4]) << 16) |
                       (static_cast<size_t>(body[5]) << 8) | body[6];
      if (certLen + 7 > bodyLen) return fail("bad certificate length");
      const uint8_t* pub = nullptr;
      const uint8_t* sig = nullptr;
      size_t pubLen = 0;
      size_t sigLen = 0;
      if (!realityCertKeys(cert, certLen, &pub, &pubLen, &sig, &sigLen) ||
          pubLen != 32 || sigLen != 64) {
        return fail("certificate parse failed");
      }
      uint8_t mac[64];
      const mbedtls_md_info_t* sha512 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
      if (sha512 == nullptr || mbedtls_md_hmac(sha512, _authKey, kHashLen,
                                               pub, pubLen, mac) != 0) {
        return fail("HMAC-SHA512 failed");
      }
      if (memcmp(mac, sig, 64) != 0) {
        return fail("REALITY server authentication failed");
      }
      _verified = true;
      }  // else !_plain
    }
    if (type == 0x0F && _plain) {  // CertificateVerify (plain TLS 1.3)
      // Транскрипт здесь ещё без этого сообщения — как требует RFC 8446.
      if (!verifyCertVerify(body, bodyLen)) return false;
      _sawCertVerify = true;
    }
    if (type == 0x14) {  // Finished
      uint8_t expected[kHashLen];
      if (!computeFinished(_serverHsSecret, expected)) return fail("server Finished failed");
      if (bodyLen != kHashLen || memcmp(expected, body, kHashLen) != 0) {
        return fail("server Finished verify_data mismatch");
      }
      sawFinished = true;
    }
    transcriptAdd(header, 4);
    transcriptAdd(body, bodyLen);
    shiftHandshakeBuffer(_msgBuf, _msgLen, 4 + bodyLen);
  }
  if (!sawFinished) return fail("server Finished not received");
  if (!_verified) {
    return fail(_plain ? "server certificate not authenticated"
                       : "REALITY certificate not authenticated");
  }
  if (_plain && !_sawCertVerify) return fail("CertificateVerify not received");

  // 7. Свой Finished и ключи приложения.
  uint8_t verifyData[kHashLen];
  if (!computeFinished(_clientHsSecret, verifyData)) return fail("client Finished failed");
  uint8_t finishedMsg[4 + kHashLen] = {0x14, 0, 0, static_cast<uint8_t>(kHashLen)};
  memcpy(finishedMsg + 4, verifyData, kHashLen);

  // Ключи приложения вычисляем ДО добавления client Finished в транскрипт:
  // RFC 8446 берёт транскрипт только до серверного Finished.
  static const uint8_t zeros[kHashLen] = {0};
  uint8_t masterSecret[kHashLen];
  if (!hkdfExpandLabel("derived", handshakeSecret, kHashLen, emptyHash, kHashLen,
                       derived, kHashLen) ||
      !hkdfExtract(derived, kHashLen, zeros, kHashLen, masterSecret)) {
    return fail("master secret failed");
  }
  if (!deriveSecret(masterSecret, "c ap traffic", nullptr, 0, secretTmp)) {
    return fail("client app traffic failed");
  }
  memcpy(_clientAppSecret, secretTmp, kHashLen);
  if (!deriveSecret(masterSecret, "s ap traffic", nullptr, 0, secretTmp)) {
    return fail("server app traffic failed");
  }
  memcpy(_serverAppSecret, secretTmp, kHashLen);
  if (!deriveKeyIv(_clientAppSecret, _clientAppKey, _clientAppIv) ||
      !deriveKeyIv(_serverAppSecret, _serverAppKey, _serverAppIv)) {
    return fail("application keys failed");
  }
  _usingAppKeys = true;

  // Теперь client Finished в транскрипт (он там уже не нужен для ключей)
  // и отправить его handshake-ключами клиента. _writeSeq для app-данных
  // сбрасывается ниже, после записи Finished.
  transcriptAdd(finishedMsg, sizeof(finishedMsg));
  if (mbedtls_gcm_setkey(&_gcm, MBEDTLS_CIPHER_ID_AES, _clientHsKey, 128) != 0) {
    return fail("GCM setkey (client hs) failed");
  }
  if (!sendRecord(0x17, 0x16, finishedMsg, sizeof(finishedMsg),
                  _clientHsKey, _clientHsIv, true)) return false;

  _readSeq = 0;
  _writeSeq = 0;
  if (mbedtls_gcm_setkey(&_gcm, MBEDTLS_CIPHER_ID_AES, _serverAppKey, 128) != 0) {
    return fail("GCM setkey (server app) failed");
  }
  _connected = true;
  return true;
}

size_t RealityTls::write(const uint8_t* data, size_t len, uint32_t timeoutMs) {
  (void) timeoutMs;
  if (!_connected || data == nullptr) return 0;
  if (_direct) {
    size_t written = 0;
    while (written < len) {
      int n = _tcp.write(data + written, len - written);
      if (n <= 0) break;
      written += static_cast<size_t>(n);
    }
    return written;
  }
  size_t sent = 0;
  while (sent < len) {
    size_t chunk = len - sent;
    if (chunk > 16000) chunk = 16000;  // запас под inner type + tag
    if (mbedtls_gcm_setkey(&_gcm, MBEDTLS_CIPHER_ID_AES, _clientAppKey, 128) != 0) {
      return sent;
    }
    if (!sendRecord(0x17, 0x17, data + sent, chunk,
                    _clientAppKey, _clientAppIv, true)) return sent;
    sent += chunk;
  }
  return sent;
}

int RealityTls::read(uint8_t* data, size_t len, uint32_t timeoutMs) {
  if (!_connected || data == nullptr || len == 0) return -1;
  if (_direct) return _tcp.read(data, len);

  uint32_t started = millis();
  size_t got = 0;
  while (got < len) {
    if (_appPos < _appLen) {
      size_t n = _appLen - _appPos;
      if (n > len - got) n = len - got;
      memcpy(data + got, _appBuf + _appPos, n);
      _appPos += n;
      got += n;
      continue;
    }
    uint32_t elapsed = static_cast<uint32_t>(millis() - started);
    if (elapsed >= timeoutMs) break;
    uint8_t header[5];
    uint8_t type = 0;
    size_t recLen = 0;
    if (nextRecord(header, type, _recPayload, recLen, timeoutMs - elapsed) != 0) break;
    if (type == 0x17) {
      size_t plainLen = 0;
      uint8_t innerType = 0;
      if (!decryptRecord(header, _recPayload, recLen, _scratch, plainLen,
                         _serverAppKey, _serverAppIv, &innerType)) break;
      if (innerType != 0x17) continue;  // NST/alert внутри — не прикладные данные
      if (plainLen > 16384) break;
      memcpy(_appBuf, _scratch, plainLen);
      _appLen = plainLen;
      _appPos = 0;
    }
    // type 0x22 (NewSessionTicket) и 0x20 (CCS) просто игнорируются
  }
  return (got > 0) ? static_cast<int>(got) : 0;
}
