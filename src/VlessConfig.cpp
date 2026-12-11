#include "VlessConfig.h"

namespace {

int hexDigit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

}  // namespace

String microvlessUrlDecode(const String& s) {
  String out;
  out.reserve(s.length());
  for (size_t i = 0; i < s.length(); ++i) {
    char c = s[i];
    if (c == '+') {
      out += ' ';
    } else if (c == '%' && i + 2 < s.length()) {
      int hi = hexDigit(s[i + 1]);
      int lo = hexDigit(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out += static_cast<char>((hi << 4) | lo);
        i += 2;
      } else {
        out += c;
      }
    } else {
      out += c;
    }
  }
  return out;
}

VlessConfig VlessConfig::parse(const String& link) {
  VlessConfig c;
  if (!link.startsWith("vless://")) return c;

  String rest = link.substring(8);
  rest.trim();

  int hash = rest.indexOf('#');
  if (hash >= 0) {
    c.name = microvlessUrlDecode(rest.substring(hash + 1));
    rest = rest.substring(0, hash);
  }

  int question = rest.indexOf('?');
  String params;
  if (question >= 0) {
    params = rest.substring(question + 1);
    rest = rest.substring(0, question);
  }

  int at = rest.lastIndexOf('@');
  if (at < 0) return c;
  c.uuid = rest.substring(0, at);
  String authority = rest.substring(at + 1);

  int start = 0;
  bool hasPort = false;
  while (start <= static_cast<int>(params.length())) {
    int amp = params.indexOf('&', start);
    if (amp < 0) amp = params.length();
    String kv = params.substring(start, amp);
    int eq = kv.indexOf('=');
    String key = (eq >= 0) ? kv.substring(0, eq) : kv;
    String val = (eq >= 0) ? microvlessUrlDecode(kv.substring(eq + 1)) : String();

    if (key == "security") c.security = val;
    else if (key == "type") c.type = val;
    else if (key == "path") c.path = val;
    else if (key == "host") c.hostHeader = val;
    else if (key == "sni") c.sni = val;
    else if (key == "flow") c.flow = val;
    else if (key == "pbk") c.pbk = val;
    else if (key == "sid") c.sid = val;
    else if (key == "fp") c.fp = val;
    else if (key == "skip-cert-verify") {
      c.skipCertVerify = (val == "1" || val == "true" || val == "yes");
    }
    start = amp + 1;
  }

  if (authority.startsWith("[")) {  // IPv6 literal
    int close = authority.indexOf(']');
    if (close > 0) {
      c.host = authority.substring(1, close);
      if (close + 1 < static_cast<int>(authority.length()) && authority[close + 1] == ':') {
        c.port = static_cast<uint16_t>(atoi(authority.c_str() + close + 2));
        hasPort = true;
      }
    }
  } else {
    int colon = authority.lastIndexOf(':');
    if (colon >= 0) {
      c.host = authority.substring(0, colon);
      c.port = static_cast<uint16_t>(atoi(authority.c_str() + colon + 1));
      hasPort = true;
    } else {
      c.host = authority;
    }
  }

  if (!hasPort) {
    c.port = (c.security == "tls" || c.security == "reality") ? 443 : 80;
  }
  return c;
}

bool VlessConfig::isValid() const {
  if (host.length() == 0 || port == 0) return false;
  uint8_t tmp[16];
  return uuidBytes(tmp);
}

bool VlessConfig::uuidBytes(uint8_t out[16]) const {
  String hex;
  hex.reserve(32);
  for (size_t i = 0; i < uuid.length(); ++i) {
    char ch = uuid[i];
    if (ch == '-' || ch == '{' || ch == '}') continue;
    hex += ch;
  }
  if (hex.length() != 32) return false;

  for (int i = 0; i < 16; ++i) {
    int hi = hexDigit(hex[2 * i]);
    int lo = hexDigit(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

String VlessConfig::describe() const {
  String s = uuid + "@" + host + ":" + String(port);
  if (security.length()) s += " security=" + security;
  if (type.length()) s += " type=" + type;
  if (name.length()) s += " #" + name;
  return s;
}
