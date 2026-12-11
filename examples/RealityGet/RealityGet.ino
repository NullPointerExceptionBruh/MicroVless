#include <WiFi.h>
#include <MicroVless.h>

const char* WIFI_SSID = "YOUR_WIFI";
const char* WIFI_PASS = "YOUR_PASSWORD";

// REALITY-конфиг из подписки (pbk/sid/sni внутри ссылки).
const char* VLESS_URL = "vless://00000000-0000-0000-0000-000000000000@server.example.com:443?encryption=none&security=reality&sni=example.com&pbk=YOUR_PUBLIC_KEY&sid=0123456789abcdef&type=tcp#MyReality";

// ВАЖНО для REALITY: стек loopTask должен быть >= 32 КБ (ML-KEM-768),
// иначе будет stack overflow. PlatformIO: в platformio.ini
//   build_flags = -DARDUINO_LOOP_STACK_SIZE=32768

VlessClient vless;

void setup() {
  Serial.begin(115200);
  delay(200);

  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\nWiFi OK: " + WiFi.localIP().toString());

  // REALITY-метка содержит Unix-время — часы должны быть синхронизированы.
  if (!VlessClient::syncTime()) {
    Serial.println("Warning: NTP sync failed, REALITY may reject the tag");
  }

  if (!vless.begin(VLESS_URL)) {
    Serial.println("begin() failed: " + vless.lastError());
    return;
  }
  Serial.println("REALITY verified: " + String(vless.realityVerified() ? "yes" : "no"));

  String http = vless.httpGet("http://example.com/");
  Serial.println("HTTP response (" + String(http.length()) + " bytes):");
  Serial.println(http.substring(0, min(500, static_cast<int>(http.length()))));
}

void loop() {
  delay(1000);
}
