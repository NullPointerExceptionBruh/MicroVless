#include <WiFi.h>
#include <MicroVless.h>

const char* WIFI_SSID = "YOUR_WIFI";
const char* WIFI_PASS = "YOUR_PASSWORD";

// Например: vless://uuid@server.example.com:443?security=tls&type=ws&path=%2Fws#MyVless
const char* VLESS_URL = "vless://00000000-0000-0000-0000-000000000000@example.com:443?security=tls&type=ws&path=%2Fws#MyVless";

VlessClient vless;

// Для проверки сертификатов задайте CA в PEM (иначе работает setInsecure):
// vless.setCACert("-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n");

void setup() {
  Serial.begin(115200);
  delay(200);

  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\nWiFi OK: " + WiFi.localIP().toString());

  // begin() принимает готовую ссылку — парсить вручную не обязательно.
  if (!vless.begin(VLESS_URL)) {
    Serial.println("begin() failed: " + vless.lastError());
    return;
  }

  // Обычный HTTP через туннель
  String http = vless.httpGet("http://example.com/");
  Serial.println("HTTP response (" + String(http.length()) + " bytes):");
  Serial.println(http.substring(0, min(500, static_cast<int>(http.length()))));

  // HTTPS: второй TLS-слой внутри VLESS-туннеля
  vless.end();
  if (vless.begin(VLESS_URL)) {
    String https = vless.httpsGet("https://example.com/");
    Serial.println("HTTPS response (" + String(https.length()) + " bytes):");
    Serial.println(https.substring(0, min(500, static_cast<int>(https.length()))));
  }
}

void loop() {
  delay(1000);
}
