#include <WiFi.h>
#include <MicroVless.h>

const char* VLESS_URL = "vless://00000000-0000-0000-0000-000000000000@example.com:443?security=tls&type=ws&path=%2Fws";

VlessClient vless;

void setup() {
  Serial.begin(115200);

  WiFi.begin("YOUR_WIFI", "YOUR_PASSWORD");
  while (WiFi.status() != WL_CONNECTED) delay(500);

  VlessConfig cfg = VlessConfig::parse(VLESS_URL);
  if (!vless.begin(cfg)) {
    Serial.println("begin failed: " + vless.lastError());
    return;
  }

  // Открываем TCP-поток до цели через VLESS и пишем произвольный запрос.
  if (!vless.connectTarget("example.com", 80)) {
    Serial.println("connectTarget failed: " + vless.lastError());
    return;
  }

  const char* req =
      "GET / HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Connection: close\r\n\r\n";
  vless.write(reinterpret_cast<const uint8_t*>(req), strlen(req));

  // Сырой ответ (заголовки + тело) читаем порциями.
  String response = vless.readAll(5000);
  Serial.println(response.substring(0, min(500, static_cast<int>(response.length()))));

  vless.end();
}

void loop() {}
