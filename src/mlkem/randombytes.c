// Энтропия ML-KEM на ESP32.
#include "randombytes.h"

#include <stdint.h>
#if defined(__has_include)
#if __has_include(<esp_random.h>)
#include <esp_random.h>
#endif
#endif
#include <esp_system.h>

// В IDF 5.x декларация esp_random живёт в esp_random.h, в 4.4 — в esp_system.h;
// повторное объявление с той же сигнатурой совместимо в обоих случаях.
uint32_t esp_random(void);

void randombytes(unsigned char *x, unsigned long long xlen) {
  while (xlen-- > 0) {
    *x++ = (unsigned char)esp_random();
  }
}
