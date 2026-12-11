#ifndef MICROVLESS_MLKEM_RANDOMBYTES_H
#define MICROVLESS_MLKEM_RANDOMBYTES_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void randombytes(unsigned char *x, unsigned long long xlen);

#ifdef __cplusplus
}
#endif

#endif
