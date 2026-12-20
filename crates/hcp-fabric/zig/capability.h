#ifndef HCP_CAPABILITY_V1_H
#define HCP_CAPABILITY_V1_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* IN 73 bytes. OUT 17 bytes: class, epoch, free LUTs, max image size, big endian.
 * The caller owns both buffers. Use the output only on success (1). */
uint8_t hcp_capability_v1(const uint8_t *input, size_t n, uint8_t *output, size_t capacity);
#ifdef __cplusplus
}
#endif
#endif
