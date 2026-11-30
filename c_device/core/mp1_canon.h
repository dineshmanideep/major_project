/* Canonical JSON identical to Python's
 *   json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
 * for objects, arrays, strings, integers, booleans and null.
 * Signatures are computed over these bytes, so they must match exactly. */
#ifndef MP1_CANON_H
#define MP1_CANON_H

#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

/* malloc'ed, NUL-terminated; NULL on error */
char *mp1_canon_json(const cJSON *item);

/* "MP1-PQ-v2\0" label "\0" canonical-json   (src/pq_auth.py canonical) */
uint8_t *mp1_canon_message(const char *label, const cJSON *content, size_t *len);

#endif
