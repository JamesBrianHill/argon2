/* -------------------------------------------------------------------------------------------------
 *   This source compiles into a module that will provide RPG-compatible entry points for the
 * Argon2 C library.
 *
 *   To compile, adjust the library and IFS paths accordingly:
 *
 * CRTCMOD MODULE(MYLIB/A24I) SRCSTMF('/opt/argon2/src/qcsrc/a24i.c') +
 *   INCDIR('/opt/argon2/src/argon2/include' '/opt/argon2/src/qcsrc') +
 *   DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
 *   DTAMDL(*P128) TGTCCSID(*JOB)
 *
 * @author James Brian Hill
 * @copyright Copyright (c) 2026 James Brian Hill.
 * @license CC0 1.0 Universal or Apache 2.0
 * @link https://github.com/P-H-C/phc-winner-argon2
 * @link https://creativecommons.org/publicdomain/zero/1.0
 * @link https://www.apache.org/licenses/LICENSE-2.0
 * ---------------------------------------------------------------------------------------------- */
#include "a24i.h"
#include "argon2.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static int valid_variant(int32_t variant) {
    return variant >= Argon2_d && variant <= Argon2_id;
}

int A24I_C_Argon2Hash(const int32_t *variant, const int32_t *time_cost,
                      const int32_t *memory_kib, const int32_t *lanes,
                      const void *password, const int32_t *password_len,
                      const void *salt, const int32_t *salt_len,
                      const int32_t *hash_len, char *encoded,
                      const int32_t *capacity, int32_t *encoded_length) {
    int rc;
    size_t required;
    if (encoded_length != NULL) {
        *encoded_length = 0;
    }
    if (variant == NULL || time_cost == NULL || memory_kib == NULL ||
        lanes == NULL || password_len == NULL || salt_len == NULL ||
        hash_len == NULL || capacity == NULL || encoded_length == NULL ||
        encoded == NULL) {
        return ARGON2_INCORRECT_PARAMETER;
    }
    if (!valid_variant(*variant)) {
        return ARGON2_INCORRECT_TYPE;
    }
    if (*time_cost <= 0 || *memory_kib <= 0 || *lanes <= 0 ||
        *password_len < 0 || *salt_len < 0 || *hash_len < 4 ||
        *capacity <= 0 || (password == NULL && *password_len != 0) ||
        (salt == NULL && *salt_len != 0)) {
        return ARGON2_INCORRECT_PARAMETER;
    }
    required = argon2_encodedlen((uint32_t)*time_cost, (uint32_t)*memory_kib,
                                 (uint32_t)*lanes, (uint32_t)*salt_len,
                                 (uint32_t)*hash_len, (argon2_type)*variant);
    if (required > (size_t)*capacity) {
        return ARGON2_ENCODING_FAIL;
    }
    encoded[0] = '\0';
    rc = argon2_hash((uint32_t)*time_cost, (uint32_t)*memory_kib,
                     (uint32_t)*lanes, password, (size_t)*password_len,
                     salt, (size_t)*salt_len, NULL, (size_t)*hash_len,
                     encoded, (size_t)*capacity, (argon2_type)*variant,
                     ARGON2_VERSION_13);
    if (rc == ARGON2_OK) {
        *encoded_length = (int32_t)strlen(encoded);
    }
    return rc;
}

int A24I_C_Argon2Verify(const int32_t *variant, const char *encoded,
                        const int32_t *encoded_length, const void *password,
                        const int32_t *password_len) {
    char *buffer;
    size_t length;
    int rc;
    if (variant == NULL || encoded == NULL || encoded_length == NULL ||
        password_len == NULL || *password_len < 0 ||
        (password == NULL && *password_len != 0)) {
        return ARGON2_INCORRECT_PARAMETER;
    }
    if (!valid_variant(*variant)) {
        return ARGON2_INCORRECT_TYPE;
    }
    if (*encoded_length <= 0) {
        return ARGON2_DECODING_FAIL;
    }
    if ((uint64_t)*encoded_length >= (uint64_t)(size_t)-1) {
        return ARGON2_DECODING_FAIL;
    }
    length = (size_t)*encoded_length;
    if (memchr(encoded, '\0', length) != NULL) {
        return ARGON2_DECODING_FAIL;
    }
    buffer = malloc(length + 1);
    if (buffer == NULL) {
        return ARGON2_MEMORY_ALLOCATION_ERROR;
    }
    memcpy(buffer, encoded, length);
    buffer[length] = '\0';
    rc = argon2_verify(buffer, password, (size_t)*password_len,
                       (argon2_type)*variant);
    free(buffer);
    return rc;
}
