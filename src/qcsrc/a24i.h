/* -------------------------------------------------------------------------------------------------
 *   This source compiles into a module that will provide RPG-compatible entry points for the
 * Argon2 C library.
 *
 *   All scalar arguments are 4-byte signed integers passed by reference. Pointers must use the
 * 128-bit ILE data model, not LLP64.
 *
 * @author James Brian Hill
 * @copyright Copyright (c) 2026 James Brian Hill.
 * @license CC0 1.0 Universal or Apache 2.0
 * @link https://github.com/P-H-C/phc-winner-argon2
 * @link https://creativecommons.org/publicdomain/zero/1.0
 * @link https://www.apache.org/licenses/LICENSE-2.0
 * ---------------------------------------------------------------------------------------------- */
#ifndef A24I_ARGON2_H
#define A24I_ARGON2_H
#include <stdint.h>

/* -------------------------------------------------------------------------------------------------
 * Create a hashed string.
 *
 * @param variant Which algorithm to be used: 0=Argon2d, 1=Argon2i, 2=Argon2id.
 * @param time_cost OWASP recommends at least 2.
 * @param memory_kib OWASP recommends at least 19456KiB (which is 19MiB).
 * @param lanes OWASP recommends 1 or more degrees of parallelism. Must be 1 - 16777215.
 * @param password The password for which you want to create a hash. Must be 1 - 4294967295 characters.
 * @param password_len The length of the password in bytes. Use %LEN(password).
 * @param salt The randomly generated salt. Must be 8 - 4294967295 bytes. RFC 9106 recommends 16.
 * @param salt_len The length of the salt in bytes. Use %LEN(salt).
 * @param hash_len The length of the resulting hash. Must be 4 - 4294967295. Argon2 recommends 32.
 * @param encoded Where to store the generated hash. Will be NUL-terminated.
 * @param capacity The maximum allowed length of the hash. Use %LEN(encoded). Must be 4 - 4294967295.
 * @param encoded_len The length of the generated hash not including the NUL terminator. Must be 4 - 4294967295.
 * 4294967295
 * 16773100
 * @return 0 on success, non-zero on failure. See Argon2_ErrorCodes in src/argon2/include/argon2.h.
 * ---------------------------------------------------------------------------------------------- */
int A24I_C_Argon2Hash(const int32_t *variant, const int32_t *time_cost,
                      const int32_t *memory_kib, const int32_t *lanes,
                      const void *password, const int32_t *password_len,
                      const void *salt, const int32_t *salt_len,
                      const int32_t *hash_len, char *encoded,
                      const int32_t *capacity, int32_t *encoded_length);

/* -------------------------------------------------------------------------------------------------
 * Create a hashed string.
 *
 * @param variant Which algorithm to be used: 0=Argon2d, 1=Argon2i, 2=Argon2id.
 * @param encoded The hash to test the password against - does not need to be NUL-terminated.
 * @param encoded_length The length of the encoded P-H-C string. Must be 4 - 4294967295.
 * @param password The password to be tested. Must be 1 - 4294967295 characters.
 *
 * @return 0 on success, non-zero on failure. See Argon2_ErrorCodes in src/argon2/include/argon2.h.
 * ---------------------------------------------------------------------------------------------- */
 int A24I_C_Argon2Verify(const int32_t *variant, const char *encoded,
                         const int32_t *encoded_length, const void *password,
                         const int32_t *password_len);
#endif
