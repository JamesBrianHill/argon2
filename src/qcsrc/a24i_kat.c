/*
 * Description: this source compiles into a test program that will test both
 * functions and all three variants of the ARGON2 service program. KAT stands
 * for Known Answer Test.
 *
 * On failure, the A24I functions return nonzero values.
 *
 * Compile commands (adjust library and IFS paths accordingly):
 * CRTCMOD MODULE(MYLIB/A24IKAT) SRCSTMF('/opt/argon2/src/qcsrc/a24i_kat.c') +
 * INCDIR('/opt/argon2/src/argon2/include' '/opt/argon2/src/qcsrc') +
 * DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
 * DTAMDL(*P128) TGTCCSID(*JOB)
 *
 * CRTPGM PGM(MYLIB/A24IKAT) MODULE(MYLIB/A24IKAT) BNDSRVPGM(MYLIB/ARGON2) +
 * STGMDL(*TERASPACE) ACTGRP(QILETS)
 *
 * @author James Brian Hill
 * @copyright Copyright (c) 2026 James Brian Hill.
 * @license CC0 1.0 Universal or Apache 2.0
 * @link https://creativecommons.org/publicdomain/zero/1.0
 * @link https://www.apache.org/licenses/LICENSE-2.0
 */
#include "a24i.h"
#include "argon2.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// password
static const unsigned char password[8] = {
    0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64
};
// somesalt12345678
static const unsigned char salt[16] = {
    0x73, 0x6f, 0x6d, 0x65, 0x73, 0x61, 0x6c, 0x74,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38
};
static const char *expected[3] = {
    "$argon2d$v=19$m=32,t=2,p=2$c29tZXNhbHQxMjM0NTY3OA"
    "$jEh67QAxjFZArLLzV0C8mJNSJu8Ikx9IjpeJBgSqbvo",
    "$argon2i$v=19$m=32,t=2,p=2$c29tZXNhbHQxMjM0NTY3OA"
    "$/hD/QdOZH4YXhDiWtTr+GSfAWKg+Ai5xRdv1Jo25+MM",
    "$argon2id$v=19$m=32,t=2,p=2$c29tZXNhbHQxMjM0NTY3OA"
    "$l+RxqO0qn/UiY9o3V3OkZ8piwI5oN9EZB7NOfG7rhlQ"
};

int main(void) {
    int32_t type, time = 2, memory = 32, lanes = 2;
    int32_t pwd_len = 8, salt_len = 16, hash_len = 32;
    int32_t capacity = 256, used = 0, short_len = 4;
    char encoded[256];
    int rc;
    for (type = 0; type < 3; ++type) {
        rc = A24I_C_Argon2Hash(&type, &time, &memory, &lanes,
                               password, &pwd_len, salt, &salt_len,
                               &hash_len, encoded, &capacity, &used);
        if (rc != ARGON2_OK || strcmp(encoded, expected[type]) != 0 ||
            used != (int32_t)strlen(expected[type])) {
            printf("Argon2 variant %d KAT FAIL (hash rc=%d)\n", type, rc);
            return 1;
        }
        rc = A24I_C_Argon2Verify(&type, encoded, &used,
                                 password, &pwd_len);
        if (rc != ARGON2_OK) {
            printf("Argon2 variant %d KAT FAIL (verify rc=%d)\n", type, rc);
            return 1;
        }
        rc = A24I_C_Argon2Verify(&type, encoded, &used,
                                 password, &short_len);
        if (rc != ARGON2_VERIFY_MISMATCH) {
            printf("Argon2 variant %d KAT FAIL (wrong password rc=%d)\n",
                   type, rc);
            return 1;
        }
        printf("Argon2 variant %d KAT PASS\n", type);
    }
    return 0;
}
