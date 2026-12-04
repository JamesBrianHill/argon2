**FREE
// -------------------------------------------------------------------------------------------------
///
//   This program will demonstrate how to use the Argon2 functions to hash and verify a password.
// At the time of writing, OWASP (Open Worldwide Application Security Project) recommends using the
// Argon2id algorithm (with a minimum configuration of 19MiB of memory, an iteration count of 2, and
// 1 degree of parallelism) for password hashing.
//
//   There is a lot of good information available on the OWASP web page linked below - it's worth
// reading if you want to have a high-level understanding of password handling.
//
//   This demo generates a random salt using the Qc3GenPRNs IBM API. There are other ways to create
// pseudorandom numbers on IBM i such as the CEERAN0 API and the RAND() function from Db2 for i.
//
// @author James Brian Hill
// @copyright Copyright (c) 2026 by James Brian Hill
// @license CC0 1.0 Universal or Apache 2.0
// @link https://creativecommons.org/publicdomain/zero/1.0
// @link https://www.apache.org/licenses/LICENSE-2.0
// @link https://github.com/P-H-C/phc-winner-argon2
// @link https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=q-generate-pseudorandom-numbers-qc3addsd-qc3genprns
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=c-basic-random-number-generation-ceeran0
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=functions-random-rand
// -------------------------------------------------------------------------------------------------

// -------------------------------------------------------------------------------------------------
// Control Specifications.
// -------------------------------------------------------------------------------------------------
CTL-OPT STGMDL(*TERASPACE);

// -------------------------------------------------------------------------------------------------
// Definition Specifications.
// -------------------------------------------------------------------------------------------------
/COPY '../qcpysrc/a24i.rpgleinc'

// -------------------------------------------------------------------------------------------------
// Calculation Specifications.
// -------------------------------------------------------------------------------------------------
IF (NOT RunDemo());
  DSPLY 'Argon2id demonstration failed; inspect job log.';
ENDIF;
*INLR = *ON;

// -------------------------------------------------------------------------------------------------
// Procedure Specifications.
// -------------------------------------------------------------------------------------------------

// -------------------------------------------------------------------------------------------------
///
// RunDemo
//
// Generate an unpredictable salt and exercise Argon2id hash/verify.
// @return *ON on success; *OFF on failure.
///
// -------------------------------------------------------------------------------------------------
DCL-PROC RunDemo;
  DCL-PI RunDemo IND;
  END-PI;

  // -----------------------------------------------
  // Define local variables.
  // -----------------------------------------------
  DCL-DS error_ds LIKEDS(tpl_a24i_error_ds) INZ(*LIKEDS);

  DCL-S capacity LIKE(tpl_a24i_int) INZ(256);
  DCL-S encoded VARCHAR(256);
  DCL-S encoded_len LIKE(tpl_a24i_int);
  DCL-S hash_len LIKE(tpl_a24i_int) INZ(32);
  DCL-S lanes LIKE(tpl_a24i_int) INZ(1); // Parallelism. Must be exactly 1 for our implementation.
  DCL-S memory_kib LIKE(tpl_a24i_int) INZ(65536); // At least 19456.
  DCL-S offset LIKE(tpl_a24i_int);
  DCL-S password VARCHAR(255) INZ('example password');
  DCL-S password_len LIKE(tpl_a24i_int);
  DCL-S result_code LIKE(tpl_a24i_int);
  DCL-S salt VARCHAR(255);
  DCL-S salt_len LIKE(tpl_a24i_int) INZ(16); // At least 8.
  DCL-S time_cost LIKE(tpl_a24i_int) INZ(3); // Iterations. At least 2.
  DCL-S variant LIKE(tpl_a24i_int) INZ(C_A24I_ARGON2ID); // 0=Argon2d, 1=Argon2i, 2=Argon2id
  DCL-S wrong_len LIKE(tpl_a24i_int) INZ(5);
  DCL-S wrong_password LIKE(password) INZ('wrong');

  // -----------------------------------------------
  // Main logic.
  // -----------------------------------------------
  MONITOR;
    password_len = %LEN(password);
    %LEN(salt) = salt_len;
    CLEAR error_ds;
    error_ds.bytes_provided = %SIZE(error_ds);
    A24I_GenerateSalt(%ADDR(salt: *DATA): salt_len : '0' : '0' : error_ds);
    IF (error_ds.bytes_available <> 0);
      DSPLY 'Qc3GenPRNs failed.';
      RETURN *OFF;
    ENDIF;

    CLEAR encoded;
    %LEN(encoded) = capacity;
    CLEAR encoded_len;
    result_code = A24I_Argon2Hash(variant: time_cost: memory_kib: lanes: %ADDR(password: *DATA):
                                  password_len: %ADDR(salt: *DATA): salt_len: hash_len:
                                  %ADDR(encoded: *DATA): capacity: encoded_len);
    IF (result_code <> C_A24I_ARGON2_OK);
      DSPLY 'Argon2id hash failed.';
      RETURN *OFF;
    ENDIF;
    IF (encoded_len < 1 OR encoded_len >= capacity);
      DSPLY 'Invalid encoded hash length.';
      RETURN *OFF;
    ENDIF;
    %LEN(encoded) = encoded_len;

    result_code = A24I_Argon2Verify(variant: %ADDR(encoded: *DATA): encoded_len:
                                    %ADDR(password: *DATA): password_len);
    IF (result_code <> C_A24I_ARGON2_OK);
      DSPLY 'Correct password was rejected.';
      RETURN *OFF;
    ENDIF;

    result_code = A24I_Argon2Verify(variant: %ADDR(encoded: *DATA): encoded_len:
                                    %ADDR(wrong_password: *DATA): wrong_len);
    IF (result_code <> -35);
      DSPLY 'Incorrect password was accepted or verify failed.';
      RETURN *OFF;
    ENDIF;

    DSPLY 'Argon2id hash and verification succeeded.';
  ON-ERROR;
    DSPLY 'ILE exception during Argon2id demonstration.';
    RETURN *OFF;
  ENDMON;

  RETURN *ON;
END-PROC RunDemo;