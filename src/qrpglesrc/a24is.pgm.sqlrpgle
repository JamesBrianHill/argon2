**FREE
// -------------------------------------------------------------------------------------------------
//   This program allows a user to interactively call the A24I_Argon2Hash and A24I_Argon2Verify
// procedures.
//
//   To compile, you need to first compile the display file (A24ID), create a module, and finally
// create a program with the module bound to the ARGON2 service program:
//
// The module:
// CRTRPGMOD MODULE(MYLIB/A24IDEMO) SRCSTMF('/path/to/a24is.pgm.sqlrpgle') STGMDL(*TERASPACE) TGTCCSID(*JOB) TEXT('Argon2 - Demo (module)')
//
// Then the program:
// CRTPGM PGM(MYLIB/A24IS) MODULE(MYLIB/A24IS) BNDSRVPGM(MYLIB/ARGON2 QSYS/QC3PRNG) STGMDL(*TERASPACE) ACTGRP(QILETS) TEXT('Argon2 - Demo')
//
// @author James Brian Hill
// @copyright Copyright (c) 2026 by James Brian Hill
// @license CC0 1.0 Universal or Apache 2.0
// @link https://github.com/P-H-C/phc-winner-argon2
// @link https://www.rfc-editor.org/rfc/rfc9106.html
// @link https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
// @link https://creativecommons.org/publicdomain/zero/1.0
// @link https://www.apache.org/licenses/LICENSE-2.0 
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=directives-copy-include
// -------------------------------------------------------------------------------------------------

// =================================================================================================
// Control Specifications.
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=specifications-control
// =================================================================================================
CTL-OPT COPYRIGHT('Copyright (c) 2026 by James Brian Hill');
CTL-OPT MAIN(a24is);
CTL-OPT OPTIMIZE(*FULL);
CTL-OPT OPTION(*NODEBUGIO: *NOSHOWCPY: *NOUNREF: *SRCSTMT);
CTL-OPT STGMDL(*TERASPACE);
CTL-OPT TEXT('Argon2 - Interactive Testing');

// =================================================================================================
// File Specifications.
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=specifications-file-description
// =================================================================================================
DCL-F a24id WORKSTN INDDS(dspf_ds) USROPN;

// =================================================================================================
// Definition Specifications.
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=specifications-definition
// =================================================================================================

// Bring in the definitions for A24I_Argon2Hash and A24I_Argon2Verify.
/COPY '../qcpysrc/a24i.rpgleinc'

// -------------------------------------------------------------------------------------------------
// Special data structures - data areas, file information, PSDS, and indicator data structures.
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=structures-special-data
// -------------------------------------------------------------------------------------------------

// -----------------------------------------------------------------------
// Define the Program Status Data Structure.
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=exceptionerrors-program-status-data-structure
// -----------------------------------------------------------------------
DCL-DS psds_ds PSDS QUALIFIED;
  procedure   CHAR(10)   POS(1);   // *PROC (Program or Module name)
  status      ZONED(5:0) POS(11);  // *STATUS
  prev_sts    ZONED(5:0) POS(16);  // Previous *STATUS code
  line        CHAR(8)    POS(21);  // Source listing statement number
  routine     CHAR(8)    POS(29);  // *ROUTINE Routine where exception/error occurred
  parms       ZONED(3:0) POS(37);  // *PARMS Number of parameters passed from calling program
  exc_type    CHAR(3)    POS(40);  // Exception type (like CPF or MCH)
  exc_num     CHAR(4)    POS(43);  // Exception number
  lib         CHAR(10)   POS(81);  // Library where this program resides
  exc_data    CHAR(80)   POS(91);  // Exception data
  rnx9001id   CHAR(4)    POS(171); // Id of exception that caused RNX9001
  file        CHAR(10)   POS(175); // Filename with last file operation when error occurred
  enter_date  CHAR(8)    POS(191); // Date job entered system (Job Date)
  last_file   CHAR(10)   POS(201); // Filename with last file operation when error occurred
  lf_status   CHAR(35)   POS(209); // Status info on the last file used
  job_name    CHAR(10)   POS(244); // Job name
  username    CHAR(10)   POS(254); // User name from user profile
  job_number  ZONED(6:0) POS(264); // Job number
  run_date    ZONED(6:0) POS(270); // Date program started running
  run_date2   ZONED(6:0) POS(276); // Date of program running
  run_time    ZONED(6:0) POS(282); // Time of program running
  comp_date   CHAR(6)    POS(288); // Date program was compiled
  comp_time   CHAR(6)    POS(294); // Time program was compiled
  comp_level  CHAR(4)    POS(300); // Compiler level
  src_fil     CHAR(10)   POS(304); // Source file name
  src_lib     CHAR(10)   POS(314); // Source library name
  src_mbr     CHAR(10)   POS(324); // Source member name
  pgm_prc     CHAR(10)   POS(334); // Program containing procedure
  mod_prc     CHAR(10)   POS(344); // Module containing procedure
  src_id1     INT(5)     POS(354); // Source ID matching statement number from position 21-28
  src_id2     INT(5)     POS(356); // Source Id matching statement number from position 228-235
  cur_usr     CHAR(10)   POS(358); // Current user profile name (can be different than pos 254-263)!
  ext_err_cod INT(10)    POS(368); // External error code
  elements    INT(20)    POS(372); // Elements set by XML-INTO and DATA-INTO
  job_id      CHAR(16)   POS(380); // 7.4 Internal job ID.
  sys         CHAR(8)    POS(396); // 7.4 System name.
  job_type    CHAR(1)    POS(404); // 20260717: Job type (see QUSRJOBI API for values)
  job_subtype CHAR(1)    POS(405); // 20260717: Job subtype (see QUSRJOBI API for values)
  unused      CHAR(48)   POS(406); // Unused.
END-DS psds_ds;

// -----------------------------------------------------------------------
// Indicator Data Structure for xxxxxxd.
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=structures-indicator-data-structure
// -----------------------------------------------------------------------
DCL-DS dspf_ds QUALIFIED;
	// Function keys (1-24).
	f03exit   IND POS(3);
  f06create IND POS(6);
  f08verify IND POS(8);
  f11reset  IND POS(11);
  f12cancel IND POS(12);
	
	// Subfile 1 (25-31).
	// Subfile 2 (32-38).
	// Subfile 3 (39-45).
	// General use (46-79).
	// Error indicators (80-99).
	err_ind    CHAR(19) POS(80); // dspf_ds.err_ind = *ALL'0';
  err_verify_fail IND POS(80);
  err_verify_pass IND POS(81);
  err_pass_blank  IND POS(82);
END-DS dspf_ds;

// -------------------------------------------------------------------------------------------------
// Global constants, template data structures, and template variables.
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=considerations-scope-definitions
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=prototypes-constants
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=template-rules-keyword-definition-specifications
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=keywords-likename-length-adjustment
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=keywords-likedsdata-structure-name
// -------------------------------------------------------------------------------------------------
DCL-C C_NOT_SUCCESSFUL *OFF;
DCL-C C_SUCCESSFUL *ON;

// -------------------------------------------------------------------------------------------------
// Global NON-template data structures and variables.
// Only for things like display files really...
// -------------------------------------------------------------------------------------------------
DCL-S save_b_hash LIKE(b_hash); // Encoded hash to verify.
DCL-S save_b_hlen LIKE(b_hlen); // Hash length.
DCL-S save_b_lane LIKE(b_lane); // Parallelism (or lane) degree.
DCL-S save_b_mem LIKE(b_mem); // Memory cost.
DCL-S save_b_pass LIKE(b_pass); // Password.
DCL-S save_b_salt LIKE(b_salt); // Salt.
DCL-S save_b_slen LIKE(b_slen); // Salt length.
DCL-S save_b_time LIKE(b_time); // Time cost.
DCL-S save_b_var LIKE(b_var); // Argon 2 variant.

// =================================================================================================
// Procedure Specifications.
// @link https://www.ibm.com/docs/en/i/7.6.0?topic=specifications-procedure
// =================================================================================================

// -------------------------------------------------------------------------------------------------
///
// Procedure: a24is
//
// Overview: This is where execution begins
//
// References:
// @link <URL to reference>
///
// -------------------------------------------------------------------------------------------------
DCL-PROC a24is;
  DCL-PI a24is EXTPGM;
  END-PI;
  
  // -----------------------------------------------------------------------
  // Define local variables.
  // Constants, data structures, variables.
  // -----------------------------------------------------------------------
  DCL-S is_abend IND INZ(*OFF); // Assume the procedure will end normally.

  // -----------------------------------------------------------------------
  // Main logic.
  // -----------------------------------------------------------------------
  IF (NOT Initialize());
    RETURN;
  ENDIF;

  DOW (NOT dspf_ds.f03exit);
    EXFMT r_main;
    dspf_ds.err_ind = *ALL'0'; // Reset all of the error indicators.
    SELECT;
      WHEN (dspf_ds.f03exit);
        LEAVE;
      WHEN (dspf_ds.f06create);
        DoCreate();
      WHEN (dspf_ds.f08verify);
        DoVerify();
    ENDSL;
  ENDDO;
  
  // -----------------------------------------------------------------------
  // Clean up.
  // -----------------------------------------------------------------------
  ON-EXIT is_abend;
    CLOSE *ALL; // We have to close our display manually in a non-cycle module.
    IF (is_abend);
    ENDIF;
    EXEC SQL COMMIT; // Commit any changes or rollbacks.
END-PROC a24is;

// -------------------------------------------------------------------------------------------------
///
// Procedure: CreateEncodedHash
//
// Overview: create an encoded Argon2 hash based on input from the user.
//
//   Please note the CCSID(*UTF8) for the password and CCSID(*HEX) for the randomly generated salt
// variables. This is because the password can be any UTF-8 character, and the salt is a random
// binary value that is best represented in hexadecimal.
//
//   When you write your own programs, be sure to use these CCSID attributes for password and 
// randomly generated salt variables. Otherwise your generated encoded hashes will not be compatible
// with non-IBM i platforms. This is because IBM i uses EBCDIC natively and Argon2 uses ASCII/UTF-8.
//
// @return *ON if successful, *OFF otherwise.
///
// -------------------------------------------------------------------------------------------------
DCL-PROC CreateEncodedHash;
  DCL-PI CreateEncodedHash IND;
  END-PI;
  
  // -----------------------------------------------------------------------
  // Define local variables.
  // Constants, data structures, variables.
  // -----------------------------------------------------------------------
  DCL-DS error_ds LIKEDS(tpl_a24i_error_ds) INZ(*LIKEDS);

  DCL-S capacity LIKE(tpl_a24i_int) INZ(256);
  DCL-S encoded VARCHAR(256); // Can be 4 - 4294967295 bytes.
  DCL-S encoded_len LIKE(tpl_a24i_int);
  DCL-S hash_len LIKE(tpl_a24i_int) INZ(32); // Can be 4 - 4294967295 bytes.
  DCL-S is_abend IND INZ(*OFF); // Assume the procedure will end normally.
  DCL-S is_successful IND INZ(*ON); // Assume we will be successful.
  DCL-S lanes LIKE(tpl_a24i_int); // Parallelism. Can be 1 - 16777215.
  DCL-S proc_name VARCHAR(128);
  DCL-S memory_cost LIKE(tpl_a24i_int); // Can be 8 - 4294967295
  DCL-S password VARCHAR(255) CCSID(*UTF8); // Can be 1 - 4294967295 bytes.
  DCL-S password_len LIKE(tpl_a24i_int); // 1 - 4294967295
  DCL-S random_salt VARCHAR(255) CCSID(*HEX);
  DCL-S result_code LIKE(tpl_a24i_int); // 0 = success.
  DCL-S salt VARCHAR(255) CCSID(*UTF8); // Can be 8 - 4294967295 bytes. 16 is recommended.
  DCL-S salt_len LIKE(tpl_a24i_int); // Can be 8 - 4294967295.
  DCL-S time_cost LIKE(tpl_a24i_int); // Can be 1 - 4294967295.
  DCL-S variant LIKE(tpl_a24i_int); // 0=Argon2d, 1=Argon2i, 2=Argon2id
  
  // -----------------------------------------------------------------------
  // Main logic.
  // -----------------------------------------------------------------------
  proc_name = %PROC();

  // Prepare variables.
  hash_len = b_hlen;
  lanes = b_lane;
  memory_cost = b_mem;
  password = %TRIM(b_pass);
  password_len = %LEN(password);
  salt_len = b_slen;
  time_cost = b_time;
  variant = b_var;

  // @link https://www.ibm.com/docs/en/i/7.6.0?topic=length-len-used-set-variable-fields
  %LEN(password) = password_len; // Set the length of our VARCHAR variable.
  %LEN(salt) = salt_len; // Set the length of our VARCHAR variable.
  
  // Generate a salt if one wasn't provided.
  IF (b_salt <> *BLANKS);
    salt = %TRIM(b_salt); // Convert EBCDIC to UTF-8.
    salt_len = %LEN(salt); // Get the length of the UTF-8 salt.
    b_slen = salt_len;
    save_b_slen = b_slen;
  ELSE;
    A24I_GenerateSalt(%ADDR(random_salt: *DATA): salt_len : '0' : '0' : error_ds);
    IF (error_ds.bytes_available <> 0);
      SND-MSG proc_name +': failed to generate salt.';
      is_successful = *OFF;
      RETURN is_successful;
    ENDIF;
  ENDIF;
  
  // Hash the password.
  CLEAR encoded;
  %LEN(encoded) = capacity; // Set the length of the hash to the maximum we have chosen.
  CLEAR encoded_len;
  IF (b_salt = *BLANKS); // Use our random salt.
    result_code = A24I_Argon2Hash(variant: time_cost: memory_cost: lanes: %ADDR(password: *DATA):
                                  password_len: %ADDR(random_salt: *DATA): salt_len: hash_len:
                                  %ADDR(encoded: *DATA): capacity: encoded_len);
  ELSE; // Use the user-supplied salt.
    result_code = A24I_Argon2Hash(variant: time_cost: memory_cost: lanes: %ADDR(password: *DATA):
                                  password_len: %ADDR(salt: *DATA): salt_len: hash_len:
                                  %ADDR(encoded: *DATA): capacity: encoded_len);
  ENDIF;
  
  // Make sure there weren't any problems.
  IF (result_code <> C_A24I_ARGON2_OK);
    SND-MSG proc_name +': failed to hash the password. Result code was: '+ %CHAR(result_code);
    is_successful = *OFF;
    RETURN is_successful;
  ENDIF;

  IF (encoded_len < 1 OR encoded_len >= capacity);
    DSPLY 'Invalid encoded hash length.';
    SND-MSG proc_name +': the encoded hash length ('+ %CHAR(encoded_len) +') is out of bounds.';
    is_successful = *OFF;
    RETURN is_successful;
  ENDIF;

  %LEN(encoded) = encoded_len; // Set the length of our hash variable to the real length of the hash.

  // Now verify the password.
  result_code = A24I_Argon2Verify(variant: %ADDR(encoded: *DATA): encoded_len:
                                  %ADDR(password: *DATA): password_len);
  
  // Make sure there weren't any problems.
  IF (result_code <> C_A24I_ARGON2_OK);
    SND-MSG proc_name +': failed to verify the hash. Result code was: '+ %CHAR(result_code);
    is_successful = *OFF;
    RETURN is_successful;
  ENDIF;

  d_hlen = encoded_len;
  IF (encoded_len <= %LEN(d_hash));
    d_hash = encoded;
  ELSE;
    d_hash = %SUBST(encoded: 1: %LEN(d_hash));
  ENDIF;

  RETURN is_successful;

  // -----------------------------------------------------------------------
  // Clean up.
  // -----------------------------------------------------------------------
  ON-EXIT is_abend;
    IF (is_abend);
      SND-MSG proc_name +': the procedure ended abnormally.';
      is_successful = C_NOT_SUCCESSFUL;
    ENDIF;
END-PROC CreateEncodedHash;

// -------------------------------------------------------------------------------------------------
///
// Procedure: DoCreate
//
// Overview: create an encoded Argon2 hash.
//
// References:
// @link <URL to reference>
///
// -------------------------------------------------------------------------------------------------
DCL-PROC DoCreate;
  DCL-PI DoCreate;
  END-PI;
  
  // -----------------------------------------------------------------------
  // Define local variables.
  // Constants, data structures, variables.
  // -----------------------------------------------------------------------
  DCL-S beg_ts TIMESTAMP; // Timestamp before the hash is created.
  DCL-S elapsed PACKED(5:3); // The number of seconds it took to create the hash.
  DCL-S end_ts TIMESTAMP; // Timestamp for after the hash is created.
  DCL-S is_abend IND INZ(*OFF); // Assume the procedure will end normally.

  // -----------------------------------------------------------------------
  // Main logic.
  // -----------------------------------------------------------------------
  CLEAR b_pass;
  CLEAR b_salt;
  CLEAR d_elapse;
  CLEAR d_hash;
  dspf_ds.f06create = *OFF;
  dspf_ds.f12cancel = *OFF;
  dspf_ds.err_pass_blank = *ON;
  DOW (NOT dspf_ds.f12cancel);
    EXFMT r_create;
    dspf_ds.err_ind = *ALL'0'; // Reset all of the error indicators.
    SELECT;
      WHEN (dspf_ds.f12cancel);
        LEAVE;
      WHEN (dspf_ds.f11reset);
        DoReset();
      WHEN (b_hlen <> save_b_hlen OR b_lane <> save_b_lane OR
            b_mem <> save_b_mem OR b_pass <> save_b_pass OR
            b_salt <> save_b_salt OR b_slen <> save_b_slen OR
            b_time <> save_b_time OR b_var <> save_b_var);
        IF (b_pass <> *BLANKS);
          beg_ts = %TIMESTAMP();
          CreateEncodedHash();
          end_ts = %TIMESTAMP();
          MONITOR;
            elapsed = %DIFF(end_ts: beg_ts: *SECONDS: 3);
          ON-ERROR;
            elapsed = 99.999;
          ENDMON;
          d_elapse = elapsed;
        ENDIF;
        save_b_hlen = b_hlen;
        save_b_lane = b_lane;
        save_b_mem = b_mem;
        save_b_pass = b_pass;
        save_b_salt = b_salt;
        save_b_slen = b_slen;
        save_b_time = b_time;
        save_b_var = b_var;
    ENDSL;
  ENDDO;
  
  // -----------------------------------------------------------------------
  // Clean up.
  // -----------------------------------------------------------------------
  ON-EXIT is_abend;
    dspf_ds.f12cancel = *OFF;
    IF (is_abend);
    ENDIF;
END-PROC DoCreate;

// -------------------------------------------------------------------------------------------------
///
// Procedure: DoReset
//
// Overview: 
//
// @return *ON if successful, *OFF otherwise.
///
// -------------------------------------------------------------------------------------------------
DCL-PROC DoReset;
  DCL-PI DoReset IND;
  END-PI;
  
  // -----------------------------------------------------------------------
  // Define local variables.
  // Constants, data structures, variables.
  // -----------------------------------------------------------------------
  DCL-S is_abend IND INZ(*OFF); // Assume the procedure will end normally.
  DCL-S is_successful IND INZ(*ON); // Assume we will be successful.
  
  // -----------------------------------------------------------------------
  // Main logic.
  // -----------------------------------------------------------------------
  CLEAR d_hash;

  // Set default values.
  b_hash = *BLANKS;
  b_hlen = 32;
  b_lane = 1; // Parallelism (or lane) degree.
  b_mem = 65536; // Memory cost.
  b_pass = *BLANKS; // Password.
  b_salt = *BLANKS;
  b_slen = 16; // Salt length.
  b_time = 3; // Time cost.
  b_var = C_A24I_ARGON2ID; // Argon 2 variant.

  save_b_hash = b_hash;
  save_b_hlen = b_hlen;
  save_b_lane = b_lane;
  save_b_mem = b_mem;
  save_b_pass = b_pass;
  save_b_salt = b_salt;
  save_b_slen = b_slen;
  save_b_time = b_time;
  save_b_var = b_var;

  RETURN is_successful;

  // -----------------------------------------------------------------------
  // Clean up.
  // -----------------------------------------------------------------------
  ON-EXIT is_abend;
    IF (is_abend);
      SND-MSG 'The DoReset procedure ended abnormally.';
      is_successful = C_NOT_SUCCESSFUL;
    ENDIF;
END-PROC DoReset;

// -------------------------------------------------------------------------------------------------
///
// Procedure: DoVerify
//
// Overview: verify an encoded Argon2 hash.
//
// References:
// @link <URL to reference>
///
// -------------------------------------------------------------------------------------------------
DCL-PROC DoVerify;
  DCL-PI DoVerify;
  END-PI;
  
  // -----------------------------------------------------------------------
  // Define local variables.
  // Constants, data structures, variables.
  // -----------------------------------------------------------------------
  DCL-S beg_ts TIMESTAMP; // Timestamp before the hash is created.
  DCL-S elapsed PACKED(5:3); // The number of seconds it took to create the hash.
  DCL-S end_ts TIMESTAMP; // Timestamp for after the hash is created.
  DCL-S is_abend IND INZ(*OFF); // Assume the procedure will end normally.

  // -----------------------------------------------------------------------
  // Main logic.
  // -----------------------------------------------------------------------
  dspf_ds.f08verify = *OFF;
  CLEAR b_pass;
  CLEAR b_hash;
  CLEAR d_elapse;
  DOW (NOT dspf_ds.f12cancel);
    EXFMT r_verify;
    dspf_ds.err_ind = *ALL'0'; // Reset all of the error indicators.
    SELECT;
      WHEN (dspf_ds.f12cancel);
        LEAVE;
      WHEN (b_pass <> save_b_pass OR b_hash <> save_b_hash);
        beg_ts = %TIMESTAMP();
        IF (VerifyEncodedHash());
          dspf_ds.err_verify_pass = *ON;
        ELSE;
          dspf_ds.err_verify_fail = *ON;
        ENDIF;
        end_ts = %TIMESTAMP();
        MONITOR;
          elapsed = %DIFF(end_ts: beg_ts: *SECONDS: 3);
        ON-ERROR;
          elapsed = 99.999;
        ENDMON;
        d_elapse = elapsed;
        save_b_pass = b_pass;
        save_b_hash = b_hash;
    ENDSL;
  ENDDO;
  
  // -----------------------------------------------------------------------
  // Clean up.
  // -----------------------------------------------------------------------
  ON-EXIT is_abend;
    dspf_ds.f12cancel = *OFF;
    IF (is_abend);
    ENDIF;
END-PROC DoVerify;

// -------------------------------------------------------------------------------------------------
///
// Procedure: Initialize
//
// Overview: open the display file, initialize fields, and anything else we need to do before
// allowing the user to interact with the program.
//
// @return *ON if successful, *OFF otherwise.
///
// -------------------------------------------------------------------------------------------------
DCL-PROC Initialize;
  DCL-PI Initialize IND;
  END-PI;
  
  // -----------------------------------------------------------------------
  // Define local variables.
  // Constants, data structures, variables.
  // -----------------------------------------------------------------------
  DCL-S is_abend IND INZ(*OFF); // Assume the procedure will end normally.
  DCL-S is_successful IND INZ(*ON); // Assume we will be successful.
  
  // -----------------------------------------------------------------------
  // Main logic.
  // -----------------------------------------------------------------------
  // Open our display file.
  MONITOR;
    OPEN a24id;
  ON-ERROR;
    SND-MSG 'Error opening the display file A24ID.';
    is_successful = C_NOT_SUCCESSFUL;
    RETURN is_successful;
  ENDMON;

  // Reset all of the display indicators.
  dspf_ds = *ALL'0';

  // Clear all of the fields.
  CLEAR r_main;
  d_pgmnam = psds_ds.pgm_prc;

  // Set default values.
  DoReset();
  
  RETURN is_successful;

  // -----------------------------------------------------------------------
  // Clean up.
  // -----------------------------------------------------------------------
  ON-EXIT is_abend;
    IF (is_abend);
      SND-MSG 'The Initialize procedure ended abnormally.';
      is_successful = C_NOT_SUCCESSFUL;
    ENDIF;
END-PROC Initialize;

// -------------------------------------------------------------------------------------------------
///
// Procedure: VerifyEncodedHash
//
// Overview: verify an encoded Argon2 hash based on input from the user.
//
//   Like the CreateEncodedHash procedure, note the CCSID(*UTF8) for the password variable. This is
// required to verify a valid Argon2 hash which uses the ASCII/UTF-8 character set instead of
// EBCDIC which is native to IBM i.
//
// @return *ON if successful, *OFF otherwise.
///
// -------------------------------------------------------------------------------------------------
DCL-PROC VerifyEncodedHash;
  DCL-PI VerifyEncodedHash IND;
  END-PI;
  
  // -----------------------------------------------------------------------
  // Define local variables.
  // Constants, data structures, variables.
  // -----------------------------------------------------------------------
  DCL-DS error_ds LIKEDS(tpl_a24i_error_ds) INZ(*LIKEDS);

  DCL-S encoded VARCHAR(256); // Can be 4 - 4294967295 bytes.
  DCL-S encoded_len LIKE(tpl_a24i_int);
  DCL-S is_abend IND INZ(*OFF); // Assume the procedure will end normally.
  DCL-S is_successful IND INZ(*ON); // Assume we will be successful.
  DCL-S proc_name VARCHAR(128);
  DCL-S password VARCHAR(255) CCSID(*UTF8); // Can be 1 - 4294967295 bytes.
  DCL-S password_len LIKE(tpl_a24i_int); // 1 - 4294967295
  DCL-S result_code LIKE(tpl_a24i_int); // 0 = success.
  DCL-S variant LIKE(tpl_a24i_int); // 0=Argon2d, 1=Argon2i, 2=Argon2id
  
  // -----------------------------------------------------------------------
  // Main logic.
  // -----------------------------------------------------------------------
  proc_name = %PROC();

  // Prepare variables.
  encoded = %TRIM(b_hash);
  encoded_len = %LEN(encoded);
  password = %TRIM(b_pass);
  password_len = %LEN(password);

  SELECT;
    WHEN (%SCAN('$argon2id$': encoded) = 1);
      variant = C_A24I_ARGON2ID;
    WHEN (%SCAN('$argon2i$': encoded) = 1);
      variant = C_A24I_ARGON2I;
    WHEN (%SCAN('$argon2d$': encoded) = 1);
      variant = C_A24I_ARGON2D;
    OTHER;
      SND-MSG proc_name +': invalid or unsupported Argon2 hash variant.';
      is_successful = C_NOT_SUCCESSFUL;
      RETURN is_successful;
  ENDSL;

  %LEN(encoded) = encoded_len; // Set the length of our hash variable to the real length of the hash.

  // Verify the password.
  result_code = A24I_Argon2Verify(variant: %ADDR(encoded: *DATA): encoded_len:
                                  %ADDR(password: *DATA): password_len);
  
  // Make sure there weren't any problems.
  IF (result_code <> C_A24I_ARGON2_OK);
    SND-MSG proc_name +': failed to verify the hash. Result code was: '+ %CHAR(result_code);
    is_successful = *OFF;
    RETURN is_successful;
  ENDIF;

  RETURN is_successful;

  // -----------------------------------------------------------------------
  // Clean up.
  // -----------------------------------------------------------------------
  ON-EXIT is_abend;
    IF (is_abend);
      SND-MSG proc_name +': the procedure ended abnormally.';
      is_successful = C_NOT_SUCCESSFUL;
    ENDIF;
END-PROC VerifyEncodedHash;