/* -------------------------------------------------------------------------- */
/*   This program will compile the Argon2 modules and service program as well */
/* as a test program and a demo program.                                      */
/*                                                                            */
/*   Notice we define ARGON2_NO_THREADS when compiling the C modules. This    */
/* does not weaken the Argon2 algorithms in any way, it simply changes how    */
/* the work is done - lanes are processed serially rather than concurrently.  */
/* The resulting hashes are identical to what you would get if multiple       */
/* threads were used.                                                         */
/*                                                                            */
/*   You may notice we have two source files that are never compiled: test.c  */
/* and thread.c. The test.c source file is compiled by the host regression    */
/* script and runs the upstream test suite. thread.c is not needed for this   */
/* port of Argon2 for reasons mentioned above however it is retained in case  */
/* anyone wants to enable multithreading.                                     */
/*                                                                            */
/*   A huge thanks goes out to Daniel Dinu and Dmitry Khovratovich, the main  */
/* authors of Argon2, as well as Jean-Philippe Aumasson, Samuel Neves, and    */
/* Thomas Pornin for all the effort they have put into Argon2 and for         */
/* releasing it to the world.                                                 */
/*                                                                            */
/*   All code inside the /src/argon2 directory is copyright by the above      */
/* authors. All code outside the /src/argon2 directory is copyright by James  */
/* Brian Hill. All of the code in the /src directory, by all authors, is      */
/* released under the terms of a Creative Commons CC0 1.0 License/Waiver or   */
/* the Apache Public License 2.0 at your option. The terms of these licenses  */
/* can be found at the links below.                                           */
/*                                                                            */
/* INSTALLATION                                                               */
/*                                                                            */
/*   Download the source from GitHub and get the code on your IBM i however   */
/* you would normally do that. Just be sure to maintain the UTF-8 encoding    */
/* and line endings (LF only, not CRLF) of all files at all times.            */
/*                                                                            */
/*   The source is expected to be in the IFS. A typical location would be     */
/* under /opt/argon2 which you will have to create. You need to modify two    */
/* lines below: change the values of &ARGON2LIB and &ROOT to specify the      */
/* library where you want objects created, and the "root" directory in the    */
/* IFS where this Argon2 source code resides.                                 */
/*                                                                            */
/*   Also change the &ARGON2LIB value in the clnargon2.pgm.clp source file to */
/* match whatever you use below. If you decide you want to remove all the     */
/* Argon2 objects, that clean up script will do it for you with one call.     */
/*                                                                            */
/*   Compile this CL script using the command:                                */
/* CRTBNDCL PGM(mylib/bldargon2) SRCSTMF('path/to/qclsrc/bldargon2.pgm.clp')  */
/* DBGVIEW(*SOURCE) OPTION(*EVENTF)                                           */
/*                                                                            */
/*   Obviously you should never just download, compile, and install random    */
/* software off the Internet. This isn't a big repository but you probably    */
/* don't want to review everything by hand. This is a great place for AI to   */
/* help. Use your AI tool of choice and have it read through the source code  */
/* and look for anything nefarious.                                           */
/*                                                                            */
/* @author James Brian Hill                                                   */
/* @copyright Copyright (c) 2026 by James Brian Hill                          */
/* @license CC0 1.0 Universal or Apache 2.0                                   */
/* @link https://github.com/P-H-C/phc-winner-argon2                           */
/* @link https://creativecommons.org/publicdomain/zero/1.0                    */
/* @link https://www.apache.org/licenses/LICENSE-2.0                          */
/* -------------------------------------------------------------------------- */
PGM

/* Define variables. */
DCL VAR(&ARGON2LIB) TYPE(*CHAR) LEN(10) VALUE('HILLB1')
DCL VAR(&ROOT) TYPE(*CHAR) LEN(75) VALUE('/home/hillb/argon2/src/')

/* You should not have to change any code below. */
DCL VAR(&INC1) TYPE(*CHAR) LEN(75)
DCL VAR(&INC2) TYPE(*CHAR) LEN(75)
DCL VAR(&INC3) TYPE(*CHAR) LEN(75)

DCL VAR(&A2ARG) TYPE(*CHAR) LEN(75)
DCL VAR(&A2BLK) TYPE(*CHAR) LEN(75)
DCL VAR(&A2CORE) TYPE(*CHAR) LEN(75)
DCL VAR(&A2ENC) TYPE(*CHAR) LEN(75)
DCL VAR(&A24I) TYPE(*CHAR) LEN(75)
DCL VAR(&A24IKAT) TYPE(*CHAR) LEN(75)
DCL VAR(&A2REF) TYPE(*CHAR) LEN(75)
DCL VAR(&ARGON2) TYPE(*CHAR) LEN(75)
DCL VAR(&A24ID) TYPE(*CHAR) LEN(75)
DCL VAR(&A24IDEMO) TYPE(*CHAR) LEN(75)
DCL VAR(&A24IS) TYPE(*CHAR) LEN(75)
DCL VAR(&CLN) TYPE(*CHAR) LEN(75)

/* Define where header files live. */
CHGVAR VAR(&INC1) VALUE(%TRIM(&ROOT) *CAT 'argon2/include')
CHGVAR VAR(&INC2) VALUE(%TRIM(&ROOT) *CAT 'argon2/src')
CHGVAR VAR(&INC3) VALUE(%TRIM(&ROOT) *CAT 'qcsrc')

/* Define where various source files live. */
CHGVAR VAR(&A2ARG) VALUE(%TRIM(&ROOT) *CAT 'argon2/src/argon2.c')
CHGVAR VAR(&A2BLK) VALUE(%TRIM(&ROOT) *CAT 'argon2/src/blake2/blake2b.c')
CHGVAR VAR(&A2CORE) VALUE(%TRIM(&ROOT) *CAT 'argon2/src/core.c')
CHGVAR VAR(&A2ENC) VALUE(%TRIM(&ROOT) *CAT 'argon2/src/encoding.c')
CHGVAR VAR(&A24I) VALUE(%TRIM(&ROOT) *CAT 'qcsrc/a24i.c')
CHGVAR VAR(&A24ID) VALUE(%TRIM(&ROOT) *CAT 'qddssrc/a24id.dspf')
CHGVAR VAR(&A24IKAT) VALUE(%TRIM(&ROOT) *CAT 'qcsrc/a24i_kat.c')
CHGVAR VAR(&A24IS) VALUE(%TRIM(&ROOT) *CAT 'qrpglesrc/a24is.pgm.sqlrpgle')
CHGVAR VAR(&A2REF) VALUE(%TRIM(&ROOT) *CAT 'argon2/src/ref.c')
CHGVAR VAR(&ARGON2) VALUE(%TRIM(&ROOT) *CAT 'qsrvsrc/a24i.bnd')
CHGVAR VAR(&A24IDEMO) VALUE(%TRIM(&ROOT) *CAT 'qrpglesrc/a24idemo.pgm.sqlrpgle')
CHGVAR VAR(&CLN) VALUE(%TRIM(&ROOT) *CAT 'qclsrc/clnargon2.pgm.clp')

/* -------------------------------------------------------------------------- */
/* Compile a cleanup program.                                                 */
/* -------------------------------------------------------------------------- */
CRTBNDCL PGM(&ARGON2LIB/CLNARGON2) SRCSTMF(&CLN) TEXT('Argon2 - Clean up')

/* -------------------------------------------------------------------------- */
/* Compile the C sources from the original Argon2 project into modules.       */
/* -------------------------------------------------------------------------- */
CRTCMOD MODULE(&ARGON2LIB/A2ARG) SRCSTMF(&A2ARG) INCDIR(&INC1 &INC2) +
  DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
  DTAMDL(*P128) TGTCCSID(*JOB) TEXT('Argon2 - Argon2')

CRTCMOD MODULE(&ARGON2LIB/A2CORE) SRCSTMF(&A2CORE) INCDIR(&INC1 &INC2) +
  DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
  DTAMDL(*P128) TGTCCSID(*JOB) TEXT('Argon2 - Core')

CRTCMOD MODULE(&ARGON2LIB/A2REF) SRCSTMF(&A2REF) INCDIR(&INC1 &INC2) +
  DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
  DTAMDL(*P128) TGTCCSID(*JOB) TEXT('Argon2 - Reference')

CRTCMOD MODULE(&ARGON2LIB/A2ENC) SRCSTMF(&A2ENC) INCDIR(&INC1 &INC2) +
  DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
  DTAMDL(*P128) TGTCCSID(*JOB) TEXT('Argon2 - Encoding')

CRTCMOD MODULE(&ARGON2LIB/A2BLK) SRCSTMF(&A2BLK) INCDIR(&INC1 &INC2) +
  DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
  DTAMDL(*P128) TGTCCSID(*JOB) TEXT('Argon2 - Blake2')

/* -------------------------------------------------------------------------- */
/* Compile the IBM i interface to Argon2.                                     */
/* -------------------------------------------------------------------------- */
CRTCMOD MODULE(&ARGON2LIB/A24I) SRCSTMF(&A24I) INCDIR(&INC1) +
  DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
  DTAMDL(*P128) TGTCCSID(*JOB) TEXT('Argon2 - Argon2 for i (A24I)')

/* -------------------------------------------------------------------------- */
/* Compile the Service Program that provides the Argon2 functions.            */
/* -------------------------------------------------------------------------- */
CRTSRVPGM SRVPGM(&ARGON2LIB/ARGON2) MODULE(&ARGON2LIB/A2ARG &ARGON2LIB/A2CORE +
  &ARGON2LIB/A2REF &ARGON2LIB/A2ENC &ARGON2LIB/A2BLK &ARGON2LIB/A24I) +
  EXPORT(*SRCFILE) SRCSTMF(&ARGON2) STGMDL(*TERASPACE) ACTGRP(*CALLER) +
  TEXT('Argon2')

/* -------------------------------------------------------------------------- */
/* Compile the testing module and create a test program.                      */
/* -------------------------------------------------------------------------- */
CRTCMOD MODULE(&ARGON2LIB/A24IKAT) SRCSTMF(&A24IKAT) INCDIR(&INC1 &INC3) +
  DEFINE('ARGON2_NO_THREADS') TERASPACE(*YES *TSIFC) STGMDL(*TERASPACE) +
  DTAMDL(*P128) TGTCCSID(*JOB) TEXT('Argon2 - Known Answer Test')

CRTPGM PGM(&ARGON2LIB/A24IKAT) MODULE(&ARGON2LIB/A24IKAT) +
  BNDSRVPGM(&ARGON2LIB/ARGON2) STGMDL(*TERASPACE) ACTGRP(QILETS) +
  TEXT('Argon2 - Known Answer Test')

/* -------------------------------------------------------------------------- */
/* Compile the demo module and create a demo program.                         */
/* -------------------------------------------------------------------------- */
CRTRPGMOD MODULE(&ARGON2LIB/A24IDEMO) SRCSTMF(&A24IDEMO) STGMDL(*TERASPACE) +
  TGTCCSID(*JOB) TEXT('Argon2 - Demo (module)')

CRTPGM PGM(&ARGON2LIB/A24IDEMO) MODULE(&ARGON2LIB/A24IDEMO) +
  BNDSRVPGM(&ARGON2LIB/ARGON2 QSYS/QC3PRNG) STGMDL(*TERASPACE) ACTGRP(QILETS) +
  TEXT('Argon2 - Demo')

/* -------------------------------------------------------------------------- */
/* Compile a user friendly screen and program that will let you test Argon2.  */
/*                                                                            */
/*   We can't compile display files directly from the IFS so we will create a */
/* Source Physical File in QTEMP, then copy the source from the IFS into a    */
/* member in that Source Physical File and compile it from there.             */
/*                                                                            */
/*   If any of these don't compile we don't want the program to stop so just  */
/* ignore any compilation failures and go on.                                 */
/* -------------------------------------------------------------------------- */
CRTSRCPF FILE(QTEMP/QDDSSRC) MBR(TMPMBR)
MONMSG MSGID(CPF0000)

CPYFRMSTMF FROMSTMF(&A24ID) +
  TOMBR('/QSYS.LIB/QTEMP.LIB/QDDSSRC.FILE/TMPMBR.MBR') MBROPT(*REPLACE)
MONMSG MSGID(CPF0000)

CRTDSPF FILE(&ARGON2LIB/A24ID) RSTDSP(*YES) SRCFILE(QTEMP/QDDSSRC) +
  SRCMBR(TMPMBR) TEXT('Argon2 - Demo')
MONMSG MSGID(CPF0000)

/*   You may need to change the TGTCCSID value here. Ideally it could be      */
/* omitted or set to *JOB but unfortunately there are plenty of IBM i servers */
/* where the QCCSID, and thus job CCSIDs, are set to 65535.                   */
CRTSQLRPGI OBJ(&ARGON2LIB/A24IS) SRCSTMF(&A24IS) CLOSQLCSR(*ENDMOD) +
  COMPILEOPT('PPMINOUTLN(240) TGTCCSID(37)') DATFMT(*ISO) DBGVIEW(*SOURCE) +
  OBJTYPE(*MODULE) OPTION(*EVENTF) OUTPUT(*PRINT) RPGPPOPT(*LVL2) TIMFMT(*ISO) +
  TEXT('Argon2 - Interactive Testing')
MONMSG MSGID(CPF0000)

CRTPGM PGM(&ARGON2LIB/A24IS) MODULE(&ARGON2LIB/A24IS) +
  BNDSRVPGM(&ARGON2LIB/ARGON2 QSYS/QC3PRNG) STGMDL(*TERASPACE) ACTGRP(QILETS) +
  TEXT('Argon2 - Interactive Testing')

/* -------------------------------------------------------------------------- */
/* Call the test program and demo program.                                    */
/* -------------------------------------------------------------------------- */
CALL PGM(&ARGON2LIB/A24IKAT)

CALL PGM(&ARGON2LIB/A24IDEMO)

ENDPGM