/* -------------------------------------------------------------------------- */
/*   This program will delete the Argon2 modules, service program, and        */
/* programs.                                                                  */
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
/*   Change the value of &ARGON2LIB below to reflect where Argon2 objects     */
/* reside.                                                                    */
/*                                                                            */
/*   Compile this CL script using the command:                                */
/* CRTBNDCL PGM(mylib/clnargon2) SRCSTMF('path/to/qclsrc/clnargon2.pgm.clp')  */
/* DBGVIEW(*SOURCE) OPTION(*EVENTF)                                           */
/*                                                                            */
/* @author James Brian Hill                                                   */
/* @copyright Copyright (c) 2026 by James Brian Hill                          */
/* @license CC0 1.0 Universal or Apache 2.0                                   */
/* @link https://github.com/P-H-C/phc-winner-argon2                           */
/* @link https://creativecommons.org/publicdomain/zero/1.0                    */
/* @link https://www.apache.org/licenses/LICENSE-2.0                          */
/* -------------------------------------------------------------------------- */
PGM

/* ----------------- */
/* Define variables. */
/* ----------------- */
DCL VAR(&ARGON2LIB) TYPE(*CHAR) LEN(10) VALUE('HILLB1')

/* You should not have to change any code below. */

/* -------------- */
/* Ignore errors. */
/* -------------- */
MONMSG MSGID(CPF0000)

/* ---------------------- */
/* Delete Argon2 objects. */
/* ---------------------- */
DLTOBJ &ARGON2LIB/A2ARG *MODULE
DLTOBJ &ARGON2LIB/A2BLK *MODULE
DLTOBJ &ARGON2LIB/A2CORE *MODULE
DLTOBJ &ARGON2LIB/A2ENC *MODULE
DLTOBJ &ARGON2LIB/A2REF *MODULE
DLTOBJ &ARGON2LIB/A24I *MODULE
DLTOBJ &ARGON2LIB/A24IDEMO *MODULE
DLTOBJ &ARGON2LIB/A24IKAT *MODULE
DLTOBJ &ARGON2LIB/A24IS *MODULE

DLTOBJ &ARGON2LIB/A24ID *FILE
DLTOBJ &ARGON2LIB/A24IS *PGM

DLTOBJ &ARGON2LIB/A24IDEMO *PGM
DLTOBJ &ARGON2LIB/A24IKAT *PGM
DLTOBJ &ARGON2LIB/BLDARGON2 *PGM

DLTOBJ &ARGON2LIB/ARGON2 *SRVPGM

RCLACTGRP *ELIGIBLE

DLTOBJ &ARGON2LIB/CLNARGON2 *PGM

ENDPGM