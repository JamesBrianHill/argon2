The source code for this software is meant to be stored in the IFS, not in a Library/Source Physical File/Members. The suggested "root" directory is `/opt/argon2` but you can use something like your `/home/USRPRF` directory as well. Transfer the source code to the IFS however you like but be sure to preserve the directory structure, line endings, and UTF-8 encoding.

Once you have the source code in the IFS, modify the `/opt/argon2/src/qclsrc/bldargon2.pgm.clp` file to set the &ARGON2LIB and &ROOT variables to the library where you want objects created and the root directory where you have stored the Argon2 source code in the IFS.

When you have completed the minor configuration of `bldargon2.pgm.clp`, compile the program like so:

`CRTBNDCL PGM(mylib/bldargon2) SRCSTMF('path/to/qclsrc/bldargon2.pgm.clp')`

After you've compiled the build program, run it: `CALL mylib/bldargon2`. It will compile the various C source files, create the service program, a validation program, and an interactive test program with a display file. The validation program will execute as part of the build process and you will see, very briefly, the output to STDOUT indicating success or failure of all three Argon2 algorithms.

After the build process is complete, you can `CALL mylib/a24is` to run the interactive test program. In that program you can create encoded Argon2 hashes and verify them.

Please note that the interactive test program (A24IS) artificially limits all of the parameters that go into the Argon2 algorithms. For example, the test program limits the salt to 16 bytes and the memory cost to 64MB. The Argon2 service program itself does not have these limits and you can easily pass in much larger values for all of the parameters. Here are some of the actual limits ([RFC 9106, Section 3.1](https://www.rfc-editor.org/rfc/rfc9106.html#name-argon2-inputs-and-outputs) has full details):

- Password: 1 to 2^32-1 (4,294,967,295 bytes).
- Salt: 8 to 2^32-1 (4,294,967,295 bytes).
- Time cost (iterations): 1 to 2^32-1 (4,294,967,295).
- Memory cost: 8KB to 2^32-1 KB (~4GiB).
- Parallelism (threads): 1 to 2^24-1 (16,777,215).

The main screen for A24IS:
![Main screen for A24IS](assets/a24is_main.png)

To create an encoded hash, press F6.
![Create a hash in A24IS](assets/a24is_create.png)

After entering a password and optionally entering a salt or changing any of the other parameters, press ENTER to create the encoded hash. In my testing using the default parameters, it took about 9 seconds on PUB400. On other machines I've tested, it was much faster.

Here's what a generated encoded hash looks like:
![The create screen showing a generated, encoded hash](assets/a24is_create2.png)

You can also verify encoded hashes by pressing F8 from the main screen. Enter the password and encoded hash (from this program or from some other source) and press ENTER to verify.

Here's the verification screen:
![The verify screen in A24IS](assets/a24is_verify.png)

This is what a successful verification looks like:
![The verify screen showing a successful verification](assets/a24is_verify_success.png)

And here is what a failed verification looks like:
![The verify screen showing a failed verification](assets/a24is_verify_failure.png)

Now you can use the procedures defined in the copybook (`/path/to/argon2/src/qcpysrc/a24i.rpgleinc`) and bind to the service program (MYLIB/ARGON2) in your own RPG programs to create and verify Argon2 hashes.

Use the `a24is.pgm.sqlrpgle` source file as an example of how to use the copybook and service program in your own RPG programs.