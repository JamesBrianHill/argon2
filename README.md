# Argon2 for IBM i

This is a port of the [Argon2 password hashing functions](https://github.com/p-h-c/phc-winner-argon2) for use on modern IBM i systems.

Please read the [INSTALL.md](INSTALL.md) file for installation instructions.

Db2 for i provides some [hash functions](https://www.ibm.com/docs/en/i/7.6.0?topic=sf-hash-md5-hash-sha1-hash-sha256-hash-sha512) which are powerful and useful for many applications but they are not intended for password hashing. Password hashing requires a function that is slow and memory intensive to make brute-force attacks more difficult. Argon2 is designed to be slow and memory intensive, making it a good choice for password hashing.

[Argon2id is the recommended algorithm for password hashing according to OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) and you can read more about Argon2 in [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html).

This IBM i port provides all three Argon2 algorithms in a service program, a copybook you can use to integrate that service program into your own RPG programs, and an interactive test program and display file that will allow you to test the hashing and verification of passwords.

Encoded Argon2 hashes can be created on one platform and verified on another. For example, you can create an encoded hash on IBM i and verify it using an online service like [argon2.online](https://argon2.online/) - or create an encoded hash somewhere else and verify it on your IBM i.

Thank you to Daniel Dinu, Dmitry Khovratovich (main authors), Jean-Philippe Aumasson and Samuel Neves for creating the Argon2 algorithms and sharing them with the world.

Thank you to Holger Scherer of [POWERbunker](https://www.rzkh-gmbh.de/) for providing PUB400 which allowed me to develop and test this software.

Thank you to Christian Larsen for providing the [dspf-edit](https://github.com/christianlarsen/dspf-edit) extension for VS Code / VSCodium / IBM Bob - that was a very pleasant way to develop the display file used for interactive testing.