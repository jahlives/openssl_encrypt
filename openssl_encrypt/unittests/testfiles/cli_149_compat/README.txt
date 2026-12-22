Files written by release 1.4.9 (tag v1.4.9) for command-line compatibility tests.

env_password_wins.enc
    CRYPT_PASSWORD='Environment-Password-88?zz' \
      encrypt -i plaintext.txt -o env_password_wins.enc --algorithm aes-gcm \
      --enable-argon2 --argon2-rounds 1 -q --password-file password_file_b.txt
    Release 1.4.9 used the variable, not the file. The same command line with
    "decrypt" must keep opening it on the 1.4 line (gitlab#419).

utf8_password_file.enc
    encrypt ... --password-file password_utf8.txt   (LC_ALL=C.UTF-8)
    A password file with non-ASCII UTF-8 text must give the same key (gitlab#424).

The passwords here are test values.
