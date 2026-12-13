# Post-quantum REST JSON web demo

This Java 17+ Spring Boot project demonstrates REST-style JSON encryption with
**ML-KEM-768 (FIPS 203)** and **AES-256-GCM**. ML-KEM establishes a shared
secret; AES-GCM encrypts and authenticates the JSON payload.

## Run the web app

Install Java 17 or newer and Maven, then start Spring Boot with its embedded
Tomcat server:

```sh
mvn spring-boot:run
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). The page provides:

- A local admin console to create and list ML-KEM-768 key pairs.
- A per-pair download link for a ZIP containing its public and private key
  files. Keep the downloaded ZIP secret.
- A JSON test screen to encrypt with one pair and decrypt with a selected pair.
- An intentional wrong-key test: encrypt with one pair, select another for
  decryption, and see a detailed AES-GCM authentication failure message.

Private key bytes are never shown in the page or included in the encryption
envelope. They are sent to the browser only when you explicitly download a
pair's ZIP.

## Key storage

The default storage root is `./keys`. Each generated pair is saved in its own
UUID-named subdirectory. Configure a different path in
`src/main/resources/application.properties` by changing
`app.key-storage-path`, or override it for one run:

```sh
APP_KEY_STORAGE_PATH=/absolute/path/to/test-keys mvn spring-boot:run
```

The original flat key files in the default `keys/` directory, if present, are
listed as the `default` pair and are not moved.

The key files contain Base64 encodings of Bouncy Castle's raw ML-KEM key bytes,
not PEM or PKCS#8. The private key is unencrypted on disk; its directory and
file permissions are restricted to the current user on POSIX systems. The
project's `/keys/` directory is excluded by `.gitignore`.

The standalone key generator is `GenerateMLKEMKeys`. It refuses to overwrite
existing files and can write to a separate directory:

```sh
mvn compile exec:java \
  -Dexec.mainClass=com.example.pqcdemo.GenerateMLKEMKeys \
  -Dexec.args="keys/new-pair"
```

## Validation

Run the crypto workflow tests, including wrong-key rejection, with:

```sh
mvn test
```

This is an educational local-testing application, not a production key
management system. The admin API has no authentication and the server binds
to `127.0.0.1` by default. Do not expose it to a network or use its plaintext
private-key storage in production.
