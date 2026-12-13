package com.example.pqcdemo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Set;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

public final class MLKEMKeyUtility {
    public static final String PUBLIC_KEY_FILENAME = "ml-kem-768-public.key";
    public static final String PRIVATE_KEY_FILENAME = "ml-kem-768-private.key";

    private static final Set<PosixFilePermission> OWNER_ONLY_DIRECTORY_PERMISSIONS =
            Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE);
    private static final Set<PosixFilePermission> OWNER_ONLY_FILE_PERMISSIONS =
            Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    private MLKEMKeyUtility() {
    }

    public static AsymmetricCipherKeyPair loadOrCreateKeyPair(Path keyDirectory)
            throws IOException {
        Path publicKeyFile = publicKeyPath(keyDirectory);
        Path privateKeyFile = privateKeyPath(keyDirectory);
        boolean publicKeyExists = Files.exists(publicKeyFile);
        boolean privateKeyExists = Files.exists(privateKeyFile);

        if (publicKeyExists != privateKeyExists) {
            throw new IOException(
                    "Only one ML-KEM key file exists. Restore the matching key or remove the incomplete key pair.");
        }

        prepareKeyDirectory(keyDirectory);
        if (!publicKeyExists) {
            return generateAndSaveKeyPair(keyDirectory);
        }

        byte[] publicKeyEncoding =
                Base64.getDecoder().decode(Files.readString(publicKeyFile, StandardCharsets.US_ASCII).strip());
        byte[] privateKeyEncoding =
                Base64.getDecoder().decode(Files.readString(privateKeyFile, StandardCharsets.US_ASCII).strip());
        MLKEMPublicKeyParameters publicKey =
                new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, publicKeyEncoding);
        MLKEMPrivateKeyParameters privateKey =
                new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, privateKeyEncoding);

        if (!Arrays.equals(publicKey.getEncoded(), privateKey.getPublicKey())) {
            throw new IOException("The stored ML-KEM public and private keys do not match.");
        }

        Files.setPosixFilePermissions(privateKeyFile, OWNER_ONLY_FILE_PERMISSIONS);
        return new AsymmetricCipherKeyPair(publicKey, privateKey);
    }

    public static AsymmetricCipherKeyPair generateAndSaveKeyPair(Path keyDirectory)
            throws IOException {
        prepareKeyDirectory(keyDirectory);
        Path publicKeyFile = publicKeyPath(keyDirectory);
        Path privateKeyFile = privateKeyPath(keyDirectory);
        if (Files.exists(publicKeyFile) || Files.exists(privateKeyFile)) {
            throw new IOException(
                    "A key file already exists in "
                            + keyDirectory
                            + ". Refusing to overwrite an existing key pair.");
        }

        SecureRandom random = new SecureRandom();
        MLKEMKeyPairGenerator keyPairGenerator = new MLKEMKeyPairGenerator();
        keyPairGenerator.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768));
        AsymmetricCipherKeyPair keyPair = keyPairGenerator.generateKeyPair();
        MLKEMPublicKeyParameters publicKey = (MLKEMPublicKeyParameters) keyPair.getPublic();
        MLKEMPrivateKeyParameters privateKey = (MLKEMPrivateKeyParameters) keyPair.getPrivate();

        Files.writeString(
                publicKeyFile,
                Base64.getEncoder().encodeToString(publicKey.getEncoded()) + System.lineSeparator(),
                StandardCharsets.US_ASCII,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE);
        Files.writeString(
                privateKeyFile,
                Base64.getEncoder().encodeToString(privateKey.getEncoded()) + System.lineSeparator(),
                StandardCharsets.US_ASCII,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE);
        Files.setPosixFilePermissions(privateKeyFile, OWNER_ONLY_FILE_PERMISSIONS);
        return keyPair;
    }

    public static Path publicKeyPath(Path keyDirectory) {
        return keyDirectory.resolve(PUBLIC_KEY_FILENAME);
    }

    public static Path privateKeyPath(Path keyDirectory) {
        return keyDirectory.resolve(PRIVATE_KEY_FILENAME);
    }

    private static void prepareKeyDirectory(Path keyDirectory) throws IOException {
        Files.createDirectories(keyDirectory);
        Files.setPosixFilePermissions(keyDirectory, OWNER_ONLY_DIRECTORY_PERMISSIONS);
    }
}
