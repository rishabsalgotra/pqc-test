package com.example.pqcdemo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

public final class PqcJsonDemo {
    private static final String ALGORITHM = "ML-KEM-768 + AES-256-GCM";
    private static final int GCM_NONCE_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final Path KEY_DIRECTORY = Path.of("keys");

    private PqcJsonDemo() {
    }

    public static void main(String[] args)
            throws GeneralSecurityException, DestroyFailedException, IOException {
        SecureRandom random = new SecureRandom();

        AsymmetricCipherKeyPair keyPair = MLKEMKeyUtility.loadOrCreateKeyPair(KEY_DIRECTORY);
        MLKEMPublicKeyParameters publicKey = (MLKEMPublicKeyParameters) keyPair.getPublic();
        MLKEMPrivateKeyParameters privateKey = (MLKEMPrivateKeyParameters) keyPair.getPrivate();
        Path publicKeyFile = MLKEMKeyUtility.publicKeyPath(KEY_DIRECTORY);
        Path privateKeyFile = MLKEMKeyUtility.privateKeyPath(KEY_DIRECTORY);

        String requestJson = """
                {
                  "method": "POST",
                  "path": "/api/orders",
                  "body": {
                    "customerId": "cust-1042",
                    "item": "wireless-headphones",
                    "quantity": 1
                  }
                }
                """.strip();

        SecretWithEncapsulation encapsulated =
                new MLKEMGenerator(random).generateEncapsulated(publicKey);
        byte[] sharedSecret = encapsulated.getSecret();
        byte[] kemEncapsulation = encapsulated.getEncapsulation();
        encapsulated.destroy();

        byte[] nonce = new byte[GCM_NONCE_LENGTH];
        random.nextBytes(nonce);

        byte[] ciphertext;
        try {
            Cipher encryptor = Cipher.getInstance("AES/GCM/NoPadding");
            encryptor.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(sharedSecret, "AES"),
                    new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
            ciphertext = encryptor.doFinal(requestJson.getBytes(StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(sharedSecret, (byte) 0);
        }

        byte[] decapsulatedSecret = new MLKEMExtractor(privateKey).extractSecret(kemEncapsulation);
        String decryptedJson;
        try {
            Cipher decryptor = Cipher.getInstance("AES/GCM/NoPadding");
            decryptor.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(decapsulatedSecret, "AES"),
                    new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
            decryptedJson = new String(decryptor.doFinal(ciphertext), StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(decapsulatedSecret, (byte) 0);
        }

        if (!requestJson.equals(decryptedJson)) {
            throw new IllegalStateException("Decrypted JSON did not match the original request.");
        }

        System.out.println("ML-KEM-768 keys are stored in " + KEY_DIRECTORY + "/.");
        System.out.println("Public key: " + publicKeyFile);
        System.out.println("Private key: " + privateKeyFile + " (owner-only permissions)");
        System.out.println("Key used to encrypt (KEM encapsulation): " + publicKeyFile);
        System.out.println("Key used to decrypt (KEM decapsulation): " + privateKeyFile);
        System.out.println("The public key encapsulated a shared key; the private key recovered it.");
        System.out.println("\nOriginal REST JSON:\n" + requestJson);
        System.out.println("\nEncrypted envelope:");
        System.out.println(toEnvelopeJson(kemEncapsulation, nonce, ciphertext));
        System.out.println("\nDecrypted REST JSON:\n" + decryptedJson);
        System.out.println("\nRound-trip verified.");
    }

    private static String toEnvelopeJson(byte[] encapsulation, byte[] nonce, byte[] ciphertext) {
        Base64.Encoder encoder = Base64.getEncoder();
        return """
                {
                  "algorithm": "%s",
                  "encryptionKey": "%s",
                  "decryptionKey": "%s",
                  "encapsulation": "%s",
                  "nonce": "%s",
                  "ciphertext": "%s"
                }
                """.formatted(
                ALGORITHM,
                MLKEMKeyUtility.publicKeyPath(KEY_DIRECTORY),
                MLKEMKeyUtility.privateKeyPath(KEY_DIRECTORY),
                encoder.encodeToString(encapsulation),
                encoder.encodeToString(nonce),
                encoder.encodeToString(ciphertext)).strip();
    }
}
