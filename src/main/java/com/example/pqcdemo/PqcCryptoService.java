package com.example.pqcdemo;

import static com.example.pqcdemo.ApiModels.DecryptResponse;
import static com.example.pqcdemo.ApiModels.EncryptedEnvelope;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;
import org.springframework.stereotype.Service;

@Service
public class PqcCryptoService {
    private static final String ALGORITHM = "ML-KEM-768 + AES-256-GCM";
    private static final int GCM_NONCE_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int GCM_TAG_LENGTH_BYTES = GCM_TAG_LENGTH_BITS / 8;

    private final KeyPairStorageService keyPairStorage;
    private final ObjectMapper objectMapper;
    private final SecureRandom random = new SecureRandom();

    public PqcCryptoService(KeyPairStorageService keyPairStorage, ObjectMapper objectMapper) {
        this.keyPairStorage = keyPairStorage;
        this.objectMapper = objectMapper;
    }

    public EncryptedEnvelope encrypt(String keyPairId, String jsonPayload)
            throws IOException, GeneralSecurityException, DestroyFailedException {
        validateJson(jsonPayload);
        AsymmetricCipherKeyPair keyPair = keyPairStorage.loadKeyPair(keyPairId);
        MLKEMPublicKeyParameters publicKey =
                (MLKEMPublicKeyParameters) keyPair.getPublic();

        SecretWithEncapsulation encapsulated =
                new MLKEMGenerator(random).generateEncapsulated(publicKey);
        byte[] sharedSecret = encapsulated.getSecret();
        byte[] kemEncapsulation = encapsulated.getEncapsulation();
        encapsulated.destroy();

        byte[] nonce = new byte[GCM_NONCE_LENGTH];
        random.nextBytes(nonce);

        byte[] ciphertext;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(sharedSecret, "AES"),
                    new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
            ciphertext = cipher.doFinal(jsonPayload.getBytes(StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(sharedSecret, (byte) 0);
        }

        Base64.Encoder encoder = Base64.getEncoder();
        return new EncryptedEnvelope(
                ALGORITHM,
                keyPairId,
                "ML-KEM-768 public key (" + keyPairId + ")",
                "ML-KEM-768 private key (" + keyPairId + ")",
                encoder.encodeToString(kemEncapsulation),
                encoder.encodeToString(nonce),
                encoder.encodeToString(ciphertext));
    }

    public DecryptResponse decrypt(String keyPairId, EncryptedEnvelope envelope)
            throws IOException, GeneralSecurityException {
        validateEnvelope(envelope);
        AsymmetricCipherKeyPair keyPair = keyPairStorage.loadKeyPair(keyPairId);
        MLKEMPrivateKeyParameters privateKey =
                (MLKEMPrivateKeyParameters) keyPair.getPrivate();
        Base64.Decoder decoder = Base64.getDecoder();
        byte[] encapsulation = decode(decoder, envelope.encapsulation(), "encapsulation");
        byte[] nonce = decode(decoder, envelope.nonce(), "nonce");
        byte[] ciphertext = decode(decoder, envelope.ciphertext(), "ciphertext");

        if (encapsulation.length != new MLKEMExtractor(privateKey).getEncapsulationLength()) {
            throw new IllegalArgumentException("Invalid ML-KEM encapsulation length.");
        }
        if (nonce.length != GCM_NONCE_LENGTH || ciphertext.length < GCM_TAG_LENGTH_BYTES) {
            throw new IllegalArgumentException("Invalid AES-GCM nonce or ciphertext.");
        }

        byte[] sharedSecret = new MLKEMExtractor(privateKey).extractSecret(encapsulation);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(sharedSecret, "AES"),
                    new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
            String jsonPayload =
                    new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
            return new DecryptResponse(keyPairId, jsonPayload);
        } catch (AEADBadTagException exception) {
            throw new DecryptionException(
                    "Decryption failed: AES-GCM authentication tag verification failed using "
                            + "selected key pair '"
                            + keyPairId
                            + "'; the envelope names encryption key pair '"
                            + envelope.encryptionKeyPairId()
                            + "'. The selected private key may not match, or the encapsulation, "
                            + "nonce, or ciphertext may have been modified or corrupted. No plaintext was returned.",
                    exception);
        } finally {
            Arrays.fill(sharedSecret, (byte) 0);
        }
    }

    private void validateJson(String jsonPayload) {
        if (jsonPayload == null || jsonPayload.isBlank()) {
            throw new IllegalArgumentException("Provide a JSON payload to encrypt.");
        }
        try {
            if (objectMapper.reader()
                    .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readTree(jsonPayload)
                    == null) {
                throw new IllegalArgumentException("The payload must contain valid JSON.");
            }
        } catch (JsonProcessingException exception) {
            throw new IllegalArgumentException("The payload must contain valid JSON.", exception);
        }
    }

    private static void validateEnvelope(EncryptedEnvelope envelope) {
        if (envelope == null) {
            throw new IllegalArgumentException("Provide an encrypted envelope.");
        }
        if (!ALGORITHM.equals(envelope.algorithm())) {
            throw new IllegalArgumentException("Unsupported encryption algorithm.");
        }
        if (envelope.encryptionKeyPairId() == null
                || envelope.encapsulation() == null
                || envelope.nonce() == null
                || envelope.ciphertext() == null) {
            throw new IllegalArgumentException("The envelope is missing required fields.");
        }
    }

    private static byte[] decode(Base64.Decoder decoder, String value, String fieldName) {
        try {
            return decoder.decode(value);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                    "The envelope contains invalid Base64 in " + fieldName + ".", exception);
        }
    }

    public static final class DecryptionException extends RuntimeException {
        public DecryptionException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
