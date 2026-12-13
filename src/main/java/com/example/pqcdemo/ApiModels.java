package com.example.pqcdemo;

public final class ApiModels {
    private ApiModels() {
    }

    public record KeyPairInfo(String id, String algorithm, String createdAt) {
    }

    public record EncryptRequest(String keyPairId, String jsonPayload) {
    }

    public record EncryptedEnvelope(
            String algorithm,
            String encryptionKeyPairId,
            String encryptionKey,
            String decryptionKey,
            String encapsulation,
            String nonce,
            String ciphertext) {
    }

    public record DecryptRequest(String keyPairId, EncryptedEnvelope envelope) {
    }

    public record DecryptResponse(String keyPairId, String jsonPayload) {
    }

    public record ApiError(String error) {
    }
}
