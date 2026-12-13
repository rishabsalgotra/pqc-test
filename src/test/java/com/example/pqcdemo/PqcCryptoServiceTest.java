package com.example.pqcdemo;

import static com.example.pqcdemo.ApiModels.EncryptedEnvelope;
import static com.example.pqcdemo.MLKEMKeyUtility.PRIVATE_KEY_FILENAME;
import static com.example.pqcdemo.MLKEMKeyUtility.PUBLIC_KEY_FILENAME;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipInputStream;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PqcCryptoServiceTest {
    @TempDir
    Path temporaryDirectory;

    private KeyPairStorageService keyPairStorage;
    private PqcCryptoService cryptoService;

    @BeforeEach
    void setUp() {
        keyPairStorage =
                new KeyPairStorageService(temporaryDirectory.resolve("keys").toString());
        cryptoService = new PqcCryptoService(keyPairStorage, new ObjectMapper());
    }

    @Test
    void encryptsAndDecryptsWithTheMatchingKeyPair() throws Exception {
        ApiModels.KeyPairInfo keyPair = keyPairStorage.createKeyPair();
        String json = """
                {"method":"POST","path":"/api/orders","body":{"quantity":1}}
                """.strip();

        EncryptedEnvelope envelope = cryptoService.encrypt(keyPair.id(), json);

        assertEquals(json, cryptoService.decrypt(keyPair.id(), envelope).jsonPayload());
    }

    @Test
    void rejectsDecryptionWithAnotherKeyPair() throws Exception {
        ApiModels.KeyPairInfo encryptionPair = keyPairStorage.createKeyPair();
        ApiModels.KeyPairInfo wrongDecryptionPair = keyPairStorage.createKeyPair();
        EncryptedEnvelope envelope =
                cryptoService.encrypt(encryptionPair.id(), "{\"sample\":true}");

        PqcCryptoService.DecryptionException failure = assertThrows(
                PqcCryptoService.DecryptionException.class,
                () -> cryptoService.decrypt(wrongDecryptionPair.id(), envelope));

        assertTrue(failure.getMessage().contains("AES-GCM authentication tag verification failed"));
        assertTrue(failure.getMessage().contains(wrongDecryptionPair.id()));
        assertTrue(failure.getMessage().contains(encryptionPair.id()));
    }

    @Test
    void exposesExistingRootLevelKeysAsTheDefaultPair() throws Exception {
        MLKEMKeyUtility.generateAndSaveKeyPair(temporaryDirectory.resolve("keys"));
        String json = "{\"legacy\":true}";

        assertEquals("default", keyPairStorage.listKeyPairs().get(0).id());
        EncryptedEnvelope envelope = cryptoService.encrypt("default", json);
        ApiModels.DecryptResponse decrypted = cryptoService.decrypt("default", envelope);

        assertEquals("default", decrypted.keyPairId());
        assertEquals(json, decrypted.jsonPayload());
    }

    @Test
    void downloadsBothKeysInThePairArchive() throws Exception {
        ApiModels.KeyPairInfo keyPair = keyPairStorage.createKeyPair();
        Set<String> entries = new HashSet<>();

        try (ZipInputStream zip =
                new ZipInputStream(
                        new ByteArrayInputStream(
                                keyPairStorage.downloadKeyPairArchive(keyPair.id())))) {
            for (var entry = zip.getNextEntry(); entry != null; entry = zip.getNextEntry()) {
                entries.add(entry.getName());
            }
        }

        assertEquals(Set.of(PUBLIC_KEY_FILENAME, PRIVATE_KEY_FILENAME), entries);
    }
}
