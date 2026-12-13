package com.example.pqcdemo;

import static com.example.pqcdemo.ApiModels.*;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.List;

import javax.security.auth.DestroyFailedException;

import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class PqcApiController {
    private final KeyPairStorageService keyPairStorage;
    private final PqcCryptoService cryptoService;

    public PqcApiController(
            KeyPairStorageService keyPairStorage, PqcCryptoService cryptoService) {
        this.keyPairStorage = keyPairStorage;
        this.cryptoService = cryptoService;
    }

    @GetMapping("/key-pairs")
    public List<KeyPairInfo> listKeyPairs() throws IOException {
        return keyPairStorage.listKeyPairs();
    }

    @PostMapping("/key-pairs")
    public KeyPairInfo createKeyPair() throws IOException {
        return keyPairStorage.createKeyPair();
    }

    @GetMapping("/key-pairs/{id}/download")
    public ResponseEntity<byte[]> downloadKeyPair(@PathVariable String id) throws IOException {
        byte[] archive = keyPairStorage.downloadKeyPairArchive(id);
        String fileName = "ml-kem-768-" + id + "-keys.zip";
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/zip"))
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(fileName).build().toString())
                .body(archive);
    }

    @PostMapping("/encrypt")
    public EncryptedEnvelope encrypt(@RequestBody EncryptRequest request)
            throws IOException, GeneralSecurityException, DestroyFailedException {
        if (request == null) {
            throw new IllegalArgumentException("Provide an encryption request.");
        }
        return cryptoService.encrypt(request.keyPairId(), request.jsonPayload());
    }

    @PostMapping("/decrypt")
    public DecryptResponse decrypt(@RequestBody DecryptRequest request)
            throws IOException, GeneralSecurityException {
        if (request == null) {
            throw new IllegalArgumentException("Provide a decryption request.");
        }
        return cryptoService.decrypt(request.keyPairId(), request.envelope());
    }
}
