package com.example.pqcdemo;

import static com.example.pqcdemo.ApiModels.KeyPairInfo;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import java.util.stream.Stream;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class KeyPairStorageService {
    private static final String LEGACY_KEY_PAIR_ID = "default";
    private static final Set<PosixFilePermission> OWNER_ONLY_DIRECTORY_PERMISSIONS =
            Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE);

    private final Path storageDirectory;

    public KeyPairStorageService(@Value("${app.key-storage-path:./keys}") String storagePath) {
        this.storageDirectory = Path.of(storagePath).toAbsolutePath().normalize();
    }

    public KeyPairInfo createKeyPair() throws IOException {
        Files.createDirectories(storageDirectory);
        Files.setPosixFilePermissions(storageDirectory, OWNER_ONLY_DIRECTORY_PERMISSIONS);

        String id = UUID.randomUUID().toString();
        Path pairDirectory = storageDirectory.resolve(id);
        MLKEMKeyUtility.generateAndSaveKeyPair(pairDirectory);
        return getInfo(id, pairDirectory);
    }

    public List<KeyPairInfo> listKeyPairs() throws IOException {
        if (!Files.isDirectory(storageDirectory)) {
            return List.of();
        }

        List<KeyPairInfo> keyPairs = new ArrayList<>();
        if (Files.isRegularFile(MLKEMKeyUtility.publicKeyPath(storageDirectory))
                && Files.isRegularFile(MLKEMKeyUtility.privateKeyPath(storageDirectory))) {
            keyPairs.add(getInfo(LEGACY_KEY_PAIR_ID, storageDirectory));
        }

        try (Stream<Path> entries = Files.list(storageDirectory)) {
            for (Path entry : entries.toList()) {
                if (!Files.isDirectory(entry)) {
                    continue;
                }

                String id = entry.getFileName().toString();
                if (!isKeyPairId(id)
                        || !Files.isRegularFile(MLKEMKeyUtility.publicKeyPath(entry))
                        || !Files.isRegularFile(MLKEMKeyUtility.privateKeyPath(entry))) {
                    continue;
                }
                keyPairs.add(getInfo(id, entry));
            }
        }

        keyPairs.sort(Comparator.comparing(KeyPairInfo::createdAt).reversed());
        return List.copyOf(keyPairs);
    }

    public AsymmetricCipherKeyPair loadKeyPair(String id) throws IOException {
        return MLKEMKeyUtility.loadOrCreateKeyPair(resolveKeyPairDirectory(id));
    }

    public byte[] downloadKeyPairArchive(String id) throws IOException {
        Path pairDirectory = resolveKeyPairDirectory(id);
        MLKEMKeyUtility.loadOrCreateKeyPair(pairDirectory);

        ByteArrayOutputStream archive = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(archive)) {
            addToArchive(
                    zip,
                    MLKEMKeyUtility.publicKeyPath(pairDirectory),
                    MLKEMKeyUtility.PUBLIC_KEY_FILENAME);
            addToArchive(
                    zip,
                    MLKEMKeyUtility.privateKeyPath(pairDirectory),
                    MLKEMKeyUtility.PRIVATE_KEY_FILENAME);
        }
        return archive.toByteArray();
    }

    private Path resolveKeyPairDirectory(String id) {
        boolean legacyKeyPair = LEGACY_KEY_PAIR_ID.equals(id);
        if (!legacyKeyPair && !isKeyPairId(id)) {
            throw new KeyPairNotFoundException();
        }

        Path pairDirectory =
                legacyKeyPair ? storageDirectory : storageDirectory.resolve(id).normalize();
        if (!pairDirectory.startsWith(storageDirectory)
                || !Files.isRegularFile(MLKEMKeyUtility.publicKeyPath(pairDirectory))
                || !Files.isRegularFile(MLKEMKeyUtility.privateKeyPath(pairDirectory))) {
            throw new KeyPairNotFoundException();
        }

        return pairDirectory;
    }

    private static KeyPairInfo getInfo(String id, Path pairDirectory) throws IOException {
        Path privateKeyFile = MLKEMKeyUtility.privateKeyPath(pairDirectory);
        Instant createdAt = Files.getLastModifiedTime(privateKeyFile).toInstant();
        return new KeyPairInfo(id, "ML-KEM-768", createdAt.toString());
    }

    private static void addToArchive(ZipOutputStream zip, Path file, String entryName)
            throws IOException {
        zip.putNextEntry(new ZipEntry(entryName));
        Files.copy(file, zip);
        zip.closeEntry();
    }

    private static boolean isKeyPairId(String id) {
        if (id == null) {
            return false;
        }
        try {
            return UUID.fromString(id).toString().equals(id);
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    public static final class KeyPairNotFoundException extends RuntimeException {
        public KeyPairNotFoundException() {
            super("Key pair not found.");
        }
    }
}
