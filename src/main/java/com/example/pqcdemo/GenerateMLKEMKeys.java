package com.example.pqcdemo;

import java.io.IOException;
import java.nio.file.Path;

public final class GenerateMLKEMKeys {
    private GenerateMLKEMKeys() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length > 1) {
            throw new IllegalArgumentException("Usage: GenerateMLKEMKeys [output-directory]");
        }

        Path outputDirectory = args.length == 0 ? Path.of("keys") : Path.of(args[0]);
        MLKEMKeyUtility.generateAndSaveKeyPair(outputDirectory);

        System.out.println("Generated an ML-KEM-768 key pair in " + outputDirectory + "/.");
        System.out.println("Public key: " + MLKEMKeyUtility.publicKeyPath(outputDirectory));
        System.out.println(
                "Private key: "
                        + MLKEMKeyUtility.privateKeyPath(outputDirectory)
                        + " (owner-only permissions)");
    }
}
