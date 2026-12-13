package com.example.pqcdemo;

import static com.example.pqcdemo.ApiModels.ApiError;
import static com.example.pqcdemo.KeyPairStorageService.KeyPairNotFoundException;
import static com.example.pqcdemo.PqcCryptoService.DecryptionException;

import java.io.IOException;
import java.security.GeneralSecurityException;

import javax.security.auth.DestroyFailedException;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class ApiExceptionHandler {
    @ExceptionHandler(KeyPairNotFoundException.class)
    public ResponseEntity<ApiError> keyPairNotFound(KeyPairNotFoundException exception) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(new ApiError(exception.getMessage()));
    }

    @ExceptionHandler(DecryptionException.class)
    public ResponseEntity<ApiError> decryptionFailed(DecryptionException exception) {
        return ResponseEntity.badRequest().body(new ApiError(exception.getMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ApiError> invalidRequest(IllegalArgumentException exception) {
        return ResponseEntity.badRequest().body(new ApiError(exception.getMessage()));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiError> unreadableRequest(HttpMessageNotReadableException exception) {
        return ResponseEntity.badRequest().body(new ApiError("Request body must be valid JSON."));
    }

    @ExceptionHandler(IOException.class)
    public ResponseEntity<ApiError> storageFailed(IOException exception) {
        return ResponseEntity.internalServerError()
                .body(new ApiError("Key storage operation failed: " + exception.getMessage()));
    }

    @ExceptionHandler(GeneralSecurityException.class)
    public ResponseEntity<ApiError> cryptographicOperationFailed(
            GeneralSecurityException exception) {
        return ResponseEntity.internalServerError()
                .body(new ApiError("Cryptographic operation failed."));
    }

    @ExceptionHandler(DestroyFailedException.class)
    public ResponseEntity<ApiError> secretCleanupFailed(DestroyFailedException exception) {
        return ResponseEntity.internalServerError()
                .body(new ApiError("Failed to clear temporary cryptographic material."));
    }
}
