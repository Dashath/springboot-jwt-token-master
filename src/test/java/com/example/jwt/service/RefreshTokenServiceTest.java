package com.example.jwt.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class RefreshTokenServiceTest {

    private RefreshTokenService service;

    @BeforeEach
    void setUp() {
        service = new RefreshTokenService();
    }

    @Test
    void validateShouldReturnTrueForStoredToken() {
        service.save("alice", "token-1");
        assertTrue(service.validate("alice", "token-1"));
    }

    @Test
    void validateShouldReturnFalseForWrongToken() {
        service.save("alice", "token-1");
        assertFalse(service.validate("alice", "token-2"));
    }

    @Test
    void validateShouldReturnFalseForUnknownUser() {
        assertFalse(service.validate("nobody", "token-1"));
    }

    @Test
    void saveShouldOverwritePreviousToken() {
        service.save("alice", "token-1");
        service.save("alice", "token-2");

        assertFalse(service.validate("alice", "token-1"));
        assertTrue(service.validate("alice", "token-2"));
    }

    @Test
    void revokeShouldRemoveStoredToken() {
        service.save("alice", "token-1");
        service.revoke("alice");

        assertFalse(service.validate("alice", "token-1"));
    }

    @Test
    void revokeShouldBeNoOpForUnknownUser() {
        assertDoesNotThrow(() -> service.revoke("nobody"));
    }
}
