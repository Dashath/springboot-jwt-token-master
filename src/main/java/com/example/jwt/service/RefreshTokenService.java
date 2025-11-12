package com.example.jwt.service;

 

import org.springframework.stereotype.Service;

import java.util.concurrent.ConcurrentHashMap;

@Service
public class RefreshTokenService {

    private final ConcurrentHashMap<String, String> refreshStore = new ConcurrentHashMap<>();

    // Save refresh token against username
    public void save(String username, String refreshToken) {
        refreshStore.put(username, refreshToken);
    }

    // Validate refresh token
    public boolean validate(String username, String refreshToken) {
        return refreshToken.equals(refreshStore.get(username));
    }

    public void revoke(String username) {
        refreshStore.remove(username);
    }
}

