package com.example.jwt;

 

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.exceptions.JWTVerificationException;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Map;

@Component
public class JwtUtil {

    public static final String CLAIM_TOKEN_TYPE = "type";
    public static final String TYPE_ACCESS = "access";
    public static final String TYPE_REFRESH = "refresh";

    private static final int MIN_SECRET_BYTES = 32;

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration-ms}")
    private long jwtExpirationMs;

    @PostConstruct
    void validateConfiguration() {
        if (jwtSecret == null || jwtSecret.isBlank()) {
            throw new IllegalStateException(
                "jwt.secret is not configured. Set the JWT_SECRET environment variable.");
        }
        if (jwtSecret.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
            throw new IllegalStateException(
                "jwt.secret is too short; use at least " + MIN_SECRET_BYTES
                    + " bytes of high-entropy secret material for HMAC256.");
        }
    }

    private Algorithm algorithm() {
        return Algorithm.HMAC256(jwtSecret);
    }

    // Generate token with subject (username) and optional custom claims
    public String generateToken(String username, Map<String, Object> extraClaims) {
        Date now = new Date();
        Date expiresAt = new Date(now.getTime() + jwtExpirationMs);

        com.auth0.jwt.JWTCreator.Builder builder = JWT.create()
            .withSubject(username)
            .withIssuedAt(now)
            .withExpiresAt(expiresAt)
            .withIssuer("jwt-demo")
            .withClaim(CLAIM_TOKEN_TYPE, TYPE_ACCESS);

        if (extraClaims != null) {
            extraClaims.forEach((k, v) -> {
                // simple handling; java-jwt has overloads for basic types
                if (v instanceof Boolean) builder.withClaim(k, (Boolean) v);
                else if (v instanceof Integer) builder.withClaim(k, (Integer) v);
                else if (v instanceof Long) builder.withClaim(k, (Long) v);
                else if (v instanceof Double) builder.withClaim(k, (Double) v);
                else builder.withClaim(k, v.toString());
            });
        }

        return builder.sign(algorithm());
    }

    // Extract username/subject
    public String getUsernameFromToken(String token) {
        DecodedJWT jwt = JWT.require(algorithm()).build().verify(token);
        return jwt.getSubject();
    }

    // Validate an access token (signature + expiry + token type)
    public boolean validateToken(String token) {
        return isValidTokenOfType(token, TYPE_ACCESS);
    }

    // Validate a refresh token (signature + expiry + token type)
    public boolean validateRefreshToken(String token) {
        return isValidTokenOfType(token, TYPE_REFRESH);
    }

    private boolean isValidTokenOfType(String token, String expectedType) {
        try {
            JWT.require(algorithm())
                .withClaim(CLAIM_TOKEN_TYPE, expectedType)
                .build()
                .verify(token);
            return true;
        } catch (JWTVerificationException ex) {
            return false;
        }
    }

    public String generateRefreshToken(String username) {
        Date now = new Date();
        Date expiresAt = new Date(now.getTime() + 7L * 24 * 60 * 60 * 1000); // 7 days

        return JWT.create()
                .withSubject(username)
                .withIssuedAt(now)
                .withExpiresAt(expiresAt)
                .withIssuer("jwt-demo")
                .withClaim(CLAIM_TOKEN_TYPE, TYPE_REFRESH)
                .sign(algorithm());
    }

}

