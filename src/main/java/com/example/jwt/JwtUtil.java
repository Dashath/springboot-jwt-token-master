package com.example.jwt;

 

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.exceptions.JWTVerificationException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Date;
import java.util.Map;

@Component
public class JwtUtil {

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration-ms}")
    private long jwtExpirationMs;

    private static final String ACCESS_TOKEN_ISSUER = "jwt-demo";
    private static final String REFRESH_TOKEN_ISSUER = "your-app";
    private static final long REFRESH_TOKEN_EXPIRATION_MS = 7L * 24 * 60 * 60 * 1000; // 7 days

    private Algorithm algorithm() {
        return Algorithm.HMAC256(jwtSecret);
    }

    // Build a signed token with the shared claim boilerplate (subject, issued-at,
    // expiry and issuer) plus any optional custom claims.
    private String buildToken(String username, long expirationMs, String issuer,
                              Map<String, Object> extraClaims) {
        Date now = new Date();
        Date expiresAt = new Date(now.getTime() + expirationMs);

        com.auth0.jwt.JWTCreator.Builder builder = JWT.create()
            .withSubject(username)
            .withIssuedAt(now)
            .withExpiresAt(expiresAt)
            .withIssuer(issuer);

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

    // Generate token with subject (username) and optional custom claims
    public String generateToken(String username, Map<String, Object> extraClaims) {
        return buildToken(username, jwtExpirationMs, ACCESS_TOKEN_ISSUER, extraClaims);
    }

    // Extract username/subject
    public String getUsernameFromToken(String token) {
        DecodedJWT jwt = JWT.require(algorithm()).build().verify(token);
        return jwt.getSubject();
    }

    // Validate token (signature + expiry)
    public boolean validateToken(String token) {
        try {
            JWT.require(algorithm()).build().verify(token);
            return true;
        } catch (JWTVerificationException ex) {
            return false;
        }
    }
    
    public String generateRefreshToken(String username) {
        return buildToken(username, REFRESH_TOKEN_EXPIRATION_MS, REFRESH_TOKEN_ISSUER, null);
    }

}

