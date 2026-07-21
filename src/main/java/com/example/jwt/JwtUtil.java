package com.example.jwt;

 

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.exceptions.JWTVerificationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Date;
import java.util.Map;

@Component
public class JwtUtil {

    private static final Logger log = LoggerFactory.getLogger(JwtUtil.class);

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration-ms}")
    private long jwtExpirationMs;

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
            .withIssuer("jwt-demo"); // optional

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

    // Validate token (signature + expiry)
    public boolean validateToken(String token) {
        try {
            JWT.require(algorithm()).build().verify(token);
            return true;
        } catch (JWTVerificationException ex) {
            log.debug("JWT validation failed: {}", ex.getMessage());
            return false;
        }
    }
    
    public String generateRefreshToken(String username) {
        Date now = new Date();
        Date expiresAt = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000); // 7 days

        return JWT.create()
                .withSubject(username)
                .withIssuedAt(now)
                .withExpiresAt(expiresAt)
                .withIssuer("your-app")
                .sign(algorithm());
    }

}

