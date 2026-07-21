package com.example.jwt;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JwtUtilTest {

    private static final String SECRET = "I9xF@7zQ#pR$8nW!eYkT1vU*oM%aG2dJ";
    private static final long EXPIRATION_MS = 3600000L;

    private JwtUtil jwtUtil;

    @BeforeEach
    void setUp() {
        jwtUtil = new JwtUtil();
        ReflectionTestUtils.setField(jwtUtil, "jwtSecret", SECRET);
        ReflectionTestUtils.setField(jwtUtil, "jwtExpirationMs", EXPIRATION_MS);
    }

    @Test
    void generateTokenShouldContainSubjectIssuerAndExpiry() {
        String token = jwtUtil.generateToken("alice", null);

        DecodedJWT decoded = JWT.require(Algorithm.HMAC256(SECRET)).build().verify(token);
        assertEquals("alice", decoded.getSubject());
        assertEquals("jwt-demo", decoded.getIssuer());
        assertNotNull(decoded.getIssuedAt());
        assertNotNull(decoded.getExpiresAt());
        assertTrue(decoded.getExpiresAt().after(new Date()));
    }

    @Test
    void generateTokenShouldEncodeExtraClaimsOfVariousTypes() {
        Map<String, Object> claims = Map.of(
                "admin", Boolean.TRUE,
                "count", 5,
                "big", 10L,
                "ratio", 1.5,
                "roles", List.of("ROLE_USER")
        );

        String token = jwtUtil.generateToken("bob", claims);
        DecodedJWT decoded = JWT.require(Algorithm.HMAC256(SECRET)).build().verify(token);

        assertTrue(decoded.getClaim("admin").asBoolean());
        assertEquals(5, decoded.getClaim("count").asInt());
        assertEquals(10L, decoded.getClaim("big").asLong());
        assertEquals(1.5, decoded.getClaim("ratio").asDouble());
        // Non-primitive types are stored via toString()
        assertEquals(List.of("ROLE_USER").toString(), decoded.getClaim("roles").asString());
    }

    @Test
    void getUsernameFromTokenShouldReturnSubject() {
        String token = jwtUtil.generateToken("carol", null);
        assertEquals("carol", jwtUtil.getUsernameFromToken(token));
    }

    @Test
    void validateTokenShouldReturnTrueForValidToken() {
        String token = jwtUtil.generateToken("dave", null);
        assertTrue(jwtUtil.validateToken(token));
    }

    @Test
    void validateTokenShouldReturnFalseForMalformedToken() {
        assertFalse(jwtUtil.validateToken("not-a-jwt"));
    }

    @Test
    void validateTokenShouldReturnFalseForTokenSignedWithDifferentSecret() {
        String foreignToken = JWT.create()
                .withSubject("mallory")
                .sign(Algorithm.HMAC256("a-completely-different-secret-value"));

        assertFalse(jwtUtil.validateToken(foreignToken));
    }

    @Test
    void validateTokenShouldReturnFalseForExpiredToken() {
        ReflectionTestUtils.setField(jwtUtil, "jwtExpirationMs", -1000L);
        String expired = jwtUtil.generateToken("erin", null);
        assertFalse(jwtUtil.validateToken(expired));
    }

    @Test
    void generateRefreshTokenShouldBeValidAndExpireInAboutSevenDays() {
        String refresh = jwtUtil.generateRefreshToken("frank");

        assertTrue(jwtUtil.validateToken(refresh));
        DecodedJWT decoded = JWT.require(Algorithm.HMAC256(SECRET)).build().verify(refresh);
        assertEquals("frank", decoded.getSubject());
        assertEquals("your-app", decoded.getIssuer());

        long lifetimeMs = decoded.getExpiresAt().getTime() - decoded.getIssuedAt().getTime();
        assertEquals(7L * 24 * 60 * 60 * 1000, lifetimeMs);
    }
}
