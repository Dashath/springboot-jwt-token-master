package com.example.jwt.controller;

import com.example.jwt.JwtUtil;
import com.example.jwt.bean.AuthRequest;
import com.example.jwt.service.RefreshTokenService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthControllerTest {

    @Mock
    private AuthenticationManager authenticationManager;

    @Mock
    private RefreshTokenService refreshTokenService;

    @Mock
    private JwtUtil jwtUtil;

    @InjectMocks
    private AuthController controller;

    private final UserDetails user = new User("user", "password",
            List.of(new SimpleGrantedAuthority("ROLE_USER")));

    private AuthRequest authRequest() {
        AuthRequest request = new AuthRequest();
        request.setUsername("user");
        request.setPassword("password");
        return request;
    }

    private void stubSuccessfulAuthentication() {
        Authentication authentication =
                new UsernamePasswordAuthenticationToken(user, "password", user.getAuthorities());
        when(authenticationManager.authenticate(any())).thenReturn(authentication);
    }

    @Test
    @SuppressWarnings("unchecked")
    void loginShouldReturnAccessToken() {
        stubSuccessfulAuthentication();
        when(jwtUtil.generateToken(eq("user"), anyMap())).thenReturn("access-token");

        ResponseEntity<?> response = controller.login(authRequest());

        assertEquals(HttpStatus.OK, response.getStatusCode());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertNotNull(body);
        assertEquals("access-token", body.get("token"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void loginRefreshShouldReturnBothTokensAndPersistRefreshToken() {
        stubSuccessfulAuthentication();
        when(jwtUtil.generateToken(eq("user"), anyMap())).thenReturn("access-token");
        when(jwtUtil.generateRefreshToken("user")).thenReturn("refresh-token");

        ResponseEntity<?> response = controller.loginRefresh(authRequest());

        assertEquals(HttpStatus.OK, response.getStatusCode());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertNotNull(body);
        assertEquals("access-token", body.get("accessToken"));
        assertEquals("refresh-token", body.get("refreshToken"));
        verify(refreshTokenService).save("user", "refresh-token");
    }

    @Test
    void refreshShouldReturn401WhenRefreshTokenMissing() {
        ResponseEntity<?> response = controller.refresh(Map.of());

        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatusCode());
        assertEquals("Invalid refresh token", response.getBody());
        verifyNoInteractions(refreshTokenService);
    }

    @Test
    void refreshShouldReturn401WhenRefreshTokenInvalid() {
        when(jwtUtil.validateToken("bad")).thenReturn(false);

        ResponseEntity<?> response = controller.refresh(Map.of("refreshToken", "bad"));

        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatusCode());
        assertEquals("Invalid refresh token", response.getBody());
        verifyNoInteractions(refreshTokenService);
    }

    @Test
    void refreshShouldReturn401WhenTokenRevoked() {
        when(jwtUtil.validateToken("refresh-token")).thenReturn(true);
        when(jwtUtil.getUsernameFromToken("refresh-token")).thenReturn("user");
        when(refreshTokenService.validate("user", "refresh-token")).thenReturn(false);

        ResponseEntity<?> response = controller.refresh(Map.of("refreshToken", "refresh-token"));

        assertEquals(HttpStatus.UNAUTHORIZED, response.getStatusCode());
        assertEquals("Refresh token revoked/invalid", response.getBody());
    }

    @Test
    @SuppressWarnings("unchecked")
    void refreshShouldReturnNewAccessTokenWhenValid() {
        when(jwtUtil.validateToken("refresh-token")).thenReturn(true);
        when(jwtUtil.getUsernameFromToken("refresh-token")).thenReturn("user");
        when(refreshTokenService.validate("user", "refresh-token")).thenReturn(true);
        when(jwtUtil.generateToken(eq("user"), anyMap())).thenReturn("new-access-token");

        ResponseEntity<?> response = controller.refresh(Map.of("refreshToken", "refresh-token"));

        assertEquals(HttpStatus.OK, response.getStatusCode());
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertNotNull(body);
        assertEquals("new-access-token", body.get("accessToken"));
    }
}
