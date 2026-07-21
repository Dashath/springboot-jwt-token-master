package com.example.jwt.controller;

 

import com.example.jwt.JwtUtil;
import com.example.jwt.bean.AuthRequest;
import com.example.jwt.service.RefreshTokenService;

import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/auth")
public class AuthController {

    @Autowired
    private AuthenticationManager authenticationManager;
    
    @Autowired
    RefreshTokenService refreshTokenService;

    @Autowired
    private JwtUtil jwtUtil;

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody AuthRequest request) {
        // Authenticate — Spring Security will check the user details (in-memory or real)
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        UserDetails user = (UserDetails) authentication.getPrincipal();

        // Optional: add roles as claim
        Map<String, Object> claims = Map.of(
                "roles", user.getAuthorities().stream().map(a -> a.getAuthority()).collect(Collectors.toList())
        );

        String token = jwtUtil.generateToken(user.getUsername(), claims);
        return ResponseEntity.ok(Map.of("token", token));
    }
    
    @PostMapping("/loginrefresh")
    public ResponseEntity<?> loginRefresh(@Valid @RequestBody AuthRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        UserDetails user = (UserDetails) authentication.getPrincipal();

        // Create tokens
        String accessToken = jwtUtil.generateToken(user.getUsername(), Map.of(
                "roles", user.getAuthorities().stream().map(a -> a.getAuthority()).toList()
        ));

        String refreshToken = jwtUtil.generateRefreshToken(user.getUsername());

        // Save refresh token in store (or DB)
        refreshTokenService.save(user.getUsername(), refreshToken);

        return ResponseEntity.ok(Map.of(
                "accessToken", accessToken,
                "refreshToken", refreshToken
        ));
    }
    
    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody Map<String, String> body) {
        String refreshToken = body.get("refreshToken");

        if (refreshToken == null || !jwtUtil.validateRefreshToken(refreshToken)) {
            return ResponseEntity.status(401).body("Invalid refresh token");
        }

        String username = jwtUtil.getUsernameFromToken(refreshToken);

        // Validate against store (or DB)
        if (!refreshTokenService.validate(username, refreshToken)) {
            return ResponseEntity.status(401).body("Refresh token revoked/invalid");
        }

        // Generate new access token
        String newAccessToken = jwtUtil.generateToken(username, Map.of());

        return ResponseEntity.ok(Map.of("accessToken", newAccessToken));
    }


}
