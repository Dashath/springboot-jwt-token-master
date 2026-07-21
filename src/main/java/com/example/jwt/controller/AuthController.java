package com.example.jwt.controller;

 

import com.example.jwt.JwtUtil;
import com.example.jwt.bean.AuthRequest;
import com.example.jwt.service.RefreshTokenService;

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

    // Authenticate the credentials and return the resolved user principal.
    private UserDetails authenticate(AuthRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );
        return (UserDetails) authentication.getPrincipal();
    }

    // Build the JWT claims that carry the user's roles.
    private Map<String, Object> rolesClaim(UserDetails user) {
        return Map.of(
                "roles", user.getAuthorities().stream().map(a -> a.getAuthority()).collect(Collectors.toList())
        );
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody AuthRequest request) {
        // Authenticate — Spring Security will check the user details (in-memory or real)
        UserDetails user = authenticate(request);

        String token = jwtUtil.generateToken(user.getUsername(), rolesClaim(user));
        return ResponseEntity.ok(Map.of("token", token));
    }
    
    @PostMapping("/loginrefresh")
    public ResponseEntity<?> loginRefresh(@RequestBody AuthRequest request) {
        UserDetails user = authenticate(request);

        // Create tokens
        String accessToken = jwtUtil.generateToken(user.getUsername(), rolesClaim(user));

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

        if (refreshToken == null || !jwtUtil.validateToken(refreshToken)) {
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
