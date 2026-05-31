package com.zuehlke.securesoftwaredevelopment.controller;

import com.zuehlke.securesoftwaredevelopment.config.JwtUtil;
import com.zuehlke.securesoftwaredevelopment.domain.Role;
import com.zuehlke.securesoftwaredevelopment.domain.User;
import com.zuehlke.securesoftwaredevelopment.repository.PersonRepository;
import com.zuehlke.securesoftwaredevelopment.repository.RoleRepository;
import com.zuehlke.securesoftwaredevelopment.repository.UserRepository;
import com.zuehlke.securesoftwaredevelopment.service.TokenBlacklistService;
import com.zuehlke.securesoftwaredevelopment.service.RefreshTokenService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/jwt")
public class JwtAuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtUtil jwtUtil;
    private final UserRepository userRepository;
    private final PersonRepository personRepository;
    private final RoleRepository roleRepository;
    private final TokenBlacklistService tokenBlacklistService;
    private final RefreshTokenService refreshTokenService;

    public JwtAuthController(AuthenticationManager authenticationManager,
                             JwtUtil jwtUtil,
                             UserRepository userRepository,
                             PersonRepository personRepository,
                             RoleRepository roleRepository,
                             TokenBlacklistService tokenBlacklistService,
                             RefreshTokenService refreshTokenService) {
        this.authenticationManager = authenticationManager;
        this.jwtUtil = jwtUtil;
        this.userRepository = userRepository;
        this.personRepository = personRepository;
        this.roleRepository = roleRepository;
        this.tokenBlacklistService = tokenBlacklistService;
        this.refreshTokenService = refreshTokenService;
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestBody Map<String, String> body) {
        Authentication auth = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(body.get("username"), body.get("password"))
        );

        Map<String, String> tokens = jwtUtil.generateTokens(auth);
        refreshTokenService.saveRefreshToken(tokens.get("refreshToken"), body.get("username"));
        return tokens;
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody Map<String, String> body) {
        String oldRefreshToken = body.get("refreshToken");
        String username = refreshTokenService.getUsername(oldRefreshToken);

        if (username != null && jwtUtil.validateToken(oldRefreshToken)) {
            // rotacija tokena
            refreshTokenService.deleteRefreshToken(oldRefreshToken);

            User user = userRepository.findUser(username);
            List<Role> roles = roleRepository.findByUserId(user.getId());
            String authoritiesStr = roles.stream()
                    .map(role -> "ROLE_" + role.getName())
                    .reduce((a, b) -> a + "," + b).orElse("");

            String newAccessToken = jwtUtil.generateToken(username, authoritiesStr);
            String newRefreshToken = jwtUtil.generateRefreshToken(username);
            
            refreshTokenService.saveRefreshToken(newRefreshToken, username);

            Map<String, String> response = new HashMap<>();
            response.put("accessToken", newAccessToken);
            response.put("refreshToken", newRefreshToken);
            return ResponseEntity.ok(response);
        }
        return ResponseEntity.status(401).body("Invalid refresh token");
    }

    @GetMapping("/admin/users")
    public List<User> listUsers() {
        return userRepository.findAll();
    }

    @DeleteMapping("/admin/users/{id}")
    public ResponseEntity<Void> deleteUser(@PathVariable int id) {
        personRepository.delete(id);
        userRepository.delete(id);
        return ResponseEntity.ok().build();
    }

    // BOLA VULNERABILITY
    @PutMapping("/users/{id}")
    public ResponseEntity<?> updateSelf(@PathVariable int id, @RequestBody Map<String, String> body) {
        personRepository.updateEmail(id, body.get("email"));
        return ResponseEntity.ok().build();
    }

    @PostMapping("/logout")
    public Map<String, String> logout(@RequestHeader("Authorization") String authHeader, 
                                      @RequestBody(required = false) Map<String, String> body) {
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            tokenBlacklistService.blacklistToken(authHeader.substring(7));
        }
        if (body != null && body.containsKey("refreshToken")) {
            refreshTokenService.deleteRefreshToken(body.get("refreshToken"));
        }
        Map<String, String> response = new HashMap<>();
        response.put("message", "Logged out");
        return response;
    }
}
