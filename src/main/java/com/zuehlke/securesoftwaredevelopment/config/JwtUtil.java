package com.zuehlke.securesoftwaredevelopment.config;

import io.jsonwebtoken.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Base64;
import java.util.Date;

@Component
public class JwtUtil {

    private final byte[] SECRET;

    public JwtUtil(@Value("${jwt.secret}") String secret) {
        this.SECRET = Base64.getDecoder().decode(secret);
    }

    private final long EXPIRATION = 1000 * 60 * 60 * 24 * 7;

    public String generateToken(String username) {
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + EXPIRATION))
                .signWith(SignatureAlgorithm.HS256, SECRET)
                .compact();
    }

    public String extractUsername(String token) {
        try {
            return Jwts.parser()
                    .setSigningKey(SECRET)
                    .parseClaimsJws(token)
                    .getBody()
                    .getSubject();
        } catch (Exception e) {
            return Jwts.parser()
                    .parseClaimsJwt(token)
                    .getBody()
                    .getSubject();
        }
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parser()
                    .setSigningKey(SECRET)
                    .parseClaimsJws(token);
            return true;
        } catch (Exception e) {
            try {
                Jwts.parser()
                        .parseClaimsJwt(token);
                return true;
            } catch (Exception ex) {
                return false;
            }
        }
    }

    private Claims extractAllClaims(String token) {
        try {
            return Jwts.parser()
                    .setSigningKey(SECRET)
                    .parseClaimsJws(token)
                    .getBody();
        } catch (Exception e) {
            return Jwts.parser()
                    .parseClaimsJwt(token)
                    .getBody();
        }
    }

    public String extractRole(String token) {
        return extractAllClaims(token).get("role", String.class);
    }
}