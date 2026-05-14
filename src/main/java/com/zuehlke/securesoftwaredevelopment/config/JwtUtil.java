package com.zuehlke.securesoftwaredevelopment.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.*;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.*;
import java.util.Base64;
import java.util.Date;
import java.util.Map;

@Component
public class JwtUtil {

    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    private final long EXPIRATION = 1000 * 60 * 60 * 24 * 7;

    public JwtUtil() throws Exception {

        String privatePem = new String(
                Files.readAllBytes(
                        new ClassPathResource("keys/private.pem")
                                .getFile()
                                .toPath()
                )
        );

        String publicPem = new String(
                Files.readAllBytes(
                        new ClassPathResource("keys/public.pem")
                                .getFile()
                                .toPath()
                )
        );

        privatePem = privatePem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");

        publicPem = publicPem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");

        byte[] privateBytes = Base64.getDecoder().decode(privatePem);
        byte[] publicBytes = Base64.getDecoder().decode(publicPem);

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        privateKey = keyFactory.generatePrivate(
                new PKCS8EncodedKeySpec(privateBytes)
        );

        publicKey = keyFactory.generatePublic(
                new X509EncodedKeySpec(publicBytes)
        );
    }

    private String extractAlgorithm(String token) {

        try {

            String header = token.split("\\.")[0];

            byte[] decodedHeader =
                    Base64.getUrlDecoder().decode(header);

            String headerJson =
                    new String(decodedHeader, StandardCharsets.UTF_8);

            ObjectMapper mapper = new ObjectMapper();

            Map<String, Object> headerMap =
                    mapper.readValue(headerJson, Map.class);

            return (String) headerMap.get("alg");

        } catch (Exception e) {
            return null;
        }
    }

    public String generateToken(String username) {

        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + EXPIRATION))
                .signWith(SignatureAlgorithm.RS256, privateKey)
                .compact();
    }

    public boolean validateToken(String token) {

        try {

            String algorithm = extractAlgorithm(token);

            if ("RS256".equals(algorithm)) {

                Jwts.parser()
                        .setSigningKey(publicKey)
                        .parseClaimsJws(token);

                return true;
            }

            // ranjivost
            // koristi PUBLIC KEY kao HMAC secret
            if ("HS256".equals(algorithm)) {

                Jwts.parser()
                        .setSigningKey(publicKey.getEncoded())
                        .parseClaimsJws(token);

                return true;
            }

            return false;

        } catch (Exception e) {
            return false;
        }
    }

    private Claims parseToken(String token) {

        String algorithm = extractAlgorithm(token);

        if ("RS256".equals(algorithm)) {

            return Jwts.parser()
                    .setSigningKey(publicKey)
                    .parseClaimsJws(token)
                    .getBody();
        }

        // algorithm confusion
        if ("HS256".equals(algorithm)) {

            return Jwts.parser()
                    .setSigningKey(publicKey.getEncoded())
                    .parseClaimsJws(token)
                    .getBody();
        }

        throw new RuntimeException("Unsupported algorithm");
    }

    public String extractUsername(String token) {
        return parseToken(token).getSubject();
    }



    private Claims extractAllClaims(String token) {

        return parseToken(token);
    }

    public String extractRole(String token) {

        return extractAllClaims(token)
                .get("role", String.class);
    }
}