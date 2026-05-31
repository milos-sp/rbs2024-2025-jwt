package com.zuehlke.securesoftwaredevelopment.service;

import org.springframework.stereotype.Service;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RefreshTokenService {
    private final Map<String, String> refreshTokens = new ConcurrentHashMap<>();

    public void saveRefreshToken(String token, String username) {
        refreshTokens.put(token, username);
    }

    public String getUsername(String token) {
        return refreshTokens.get(token);
    }

    public void deleteRefreshToken(String token) {
        refreshTokens.remove(token);
    }
}
