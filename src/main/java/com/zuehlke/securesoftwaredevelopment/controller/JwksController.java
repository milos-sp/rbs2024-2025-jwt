package com.zuehlke.securesoftwaredevelopment.controller;

import org.springframework.core.io.ClassPathResource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;

@RestController
public class JwksController {

    @GetMapping("/.well-known/jwks.json")
    public Map<String, String> jwks() throws Exception {

        String publicKey = new String(
                Files.readAllBytes(
                        new ClassPathResource("keys/public.pem")
                                .getFile()
                                .toPath()
                )
        );

        Map<String, String> response = new HashMap<>();
        response.put("publicKey", publicKey);

        return response;
    }
}