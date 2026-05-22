package com.zuehlke.securesoftwaredevelopment.controller;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.List;

@RestController
@RequestMapping("/attacker")
public class AttackerController {
    private static final Logger LOG = LoggerFactory.getLogger(AttackerController.class);
    
    // In-memory - za demonstraciju
    private static final List<String> stolenTokens = new ArrayList<>();

    @GetMapping("/collect")
    public String collectToken(@RequestParam String token) {
        LOG.error("!!! ATTACKER ALERT !!! Stolen JWT: {}", token); //
        stolenTokens.add(token);
        return "Token collected by attacker";
    }

    @GetMapping("/stolen-tokens")
    public List<String> getStolenTokens() {
        return stolenTokens;
    }
}
