package com.reviewer.controller;

import com.reviewer.ops.Metrics;
import com.reviewer.security.HmacVerifier;
import com.reviewer.security.ReplayGuard;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class HealthController {
    private final HmacVerifier hmacVerifier;
    private final ReplayGuard replayGuard;
    private final Metrics metrics;

    public HealthController(HmacVerifier hmacVerifier, ReplayGuard replayGuard, Metrics metrics) {
        this.hmacVerifier = hmacVerifier;
        this.replayGuard = replayGuard;
        this.metrics = metrics;
    }

    /** Liveness: the process can answer HTTP. */
    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    /** Readiness: a signed webhook could actually be accepted. */
    @GetMapping("/readyz")
    public ResponseEntity<Map<String, Object>> ready() {
        boolean secret = hmacVerifier.isConfigured();
        boolean storage = replayGuard.isWritable();
        return ResponseEntity.status(secret && storage ? 200 : 503).body(Map.of(
            "status", secret && storage ? "ready" : "not-ready",
            "webhookSecretConfigured", secret,
            "replayStoreWritable", storage));
    }

    @GetMapping(value = "/metrics", produces = "text/plain; version=0.0.4")
    public String metrics() {
        return metrics.render();
    }
}
