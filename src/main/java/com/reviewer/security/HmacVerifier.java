package com.reviewer.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

@Component
public class HmacVerifier {

    private static final String HMAC_SHA256 = "HmacSHA256";

    @Value("${github.webhook.secret:}")
    private String webhookSecret;

    public HmacVerifier() {
        // Spring fills webhookSecret from github.webhook.secret
    }

    /** Lets tests (or other callers) supply the secret directly. */
    public HmacVerifier(String webhookSecret) {
        this.webhookSecret = webhookSecret;
    }

    public boolean isConfigured() {
        return webhookSecret != null && !webhookSecret.isBlank();
    }

    public boolean isValidSignature(String payload, String signatureHeader) {
        // A missing secret is a configuration error and must fail closed.
        if (!isConfigured()) {
            return false;
        }

        if (signatureHeader == null || !signatureHeader.startsWith("sha256=")) {
            return false;
        }

        try {
            String expectedHash = signatureHeader.substring("sha256=".length());

            Mac mac = Mac.getInstance(HMAC_SHA256);
            SecretKeySpec secretKey = new SecretKeySpec(webhookSecret.getBytes(StandardCharsets.UTF_8), HMAC_SHA256);
            mac.init(secretKey);

            byte[] hmacBytes = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            String computedHash = HexFormat.of().formatHex(hmacBytes);

            // Constant-time check to prevent timing attacks
            return MessageDigest.isEqual(
                computedHash.getBytes(StandardCharsets.UTF_8),
                expectedHash.getBytes(StandardCharsets.UTF_8)
            );
        } catch (Exception e) {
            org.slf4j.LoggerFactory.getLogger(HmacVerifier.class).error("HMAC verification failed: {}",
                e.getClass().getSimpleName());
            return false;
        }
    }
}
