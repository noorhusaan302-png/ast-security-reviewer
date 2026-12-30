package com.reviewer.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.reviewer.ops.Metrics;
import com.reviewer.security.HmacVerifier;
import com.reviewer.security.ReplayGuard;
import com.reviewer.service.GitHubClient;
import com.reviewer.service.ReviewService;
import com.reviewer.service.ReviewService.ReviewResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.Semaphore;

@RestController
@RequestMapping("/api/webhook")
public class WebhookController {

    private static final int MAX_WEBHOOK_BYTES = 1024 * 1024;
    private static final Logger LOG = LoggerFactory.getLogger(WebhookController.class);
    private final Semaphore permits = new Semaphore(4);
    private final ReplayGuard replayGuard;
    private final Metrics metrics;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final ReviewService reviewService;
    private final GitHubClient gitHubClient;
    private final HmacVerifier hmacVerifier;

    public WebhookController(ReviewService reviewService, GitHubClient gitHubClient, HmacVerifier hmacVerifier,
                             ReplayGuard replayGuard, Metrics metrics) {
        this.replayGuard = replayGuard;
        this.metrics = metrics;
        this.reviewService = reviewService;
        this.gitHubClient = gitHubClient;
        this.hmacVerifier = hmacVerifier;
    }

    @PostMapping("/github")
    public ResponseEntity<Map<String, Object>> handleGithubWebhook(
            @RequestHeader(value = "X-GitHub-Event", defaultValue = "ping") String eventType,
            @RequestHeader(value = "X-Hub-Signature-256", required = false) String signatureHeader,
            HttpServletRequest request) throws IOException {
        if (!permits.tryAcquire()) {
            metrics.increment("reviewer_webhook_requests_total{status=\"503\"}");
            return ResponseEntity.status(503).body(Map.of("error", "Reviewer busy"));
        }
        long started = System.nanoTime();
        int status = 500;
        try {
            var response = process(eventType, signatureHeader, request);
            status = response.getStatusCode().value();
            return response;
        } finally {
            permits.release();
            long millis = (System.nanoTime() - started) / 1_000_000;
            metrics.increment("reviewer_webhook_requests_total{status=\"" + status + "\"}");
            metrics.add("reviewer_webhook_duration_milliseconds_sum", millis);
            metrics.increment("reviewer_webhook_duration_milliseconds_count");
            LOG.atInfo().addKeyValue("status", status).addKeyValue("durationMs", millis).log("Webhook handled");
        }
    }

    private ResponseEntity<Map<String, Object>> process(String eventType, String signatureHeader,
                                                         HttpServletRequest request) throws IOException {
        byte[] body = request.getInputStream().readNBytes(MAX_WEBHOOK_BYTES + 1);
        if (body.length > MAX_WEBHOOK_BYTES)
            return ResponseEntity.status(413).body(Map.of("error", "Webhook body too large"));
        final String rawPayload;
        try {
            rawPayload = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(body)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            return ResponseEntity.badRequest().body(Map.of("error", "Webhook body must be UTF-8"));
        }

        // Validate cryptographic signature
        if (!hmacVerifier.isValidSignature(rawPayload, signatureHeader)) {
            LOG.warn("Rejected a webhook with an invalid signature");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Invalid webhook signature"));
        }


        try {
            if (!replayGuard.accept(signatureHeader))
                return ResponseEntity.status(409).body(Map.of("error", "Duplicate webhook or replay store full"));
        } catch (IOException | SecurityException e) {
            LOG.error("Replay store unavailable: {}", e.getClass().getSimpleName());
            return ResponseEntity.status(503).body(Map.of("error", "Replay protection unavailable"));
        }

        if ("ping".equals(eventType)) {
            return ResponseEntity.ok(Map.of("status", "pong"));
        }

        if (!"pull_request".equals(eventType)) {
            return ResponseEntity.badRequest().body(Map.of("error", "Unsupported webhook event"));
        }
        try {
            JsonNode payload = objectMapper.readTree(rawPayload);

            int prNumber = payload.path("number").asInt(0);
            String repoName = payload.path("repository").path("full_name").asText("unknown");
            String commitId = payload.path("pull_request").path("head").path("sha").asText("dummy-sha");
            String path = payload.path("path").asText("VulnerableApp.java");
            String code = payload.path("source_code").asText("");


            List<Map<String, Object>> ghComments = new ArrayList<>();
            List<Map<String, Object>> reviews = new ArrayList<>();
            Set<String> incomplete = Set.of();
            String posted = GitHubClient.PostResult.SKIPPED.name();

            if (!code.isBlank()) {
                var review = reviewService.review(code);
                List<ReviewResult> results = review.results();
                incomplete = review.incomplete();
                metrics.add("reviewer_findings_total", results.size());
                if (!incomplete.isEmpty()) metrics.increment("reviewer_partial_analyses_total");
                for (ReviewResult r : results) {
                    reviews.add(Map.of(
                        "rule", r.finding().ruleName(),
                        "severity", r.finding().severity(),
                        "cwe", r.finding().cwe(),
                        "confidence", r.finding().confidence(),
                        "line", r.finding().lineNumber(),
                        "message", r.finding().message(),
                        "flaggedCode", "[source omitted]",
                        "suggestedFix", r.suggestedFix(),
                        "fixValidated", r.isValid()
                    ));

                    String commentBody = String.format(
                        "### ⚠️ AST Security Violation: `%s` [%s]\n\n" +
                        "**Issue:** %s\n\n" +
                        "**Review guidance (not an automatically validated fix):**\n%s",
                        r.finding().ruleName(),
                        r.finding().severity(),
                        r.finding().message(),
                        r.suggestedFix()
                    );

                    ghComments.add(Map.of(
                        "path", path,
                        "line", r.finding().lineNumber(),
                        "side", "RIGHT",
                        "body", commentBody
                    ));
                }

                if (prNumber > 0 && !ghComments.isEmpty()) {
                    var outcome = gitHubClient.postPrReview(repoName, prNumber, commitId, ghComments);
                    posted = outcome.name();
                    metrics.increment("reviewer_github_posts_total{result=\"" + posted + "\"}");
                    if (outcome == GitHubClient.PostResult.FAILED) {
                        release(signatureHeader);
                        return ResponseEntity.status(502).body(Map.of("error", "GitHub review was not created"));
                    }
                }
            }

            return ResponseEntity.ok(Map.of(
                "status", "analyzed",
                "pr", prNumber,
                "repo", repoName,
                "findingsCount", reviews.size(),
                "analysisComplete", incomplete.isEmpty(),
                "githubReview", posted,
                "reviews", reviews
            ));

        } catch (IllegalArgumentException | com.fasterxml.jackson.core.JsonProcessingException e) {
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid review payload or Java source"));
        } catch (RuntimeException | StackOverflowError e) {
            LOG.error("Review failed: {}", e.getClass().getSimpleName());
            release(signatureHeader);
            return ResponseEntity.internalServerError().body(Map.of("error", "Review failed"));
        }
    }

    private void release(String signature) {
        try {
            replayGuard.release(signature);
        } catch (IOException | SecurityException e) {
            LOG.error("Could not release a replay reservation; redelivery is blocked until it expires");
        }
    }
}
