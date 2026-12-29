package com.reviewer.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.time.Duration;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

@Component
public class GitHubClient {

    /** FAILED means GitHub certainly did not create the review; UNKNOWN means it may have. */
    public enum PostResult { SKIPPED, POSTED, FAILED, UNKNOWN }

    private static final Logger LOG = LoggerFactory.getLogger(GitHubClient.class);

    @Value("${github.api-url:https://api.github.com}")
    private String apiUrl;

    private final HttpClient httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ObjectMapper objectMapper = new ObjectMapper();

    @Value("${github.token:}")
    private String githubToken;

    @Value("${github.review.allowed-repository:}")
    private String allowedRepository;

    public PostResult postPrReview(String repoFullName, int prNumber, String commitId, List<Map<String, Object>> comments) {
        if (githubToken == null || githubToken.isBlank() || !repoFullName.equals(allowedRepository)
            || !repoFullName.matches("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
            || !commitId.matches("[0-9a-fA-F]{40}") || prNumber <= 0 || comments.isEmpty()) return PostResult.SKIPPED;
        // The token is only sent over TLS; plain HTTP is accepted for a loopback test double.
        if (!apiUrl.startsWith("https://") && !apiUrl.startsWith("http://127.0.0.1:")) return PostResult.FAILED;

        try {
            String url = apiUrl + "/repos/" + repoFullName + "/pulls/" + prNumber + "/reviews";

            Map<String, Object> body = Map.of(
                "commit_id", commitId,
                "event", "COMMENT",
                "body", "AST review leads for manual verification.",
                "comments", comments
            );

            String jsonPayload = objectMapper.writeValueAsString(body);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .header("Authorization", "Bearer " + githubToken)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                    .build();

            HttpResponse<Void> response = httpClient.send(request, HttpResponse.BodyHandlers.discarding());

            if (response.statusCode() == 200 || response.statusCode() == 201) {
                LOG.info("Review posted to pull request {}", prNumber);
                return PostResult.POSTED;
            }
            LOG.warn("GitHub rejected the review with status {}", response.statusCode());
            return PostResult.FAILED;

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return PostResult.UNKNOWN;
        } catch (java.net.ConnectException | java.net.http.HttpConnectTimeoutException e) {
            LOG.warn("GitHub could not be reached");
            return PostResult.FAILED;
        } catch (Exception e) {
            LOG.warn("GitHub review request failed: {}", e.getClass().getSimpleName());
            return PostResult.UNKNOWN;
        }
    }
}
