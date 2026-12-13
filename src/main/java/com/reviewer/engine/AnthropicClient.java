package com.reviewer.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Asks Claude for a fix through the Messages API (POST /v1/messages).
 * API reference: https://platform.claude.com/docs/en/api/messages/create
 *
 * The API key is only ever placed in the x-api-key request header. It is never
 * logged, printed or put in an error message.
 */
public class AnthropicClient implements LlmClient {
    public static final String DEFAULT_BASE_URL = "https://api.anthropic.com";
    public static final String DEFAULT_MODEL = "claude-sonnet-5-5";
    public static final String API_VERSION = "2026-10-21";
    public static final int DEFAULT_MAX_TOKENS = 4096;

    // Rate limited or overloaded: worth a short wait and another try
    private static final Set<Integer> RETRYABLE = Set.of(429, 500, 503, 529);
    private static final int MAX_ATTEMPTS = 3;

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final String apiKey;
    private final String modelName;
    private final String baseUrl;
    private final int maxTokens;
    private final String workspaceId;

    public AnthropicClient(String apiKey, String modelName) {
        this(apiKey, modelName, DEFAULT_BASE_URL, DEFAULT_MAX_TOKENS, null);
    }

    /** baseUrl lets tests point the client at a local mock server. workspaceId may be null. */
    public AnthropicClient(String apiKey, String modelName, String baseUrl, int maxTokens, String workspaceId) {
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalArgumentException("ANTHROPIC_API_KEY is not set");
        }
        this.apiKey = apiKey.strip();
        this.modelName = modelName;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.maxTokens = maxTokens;
        this.workspaceId = workspaceId == null || workspaceId.isBlank() ? null : workspaceId.strip();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    @Override
    public String provider() {
        return "anthropic";
    }

    @Override
    public String model() {
        return modelName;
    }

    public int maxTokens() {
        return maxTokens;
    }

    @Override
    public LlmReply complete(String prompt) throws Exception {
        Map<String, Object> requestBody = new LinkedHashMap<>();
        requestBody.put("model", modelName);
        requestBody.put("max_tokens", maxTokens);
        requestBody.put("messages", List.of(Map.of("role", "user", "content", prompt)));

        String jsonPayload = objectMapper.writeValueAsString(requestBody);

        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/v1/messages"))
                .timeout(Duration.ofSeconds(180))
                .header("content-type", "application/json")
                .header("x-api-key", apiKey)
                .header("anthropic-version", API_VERSION)
                .POST(HttpRequest.BodyPublishers.ofString(jsonPayload));
        if (workspaceId != null) {
            builder.header("anthropic-workspace-id", workspaceId);
        }
        HttpRequest request = builder.build();

        HttpResponse<String> response = null;
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (!RETRYABLE.contains(response.statusCode()) || attempt == MAX_ATTEMPTS) break;
            Thread.sleep(retryDelayMillis(response, attempt));
        }

        if (response.statusCode() != 200) {
            throw new RuntimeException("Anthropic API failed with status code: " + response.statusCode()
                    + errorDetail(response.body()));
        }

        JsonNode root = objectMapper.readTree(response.body());

        // The answer is a list of content blocks. Keep the text ones, skip anything else (thinking).
        StringBuilder text = new StringBuilder();
        for (JsonNode block : root.path("content")) {
            if ("text".equals(block.path("type").asText())) {
                text.append(block.path("text").asText());
            }
        }

        JsonNode usage = root.path("usage");
        long inputTokens = usage.path("input_tokens").asLong(0)
                + usage.path("cache_creation_input_tokens").asLong(0)
                + usage.path("cache_read_input_tokens").asLong(0);
        long outputTokens = usage.path("output_tokens").asLong(0);

        return new LlmReply(text.toString().trim(), inputTokens, outputTokens);
    }

    /** Uses the retry-after header when the API sends one, otherwise 2s then 4s. */
    private static long retryDelayMillis(HttpResponse<String> response, int attempt) {
        try {
            String header = response.headers().firstValue("retry-after").orElse("");
            if (!header.isBlank()) {
                return Math.min(30_000L, (long) (Double.parseDouble(header.strip()) * 1000));
            }
        } catch (NumberFormatException ignored) {
            // fall through to the default wait
        }
        return 2000L * attempt;
    }

    /** Pulls the API's own error type and message out of an error body, if it has one. */
    private String errorDetail(String body) {
        try {
            JsonNode error = objectMapper.readTree(body).path("error");
            String type = error.path("type").asText("");
            String message = error.path("message").asText("");
            if (type.isEmpty() && message.isEmpty()) return "";
            return " (" + type + ": " + message + ")";
        } catch (Exception e) {
            return "";
        }
    }
}
