package com.reviewer.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

public class OllamaClient {
    private static final String OLLAMA_URL = "http://localhost:11434/api/generate";
    private final URI endpoint;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final String modelName;

    public OllamaClient(String modelName) {
        this(modelName, URI.create(OLLAMA_URL));
    }

    OllamaClient(String modelName, URI endpoint) {
        this.endpoint = endpoint;
        this.modelName = modelName;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Compatibility entry point for generic guidance. Source is deliberately
     * excluded from the request, including source attached to SQL findings.
     */
    public String getFix(String ruleName, String unusedSource) throws Exception {
        if (!"SQL_INJECTION_RISK".equals(ruleName)) {
            throw new IllegalArgumentException("No model guidance is available for this rule");
        }
        String prompt = """
            Give generic Java JDBC guidance for a possible dynamic SQL finding.
            Explain binding data values using PreparedStatement and validating
            dynamic identifiers with an allowlist. Provide plain text guidance.
            """;

        Map<String, Object> requestBody = Map.of(
            "model", this.modelName,
            "prompt", prompt,
            "stream", false,
            "options", Map.of("num_predict", 256)
        );

        String jsonPayload = objectMapper.writeValueAsString(requestBody);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(endpoint)
                .timeout(Duration.ofSeconds(60))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            throw new RuntimeException("Ollama API failed with status code: " + response.statusCode());
        }

        JsonNode root = objectMapper.readTree(response.body());
        JsonNode answer = root == null ? null : root.get("response");
        if (answer == null || !answer.isTextual() || answer.asText().isBlank()) {
            throw new IllegalStateException("Ollama returned an empty or invalid response");
        }
        return answer.asText().trim();
    }
}
