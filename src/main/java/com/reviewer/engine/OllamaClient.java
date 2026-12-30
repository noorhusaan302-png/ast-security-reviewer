package com.reviewer.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

public class OllamaClient implements LlmClient {
    public static final String DEFAULT_MODEL = "qwen2.5-coder:1.5b";
    private static final String OLLAMA_URL = "http://localhost:11434/api/generate";
    /** Generous, because a small local model rewriting a whole file is slow. */
    private static final Duration REQUEST_TIMEOUT = Duration.ofMinutes(5);
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final String modelName;
    private final String url;

    public OllamaClient(String modelName) {
        this(modelName, OLLAMA_URL);
    }

    /** Lets tests point the client at a local mock server. */
    public OllamaClient(String modelName, String url) {
        this.modelName = modelName;
        this.url = url;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
        this.objectMapper = new ObjectMapper();
    }

    @Override
    public String provider() {
        return "ollama";
    }

    @Override
    public String model() {
        return modelName;
    }

    @Override
    public LlmReply complete(String prompt) throws Exception {
        Map<String, Object> requestBody = Map.of(
            "model", this.modelName,
            "prompt", prompt,
            "stream", false
        );

        String jsonPayload = objectMapper.writeValueAsString(requestBody);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(REQUEST_TIMEOUT)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            throw new RuntimeException("Ollama API failed with status code: " + response.statusCode());
        }

        JsonNode root = objectMapper.readTree(response.body());
        // Ollama reports the prompt and answer sizes as prompt_eval_count and eval_count
        JsonNode answer = root == null ? null : root.get("response");
        if (answer == null || !answer.isTextual() || answer.asText().isBlank()) {
            throw new IllegalStateException("Ollama returned an empty or invalid response");
        }
        return new LlmReply(
            answer.asText().trim(),
            root.path("prompt_eval_count").asLong(0),
            root.path("eval_count").asLong(0));
    }
}
