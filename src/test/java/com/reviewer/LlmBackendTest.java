package com.reviewer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.reviewer.engine.AnthropicClient;
import com.reviewer.engine.LlmClient;
import com.reviewer.engine.LlmClients;
import com.reviewer.engine.LlmReply;
import com.reviewer.engine.OllamaClient;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The model backends, tested against a mock HTTP server on localhost. No real API is called. */
public class LlmBackendTest {

    private static final String FAKE_KEY = "test-key-not-real";
    private static final ObjectMapper JSON = new ObjectMapper();

    /** One canned HTTP answer. */
    private record Canned(int status, String body, Map<String, String> headers) {
        Canned(int status, String body) {
            this(status, body, Map.of());
        }
    }

    /** A local server that records each request and replies with the next canned answer. */
    private static final class MockServer implements AutoCloseable {
        final HttpServer server;
        final List<Map<String, String>> headers = new ArrayList<>();
        final List<String> bodies = new ArrayList<>();
        final List<String> paths = new ArrayList<>();
        private final List<Canned> answers;

        MockServer(Canned... canned) throws Exception {
            answers = new ArrayList<>(List.of(canned));
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", this::handle);
            server.start();
        }

        private synchronized void handle(HttpExchange exchange) throws java.io.IOException {
            Map<String, String> seen = new HashMap<>();
            exchange.getRequestHeaders().forEach((k, v) -> seen.put(k.toLowerCase(), v.get(0)));
            headers.add(seen);
            paths.add(exchange.getRequestURI().getPath());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));

            Canned answer = answers.size() > 1 ? answers.remove(0) : answers.get(0);
            answer.headers().forEach((k, v) -> exchange.getResponseHeaders().add(k, v));
            byte[] bytes = answer.body().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(answer.status(), bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        }

        String url() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    private static AnthropicClient claude(MockServer server) {
        return new AnthropicClient(FAKE_KEY, "claude-sonnet-5-5", server.url(), 1024, null);
    }

    private static final String MESSAGE_OK = """
        {"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-5-5",
         "content":[{"type":"text","text":"  ps.setString(1, userInput);  "}],
         "stop_reason":"end_turn","usage":{"input_tokens":120,"output_tokens":45}}
        """;

    // ---------- Anthropic ----------

    @Test void anthropic_SendsMessagesRequestWithKeyAndVersionHeaders() throws Exception {
        try (MockServer server = new MockServer(new Canned(200, MESSAGE_OK))) {
            claude(server).complete("fix this");

            assertEquals("/v1/messages", server.paths.get(0));
            Map<String, String> h = server.headers.get(0);
            assertEquals(FAKE_KEY, h.get("x-api-key"));
            assertEquals(AnthropicClient.API_VERSION, h.get("anthropic-version"));
            assertEquals("application/json", h.get("content-type"));
            assertFalse(h.containsKey("anthropic-workspace-id"));

            JsonNode body = JSON.readTree(server.bodies.get(0));
            assertEquals("claude-sonnet-5-5", body.path("model").asText());
            assertEquals(1024, body.path("max_tokens").asInt());
            assertEquals(1, body.path("messages").size());
            assertEquals("user", body.path("messages").get(0).path("role").asText());
            assertEquals("fix this", body.path("messages").get(0).path("content").asText());
            assertFalse(server.bodies.get(0).contains(FAKE_KEY), "the key belongs in a header, never in the body");
        }
    }

    @Test void anthropic_ReturnsTextAndTokenUsage() throws Exception {
        try (MockServer server = new MockServer(new Canned(200, MESSAGE_OK))) {
            LlmReply reply = claude(server).complete("fix this");

            assertEquals("ps.setString(1, userInput);", reply.text());
            assertEquals(120L, reply.inputTokens());
            assertEquals(45L, reply.outputTokens());
        }
    }

    @Test void anthropic_JoinsTextBlocksAndSkipsOtherBlocks() throws Exception {
        String body = """
            {"content":[{"type":"thinking","thinking":"let me think"},
                        {"type":"text","text":"int a = 1;"},
                        {"type":"text","text":"\\nint b = 2;"}],
             "usage":{"input_tokens":10,"output_tokens":20,"cache_read_input_tokens":5}}
            """;
        try (MockServer server = new MockServer(new Canned(200, body))) {
            LlmReply reply = claude(server).complete("p");

            assertEquals("int a = 1;\nint b = 2;", reply.text());
            assertEquals(15L, reply.inputTokens(), "cached input tokens are counted too");
        }
    }

    @Test void anthropic_GetFixUsesTheSharedPrompt() throws Exception {
        try (MockServer server = new MockServer(new Canned(200, MESSAGE_OK))) {
            String fix = claude(server).getFix("SQL_INJECTION_RISK", "stmt.executeQuery(q + userInput)");

            assertEquals("ps.setString(1, userInput);", fix);
            String prompt = JSON.readTree(server.bodies.get(0)).path("messages").get(0).path("content").asText();
            assertEquals(LlmClient.fixPrompt("SQL_INJECTION_RISK", "stmt.executeQuery(q + userInput)"), prompt);
        }
    }

    @Test void anthropic_ErrorStatus_ThrowsWithoutLeakingTheKey() throws Exception {
        String body = "{\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"invalid x-api-key\"}}";
        try (MockServer server = new MockServer(new Canned(401, body))) {
            RuntimeException e = assertThrows(RuntimeException.class, () -> claude(server).complete("p"));

            assertTrue(e.getMessage().contains("401"));
            assertTrue(e.getMessage().contains("authentication_error"));
            assertFalse(e.getMessage().contains(FAKE_KEY));
            assertEquals(1, server.bodies.size(), "a 401 is not retried");
        }
    }

    @Test void anthropic_RateLimited_RetriesAndSucceeds() throws Exception {
        try (MockServer server = new MockServer(
                new Canned(429, "{\"error\":{\"type\":\"rate_limit_error\",\"message\":\"slow down\"}}",
                        Map.of("retry-after", "0")),
                new Canned(200, MESSAGE_OK))) {
            LlmReply reply = claude(server).complete("p");

            assertEquals("ps.setString(1, userInput);", reply.text());
            assertEquals(2, server.bodies.size());
        }
    }

    @Test void anthropic_SendsWorkspaceHeaderWhenGiven() throws Exception {
        try (MockServer server = new MockServer(new Canned(200, MESSAGE_OK))) {
            new AnthropicClient(FAKE_KEY, "claude-sonnet-5-5", server.url(), 1024, "wrkspc_test").complete("p");

            assertEquals("wrkspc_test", server.headers.get(0).get("anthropic-workspace-id"));
        }
    }

    @Test void anthropic_MissingKey_IsRejectedBeforeAnyRequest() {
        assertThrows(IllegalArgumentException.class, () -> new AnthropicClient("", "claude-sonnet-5-5"));
        assertThrows(IllegalArgumentException.class, () -> new AnthropicClient(null, "claude-sonnet-5-5"));
    }

    // ---------- Ollama ----------

    @Test void ollama_SendsTheSameRequestAsBeforeAndTrimsTheAnswer() throws Exception {
        String body = "{\"response\":\"  int total = a + b;\\n\",\"prompt_eval_count\":31,\"eval_count\":9}";
        try (MockServer server = new MockServer(new Canned(200, body))) {
            OllamaClient ollama = new OllamaClient("qwen2.5-coder:1.5b", server.url() + "/api/generate");

            String fix = ollama.getFix("HARDCODED_SECRET", "String password = \"hunter2\";");

            assertEquals("int total = a + b;", fix);
            assertEquals("/api/generate", server.paths.get(0));
            JsonNode sent = JSON.readTree(server.bodies.get(0));
            assertEquals("qwen2.5-coder:1.5b", sent.path("model").asText());
            assertFalse(sent.path("stream").asBoolean(true));
            assertEquals(LlmClient.fixPrompt("HARDCODED_SECRET", "String password = \"hunter2\";"),
                    sent.path("prompt").asText());
            assertEquals(3, sent.size(), "only model, prompt and stream are sent");
        }
    }

    @Test void ollama_ReportsTokenCounts() throws Exception {
        String body = "{\"response\":\"ok\",\"prompt_eval_count\":31,\"eval_count\":9}";
        try (MockServer server = new MockServer(new Canned(200, body))) {
            LlmReply reply = new OllamaClient("m", server.url() + "/api/generate").complete("p");

            assertEquals(31L, reply.inputTokens());
            assertEquals(9L, reply.outputTokens());
        }
    }

    @Test void ollama_ErrorStatus_Throws() throws Exception {
        try (MockServer server = new MockServer(new Canned(500, "boom"))) {
            RuntimeException e = assertThrows(RuntimeException.class,
                    () -> new OllamaClient("m", server.url() + "/api/generate").complete("p"));
            assertTrue(e.getMessage().contains("500"));
        }
    }

    // ---------- choosing a backend ----------

    private static LlmClient fromEnv(Map<String, String> env) {
        return LlmClients.create(env::get);
    }

    @Test void provider_DefaultsToOllamaWithTheSameModelAsBefore() {
        LlmClient client = fromEnv(Map.of());
        assertTrue(client instanceof OllamaClient);
        assertEquals("ollama", client.provider());
        assertEquals("qwen2.5-coder:1.5b", client.model());
    }

    @Test void provider_OllamaModelCanBeChanged() {
        assertEquals("qwen2.5-coder:7b", fromEnv(Map.of("OLLAMA_MODEL", "qwen2.5-coder:7b")).model());
    }

    @Test void provider_Anthropic_UsesKeyAndModelFromEnv() {
        LlmClient client = fromEnv(Map.of("LLM_PROVIDER", "anthropic", "ANTHROPIC_API_KEY", FAKE_KEY));
        assertTrue(client instanceof AnthropicClient);
        assertEquals("anthropic", client.provider());
        assertEquals(AnthropicClient.DEFAULT_MODEL, client.model());

        LlmClient other = fromEnv(Map.of("LLM_PROVIDER", "Anthropic", "ANTHROPIC_API_KEY", FAKE_KEY,
                "ANTHROPIC_MODEL", "claude-haiku-5-5"));
        assertEquals("claude-haiku-5-5", other.model());
    }

    @Test void provider_AnthropicWithoutKey_FailsWithAClearMessage() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> fromEnv(Map.of("LLM_PROVIDER", "anthropic")));
        assertTrue(e.getMessage().contains("ANTHROPIC_API_KEY"));
    }

    @Test void provider_Unknown_IsRejected() {
        assertThrows(IllegalStateException.class, () -> fromEnv(Map.of("LLM_PROVIDER", "gpt")));
    }
}
