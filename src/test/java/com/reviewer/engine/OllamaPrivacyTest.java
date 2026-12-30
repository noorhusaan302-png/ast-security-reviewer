package com.reviewer.engine;

import com.reviewer.service.ReviewService;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class OllamaPrivacyTest {
    @Test void noModelUnlessProviderIsConfiguredAndMalformedResponseIsRejected() throws Exception {
        if (System.getenv("LLM_PROVIDER") == null) {
            assertNull(LlmClients.fromEnvIfConfigured());
            var results = new ReviewService().reviewSourceCode(
                "class T { void f(String x) { db.executeQuery(\"SELECT \" + x); } }");
            assertFalse(results.getFirst().isValid());
            assertFalse(results.getFirst().suggestedFix().contains("executeQuery"));
        }
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/generate", exchange -> {
            try (exchange) {
                exchange.getRequestBody().readAllBytes();
                byte[] bytes = "{\"response\":42}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
            }
        });
        server.start();
        try {
            var client = new OllamaClient("mock",
                "http://127.0.0.1:" + server.getAddress().getPort() + "/api/generate");
            assertThrows(IllegalStateException.class, () -> client.complete("p"));
        } finally {
            server.stop(0);
        }
    }
}
