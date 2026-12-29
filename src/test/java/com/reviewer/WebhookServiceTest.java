package com.reviewer;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;

/** Exercises the running HTTP service, including restart and downstream failure. */
class WebhookServiceTest {
    private static final String SECRET = "test-only-secret";
    private final HttpClient http = HttpClient.newHttpClient();
    private ConfigurableApplicationContext application;
    private HttpServer github;
    private String base;

    @AfterEach void stop() {
        if (application != null) application.close();
        if (github != null) github.stop(0);
    }

    private void start(Path replay, String secret, String... extra) {
        var args = new ArrayList<String>();
        args.add("--server.port=0");
        args.add("--server.address=127.0.0.1");
        args.add("--github.webhook.secret=" + secret);
        args.add("--reviewer.replay-dir=" + replay);
        args.addAll(java.util.List.of(extra));
        application = SpringApplication.run(Application.class, args.toArray(String[]::new));
        base = "http://127.0.0.1:" + application.getEnvironment().getProperty("local.server.port");
    }

    private HttpResponse<String> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(base + path)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String body, String signature) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + "/api/webhook/github"))
            .header("X-GitHub-Event", "pull_request").POST(HttpRequest.BodyPublishers.ofString(body));
        if (signature != null) request.header("X-Hub-Signature-256", signature);
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String sign(String body) throws Exception {
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return "sha256=" + HexFormat.of().formatHex(mac.doFinal(body.getBytes(StandardCharsets.UTF_8)));
    }

    private static String payload(int number) {
        return "{\"number\":" + number + ",\"repository\":{\"full_name\":\"o/r\"},\"pull_request\":{\"head\":{\"sha\":\""
            + "a".repeat(40) + "\"}},\"source_code\":\"class T { void q(java.sql.Statement s, String SENTINEL) throws Exception "
            + "{ s.execute(\\\"SELECT \\\" + SENTINEL); } }\"}";
    }

    @Test void authenticatesAndNeverEchoesSource(@TempDir Path replay) throws Exception {
        start(replay, SECRET);
        String body = payload(1);
        assertEquals(401, post(body, null).statusCode());
        assertEquals(401, post(body, "sha256=" + "0".repeat(64)).statusCode());
        var accepted = post(body, sign(body));
        assertEquals(200, accepted.statusCode());
        assertTrue(accepted.body().contains("\"findingsCount\":1"));
        assertTrue(accepted.body().contains("\"analysisComplete\":true"));
        assertFalse(accepted.body().contains("SENTINEL"));
        assertEquals(413, post("x".repeat(1024 * 1024 + 1), sign("x")).statusCode());
        assertTrue(get("/metrics").body().contains("reviewer_webhook_requests_total{status=\"401\"} 2"));
    }

    @Test void acceptsConcurrentCopiesOfOneDeliveryOnceAndRemembersItAcrossRestart(@TempDir Path replay) throws Exception {
        start(replay, SECRET);
        String body = payload(2), signature = sign(body);
        var accepted = new AtomicInteger();
        IntStream.range(0, 40).parallel().forEach(i -> {
            try {
                int status = post(body, signature).statusCode();
                if (status == 200) accepted.incrementAndGet();
                else assertTrue(status == 409 || status == 503, "unexpected " + status);
            } catch (Exception e) { throw new AssertionError(e); }
        });
        assertEquals(1, accepted.get());
        application.close();
        start(replay, SECRET);
        assertEquals(409, post(body, signature).statusCode());
    }

    @Test void readinessReflectsSecretAndStorage(@TempDir Path replay) throws Exception {
        start(replay, "");
        assertEquals(200, get("/healthz").statusCode());
        assertEquals(503, get("/readyz").statusCode());
        application.close();
        Path notADirectory = Files.writeString(replay.resolve("file"), "x");
        start(notADirectory, SECRET);
        assertEquals(503, get("/readyz").statusCode());
        assertEquals(503, post(payload(3), sign(payload(3))).statusCode());
        application.close();
        start(replay.resolve("store"), SECRET);
        assertEquals(200, get("/readyz").statusCode());
    }

    @Test void failedGitHubPostCanBeRedelivered(@TempDir Path replay) throws Exception {
        var calls = new AtomicInteger();
        github = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        github.createContext("/", exchange -> {
            exchange.sendResponseHeaders(calls.incrementAndGet() == 1 ? 500 : 201, -1);
            exchange.close();
        });
        github.start();
        start(replay, SECRET, "--github.token=test-token", "--github.review.allowed-repository=o/r",
            "--github.api-url=http://127.0.0.1:" + github.getAddress().getPort());
        String body = payload(4), signature = sign(body);
        assertEquals(502, post(body, signature).statusCode());
        var retried = post(body, signature);
        assertEquals(200, retried.statusCode());
        assertTrue(retried.body().contains("\"githubReview\":\"POSTED\""));
        assertEquals(409, post(body, signature).statusCode());
        assertEquals(2, calls.get());
    }
}
