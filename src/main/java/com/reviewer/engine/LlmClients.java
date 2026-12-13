package com.reviewer.engine;

import java.util.function.Function;

/**
 * Chooses the model backend from environment variables.
 *
 *   LLM_PROVIDER       ollama (default) or anthropic
 *   OLLAMA_MODEL       local model name, default qwen2.5-coder:1.5b
 *   ANTHROPIC_API_KEY  required when LLM_PROVIDER=anthropic
 *   ANTHROPIC_MODEL    Claude model ID, default claude-sonnet-5-5
 *   ANTHROPIC_WORKSPACE_ID  only needed for API keys scoped to a whole organization
 */
public final class LlmClients {

    private LlmClients() {}

    public static LlmClient fromEnv() {
        return create(System::getenv);
    }

    /** Takes the lookup as a function so tests can pass their own values. */
    public static LlmClient create(Function<String, String> env) {
        String provider = orDefault(env.apply("LLM_PROVIDER"), "ollama").toLowerCase();
        switch (provider) {
            case "ollama":
                return new OllamaClient(orDefault(env.apply("OLLAMA_MODEL"), OllamaClient.DEFAULT_MODEL));
            case "anthropic":
            case "claude":
                String apiKey = env.apply("ANTHROPIC_API_KEY");
                if (apiKey == null || apiKey.isBlank()) {
                    throw new IllegalStateException("LLM_PROVIDER=anthropic needs ANTHROPIC_API_KEY to be set");
                }
                return new AnthropicClient(
                        apiKey,
                        orDefault(env.apply("ANTHROPIC_MODEL"), AnthropicClient.DEFAULT_MODEL),
                        AnthropicClient.DEFAULT_BASE_URL,
                        AnthropicClient.DEFAULT_MAX_TOKENS,
                        env.apply("ANTHROPIC_WORKSPACE_ID"));
            default:
                throw new IllegalStateException("Unknown LLM_PROVIDER '" + provider + "'. Use ollama or anthropic.");
        }
    }

    private static String orDefault(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value.strip();
    }
}
