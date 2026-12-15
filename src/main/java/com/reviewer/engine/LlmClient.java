package com.reviewer.engine;

import com.reviewer.visitors.Rules;

/**
 * A model that can be asked for a fix. OllamaClient (local, the default) and
 * AnthropicClient (Claude API) both implement it, so the rest of the code does not
 * care which one is in use. Pick one with LlmClients.fromEnv().
 */
public interface LlmClient {

    /** Short backend name: "ollama", "anthropic" or "mock". */
    String provider();

    String model();

    /** Sends one prompt and returns the answer with its token usage. */
    LlmReply complete(String prompt) throws Exception;

    /** Asks for a corrected version of one flagged snippet. */
    default String getFix(String ruleName, String codeSnippet) throws Exception {
        return complete(fixPrompt(ruleName, codeSnippet)).text().trim();
    }

    static String fixPrompt(String ruleName, String codeSnippet) {
        return """
            You are an automated Java code remediation tool.
            Issue: %s
            How to fix it: %s
            Flawed Code:
            %s

            Instruction:
            Provide ONLY the corrected Java code snippet that fixes this issue.
            Do not include explanations. Do not include markdown code fences (like ```java). Output pure Java code only.
            """.formatted(ruleName, Rules.fixHint(ruleName), codeSnippet);
    }
}
