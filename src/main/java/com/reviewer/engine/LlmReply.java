package com.reviewer.engine;

/** What a model answered, plus the token counts the backend reported (0 when it reports none). */
public record LlmReply(String text, long inputTokens, long outputTokens) {}
