package com.reviewer.eval;

import java.util.Map;
import java.util.Optional;

/**
 * Published API prices, used to turn token counts into dollars.
 * Copied from the pricing page on the date below. Check the page before trusting a cost figure;
 * --input-price and --output-price override these.
 */
public final class ModelPricing {

    private ModelPricing() {}

    public static final String SOURCE_URL = "https://platform.claude.com/docs/en/about-claude/pricing";
    public static final String RETRIEVED = "2026-12-12";

    /** Dollars per million tokens. */
    public record Price(double inputPerMTok, double outputPerMTok, String source) {
        public double cost(long inputTokens, long outputTokens) {
            return (inputTokens * inputPerMTok + outputTokens * outputPerMTok) / 1_000_000.0;
        }
    }

    public static final Price FREE_LOCAL = new Price(0, 0, "runs locally, no API charge");

    private static final Map<String, Price> ANTHROPIC = Map.of(
        "claude-fable-5-2", listed(8.00, 40.00),
        "claude-opus-5-5", listed(4.00, 20.00),
        "claude-sonnet-5-5", listed(2.00, 10.00),
        // Haiku 5.5 costs more for prompts over 100,000 tokens. Prompts here are a few hundred.
        "claude-haiku-5-5", listed(0.10, 0.50)
    );

    private static Price listed(double input, double output) {
        return new Price(input, output, SOURCE_URL + " (read " + RETRIEVED + ")");
    }

    /** Empty when the model is not in the table, so the caller can refuse to run without a spend cap. */
    public static Optional<Price> forModel(String provider, String model) {
        if (!"anthropic".equals(provider)) return Optional.of(FREE_LOCAL);
        return Optional.ofNullable(ANTHROPIC.get(model));
    }
}
