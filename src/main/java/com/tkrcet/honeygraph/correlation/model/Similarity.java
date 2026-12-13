package com.tkrcet.honeygraph.correlation.model;

import java.util.Arrays;

/**
 * Similarity of two sessions. A feature that is not comparable is stored as {@code NaN} so that it can
 * never be mistaken for agreement or disagreement.
 */
public record Similarity(double[] values, long temporalDistanceSeconds) {

    public boolean comparable(FeatureType f) {
        return !Double.isNaN(values[f.ordinal()]);
    }

    /** The similarity in [0,1], or {@code NaN} when not comparable. */
    public double value(FeatureType f) {
        return values[f.ordinal()];
    }

    public ComparisonState state(FeatureType f) {
        return ComparisonState.of(value(f), comparable(f));
    }

    public int comparableCount() {
        return (int) Arrays.stream(values).filter(v -> !Double.isNaN(v)).count();
    }
}
