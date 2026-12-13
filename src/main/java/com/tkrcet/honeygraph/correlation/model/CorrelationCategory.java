package com.tkrcet.honeygraph.correlation.model;

/**
 * Category of an evaluated candidate pair, defined by how often an unrelated baseline pair reaches at
 * least the same evidence (the empirical p-value).
 */
public enum CorrelationCategory {
    HIGH, MEDIUM, LOW,
    /** Evaluated candidate whose evidence is common among unrelated pairs: not a correlation. */
    INSUFFICIENT;

    public boolean isCorrelation() {
        return this != INSUFFICIENT;
    }
}
