package com.tkrcet.honeygraph.correlation.model;

public enum ComparisonState {
    /** Comparable and identical. */
    MATCH,
    /** Comparable and partly overlapping. */
    PARTIAL,
    /** Comparable and nothing in common. */
    MISMATCH,
    /** At least one session lacks the information: neither positive nor negative evidence. */
    NOT_COMPARABLE;

    public static ComparisonState of(double similarity, boolean comparable) {
        if (!comparable) {
            return NOT_COMPARABLE;
        }
        return similarity >= 1.0 ? MATCH : similarity <= 0.0 ? MISMATCH : PARTIAL;
    }
}
