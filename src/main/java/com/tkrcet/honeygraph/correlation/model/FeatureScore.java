package com.tkrcet.honeygraph.correlation.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * Per-feature outcome of a scored pair.
 *
 * @param similarity      null when not comparable
 * @param bits            -log2 of the share of baseline pairs agreeing at least this strongly
 * @param baselineAtLeast that share, null when the feature contributes nothing
 * @param counted         true when this feature supplied its family's evidence
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record FeatureScore(FeatureType feature, ComparisonState state, Double similarity, double bits,
                           Double baselineAtLeast, boolean counted) {
}
