package com.tkrcet.honeygraph.correlation.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * An evaluated candidate pair. It is a behavioural correlation only when
 * {@link CorrelationCategory#isCorrelation()} holds.
 *
 * @param score        share of the strongest evidence the model can observe, 0..1
 * @param agreement    share of the strongest evidence attainable from the comparable features, 0..1
 * @param coverage     number of comparable features
 * @param evidenceBits summed evidence across feature families
 * @param pValue       share of unrelated baseline pairs with at least this much evidence
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record PairResult(String id, String sessionA, String sessionB, double score, double agreement, int coverage,
                         double evidenceBits, double pValue, CorrelationCategory category, Set<CandidateSignal> signals,
                         List<FeatureScore> features, List<String> evidence, long temporalDistanceSeconds,
                         String modelVersion, Instant analyzedAt, Provenance.Scope scope) {

    public String other(String sessionId) {
        return sessionA.equals(sessionId) ? sessionB : sessionA;
    }

    public boolean correlated() {
        return category.isCorrelation();
    }
}
