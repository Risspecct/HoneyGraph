package com.tkrcet.honeygraph.correlation.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/** Statistics of one analysis run, used by the dashboard and to validate against earlier research. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record AnalysisSummary(
        Provenance.Scope scope,
        String modelVersion,
        Instant analyzedAt,
        long durationMs,
        int sessions,
        long totalPossiblePairs,
        long candidatePairs,
        Map<CandidateSignal, Long> signalPairsBeforeDedup,
        Map<CandidateSignal, Long> uniquePairsBySignal,
        int maxFeatureFrequency,
        boolean includeTtyLogHashes,
        int baselinePairs,
        long baselineSeed,
        boolean calibrated,
        Map<CorrelationCategory, Long> categories,
        long correlatedPairs,
        List<FeatureStats> features,
        Double candidateTemporalMedianSeconds,
        Double baselineTemporalMedianSeconds,
        List<String> warnings) {

    /** Means are taken over comparable pairs only and are null when no pair was comparable. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record FeatureStats(FeatureType feature, Double candidateMean, long candidateComparable,
                               Double baselineMean, long baselineComparable, double fullMatchBits) {
    }
}
