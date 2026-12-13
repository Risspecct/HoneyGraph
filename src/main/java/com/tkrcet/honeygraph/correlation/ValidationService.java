package com.tkrcet.honeygraph.correlation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.correlation.model.AnalysisSummary;
import com.tkrcet.honeygraph.correlation.model.CandidateSignal;
import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.Provenance.Scope;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

/** Sets the latest analysis of real data beside the earlier research results. It never adjusts either. */
@Service
public class ValidationService {

    private final CorrelationService correlations;
    private final JsonNode reference;

    public ValidationService(CorrelationService correlations, ObjectMapper mapper) {
        this.correlations = correlations;
        try (InputStream in = new ClassPathResource("reference-results.json").getInputStream()) {
            this.reference = mapper.readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public Map<String, Object> compare() {
        AnalysisSummary s = correlations.analysis(Scope.REAL).summary();
        List<Map<String, Object>> rows = new ArrayList<>();
        row(rows, "Reconstructed sessions", reference.get("sessions"), s == null ? null : (double) s.sessions());
        row(rows, "Unique candidate pairs", reference.get("uniqueCandidatePairs"),
                s == null ? null : (double) s.candidatePairs());
        row(rows, "Total possible pairs", reference.get("totalPossiblePairs"),
                s == null ? null : (double) s.totalPossiblePairs());
        for (CandidateSignal signal : CandidateSignal.values()) {
            row(rows, "Signal pairs before deduplication: " + signal,
                    reference.at("/signalPairsBeforeDedup/" + signal),
                    s == null ? null : (double) s.signalPairsBeforeDedup().getOrDefault(signal, 0L));
        }
        for (FeatureType f : FeatureType.values()) {
            JsonNode expected = reference.at("/featureMeans/" + f);
            if (expected.isMissingNode()) {
                continue;
            }
            AnalysisSummary.FeatureStats stats = s == null ? null
                    : s.features().stream().filter(x -> x.feature() == f).findFirst().orElse(null);
            row(rows, f.label() + " mean, candidates", expected.get("candidate"),
                    stats == null ? null : stats.candidateMean());
            row(rows, f.label() + " mean, non-candidates", expected.get("baseline"),
                    stats == null ? null : stats.baselineMean());
        }
        row(rows, "Temporal median seconds, candidates", reference.get("candidateTemporalMedianSeconds"),
                s == null ? null : s.candidateTemporalMedianSeconds());
        row(rows, "Temporal median seconds, non-candidates", reference.get("baselineTemporalMedianSeconds"),
                s == null ? null : s.baselineTemporalMedianSeconds());

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("description", reference.get("description").asText());
        m.put("analysed", s != null);
        // figures from a different dataset are shown but are not a validation of the pipeline
        m.put("comparableDataset", s != null && Math.abs(s.sessions() - reference.get("sessions").asLong())
                <= reference.get("sessions").asLong() * 0.05);
        m.put("includeTtyLogHashes", correlations.settings().includeTtyLogHashes());
        m.put("rows", rows);
        return m;
    }

    private static void row(List<Map<String, Object>> rows, String metric, JsonNode expected, Double observed) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("metric", metric);
        m.put("reference", expected.numberValue());
        m.put("observed", observed);
        m.put("difference", observed == null ? null : observed - expected.asDouble());
        rows.add(m);
    }
}
