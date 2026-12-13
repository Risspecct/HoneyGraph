package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.correlation.CorrelationQueryService;
import com.tkrcet.honeygraph.correlation.CorrelationQueryService.Page;
import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.correlation.ScoringModel;
import com.tkrcet.honeygraph.correlation.ValidationService;
import com.tkrcet.honeygraph.correlation.model.AnalysisSummary;
import com.tkrcet.honeygraph.correlation.model.CandidateSignal;
import com.tkrcet.honeygraph.correlation.model.CorrelationCategory;
import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.Provenance.Scope;
import com.tkrcet.honeygraph.dataset.DatasetService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "Behavioural correlation", description = "Session-to-session correlations, candidates and the scoring "
        + "model. Separate from the weighted Jaccard similarity of attacker graph neighbourhoods.")
public class CorrelationController {

    private final CorrelationQueryService queries;
    private final CorrelationService correlations;
    private final ValidationService validation;
    private final DatasetService jobs;

    public CorrelationController(CorrelationQueryService queries, CorrelationService correlations,
                                 ValidationService validation, DatasetService jobs) {
        this.queries = queries;
        this.correlations = correlations;
        this.validation = validation;
        this.jobs = jobs;
    }

    @GetMapping("/correlations")
    @Operation(summary = "Behavioural correlations, strongest first (candidates that did not qualify are excluded)")
    public Page list(@RequestParam(required = false) Scope scope,
                     @RequestParam(required = false) CorrelationCategory category,
                     @RequestParam(defaultValue = "0") double minScore,
                     @RequestParam(required = false) CandidateSignal signal,
                     @RequestParam(required = false) Set<FeatureType> evidence,
                     @RequestParam(required = false) String honeypot,
                     @RequestParam(required = false) String q,
                     @RequestParam(defaultValue = "0") int hours,
                     @RequestParam(defaultValue = "0") int offset,
                     @RequestParam(defaultValue = "50") int limit) {
        return queries.list(new CorrelationQueryService.Query(scope, false, category, minScore, signal, evidence,
                honeypot, q, null, hours, offset, limit));
    }

    @GetMapping("/candidates")
    @Operation(summary = "All evaluated candidate pairs, including those that did not qualify as correlations")
    public Page candidates(@RequestParam(required = false) Scope scope,
                           @RequestParam(required = false) CorrelationCategory category,
                           @RequestParam(required = false) CandidateSignal signal,
                           @RequestParam(required = false) String q,
                           @RequestParam(defaultValue = "0") int offset,
                           @RequestParam(defaultValue = "50") int limit) {
        return queries.list(new CorrelationQueryService.Query(scope, true, category, 0, signal, null, null, q, null,
                0, offset, limit));
    }

    @GetMapping("/correlations/summary")
    @Operation(summary = "Statistics of the latest analysis")
    public Map<String, Object> summary(@RequestParam(required = false) Scope scope) {
        Scope effective = queries.scope(scope);
        AnalysisSummary summary = correlations.analysis(effective).summary();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("scope", effective);
        m.put("sessions", correlations.sessionCount(effective));
        m.put("stale", correlations.isStale(effective));
        m.put("analysis", summary);
        return m;
    }

    @PostMapping("/correlations/analyze")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @Operation(summary = "Start a background job that recalculates candidates and correlations")
    public Object analyze(@RequestParam(required = false) Scope scope) {
        return jobs.view(jobs.analyze(queries.scope(scope)));
    }

    @GetMapping("/correlations/model")
    @Operation(summary = "How scores are calculated, with the current settings")
    public Map<String, Object> model() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("version", ScoringModel.VERSION);
        m.put("settings", correlations.settings());
        m.put("features", Arrays.stream(FeatureType.values()).map(f -> Map.of("feature", f, "label", f.label(),
                "family", f.family(), "method", f.method())).toList());
        m.put("method", List.of(
                "A feature that agrees is worth -log2(p) bits, p being the share of random non-candidate pairs that agree at least as strongly.",
                "Mismatching and non-comparable features are worth no bits; empty data is never evidence.",
                "Only the strongest feature of each family counts, so dependent features are not counted twice.",
                "score = bits / most bits the model can observe; agreement = bits / most bits attainable from the comparable features.",
                "The category comes from the share of unrelated pairs with at least as many bits (HIGH, MEDIUM, LOW significance levels)."));
        m.put("limitation", "There is no labelled ground truth. A correlation says the shared behaviour is unusual, "
                + "not that the sessions belong to the same attacker.");
        return m;
    }

    @GetMapping("/correlations/validation")
    @Operation(summary = "Latest real-data analysis beside the earlier research results")
    public Map<String, Object> validation() {
        return validation.compare();
    }

    @GetMapping("/correlations/graph")
    @Operation(summary = "Explorer graph around a session (layer: all | behavioural | entity)")
    public Map<String, Object> graph(@RequestParam String sessionId,
                                     @RequestParam(defaultValue = "all") String layer,
                                     @RequestParam(defaultValue = "0") double minScore) {
        return queries.graph(sessionId, !"entity".equals(layer), !"behavioural".equals(layer), minScore);
    }

    @GetMapping("/correlations/{id}")
    @Operation(summary = "A correlation with per-feature similarities, comparability and evidence")
    public Map<String, Object> detail(@PathVariable String id) {
        return queries.detail(id);
    }

    @GetMapping("/correlations/{id}/export")
    @Operation(summary = "Download the evidence of a correlation as JSON")
    public ResponseEntity<Map<String, Object>> export(@PathVariable String id) {
        Map<String, Object> detail = queries.detail(id);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=" + queries.find(id).id() + ".json")
                .body(detail);
    }
}
