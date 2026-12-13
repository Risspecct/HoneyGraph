package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.correlation.CorrelationQueryService;
import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.correlation.model.Provenance.Scope;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import java.time.Instant;
import java.util.NoSuchElementException;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.Severity;
import com.tkrcet.honeygraph.service.GraphQueryService;
import com.tkrcet.honeygraph.model.GraphEdge;
import com.tkrcet.honeygraph.store.GraphRepository;
import com.tkrcet.honeygraph.model.NodeType;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@RestController
@RequestMapping("/api/v1/sessions")
@Tag(name = "Attack sessions", description = "Normalised honeypot sessions mapped to the Cyber Kill Chain")
public class SessionController {

    private final GraphRepository graph;
    private final GraphQueryService queries;

    private final CorrelationQueryService correlation;
    private final CorrelationService behaviours;

    public SessionController(GraphRepository graph, GraphQueryService queries, CorrelationQueryService correlation,
                             CorrelationService behaviours) {
        this.correlation = correlation;
        this.behaviours = behaviours;
        this.graph = graph;
        this.queries = queries;
    }

    @GetMapping
    @Operation(summary = "Most recent sessions, optionally filtered")
    public List<AttackSession> list(@RequestParam(defaultValue = "100") int limit,
                                    @RequestParam(required = false) String honeypot,
                                    @RequestParam(required = false) String ip,
                                    @RequestParam(required = false) Severity severity,
                                    @RequestParam(required = false) String technique,
                                    @RequestParam(defaultValue = "false") boolean withPayload) {
        return graph.sessions(Math.min(Math.max(limit, 1), 1000), s ->
                (honeypot == null || honeypot.isBlank() || honeypot.equals(s.getHoneypotId()))
                        && (ip == null || ip.isBlank() || s.getSrcIp().contains(ip.trim()))
                        && (severity == null || severity == s.getSeverity())
                        && (technique == null || technique.isBlank() || s.getTechniques().contains(technique))
                        && (!withPayload || !s.getDownloads().isEmpty()));
    }

    @GetMapping("/search")
    @Operation(summary = "Search every reconstructed session (id, IP, honeypot, HASSH, SHA-256 or URL), paged")
    public CorrelationQueryService.Page search(@RequestParam(required = false) Scope scope,
                                               @RequestParam(required = false) String q,
                                               @RequestParam(required = false) String honeypot,
                                               @RequestParam(required = false) Boolean loginSuccess,
                                               @RequestParam(defaultValue = "false") boolean withCommands,
                                               @RequestParam(defaultValue = "false") boolean withFiles,
                                               @RequestParam(defaultValue = "false") boolean correlatedOnly,
                                               @RequestParam(defaultValue = "0") int hours,
                                               @RequestParam(defaultValue = "0") int offset,
                                               @RequestParam(defaultValue = "50") int limit) {
        return correlation.sessions(scope, q, honeypot, loginSuccess, withCommands, withFiles, correlatedOnly, hours,
                offset, limit);
    }

    @GetMapping("/{id}/behavior")
    @Operation(summary = "Behavioural features of a session")
    public Map<String, Object> behavior(@PathVariable String id) {
        return correlation.behaviour(id);
    }

    @GetMapping("/{id}/timeline")
    @Operation(summary = "Events of a session in order (passwords are shown only as fingerprints)")
    public Map<String, Object> timeline(@PathVariable String id) {
        SessionBehavior s = behaviours.session(id)
                .orElseThrow(() -> new NoSuchElementException("Unknown session " + id));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sessionId", id);
        m.put("provenance", s.provenance());
        m.put("firstSeen", s.firstSeen());
        m.put("lastSeen", s.lastSeen());
        m.put("closed", s.closed());
        m.put("eventCount", s.events().size());
        m.put("events", s.events().stream().limit(5_000).map(e -> {
            Map<String, Object> event = new LinkedHashMap<>();
            event.put("at", Instant.ofEpochMilli(e.at()));
            event.put("type", e.type());
            event.put("detail", e.detail());
            return event;
        }).toList());
        return m;
    }

    @GetMapping("/{id}/correlations")
    @Operation(summary = "Correlations of a session, strongest first")
    public CorrelationQueryService.Page correlationsOf(@PathVariable String id,
                                                       @RequestParam(defaultValue = "false") boolean includeCandidates,
                                                       @RequestParam(defaultValue = "0") int offset,
                                                       @RequestParam(defaultValue = "50") int limit) {
        SessionBehavior s = behaviours.session(id)
                .orElseThrow(() -> new NoSuchElementException("Unknown session " + id));
        return correlation.list(new CorrelationQueryService.Query(s.provenance().scope(), includeCandidates, null, 0,
                null, null, null, null, id, 0, offset, limit));
    }

    @GetMapping("/{id}")
    @Operation(summary = "Session detail")
    public ResponseEntity<AttackSession> get(@PathVariable String id) {
        return ResponseEntity.of(graph.session(id));
    }

    /**
     * The attack graph of a single session (attack browser view): the attacker, the honeypot and
     * every entity involved, which the UI lays out left-to-right along the kill chain.
     */
    @GetMapping("/{id}/graph")
    @Operation(summary = "Per-attack subgraph for the kill-chain attack browser")
    public ResponseEntity<Map<String, Object>> graph(@PathVariable String id) {
        AttackSession s = graph.session(id).orElse(null);
        if (s == null) {
            return ResponseEntity.notFound().build();
        }
        Set<String> ids = new LinkedHashSet<>();
        ids.add(NodeType.IP.id(s.getSrcIp()));
        ids.add(NodeType.COUNTRY.id(s.getCountryCode()));
        if (s.getAsn() != null) {
            ids.add(NodeType.ASN.id(s.getAsn()));
        }
        ids.add(NodeType.HONEYPOT.id(s.getHoneypotId()));
        ids.add(NodeType.SERVICE.id(s.getService()));
        s.getCredentials().stream().distinct().limit(12).forEach(c -> ids.add(NodeType.CREDENTIAL.id(c)));
        s.getTechniques().forEach(t -> ids.add(NodeType.TECHNIQUE.id(t)));
        s.getDownloads().forEach(d -> {
            if (d.sha256() != null && !d.sha256().isBlank()) {
                ids.add(NodeType.MALWARE.id(d.sha256().toLowerCase()));
            }
            if (d.url() != null) {
                ids.add(NodeType.URL.id(d.url()));
            }
        });
        List<Map<String, Object>> nodes = new ArrayList<>();
        for (String nodeId : ids) {
            graph.node(nodeId).ifPresent(n -> nodes.add(queries.toDto(n)));
        }
        Set<String> seen = new LinkedHashSet<>();
        List<Map<String, Object>> edges = new ArrayList<>();
        for (String nodeId : ids) {
            for (GraphEdge e : graph.edgesOf(nodeId)) {
                if (ids.contains(e.getSource()) && ids.contains(e.getTarget()) && seen.add(e.getId())) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", e.getId());
                    m.put("source", e.getSource());
                    m.put("target", e.getTarget());
                    m.put("type", e.getType());
                    m.put("count", e.getCount());
                    edges.add(m);
                }
            }
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("session", s);
        m.put("nodes", nodes);
        m.put("edges", edges);
        return ResponseEntity.ok(m);
    }
}
