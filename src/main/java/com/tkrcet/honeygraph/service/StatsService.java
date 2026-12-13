package com.tkrcet.honeygraph.service;

import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.correlation.model.AnalysisSummary;
import com.tkrcet.honeygraph.correlation.model.CorrelationCategory;
import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService;
import com.tkrcet.honeygraph.ingest.TechniqueCatalog;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.KillChainStage;
import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.model.Severity;
import com.tkrcet.honeygraph.store.GraphPersistence;
import com.tkrcet.honeygraph.store.GraphRepository;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** Aggregated, dashboard-ready statistics over the attack graph and session history. */
@Service
public class StatsService {

    private final GraphRepository graph;
    private final ThreatAnalyticsService analytics;
    private final AlertService alerts;
    private final SensorRegistry sensors;
    private final GraphPersistence persistence;
    private final TechniqueCatalog catalog;

    private final CorrelationService correlations;

    public StatsService(GraphRepository graph, ThreatAnalyticsService analytics, AlertService alerts,
                        SensorRegistry sensors, GraphPersistence persistence, TechniqueCatalog catalog,
                        CorrelationService correlations) {
        this.correlations = correlations;
        this.graph = graph;
        this.analytics = analytics;
        this.alerts = alerts;
        this.sensors = sensors;
        this.persistence = persistence;
        this.catalog = catalog;
    }

    public Map<String, Object> overview() {
        Instant dayAgo = Instant.now().minus(Duration.ofHours(24));
        Instant hourAgo = Instant.now().minus(Duration.ofHours(1));
        List<AttackSession> sessions = graph.allSessions();
        long last24h = sessions.stream().filter(s -> s.getTimestamp().isAfter(dayAgo)).count();
        long lastHour = sessions.stream().filter(s -> s.getTimestamp().isAfter(hourAgo)).count();
        long critical = sessions.stream().filter(s -> s.getTimestamp().isAfter(dayAgo) && s.getSeverity() == Severity.CRITICAL).count();
        long compromises = sessions.stream().filter(s -> s.getTimestamp().isAfter(dayAgo) && s.isLoginSuccess()).count();

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("totalSessions", graph.sessionCount());
        m.put("sessions24h", last24h);
        m.put("sessionsLastHour", lastHour);
        m.put("criticalSessions24h", critical);
        m.put("successfulLogins24h", compromises);
        m.put("uniqueAttackers", graph.nodes(NodeType.IP).size());
        m.put("malwareSamples", graph.nodes(NodeType.MALWARE).size());
        m.put("distributionUrls", graph.nodes(NodeType.URL).size());
        m.put("countries", graph.nodes(NodeType.COUNTRY).size());
        m.put("techniques", graph.nodes(NodeType.TECHNIQUE).size());
        m.put("nodes", graph.nodeCount());
        m.put("edges", graph.edgeCount());
        m.put("campaigns", analytics.communities().size());
        m.put("modularity", Math.round(analytics.modularity() * 1000) / 1000.0);
        m.put("openAlerts", alerts.countOpen());
        m.put("sensorsOnline", sensors.all().stream().filter(s -> "ONLINE".equals(s.getStatus())).count());
        // sensors known only from datasets have no live connection and are counted separately
        m.put("sensorsTotal", sensors.all().stream().filter(s -> !"HISTORICAL".equals(s.getStatus())).count());
        m.put("sensorsHistorical", sensors.all().stream().filter(s -> "HISTORICAL".equals(s.getStatus())).count());
        m.put("correlation", correlationOverview());
        m.put("storage", persistence.info());
        m.put("nodeTypes", nodeTypeCounts());
        return m;
    }

    /** Pipeline figures for the scope shown on the dashboard. Candidates and correlations differ. */
    public Map<String, Object> correlationOverview() {
        Provenance.Scope scope = correlations.defaultScope();
        AnalysisSummary summary = correlations.analysis(scope).summary();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("scope", scope);
        m.put("eventsIngested", correlations.eventCount(scope));
        m.put("sessionsReconstructed", correlations.sessionCount(scope));
        m.put("realSessions", correlations.sessionCount(Provenance.Scope.REAL));
        m.put("syntheticSessions", correlations.sessionCount(Provenance.Scope.SYNTHETIC));
        m.put("analysed", summary != null);
        m.put("stale", correlations.isStale(scope));
        m.put("analyzedAt", summary == null ? null : summary.analyzedAt());
        m.put("calibrated", summary != null && summary.calibrated());
        m.put("candidatePairs", summary == null ? null : summary.candidatePairs());
        m.put("correlatedPairs", summary == null ? null : summary.correlatedPairs());
        m.put("highCorrelations", summary == null ? null
                : summary.categories().getOrDefault(CorrelationCategory.HIGH, 0L));
        return m;
    }

    /**
     * Reconstructed sessions and correlated pairs over time. The window ends at the newest session, so
     * historical datasets are shown at their own dates.
     *
     * @param hours window length, 0 for the whole data set
     */
    public Map<String, Object> activity(int hours) {
        Provenance.Scope scope = correlations.defaultScope();
        List<SessionBehavior> sessions = correlations.sessions(scope);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("scope", scope);
        if (sessions.isEmpty()) {
            m.put("labels", List.of());
            m.put("sessions", List.of());
            m.put("correlatedPairs", List.of());
            return m;
        }
        Instant end = sessions.stream().map(SessionBehavior::firstSeen).max(Instant::compareTo).orElseThrow();
        Instant first = sessions.stream().map(SessionBehavior::firstSeen).min(Instant::compareTo).orElseThrow();
        Instant start = hours > 0 ? end.minus(Duration.ofHours(hours)) : first;
        long span = Math.max(60, Duration.between(start, end).getSeconds() + 1);
        int buckets = 48;
        double width = (double) span / buckets;
        long[] sessionCounts = new long[buckets];
        long[] pairCounts = new long[buckets];
        for (SessionBehavior s : sessions) {
            add(sessionCounts, start, s.firstSeen(), width);
        }
        for (PairResult p : correlations.analysis(scope).correlations()) {
            Instant a = correlations.session(p.sessionA()).map(SessionBehavior::firstSeen).orElse(null);
            Instant b = correlations.session(p.sessionB()).map(SessionBehavior::firstSeen).orElse(null);
            if (a != null && b != null) {
                // a pair exists from the moment its later session starts
                add(pairCounts, start, a.isAfter(b) ? a : b, width);
            }
        }
        List<String> labels = new ArrayList<>(buckets);
        for (int i = 0; i < buckets; i++) {
            labels.add(start.plusMillis(Math.round(i * width * 1000)).toString());
        }
        m.put("from", start);
        m.put("to", end);
        m.put("labels", labels);
        m.put("sessions", sessionCounts);
        m.put("correlatedPairs", pairCounts);
        return m;
    }

    private static void add(long[] buckets, Instant start, Instant at, double width) {
        if (!at.isBefore(start)) {
            buckets[Math.min(buckets.length - 1, (int) (Duration.between(start, at).getSeconds() / width))]++;
        }
    }

    public Map<String, Long> nodeTypeCounts() {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (NodeType t : NodeType.values()) {
            counts.put(t.name(), 0L);
        }
        graph.nodes().forEach(n -> counts.merge(n.getType().name(), 1L, Long::sum));
        return counts;
    }

    /** Sessions per time bucket, split by severity. */
    public Map<String, Object> timeline(int hours) {
        int h = Math.min(Math.max(hours, 1), 24 * 7);
        long bucketMinutes = h <= 6 ? 10 : h <= 24 ? 60 : h <= 72 ? 180 : 360;
        Instant end = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        Instant start = end.minus(Duration.ofHours(h));
        int buckets = (int) Math.ceil(h * 60.0 / bucketMinutes);
        Map<Severity, long[]> series = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            series.put(s, new long[buckets]);
        }
        for (AttackSession s : graph.allSessions()) {
            if (s.getTimestamp().isBefore(start)) {
                continue;
            }
            int idx = (int) (Duration.between(start, s.getTimestamp()).toMinutes() / bucketMinutes);
            if (idx >= 0 && idx < buckets) {
                series.get(s.getSeverity())[idx]++;
            }
        }
        List<String> labels = new ArrayList<>(buckets);
        for (int i = 0; i < buckets; i++) {
            labels.add(start.plus(Duration.ofMinutes(i * bucketMinutes)).toString());
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("bucketMinutes", bucketMinutes);
        m.put("labels", labels);
        Map<String, long[]> s = new LinkedHashMap<>();
        series.forEach((k, v) -> s.put(k.name(), v));
        m.put("series", s);
        return m;
    }

    /** How many sessions reached each Cyber Kill Chain stage. */
    public List<Map<String, Object>> killChain() {
        Map<KillChainStage, Long> counts = new EnumMap<>(KillChainStage.class);
        for (KillChainStage k : KillChainStage.values()) {
            counts.put(k, 0L);
        }
        graph.allSessions().forEach(s -> s.getStages().forEach(st -> counts.merge(st, 1L, Long::sum)));
        return counts.entrySet().stream().map(e -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("stage", e.getKey().name());
            m.put("label", e.getKey().getDisplayName());
            m.put("description", e.getKey().getDescription());
            m.put("count", e.getValue());
            return m;
        }).toList();
    }

    public List<Map<String, Object>> top(NodeType type, int limit) {
        return graph.topNodes(type, limit).stream().map(n -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", n.getId());
            m.put("key", n.key());
            m.put("label", n.getLabel());
            m.put("hits", n.getHits());
            m.put("degree", graph.degree(n.getId()));
            m.put("lastSeen", n.getLastSeen());
            m.put("props", n.getProps());
            return m;
        }).toList();
    }

    /** Attack origins (country aggregates with coordinates) and sensor locations for the map. */
    public Map<String, Object> geo() {
        Map<String, double[]> coords = new HashMap<>();
        Map<String, Long> perCountry = new HashMap<>();
        Map<String, String> names = new HashMap<>();
        Map<String, Long> attackersPerCountry = new HashMap<>();
        for (GraphNode ip : graph.nodes(NodeType.IP)) {
            String cc = String.valueOf(ip.getProps().getOrDefault("countryCode", "XX"));
            perCountry.merge(cc, ip.getHits(), Long::sum);
            attackersPerCountry.merge(cc, 1L, Long::sum);
            names.putIfAbsent(cc, String.valueOf(ip.getProps().getOrDefault("country", cc)));
            if (ip.getProps().get("lat") instanceof Number lat && ip.getProps().get("lon") instanceof Number lon) {
                double[] c = coords.computeIfAbsent(cc, k -> new double[3]);
                c[0] += lat.doubleValue();
                c[1] += lon.doubleValue();
                c[2]++;
            }
        }
        List<Map<String, Object>> origins = perCountry.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .map(e -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("countryCode", e.getKey());
                    m.put("country", names.get(e.getKey()));
                    m.put("sessions", e.getValue());
                    m.put("attackers", attackersPerCountry.get(e.getKey()));
                    double[] c = coords.get(e.getKey());
                    if (c != null && c[2] > 0) {
                        m.put("lat", c[0] / c[2]);
                        m.put("lon", c[1] / c[2]);
                    }
                    return m;
                }).collect(Collectors.toList());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("origins", origins);
        m.put("sensors", sensors.all());
        return m;
    }

    /** ATT&CK techniques observed, with how many attackers used each one. */
    public List<Map<String, Object>> techniqueMatrix() {
        return catalog.all().stream().map(t -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", t.id());
            m.put("name", t.name());
            m.put("tactic", t.tactic());
            m.put("stage", t.stage().name());
            m.put("severity", t.severity().name());
            String nodeId = NodeType.TECHNIQUE.id(t.id());
            m.put("attackers", graph.node(nodeId).map(n -> graph.degree(nodeId)).orElse(0));
            m.put("observations", graph.node(nodeId).map(GraphNode::getHits).orElse(0L));
            return m;
        }).toList();
    }

    public Map<String, Long> severityBreakdown(int hours) {
        Instant since = Instant.now().minus(Duration.ofHours(hours));
        Map<String, Long> m = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            m.put(s.name(), 0L);
        }
        graph.allSessions().stream().filter(s -> s.getTimestamp().isAfter(since))
                .forEach(s -> m.merge(s.getSeverity().name(), 1L, Long::sum));
        return m;
    }

    public Map<String, Long> serviceBreakdown() {
        Map<String, Long> m = new LinkedHashMap<>();
        graph.topNodes(NodeType.SERVICE, 12).forEach(n -> m.put(n.getLabel(), n.getHits()));
        return m;
    }

    public Map<String, Long> malwareFamilies() {
        Map<String, Long> m = new HashMap<>();
        graph.nodes(NodeType.MALWARE).forEach(n ->
                m.merge(String.valueOf(n.getProps().getOrDefault("family", "Unknown")), n.getHits(), Long::sum));
        return m.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue, (a, b) -> a, LinkedHashMap::new));
    }
}
