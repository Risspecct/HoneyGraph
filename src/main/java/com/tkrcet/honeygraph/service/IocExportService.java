package com.tkrcet.honeygraph.service;

import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService;
import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService.RiskProfile;
import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.model.EdgeType;
import com.tkrcet.honeygraph.model.GraphEdge;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.store.GraphRepository;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.function.BiConsumer;
import org.springframework.stereotype.Service;

/**
 * Indicators of compromise, with provenance, for sharing with firewalls, SIEMs and threat-intel
 * platforms. Indicators seen only in synthetic data are left out unless explicitly requested.
 */
@Service
public class IocExportService {

    private static final int SESSIONS_LISTED = 25;

    public record Indicator(String type, String value, Integer risk, String context, Instant firstSeen,
                            Instant lastSeen, long hits, String provenance, long sessionCount, List<String> sessions,
                            String entity) {
    }

    private record SessionIndex(long version, Map<String, List<String>> byEntity) {
    }

    private final GraphRepository graph;
    private final ThreatAnalyticsService analytics;
    private final CorrelationService correlations;
    private volatile SessionIndex index;

    public IocExportService(GraphRepository graph, ThreatAnalyticsService analytics, CorrelationService correlations) {
        this.graph = graph;
        this.analytics = analytics;
        this.correlations = correlations;
    }

    private Map<String, List<String>> sessionsByEntity() {
        SessionIndex current = index;
        long version = correlations.version();
        if (current == null || current.version() != version) {
            Map<String, List<String>> map = new HashMap<>();
            BiConsumer<String, String> add = (entity, session) ->
                    map.computeIfAbsent(entity, k -> new ArrayList<>()).add(session);
            for (SessionBehavior s : correlations.allSessions()) {
                if (s.sourceIp() != null) {
                    add.accept(NodeType.IP.id(s.sourceIp()), s.id());
                }
                s.fileHashes().forEach(h -> add.accept(NodeType.MALWARE.id(h.toLowerCase(Locale.ROOT)), s.id()));
                s.downloadUrls().forEach(u -> add.accept(NodeType.URL.id(u), s.id()));
            }
            current = new SessionIndex(version, map);
            index = current;
        }
        return current.byEntity();
    }

    private static String provenance(GraphNode n) {
        boolean synthetic = Boolean.TRUE.equals(n.getProps().get("seenSynthetic"));
        boolean real = Boolean.TRUE.equals(n.getProps().get("seenReal"));
        return synthetic && real ? "real+synthetic" : synthetic ? "synthetic" : "real";
    }

    /** Whether a node may be listed: synthetic-only observations need an explicit opt in. */
    private static boolean visible(GraphNode n, boolean includeSynthetic) {
        return includeSynthetic || !"synthetic".equals(provenance(n));
    }

    public List<Indicator> indicators(int minRisk, boolean includeSynthetic) {
        Map<String, List<String>> sessions = sessionsByEntity();
        List<Indicator> result = new ArrayList<>();
        graph.nodes(NodeType.IP).stream()
                .filter(n -> visible(n, includeSynthetic))
                .filter(n -> analytics.risk(n.key()).score() >= minRisk)
                .sorted(Comparator.comparingInt((GraphNode n) -> analytics.risk(n.key()).score()).reversed())
                .forEach(n -> {
                    String where = (n.getProps().getOrDefault("countryCode", "") + " "
                            + n.getProps().getOrDefault("asn", "")).replace("XX", "").trim();
                    result.add(indicator("ipv4", n, analytics.risk(n.key()).score(), where, sessions));
                });
        graph.nodes(NodeType.MALWARE).stream().filter(n -> visible(n, includeSynthetic))
                .sorted(Comparator.comparingLong(GraphNode::getHits).reversed())
                .forEach(n -> result.add(indicator("sha256", n, null,
                        n.getLabel() + " (" + n.getProps().getOrDefault("family", "Unknown") + ")", sessions)));
        graph.nodes(NodeType.URL).stream().filter(n -> visible(n, includeSynthetic))
                .sorted(Comparator.comparingLong(GraphNode::getHits).reversed())
                .forEach(n -> result.add(indicator("url", n, null, "download source", sessions)));
        return result;
    }

    private Indicator indicator(String type, GraphNode n, Integer risk, String context,
                                Map<String, List<String>> sessions) {
        List<String> found = sessions.getOrDefault(n.getId(), List.of());
        return new Indicator(type, n.key(), risk, context, n.getFirstSeen(), n.getLastSeen(), n.getHits(),
                provenance(n), found.size(), found.stream().limit(SESSIONS_LISTED).toList(), n.getId());
    }

    public String csv(int minRisk, boolean includeSynthetic) {
        StringBuilder sb = new StringBuilder(
                "type,indicator,risk,context,first_seen,last_seen,hits,provenance,session_count,sample_sessions\n");
        for (Indicator i : indicators(minRisk, includeSynthetic)) {
            sb.append(String.join(",", i.type(), csvEscape(i.value()), i.risk() == null ? "" : i.risk().toString(),
                    csvEscape(i.context()), String.valueOf(i.firstSeen()), String.valueOf(i.lastSeen()),
                    String.valueOf(i.hits()), i.provenance(), String.valueOf(i.sessionCount()),
                    csvEscape(String.join(" ", i.sessions())))).append('\n');
        }
        return sb.toString();
    }

    /** Quotes the value and defuses spreadsheet formulas; indicators contain attacker-controlled text. */
    static String csvEscape(String v) {
        String s = v.startsWith("=") || v.startsWith("+") || v.startsWith("-") || v.startsWith("@")
                || v.startsWith("\t") ? "'" + v : v;
        return s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")
                ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
    }

    private static String stixLiteral(String v) {
        return v.replace("\\", "\\\\").replace("'", "\\'");
    }

    /** STIX 2.1 bundle: indicators, malware, attack patterns and the relationships between them. */
    public Map<String, Object> stixBundle(int minRisk, boolean includeSynthetic) {
        String now = Instant.now().toString();
        List<Map<String, Object>> objects = new ArrayList<>();
        Map<String, String> stixIds = new HashMap<>();
        String identity = "identity--" + uuid("honeygraph");
        objects.add(obj("identity", identity, now, Map.of("name", "HoneyGraph Distributed Honeynet", "identity_class", "system")));

        for (GraphNode ip : graph.nodes(NodeType.IP)) {
            RiskProfile r = analytics.risk(ip.key());
            if (!visible(ip, includeSynthetic) || r.score() < minRisk) {
                continue;
            }
            String id = "indicator--" + uuid(ip.getId());
            stixIds.put(ip.getId(), id);
            objects.add(obj("indicator", id, now, Map.of(
                    "name", "Malicious IP " + ip.key(),
                    "indicator_types", List.of("malicious-activity"),
                    "pattern", "[ipv4-addr:value = '" + stixLiteral(ip.key()) + "']",
                    "pattern_type", "stix",
                    "valid_from", String.valueOf(ip.getFirstSeen()),
                    "confidence", r.score(),
                    "labels", List.of("honeypot", r.level().toLowerCase(Locale.ROOT), "provenance-" + provenance(ip)),
                    "created_by_ref", identity)));
        }
        for (GraphNode m : graph.nodes(NodeType.MALWARE)) {
            if (!visible(m, includeSynthetic)) {
                continue;
            }
            String malwareId = "malware--" + uuid(m.getId());
            stixIds.put(m.getId(), malwareId);
            objects.add(obj("malware", malwareId, now, Map.of(
                    "name", m.getLabel(),
                    "is_family", false,
                    "malware_types", List.of("unknown"),
                    "description", "Family guess from filename: " + m.getProps().getOrDefault("family", "Unknown"),
                    "created_by_ref", identity)));
            String indId = "indicator--" + uuid("ind-" + m.getId());
            objects.add(obj("indicator", indId, now, Map.of(
                    "name", "File sample " + m.getLabel(),
                    "indicator_types", List.of("malicious-activity"),
                    "pattern", "[file:hashes.'SHA-256' = '" + stixLiteral(m.key()) + "']",
                    "pattern_type", "stix",
                    "valid_from", String.valueOf(m.getFirstSeen()),
                    "labels", List.of("honeypot", "provenance-" + provenance(m)),
                    "created_by_ref", identity)));
            objects.add(rel(indId, "indicates", malwareId, now));
        }
        for (GraphNode u : graph.nodes(NodeType.URL)) {
            if (!visible(u, includeSynthetic)) {
                continue;
            }
            String id = "indicator--" + uuid(u.getId());
            stixIds.put(u.getId(), id);
            objects.add(obj("indicator", id, now, Map.of(
                    "name", "Download source URL",
                    "indicator_types", List.of("malicious-activity"),
                    "pattern", "[url:value = '" + stixLiteral(u.key()) + "']",
                    "pattern_type", "stix",
                    "valid_from", String.valueOf(u.getFirstSeen()),
                    "labels", List.of("honeypot", "provenance-" + provenance(u)),
                    "created_by_ref", identity)));
        }
        for (GraphNode t : graph.nodes(NodeType.TECHNIQUE)) {
            String id = "attack-pattern--" + uuid(t.getId());
            stixIds.put(t.getId(), id);
            objects.add(obj("attack-pattern", id, now, Map.of(
                    "name", String.valueOf(t.getProps().getOrDefault("name", t.key())),
                    "external_references", List.of(Map.of("source_name", "mitre-attack", "external_id", t.key(),
                            "url", "https://attack.mitre.org/techniques/" + t.key().replace('.', '/') + "/")))));
        }
        for (GraphEdge e : graph.edges()) {
            String src = stixIds.get(e.getSource());
            String dst = stixIds.get(e.getTarget());
            if (src == null || dst == null) {
                continue;
            }
            if (e.getType() == EdgeType.DOWNLOADED || e.getType() == EdgeType.REQUESTED) {
                objects.add(rel(src, "related-to", dst, now));
            } else if (e.getType() == EdgeType.USED_TECHNIQUE) {
                objects.add(rel(src, "indicates", dst, now));
            }
        }
        Map<String, Object> bundle = new LinkedHashMap<>();
        bundle.put("type", "bundle");
        bundle.put("id", "bundle--" + UUID.randomUUID());
        bundle.put("objects", objects);
        return bundle;
    }

    private static Map<String, Object> obj(String type, String id, String now, Map<String, Object> fields) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", type);
        m.put("spec_version", "2.1");
        m.put("id", id);
        m.put("created", now);
        m.put("modified", now);
        m.putAll(fields);
        return m;
    }

    private static Map<String, Object> rel(String src, String type, String dst, String now) {
        return obj("relationship", "relationship--" + uuid(src + type + dst), now,
                Map.of("relationship_type", type, "source_ref", src, "target_ref", dst));
    }

    private static String uuid(String seed) {
        return UUID.nameUUIDFromBytes(seed.getBytes(StandardCharsets.UTF_8)).toString();
    }
}
