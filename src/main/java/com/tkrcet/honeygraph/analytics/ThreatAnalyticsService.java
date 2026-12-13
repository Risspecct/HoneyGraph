package com.tkrcet.honeygraph.analytics;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import com.tkrcet.honeygraph.analytics.GraphAlgorithms.WeightedGraph;
import com.tkrcet.honeygraph.model.EdgeType;
import com.tkrcet.honeygraph.model.GraphEdge;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.model.Severity;
import com.tkrcet.honeygraph.store.GraphRepository;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Graph analytics over the global attack graph: node importance (PageRank), attacker community /
 * botnet detection (Louvain on an attacker projection), attacker similarity (weighted Jaccard),
 * risk scoring and path finding. Results are cached per graph version.
 */
@Service
public class ThreatAnalyticsService {

    /** Entities that link attackers to each other in the attacker projection, with their base weight. */
    private static final Map<NodeType, Double> LINKING_ENTITIES = Map.of(
            NodeType.MALWARE, 3.0,
            NodeType.URL, 3.0,
            NodeType.CREDENTIAL, 1.0,
            NodeType.ASN, 0.5);
    private static final long MIN_RECOMPUTE_MS = 3_000;

    private final GraphRepository graph;
    private volatile Snapshot snapshot;
    private volatile long recomputeAfterMs = MIN_RECOMPUTE_MS;
    private final AtomicBoolean refreshing = new AtomicBoolean();

    public ThreatAnalyticsService(GraphRepository graph) {
        this.graph = graph;
    }

    // ------------------------------------------------------------------ result types

    public record Community(int id, String name, int size, List<String> members, Map<String, Long> countries,
                            List<String> malware, List<String> urls, List<String> techniques, Set<String> honeypots,
                            long sessions, double avgRisk, Instant firstSeen, Instant lastSeen) {
    }

    public record Similar(String ip, double score, List<String> shared) {
    }

    public record RiskProfile(String ip, int score, String level, Map<String, Integer> factors) {
    }

    record Snapshot(long version, long computedAt, Map<String, Double> pageRank, Map<String, Integer> communityOf,
                    List<Community> communities, double modularity, Map<String, RiskProfile> risk) {
    }

    // ------------------------------------------------------------------ snapshot

    /**
     * Only the first request waits for a computation. Afterwards an outdated snapshot is served while
     * a new one is calculated in the background.
     */
    private Snapshot snapshot() {
        Snapshot s = snapshot;
        if (s == null) {
            synchronized (this) {
                if (snapshot == null) {
                    refresh();
                }
                return snapshot;
            }
        }
        if (s.version() != graph.version() && System.currentTimeMillis() - s.computedAt() > recomputeAfterMs
                && refreshing.compareAndSet(false, true)) {
            CompletableFuture.runAsync(() -> {
                try {
                    synchronized (this) {
                        refresh();
                    }
                } finally {
                    refreshing.set(false);
                }
            });
        }
        return s;
    }

    private void refresh() {
        long started = System.currentTimeMillis();
        snapshot = compute();
        // on large graphs, spend at most a fraction of the time recomputing
        recomputeAfterMs = Math.max(MIN_RECOMPUTE_MS, 10 * (System.currentTimeMillis() - started));
    }

    /** Forces the next request to recompute (e.g. after a reset). */
    public synchronized void invalidate() {
        snapshot = null;
    }

    private Snapshot compute() {
        long version = graph.version();
        Map<String, RiskProfile> risk = new HashMap<>();
        for (GraphNode ip : graph.nodes(NodeType.IP)) {
            risk.put(ip.getId(), riskOf(ip));
        }
        Map<String, Double> pageRank = computePageRank();
        Map<String, Integer> communityOf = new HashMap<>();
        double[] modularity = new double[1];
        List<Community> communities = computeCommunities(communityOf, risk, modularity);
        return new Snapshot(version, System.currentTimeMillis(), pageRank, communityOf, communities, modularity[0], risk);
    }

    private Map<String, Double> computePageRank() {
        List<GraphNode> nodes = new ArrayList<>(graph.nodes());
        Map<String, Integer> index = new HashMap<>();
        for (int i = 0; i < nodes.size(); i++) {
            index.put(nodes.get(i).getId(), i);
        }
        WeightedGraph g = new WeightedGraph(nodes.size());
        for (GraphEdge e : graph.edges()) {
            Integer a = index.get(e.getSource());
            Integer b = index.get(e.getTarget());
            if (a != null && b != null) {
                g.addEdge(a, b, Math.log1p(e.getCount()));
            }
        }
        double[] pr = GraphAlgorithms.pageRank(g, 30);
        Map<String, Double> result = new HashMap<>();
        for (int i = 0; i < nodes.size(); i++) {
            result.put(nodes.get(i).getId(), pr[i]);
        }
        return result;
    }

    /**
     * Builds the attacker projection - IPs are linked when they share malware, distribution URLs,
     * rare credentials or ASNs (weighted by how specific the shared entity is) - and clusters it with
     * Louvain. Multi-member clusters are reported as candidate botnets / campaigns.
     */
    private List<Community> computeCommunities(Map<String, Integer> communityOf, Map<String, RiskProfile> risk,
                                               double[] modularityOut) {
        List<GraphNode> ips = graph.nodes(NodeType.IP);
        Map<String, Integer> index = new HashMap<>();
        for (int i = 0; i < ips.size(); i++) {
            index.put(ips.get(i).getId(), i);
        }
        int totalIps = Math.max(1, ips.size());
        WeightedGraph g = new WeightedGraph(ips.size());
        for (GraphNode entity : graph.nodes()) {
            Double base = LINKING_ENTITIES.get(entity.getType());
            if (base == null) {
                continue;
            }
            List<Integer> users = new ArrayList<>();
            for (GraphEdge e : graph.edgesOf(entity.getId())) {
                Integer i = index.get(e.other(entity.getId()));
                if (i != null) {
                    users.add(i);
                }
            }
            if (users.size() < 2) {
                continue;
            }
            // Very common credentials (root:root, admin:admin) carry no attribution signal.
            if (entity.getType() == NodeType.CREDENTIAL && users.size() > Math.max(8, totalIps * 0.08)) {
                continue;
            }
            if (entity.getType() == NodeType.ASN && users.size() > Math.max(12, totalIps * 0.15)) {
                continue;
            }
            double weight = base / Math.log(1 + users.size());
            if (users.size() > 60) {
                users = users.subList(0, 60); // cap quadratic blow-up for very popular entities
            }
            for (int a = 0; a < users.size(); a++) {
                for (int b = a + 1; b < users.size(); b++) {
                    g.addEdge(users.get(a), users.get(b), weight);
                }
            }
        }
        int[] membership = GraphAlgorithms.louvain(g, 42);
        modularityOut[0] = GraphAlgorithms.modularity(g, membership);

        Map<Integer, List<GraphNode>> groups = new HashMap<>();
        for (int i = 0; i < ips.size(); i++) {
            groups.computeIfAbsent(membership[i], k -> new ArrayList<>()).add(ips.get(i));
        }
        List<List<GraphNode>> clusters = groups.values().stream()
                .filter(members -> members.size() >= 2)
                .sorted(Comparator.comparingInt((List<GraphNode> m) -> m.size()).reversed())
                .toList();

        List<Community> result = new ArrayList<>();
        int id = 1;
        for (List<GraphNode> members : clusters) {
            for (GraphNode m : members) {
                communityOf.put(m.getId(), id);
            }
            result.add(describe(id++, members, risk));
        }
        return result;
    }

    private Community describe(int id, List<GraphNode> members, Map<String, RiskProfile> risk) {
        Map<String, Long> countries = new LinkedHashMap<>();
        Map<String, Long> malware = new HashMap<>();
        Map<String, Long> urls = new HashMap<>();
        Map<String, Long> techniques = new HashMap<>();
        Map<String, Long> families = new HashMap<>();
        Set<String> honeypots = new HashSet<>();
        long sessions = 0;
        double riskSum = 0;
        Instant first = null;
        Instant last = null;
        for (GraphNode ip : members) {
            countries.merge(String.valueOf(ip.getProps().getOrDefault("countryCode", "XX")), 1L, Long::sum);
            sessions += ip.getHits();
            riskSum += risk.getOrDefault(ip.getId(), new RiskProfile(ip.key(), 0, "LOW", Map.of())).score();
            first = first == null || ip.getFirstSeen().isBefore(first) ? ip.getFirstSeen() : first;
            last = last == null || ip.getLastSeen().isAfter(last) ? ip.getLastSeen() : last;
            for (GraphEdge e : graph.edgesOf(ip.getId())) {
                GraphNode other = graph.node(e.other(ip.getId())).orElse(null);
                if (other == null) {
                    continue;
                }
                switch (other.getType()) {
                    case MALWARE -> {
                        malware.merge(other.getLabel(), 1L, Long::sum);
                        families.merge(String.valueOf(other.getProps().getOrDefault("family", "Unknown")), 1L, Long::sum);
                        graph.neighbours(other.getId(), NodeType.URL).forEach(u -> urls.merge(u.getLabel(), 1L, Long::sum));
                    }
                    case URL -> urls.merge(other.getLabel(), 1L, Long::sum);
                    case TECHNIQUE -> techniques.merge(other.key(), 1L, Long::sum);
                    case HONEYPOT -> honeypots.add(other.key());
                    default -> { }
                }
            }
        }
        String family = top(families, 1).stream().filter(f -> !"Unknown".equals(f)).findFirst().orElse(null);
        String dominantCountry = top(countries, 1).stream().findFirst().orElse("XX");
        String name = family != null ? family + " cluster" : (malware.isEmpty() ? "Credential-sharing group" : "Malware cluster");
        name = "C-%02d · %s (%s)".formatted(id, name, dominantCountry);
        return new Community(id, name, members.size(),
                members.stream().sorted(Comparator.comparingLong(GraphNode::getHits).reversed()).map(GraphNode::key).toList(),
                sortByValue(countries), top(malware, 6), top(urls, 6), top(techniques, 8), honeypots,
                sessions, Math.round(riskSum / members.size() * 10) / 10.0, first, last);
    }

    private static List<String> top(Map<String, Long> counts, int n) {
        return counts.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(n).map(Map.Entry::getKey).toList();
    }

    private static Map<String, Long> sortByValue(Map<String, Long> counts) {
        return counts.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue, (a, b) -> a, LinkedHashMap::new));
    }

    // ------------------------------------------------------------------ risk scoring

    private RiskProfile riskOf(GraphNode ip) {
        Map<String, Integer> f = new LinkedHashMap<>();
        List<GraphEdge> edges = graph.edgesOf(ip.getId());
        int honeypots = 0;
        int malware = 0;
        int credentials = 0;
        Severity worst = Severity.LOW;
        for (GraphEdge e : edges) {
            switch (e.getType()) {
                case ATTACKED -> honeypots++;
                case DOWNLOADED, REQUESTED -> malware++;
                case TRIED_CREDENTIAL -> credentials++;
                case USED_TECHNIQUE -> {
                    Object sev = graph.node(e.getTarget()).map(t -> t.getProps().get("severity")).orElse(null);
                    if (sev != null) {
                        worst = worst.max(Severity.valueOf(sev.toString()));
                    }
                }
                default -> { }
            }
        }
        f.put("activity", (int) Math.min(20, Math.round(4 * Math.log(1 + ip.getHits()) / Math.log(2))));
        f.put("spread", Math.min(15, Math.max(0, honeypots - 1) * 5));
        f.put("tactics", switch (worst) {
            case LOW -> 3;
            case MEDIUM -> 10;
            case HIGH -> 18;
            case CRITICAL -> 26;
        });
        f.put("payloads", Math.min(20, malware * 7));
        f.put("credentials", Math.min(10, credentials / 2));
        long ageMin = Duration.between(ip.getLastSeen(), Instant.now()).toMinutes();
        f.put("recency", ageMin < 60 ? 5 : ageMin < 24 * 60 ? 2 : 0);
        int score = Math.min(100, f.values().stream().mapToInt(Integer::intValue).sum());
        String level = score >= 75 ? "CRITICAL" : score >= 50 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW";
        return new RiskProfile(ip.key(), score, level, f);
    }

    // ------------------------------------------------------------------ public API

    public double pageRank(String nodeId) {
        return snapshot().pageRank().getOrDefault(nodeId, 0.0);
    }

    public Integer communityOf(String nodeId) {
        return snapshot().communityOf().get(nodeId);
    }

    public List<Community> communities() {
        return snapshot().communities();
    }

    public double modularity() {
        return snapshot().modularity();
    }

    public RiskProfile risk(String ip) {
        RiskProfile r = snapshot().risk().get(NodeType.IP.id(ip));
        if (r == null) {
            // the IP may have arrived after the last snapshot
            return graph.node(NodeType.IP.id(ip)).map(this::riskOf).orElse(new RiskProfile(ip, 0, "LOW", Map.of()));
        }
        return r;
    }

    public Collection<RiskProfile> allRisks() {
        return snapshot().risk().values();
    }

    /** Top entities of a given type ranked by PageRank - e.g. the most central malware distribution servers. */
    public List<Map<String, Object>> ranking(NodeType type, int limit) {
        Map<String, Double> pr = snapshot().pageRank();
        return graph.nodes(type).stream()
                .sorted(Comparator.comparingDouble((GraphNode n) -> pr.getOrDefault(n.getId(), 0.0)).reversed())
                .limit(limit)
                .map(n -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", n.getId());
                    m.put("label", n.getLabel());
                    m.put("type", n.getType());
                    m.put("pageRank", Math.round(pr.getOrDefault(n.getId(), 0.0) * 10000) / 10000.0);
                    m.put("degree", graph.degree(n.getId()));
                    m.put("hits", n.getHits());
                    m.put("props", n.getProps());
                    return m;
                }).toList();
    }

    /** Attackers most similar to the given IP by weighted Jaccard over shared infrastructure and behaviour. */
    public List<Similar> similarAttackers(String ip, int limit) {
        String id = NodeType.IP.id(ip);
        Set<NodeType> relevant = EnumSet.of(NodeType.MALWARE, NodeType.URL, NodeType.CREDENTIAL,
                NodeType.TECHNIQUE, NodeType.ASN, NodeType.HONEYPOT);
        Set<String> mine = new HashSet<>();
        for (GraphNode n : graph.neighbours(id, null)) {
            if (relevant.contains(n.getType())) {
                mine.add(n.getId());
            }
        }
        Map<String, Set<String>> candidates = new HashMap<>();
        for (String entity : mine) {
            for (GraphNode other : graph.neighbours(entity, NodeType.IP)) {
                if (!other.getId().equals(id)) {
                    candidates.computeIfAbsent(other.getId(), k -> new HashSet<>()).add(entity);
                }
            }
        }
        List<Similar> result = new ArrayList<>();
        for (Map.Entry<String, Set<String>> c : candidates.entrySet()) {
            Set<String> theirs = new HashSet<>();
            for (GraphNode n : graph.neighbours(c.getKey(), null)) {
                if (relevant.contains(n.getType())) {
                    theirs.add(n.getId());
                }
            }
            double inter = 0;
            double union = 0;
            Set<String> all = new HashSet<>(mine);
            all.addAll(theirs);
            for (String e : all) {
                double w = weightOf(e);
                union += w;
                if (mine.contains(e) && theirs.contains(e)) {
                    inter += w;
                }
            }
            double score = union == 0 ? 0 : inter / union;
            if (score > 0.05) {
                List<String> shared = c.getValue().stream()
                        .filter(e -> !e.startsWith("TECHNIQUE:") && !e.startsWith("HONEYPOT:"))
                        .map(e -> graph.node(e).map(GraphNode::getLabel).orElse(e)).limit(5).toList();
                result.add(new Similar(c.getKey().substring(3), Math.round(score * 1000) / 1000.0, shared));
            }
        }
        result.sort(Comparator.comparingDouble(Similar::score).reversed());
        return result.stream().limit(limit).toList();
    }

    private double weightOf(String entityId) {
        NodeType type = NodeType.valueOf(entityId.substring(0, entityId.indexOf(':')));
        double base = switch (type) {
            case MALWARE, URL -> 3;
            case CREDENTIAL -> 1.5;
            case ASN -> 1;
            default -> 0.5;
        };
        // inverse-frequency weighting: entities shared by everyone say little about attribution
        return base / Math.log(2 + graph.degree(entityId));
    }

    /** Shortest undirected path between two entities (BFS), revealing how they are connected. */
    public List<String> shortestPath(String from, String to, int maxDepth) {
        if (graph.node(from).isEmpty() || graph.node(to).isEmpty()) {
            return List.of();
        }
        Map<String, String> parent = new HashMap<>();
        Map<String, Integer> depth = new HashMap<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(from);
        parent.put(from, null);
        depth.put(from, 0);
        while (!queue.isEmpty()) {
            String v = queue.poll();
            if (v.equals(to)) {
                LinkedList<String> path = new LinkedList<>();
                for (String at = to; at != null; at = parent.get(at)) {
                    path.addFirst(at);
                }
                return path;
            }
            if (depth.get(v) >= maxDepth) {
                continue;
            }
            for (GraphEdge e : graph.edgesOf(v)) {
                String u = e.other(v);
                // Countries/services are hubs that would make every path trivially short.
                if (!parent.containsKey(u) && (u.equals(to) || !(u.startsWith("COUNTRY:") || u.startsWith("SERVICE:")))) {
                    parent.put(u, v);
                    depth.put(u, depth.get(v) + 1);
                    queue.add(u);
                }
            }
        }
        return List.of();
    }

    public Map<String, Long> edgeTypeCounts() {
        Map<String, Long> m = new LinkedHashMap<>();
        for (EdgeType t : EdgeType.values()) {
            m.put(t.name(), 0L);
        }
        graph.edges().forEach(e -> m.merge(e.getType().name(), 1L, Long::sum));
        return m;
    }
}
