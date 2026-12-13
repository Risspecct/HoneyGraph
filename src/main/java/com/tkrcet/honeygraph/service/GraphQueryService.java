package com.tkrcet.honeygraph.service;

import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService;
import com.tkrcet.honeygraph.model.GraphEdge;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.store.GraphRepository;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Builds visualisation-ready (sub)graph projections of the global attack graph. */
@Service
public class GraphQueryService {

    public record GraphView(List<Map<String, Object>> nodes, List<Map<String, Object>> edges, Map<String, Object> meta) {
    }

    public record Filter(Set<NodeType> types, int limit, String honeypot, String country, int sinceHours,
                         int minRisk, Integer community) {
    }

    private final GraphRepository graph;
    private final ThreatAnalyticsService analytics;

    public GraphQueryService(GraphRepository graph, ThreatAnalyticsService analytics) {
        this.graph = graph;
        this.analytics = analytics;
    }

    /**
     * Global attack graph projection: picks the most relevant attacker IPs that match the filter
     * and expands them to their neighbouring entities of the selected types.
     */
    public GraphView overview(Filter f) {
        Set<NodeType> types = f.types() == null || f.types().isEmpty() ? EnumSet.allOf(NodeType.class) : f.types();
        Instant since = f.sinceHours() > 0 ? Instant.now().minus(Duration.ofHours(f.sinceHours())) : Instant.EPOCH;
        String hpId = f.honeypot() != null && !f.honeypot().isBlank() ? NodeType.HONEYPOT.id(f.honeypot()) : null;

        List<GraphNode> seeds = graph.nodes(NodeType.IP).stream()
                .filter(ip -> ip.getLastSeen().isAfter(since))
                .filter(ip -> f.country() == null || f.country().isBlank()
                        || f.country().equalsIgnoreCase(String.valueOf(ip.getProps().get("countryCode"))))
                .filter(ip -> hpId == null || graph.edgesOf(ip.getId()).stream().anyMatch(e -> e.getTarget().equals(hpId)))
                .filter(ip -> f.community() == null || f.community().equals(analytics.communityOf(ip.getId())))
                .filter(ip -> f.minRisk() <= 0 || analytics.risk(ip.key()).score() >= f.minRisk())
                .sorted(Comparator.comparingInt((GraphNode ip) -> analytics.risk(ip.key()).score())
                        .thenComparingLong(GraphNode::getHits).reversed())
                .limit(Math.min(Math.max(f.limit(), 5), 600))
                .toList();

        Set<String> include = new LinkedHashSet<>();
        for (GraphNode ip : seeds) {
            if (types.contains(NodeType.IP)) {
                include.add(ip.getId());
            }
            for (GraphEdge e : graph.edgesOf(ip.getId())) {
                graph.node(e.other(ip.getId())).filter(n -> types.contains(n.getType())).ifPresent(n -> include.add(n.getId()));
            }
        }
        // second hop for malware -> distribution URL
        if (types.contains(NodeType.URL)) {
            for (String id : new ArrayList<>(include)) {
                if (id.startsWith("MALWARE:")) {
                    graph.neighbours(id, NodeType.URL).forEach(u -> include.add(u.getId()));
                }
            }
        }
        return build(include, Map.of("seeds", seeds.size(), "filter", f));
    }

    /** Neighbourhood (ego network) of a node up to the given depth. */
    public GraphView ego(String nodeId, int depth, int limit) {
        Set<String> include = new LinkedHashSet<>();
        Deque<String[]> queue = new ArrayDeque<>();
        queue.add(new String[]{nodeId, "0"});
        include.add(nodeId);
        int max = Math.min(Math.max(limit, 10), 800);
        while (!queue.isEmpty() && include.size() < max) {
            String[] cur = queue.poll();
            int d = Integer.parseInt(cur[1]);
            if (d >= depth) {
                continue;
            }
            List<GraphEdge> edges = new ArrayList<>(graph.edgesOf(cur[0]));
            edges.sort(Comparator.comparingLong(GraphEdge::getCount).reversed());
            for (GraphEdge e : edges) {
                String other = e.other(cur[0]);
                // hub nodes (countries/services/honeypots) are shown but not expanded further,
                // otherwise a depth-2 view would pull in most of the graph
                boolean hub = other.startsWith("COUNTRY:") || other.startsWith("SERVICE:") || other.startsWith("HONEYPOT:");
                if (include.add(other) && !hub) {
                    queue.add(new String[]{other, String.valueOf(d + 1)});
                }
                if (include.size() >= max) {
                    break;
                }
            }
        }
        return build(include, Map.of("center", nodeId, "depth", depth));
    }

    public GraphView path(String from, String to) {
        List<String> path = analytics.shortestPath(from, to, 8);
        GraphView view = build(new LinkedHashSet<>(path), Map.of("path", path, "hops", Math.max(0, path.size() - 1)));
        // keep only the edges along the path
        Set<String> pairs = new HashSet<>();
        for (int i = 0; i + 1 < path.size(); i++) {
            pairs.add(path.get(i) + "|" + path.get(i + 1));
            pairs.add(path.get(i + 1) + "|" + path.get(i));
        }
        List<Map<String, Object>> edges = view.edges().stream()
                .filter(e -> pairs.contains(e.get("source") + "|" + e.get("target")))
                .toList();
        return new GraphView(view.nodes(), edges, view.meta());
    }

    public List<Map<String, Object>> search(String q, int limit) {
        if (q == null || q.isBlank()) {
            return List.of();
        }
        String needle = q.trim().toLowerCase(Locale.ROOT);
        return graph.nodes().stream()
                .filter(n -> n.getId().toLowerCase(Locale.ROOT).contains(needle)
                        || (n.getLabel() != null && n.getLabel().toLowerCase(Locale.ROOT).contains(needle)))
                .sorted(Comparator.comparingInt((GraphNode n) -> n.key().toLowerCase(Locale.ROOT).equals(needle) ? 0 : 1)
                        .thenComparing(Comparator.comparingLong(GraphNode::getHits).reversed()))
                .limit(Math.min(limit, 50))
                .map(this::toDto)
                .toList();
    }

    public Map<String, Object> details(String nodeId) {
        GraphNode node = graph.node(nodeId).orElse(null);
        if (node == null) {
            return null;
        }
        Map<String, Object> m = toDto(node);
        Map<String, List<Map<String, Object>>> neighbours = new LinkedHashMap<>();
        for (GraphEdge e : graph.edgesOf(nodeId)) {
            graph.node(e.other(nodeId)).ifPresent(n -> {
                Map<String, Object> nb = new LinkedHashMap<>();
                nb.put("id", n.getId());
                nb.put("label", n.getLabel());
                nb.put("relation", e.getType());
                nb.put("direction", e.getSource().equals(nodeId) ? "out" : "in");
                nb.put("count", e.getCount());
                nb.put("lastSeen", e.getLastSeen());
                neighbours.computeIfAbsent(n.getType().name(), k -> new ArrayList<>()).add(nb);
            });
        }
        neighbours.values().forEach(list -> list.sort((a, b) -> Long.compare((Long) b.get("count"), (Long) a.get("count"))));
        m.put("neighbours", neighbours);
        m.put("degree", graph.degree(nodeId));
        m.put("sessions", graph.sessions(20, s -> involves(s, node)).stream().map(s -> {
            Map<String, Object> brief = new LinkedHashMap<>();
            brief.put("id", s.getId());
            brief.put("srcIp", s.getSrcIp());
            brief.put("honeypot", s.getHoneypotId());
            brief.put("timestamp", s.getTimestamp());
            brief.put("provenance", s.getProvenance());
            return brief;
        }).toList());
        return m;
    }

    /** Whether the session observed the entity. */
    private static boolean involves(AttackSession s, GraphNode node) {
        String key = node.key();
        return switch (node.getType()) {
            case IP -> key.equals(s.getSrcIp());
            case HONEYPOT -> key.equals(s.getHoneypotId());
            case SERVICE -> key.equals(s.getService());
            case TECHNIQUE -> s.getTechniques().contains(key);
            case MALWARE -> s.getDownloads().stream().anyMatch(d -> d.sha256() != null && key.equalsIgnoreCase(d.sha256()));
            case URL -> s.getDownloads().stream().anyMatch(d -> key.equals(d.url()));
            case COUNTRY -> key.equals(s.getCountryCode());
            case ASN -> key.equals(s.getAsn());
            case CREDENTIAL -> s.getCredentials().contains(key);
        };
    }

    private GraphView build(Set<String> include, Map<String, Object> meta) {
        List<Map<String, Object>> nodes = include.stream()
                .map(graph::node).flatMap(java.util.Optional::stream)
                .map(this::toDto).collect(Collectors.toList());
        Set<String> seen = new HashSet<>();
        List<Map<String, Object>> edges = new ArrayList<>();
        for (String id : include) {
            for (GraphEdge e : graph.edgesOf(id)) {
                if (include.contains(e.getSource()) && include.contains(e.getTarget()) && seen.add(e.getId())) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", e.getId());
                    m.put("source", e.getSource());
                    m.put("target", e.getTarget());
                    m.put("type", e.getType());
                    m.put("count", e.getCount());
                    m.put("lastSeen", e.getLastSeen());
                    edges.add(m);
                }
            }
        }
        Map<String, Object> fullMeta = new LinkedHashMap<>(meta);
        fullMeta.put("nodeCount", nodes.size());
        fullMeta.put("edgeCount", edges.size());
        return new GraphView(nodes, edges, fullMeta);
    }

    public Map<String, Object> toDto(GraphNode n) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", n.getId());
        m.put("key", n.key());
        m.put("type", n.getType());
        m.put("typeLabel", n.getType().getDisplayName());
        m.put("label", n.getLabel());
        m.put("color", n.getType().getColor());
        m.put("hits", n.getHits());
        m.put("pageRank", Math.round(analytics.pageRank(n.getId()) * 10000) / 10000.0);
        m.put("community", analytics.communityOf(n.getId()));
        if (n.getType() == NodeType.IP) {
            m.put("risk", analytics.risk(n.key()).score());
        }
        m.put("firstSeen", n.getFirstSeen());
        m.put("lastSeen", n.getLastSeen());
        m.put("props", n.getProps());
        return m;
    }

    /** Serialises a view as GEXF 1.3 for Gephi / other network-analysis tools. */
    public String toGexf(GraphView view) {
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
                .append("<gexf xmlns=\"http://gexf.net/1.3\" version=\"1.3\">\n")
                .append("  <meta><creator>HoneyGraph</creator><description>Honeynet attack graph export</description></meta>\n")
                .append("  <graph defaultedgetype=\"directed\">\n")
                .append("    <attributes class=\"node\">\n")
                .append("      <attribute id=\"type\" title=\"type\" type=\"string\"/>\n")
                .append("      <attribute id=\"hits\" title=\"hits\" type=\"long\"/>\n")
                .append("      <attribute id=\"pagerank\" title=\"pagerank\" type=\"double\"/>\n")
                .append("      <attribute id=\"community\" title=\"community\" type=\"integer\"/>\n")
                .append("    </attributes>\n    <nodes>\n");
        for (Map<String, Object> n : view.nodes()) {
            sb.append("      <node id=\"").append(xml(n.get("id"))).append("\" label=\"").append(xml(n.get("label"))).append("\">")
                    .append("<attvalues>")
                    .append("<attvalue for=\"type\" value=\"").append(n.get("type")).append("\"/>")
                    .append("<attvalue for=\"hits\" value=\"").append(n.get("hits")).append("\"/>")
                    .append("<attvalue for=\"pagerank\" value=\"").append(n.get("pageRank")).append("\"/>")
                    .append("<attvalue for=\"community\" value=\"").append(n.get("community") == null ? -1 : n.get("community")).append("\"/>")
                    .append("</attvalues></node>\n");
        }
        sb.append("    </nodes>\n    <edges>\n");
        int i = 0;
        for (Map<String, Object> e : view.edges()) {
            sb.append("      <edge id=\"").append(i++).append("\" source=\"").append(xml(e.get("source")))
                    .append("\" target=\"").append(xml(e.get("target"))).append("\" label=\"").append(e.get("type"))
                    .append("\" weight=\"").append(e.get("count")).append("\"/>\n");
        }
        sb.append("    </edges>\n  </graph>\n</gexf>\n");
        return sb.toString();
    }

    private static String xml(Object o) {
        return String.valueOf(o).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
