package com.tkrcet.honeygraph.service;

import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService;
import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService.RiskProfile;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.KillChainStage;
import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.store.GraphRepository;
import org.springframework.stereotype.Service;

import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Threat actor (attacker IP) profiles: recurrence, reach, behaviour and attribution hints. */
@Service
public class ActorService {

    private final GraphRepository graph;
    private final ThreatAnalyticsService analytics;

    public ActorService(GraphRepository graph, ThreatAnalyticsService analytics) {
        this.graph = graph;
        this.analytics = analytics;
    }

    public List<Map<String, Object>> list(String sort, String q, String level, int limit) {
        Comparator<Map<String, Object>> order = switch (sort == null ? "risk" : sort) {
            case "sessions" -> Comparator.comparingLong(m -> (Long) m.get("sessions"));
            case "recent" -> Comparator.comparing(m -> String.valueOf(m.get("lastSeen")));
            case "honeypots" -> Comparator.comparingInt(m -> (Integer) m.get("honeypots"));
            default -> Comparator.comparingInt(m -> (Integer) m.get("risk"));
        };
        String needle = q == null ? "" : q.trim().toLowerCase(Locale.ROOT);
        return graph.nodes(NodeType.IP).stream()
                .map(this::summary)
                .filter(m -> needle.isEmpty() || String.valueOf(m.get("ip")).contains(needle)
                        || String.valueOf(m.get("country")).toLowerCase(Locale.ROOT).contains(needle)
                        || String.valueOf(m.get("asnOrg")).toLowerCase(Locale.ROOT).contains(needle))
                .filter(m -> level == null || level.isBlank() || level.equalsIgnoreCase(String.valueOf(m.get("level"))))
                .sorted(order.reversed())
                .limit(Math.min(Math.max(limit, 1), 1000))
                .toList();
    }

    public Map<String, Object> summary(GraphNode ip) {
        RiskProfile risk = analytics.risk(ip.key());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ip", ip.key());
        m.put("country", ip.getProps().getOrDefault("country", "Unknown"));
        m.put("countryCode", ip.getProps().getOrDefault("countryCode", "XX"));
        m.put("asn", ip.getProps().get("asn"));
        m.put("asnOrg", ip.getProps().get("asnOrg"));
        m.put("sessions", ip.getHits());
        m.put("honeypots", graph.neighbours(ip.getId(), NodeType.HONEYPOT).size());
        m.put("malware", graph.neighbours(ip.getId(), NodeType.MALWARE).size());
        m.put("techniques", graph.neighbours(ip.getId(), NodeType.TECHNIQUE).size());
        m.put("risk", risk.score());
        m.put("level", risk.level());
        m.put("community", analytics.communityOf(ip.getId()));
        m.put("firstSeen", ip.getFirstSeen());
        m.put("lastSeen", ip.getLastSeen());
        return m;
    }

    public Map<String, Object> profile(String ip) {
        GraphNode node = graph.node(NodeType.IP.id(ip)).orElse(null);
        if (node == null) {
            return null;
        }
        Map<String, Object> m = summary(node);
        m.put("props", node.getProps());
        m.put("riskFactors", analytics.risk(ip).factors());
        m.put("honeypotList", graph.neighbours(node.getId(), NodeType.HONEYPOT).stream().map(GraphNode::getLabel).toList());
        m.put("services", graph.neighbours(node.getId(), NodeType.SERVICE).stream().map(GraphNode::getLabel).toList());
        m.put("techniqueList", graph.neighbours(node.getId(), NodeType.TECHNIQUE).stream()
                .map(t -> Map.of("id", t.key(), "name", t.getProps().getOrDefault("name", ""),
                        "tactic", t.getProps().getOrDefault("tactic", ""), "severity", t.getProps().getOrDefault("severity", "")))
                .toList());
        m.put("malwareList", graph.neighbours(node.getId(), NodeType.MALWARE).stream()
                .map(x -> Map.of("sha256", x.key(), "filename", x.getLabel(), "family", x.getProps().getOrDefault("family", "Unknown")))
                .toList());
        m.put("credentialList", graph.edgesOf(node.getId()).stream()
                .filter(e -> e.getType() == com.tkrcet.honeygraph.model.EdgeType.TRIED_CREDENTIAL)
                .sorted(Comparator.comparingLong(com.tkrcet.honeygraph.model.GraphEdge::getCount).reversed())
                .limit(15)
                .map(e -> Map.of("credential", e.getTarget().substring("CREDENTIAL:".length()), "count", e.getCount()))
                .toList());
        List<AttackSession> sessions = graph.sessions(50, s -> s.getSrcIp().equals(ip));
        m.put("recentSessions", sessions);
        Set<KillChainStage> reached = EnumSet.noneOf(KillChainStage.class);
        sessions.forEach(s -> reached.addAll(s.getStages()));
        m.put("killChain", reached);
        m.put("similar", analytics.similarAttackers(ip, 8));
        return m;
    }
}
