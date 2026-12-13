package com.tkrcet.honeygraph.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.correlation.ingest.StableIds;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.model.Alert;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.EdgeType;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.KillChainStage;
import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.model.RawEvent;
import com.tkrcet.honeygraph.model.Severity;
import com.tkrcet.honeygraph.store.GraphRepository;
import com.tkrcet.honeygraph.store.StateStore;
import jakarta.annotation.PreDestroy;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * Detection rules evaluated on every ingested session and on behavioural correlation results. Unlike
 * per-event IDS signatures, most rules look at the session's neighbourhood in the global attack graph.
 */
@Service
public class AlertService {

    private static final Logger log = LoggerFactory.getLogger(AlertService.class);
    private static final int MAX_ALERTS = 5_000;
    private static final Duration DEDUP_WINDOW = Duration.ofHours(6);
    private static final String DOCUMENT = "alerts";

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Stored(List<Alert> alerts, Map<String, Instant> fired) {
    }

    private final GraphRepository graph;
    private final LiveStreamService stream;
    private final StateStore store;
    private final ObjectMapper mapper;
    /** Insertion ordered, oldest first. Guarded by {@code this}. */
    private final LinkedHashMap<String, Alert> alerts = new LinkedHashMap<>();
    private final Map<String, Instant> fired = new LinkedHashMap<>();
    private boolean dirty;

    public AlertService(GraphRepository graph, LiveStreamService stream, StateStore store, ObjectMapper mapper) {
        this.graph = graph;
        this.stream = stream;
        this.store = store;
        this.mapper = mapper;
        store.loadDocument(DOCUMENT).ifPresent(json -> {
            try {
                Stored stored = mapper.readValue(json, Stored.class);
                stored.alerts().forEach(a -> alerts.put(a.id(), a));
                fired.putAll(stored.fired());
            } catch (JsonProcessingException e) {
                log.error("Stored alerts are unreadable: {}", e.getOriginalMessage());
            }
        });
    }

    public void evaluate(AttackSession s, boolean live) {
        String ipId = NodeType.IP.id(s.getSrcIp());
        String hpId = NodeType.HONEYPOT.id(s.getHoneypotId());
        List<String> session = List.of(s.getId());

        if (s.isLoginSuccess() && !s.getDownloads().isEmpty()) {
            List<String> evidence = new ArrayList<>();
            evidence.add("Successful login on " + s.getHoneypotId());
            s.getDownloads().stream().limit(5).forEach(d -> evidence.add(
                    d.sha256() != null ? "File " + d.sha256() : "Download requested from " + d.url()));
            raise("COMPROMISE", ipId, Severity.CRITICAL, s.getTimestamp(), s.getProvenance(),
                    "Honeypot compromise with payload delivery",
                    "%s logged into %s and attempted %d download(s). Kill chain reached %s."
                            .formatted(s.getSrcIp(), s.getHoneypotId(), s.getDownloads().size(),
                                    s.getStages().isEmpty() ? "-" : last(s).getDisplayName()),
                    List.of(ipId, hpId), session, evidence, live);
        }
        if (s.getLoginAttempts() >= 25) {
            raise("BRUTE_FORCE", ipId, Severity.MEDIUM, s.getTimestamp(), s.getProvenance(),
                    "Credential brute-force burst",
                    "%s made %d login attempts against %s (%s)."
                            .formatted(s.getSrcIp(), s.getLoginAttempts(), s.getHoneypotId(), s.getService()),
                    List.of(ipId, hpId), session,
                    List.of(s.getLoginAttempts() + " login attempts in one session (threshold 25)"), live);
        }
        if (s.getTechniques().contains("T1098.004") || s.getTechniques().contains("T1053.003")) {
            boolean keys = s.getTechniques().contains("T1098.004");
            raise("PERSISTENCE", ipId, Severity.HIGH, s.getTimestamp(), s.getProvenance(),
                    "Persistence mechanism installed",
                    "%s attempted to persist via %s on %s."
                            .formatted(s.getSrcIp(), keys ? "SSH authorized_keys" : "cron jobs", s.getHoneypotId()),
                    List.of(ipId, NodeType.TECHNIQUE.id(keys ? "T1098.004" : "T1053.003")), session,
                    s.getCommands().stream().filter(c -> c.contains(keys ? "authorized_keys" : "cron")).limit(5).toList(),
                    live);
        }

        long sensorsHit = graph.edgesOf(ipId).stream().filter(e -> e.getType() == EdgeType.ATTACKED).count();
        if (sensorsHit >= 3) {
            raise("MULTI_SENSOR", ipId + ":" + (sensorsHit >= 5 ? 5 : 3),
                    sensorsHit >= 5 ? Severity.HIGH : Severity.MEDIUM, s.getTimestamp(), s.getProvenance(),
                    "Coordinated activity across distributed sensors",
                    "%s has now attacked %d different honeypots - indicative of a scanning campaign or botnet node."
                            .formatted(s.getSrcIp(), sensorsHit),
                    List.of(ipId), session, List.of(sensorsHit + " distinct honeypots contacted"), live);
        }

        for (RawEvent.Download d : s.getDownloads()) {
            if (d.sha256() == null || d.sha256().isBlank()) {
                continue;
            }
            GraphNode m = graph.node(NodeType.MALWARE.id(d.sha256().toLowerCase(Locale.ROOT))).orElse(null);
            if (m == null) {
                continue;
            }
            long distributors = graph.edgesOf(m.getId()).stream().filter(e -> e.getType() == EdgeType.DOWNLOADED).count();
            String family = String.valueOf(m.getProps().getOrDefault("family", "Unknown"));
            if (m.getHits() <= 1) {
                raise("NEW_MALWARE", m.getId(), Severity.MEDIUM, s.getTimestamp(), s.getProvenance(),
                        "New file sample observed",
                        "First sighting of %s (%s) delivered by %s.".formatted(m.getLabel(), family, s.getSrcIp()),
                        List.of(m.getId(), ipId), session, List.of("SHA-256 " + m.key()), live);
            }
            if (distributors >= 3) {
                int tier = distributors >= 10 ? 10 : 3;
                raise("MALWARE_CAMPAIGN", m.getId() + ":" + tier, tier == 10 ? Severity.CRITICAL : Severity.HIGH,
                        s.getTimestamp(), s.getProvenance(), "Shared file across attackers",
                        "%s (%s) has been delivered by %d distinct attacker IPs - possibly shared infrastructure."
                                .formatted(m.getLabel(), family, distributors),
                        List.of(m.getId()), session,
                        List.of("SHA-256 " + m.key(), distributors + " distinct source IPs"), live);
            }
        }
    }

    private static KillChainStage last(AttackSession s) {
        return s.getStages().stream().reduce((a, b) -> b).orElseThrow();
    }

    /** Raises an alert unless the same rule already fired for the same key within the window. */
    public synchronized void raise(String rule, String dedupKey, Severity severity, Instant at, Provenance provenance,
                                   String title, String description, List<String> entities, List<String> sessions,
                                   List<String> evidence, boolean live) {
        // synthetic activity must never suppress an alert about real activity
        String key = provenance.scope() + "|" + rule + "|" + dedupKey;
        Instant previous = fired.get(key);
        if (previous != null && Duration.between(previous, at).abs().compareTo(DEDUP_WINDOW) < 0) {
            return;
        }
        fired.put(key, at);
        String id = StableIds.of("A-", key, at);
        if (alerts.containsKey(id)) {
            return; // keeps acknowledgement state when data is analysed again
        }
        Alert alert = new Alert(id, rule, title, description, severity, at, entities, sessions, evidence, provenance,
                false, null, null);
        alerts.put(id, alert);
        while (alerts.size() > MAX_ALERTS) {
            alerts.remove(alerts.keySet().iterator().next());
        }
        dirty = true;
        if (live) {
            stream.publish("alert", alert);
        }
    }

    public synchronized List<Alert> list(int limit, Predicate<Alert> filter) {
        return alerts.values().stream()
                .sorted((a, b) -> b.timestamp().compareTo(a.timestamp()))
                .filter(filter).limit(limit).toList();
    }

    public synchronized boolean acknowledge(String id, String user) {
        Alert a = alerts.get(id);
        if (a == null) {
            return false;
        }
        if (!a.acknowledged()) {
            alerts.put(id, a.acknowledge(user));
            dirty = true;
            save();
        }
        return true;
    }

    public synchronized long countOpen() {
        return alerts.values().stream().filter(a -> !a.acknowledged()).count();
    }

    public synchronized void clear() {
        alerts.clear();
        fired.clear();
        dirty = true;
    }

    @Scheduled(fixedDelay = 3_000)
    @PreDestroy
    public synchronized void save() {
        if (!dirty) {
            return;
        }
        dirty = false;
        try {
            store.saveDocument(DOCUMENT,
                    mapper.writeValueAsString(new Stored(new ArrayList<>(alerts.values()), fired)));
        } catch (Exception e) {
            dirty = true;
            log.error("Could not save alerts: {}", e.getMessage());
        }
    }
}
