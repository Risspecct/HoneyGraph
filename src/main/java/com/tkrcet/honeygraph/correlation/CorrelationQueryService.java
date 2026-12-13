package com.tkrcet.honeygraph.correlation;

import com.tkrcet.honeygraph.correlation.model.CandidateSignal;
import com.tkrcet.honeygraph.correlation.model.CorrelationCategory;
import com.tkrcet.honeygraph.correlation.model.FeatureScore;
import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance.Scope;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.ingest.TechniqueCatalog;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Set;
import org.springframework.stereotype.Service;

/** Read models over sessions and correlations for the REST API. */
@Service
public class CorrelationQueryService {

    private static final int MAX_LISTED_VALUES = 50;
    private static final int MAX_GRAPH_NEIGHBOURS = 40;

    /**
     * @param includeCandidates also return evaluated candidates that did not qualify as correlations
     * @param evidence          require this feature to contribute evidence
     * @param hours             only pairs whose later session started within this many hours of the newest
     *                          session, 0 for all
     */
    public record Query(Scope scope, boolean includeCandidates, CorrelationCategory category, double minScore,
                        CandidateSignal signal, Set<FeatureType> evidence, String honeypot, String q, String sessionId,
                        int hours, int offset, int limit) {
    }

    public record Page(long total, int offset, List<Map<String, Object>> items) {
    }

    private final CorrelationService correlations;
    private final TechniqueCatalog catalog;

    public CorrelationQueryService(CorrelationService correlations, TechniqueCatalog catalog) {
        this.correlations = correlations;
        this.catalog = catalog;
    }

    public Scope scope(Scope requested) {
        return requested != null ? requested : correlations.defaultScope();
    }

    public Page list(Query query) {
        Scope scope = scope(query.scope());
        CorrelationService.Analysis analysis = correlations.analysis(scope);
        List<PairResult> source = query.sessionId() != null ? analysis.pairsOf(query.sessionId()).stream()
                .filter(p -> query.includeCandidates() || p.correlated()).toList()
                : query.includeCandidates() ? analysis.pairs() : analysis.correlations();
        Instant since = query.hours() > 0 ? newest(scope).minus(Duration.ofHours(query.hours())) : null;
        String needle = query.q() == null ? "" : query.q().trim().toLowerCase(Locale.ROOT);

        List<PairResult> matched = source.stream()
                .filter(p -> query.category() == null || p.category() == query.category())
                .filter(p -> p.score() >= query.minScore())
                .filter(p -> query.signal() == null || p.signals().contains(query.signal()))
                .filter(p -> query.evidence() == null || query.evidence().isEmpty() || p.features().stream()
                        .anyMatch(f -> f.bits() > 0 && query.evidence().contains(f.feature())))
                .filter(p -> matches(p, query.honeypot(), needle, since))
                .toList();
        if (query.sessionId() != null) {
            matched = matched.stream()
                    .sorted(Comparator.comparingDouble(PairResult::evidenceBits).reversed()).toList();
        }
        int limit = Math.min(Math.max(query.limit(), 1), 500);
        int offset = Math.max(query.offset(), 0);
        return new Page(matched.size(), offset, matched.stream().skip(offset).limit(limit).map(this::row).toList());
    }

    private boolean matches(PairResult p, String honeypot, String needle, Instant since) {
        boolean needsSessions = (honeypot != null && !honeypot.isBlank()) || !needle.isEmpty() || since != null;
        if (!needsSessions) {
            return true;
        }
        SessionBehavior a = correlations.session(p.sessionA()).orElse(null);
        SessionBehavior b = correlations.session(p.sessionB()).orElse(null);
        if (a == null || b == null) {
            return false;
        }
        if (since != null && a.firstSeen().isBefore(since) && b.firstSeen().isBefore(since)) {
            return false;
        }
        if (honeypot != null && !honeypot.isBlank()
                && !honeypot.equals(a.honeypot()) && !honeypot.equals(b.honeypot())) {
            return false;
        }
        return needle.isEmpty() || contains(a, needle) || contains(b, needle)
                || p.id().toLowerCase(Locale.ROOT).contains(needle);
    }

    /** Matches a session id, source IP, honeypot, HASSH, file hash or download URL. */
    public static boolean contains(SessionBehavior s, String needle) {
        return has(s.id(), needle) || has(s.sourceSessionId(), needle) || has(s.sourceIp(), needle)
                || has(s.honeypot(), needle) || has(s.honeypotIp(), needle) || has(s.hassh(), needle)
                || s.fileHashes().stream().anyMatch(v -> has(v, needle))
                || s.downloadUrls().stream().anyMatch(v -> has(v, needle));
    }

    private static boolean has(String value, String needle) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(needle);
    }

    public Instant newest(Scope scope) {
        return correlations.sessions(scope).stream().map(SessionBehavior::firstSeen)
                .max(Comparator.naturalOrder()).orElse(Instant.now());
    }

    public Map<String, Object> row(PairResult p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.id());
        m.put("sessionA", brief(p.sessionA()));
        m.put("sessionB", brief(p.sessionB()));
        m.put("score", p.score());
        m.put("agreement", p.agreement());
        m.put("coverage", p.coverage());
        m.put("evidenceBits", p.evidenceBits());
        m.put("pValue", p.pValue());
        m.put("category", p.category());
        m.put("isCorrelation", p.correlated());
        m.put("candidateSignals", p.signals());
        m.put("temporalDistanceSeconds", p.temporalDistanceSeconds());
        m.put("driver", driver(p));
        m.put("scope", p.scope());
        return m;
    }

    /** The two features that contribute most. */
    private static String driver(PairResult p) {
        List<String> names = p.features().stream()
                .filter(f -> f.counted() && f.bits() > 0)
                .sorted(Comparator.comparingDouble(FeatureScore::bits).reversed())
                .limit(2).map(f -> f.feature().label()).toList();
        return names.isEmpty() ? "No distinctive shared behaviour" : String.join(" and ", names);
    }

    public Map<String, Object> brief(String sessionId) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", sessionId);
        correlations.session(sessionId).ifPresent(s -> {
            m.put("sourceIp", s.sourceIp());
            m.put("honeypot", s.honeypot());
            m.put("honeypotIp", s.honeypotIp());
            m.put("firstSeen", s.firstSeen());
            m.put("lastSeen", s.lastSeen());
            m.put("eventCount", s.events().size());
            m.put("commandCount", s.commandSequence().size());
            m.put("fileCount", s.fileHashes().size());
            m.put("loginSuccess", s.loginSuccess());
            m.put("provenance", s.provenance());
        });
        return m;
    }

    /** A candidate pair with every feature, its shared values and the model's explanation. */
    public Map<String, Object> detail(String id) {
        PairResult p = find(id);
        SessionBehavior a = correlations.session(p.sessionA()).orElse(null);
        SessionBehavior b = correlations.session(p.sessionB()).orElse(null);
        Map<String, Object> m = row(p);
        m.put("modelVersion", p.modelVersion());
        m.put("analyzedAt", p.analyzedAt());
        m.put("evidence", p.evidence().isEmpty()
                ? List.of("The shared behaviour is common among unrelated sessions, so this candidate is not a correlation.")
                : p.evidence());
        List<Map<String, Object>> features = new ArrayList<>();
        for (FeatureScore score : p.features()) {
            Map<String, Object> f = new LinkedHashMap<>();
            f.put("feature", score.feature());
            f.put("label", score.feature().label());
            f.put("family", score.feature().family());
            f.put("method", score.feature().method());
            f.put("state", score.state());
            f.put("similarity", score.similarity());
            f.put("bits", score.bits());
            f.put("baselineAtLeast", score.baselineAtLeast());
            f.put("counted", score.counted());
            if (a != null && b != null) {
                if (score.similarity() == null) {
                    f.put("explanation", "Not comparable: " + missing(score.feature(), a, b));
                } else {
                    List<String> shared = EvidenceBuilder.shared(score.feature(), a, b);
                    f.put("sharedCount", shared.size());
                    f.put("shared", shared.stream().limit(MAX_LISTED_VALUES).toList());
                    f.put("explanation", score.similarity() == 0
                            ? "Compared, nothing in common"
                            : EvidenceBuilder.describe(score, a, b));
                }
            }
            features.add(f);
        }
        m.put("features", features);
        return m;
    }

    private static String missing(FeatureType f, SessionBehavior a, SessionBehavior b) {
        boolean first = empty(f, a);
        boolean second = empty(f, b);
        String what = f == FeatureType.LOGIN_BEHAVIOR ? "login attempt" : f.label().toLowerCase(Locale.ROOT);
        return first && second ? "neither session has any " + what + " data"
                : (first ? a.id() : b.id()) + " has no " + what + " data";
    }

    private static boolean empty(FeatureType f, SessionBehavior s) {
        return switch (f) {
            case COMMAND -> s.commandSequence().isEmpty();
            case EVENT -> s.eventSequence().isEmpty();
            case FILE_HASH -> s.fileHashes().isEmpty();
            case DOWNLOAD_URL -> s.downloadUrls().isEmpty();
            case DESTINATION_IP -> s.destinationIps().isEmpty();
            case DESTINATION_PORT -> s.destinationPorts().isEmpty();
            case HASSH -> s.hassh() == null;
            case CLIENT_VERSION -> s.clientVersion() == null;
            case LOGIN_BEHAVIOR -> !s.loginSuccess() && !s.loginFailure();
        };
    }

    public PairResult find(String id) {
        for (Scope scope : Scope.values()) {
            Optional<PairResult> found = correlations.analysis(scope).pair(id);
            if (found.isPresent()) {
                return found.get();
            }
        }
        throw new NoSuchElementException("Unknown correlation " + id);
    }

    /**
     * The neighbourhood of a session for the Correlation Explorer. Behavioural edges (scored
     * correlations) and entity edges (a value both sessions logged) are different edge kinds.
     */
    public Map<String, Object> graph(String sessionId, boolean behavioural, boolean entity, double minScore) {
        SessionBehavior anchor = correlations.session(sessionId)
                .orElseThrow(() -> new NoSuchElementException("Unknown session " + sessionId));
        CorrelationService.Analysis analysis = correlations.analysis(anchor.provenance().scope());
        List<PairResult> related = analysis.pairsOf(sessionId).stream()
                .filter(PairResult::correlated).filter(p -> p.score() >= minScore)
                .sorted(Comparator.comparingDouble(PairResult::evidenceBits).reversed())
                .limit(MAX_GRAPH_NEIGHBOURS).toList();

        Set<String> ids = new LinkedHashSet<>();
        ids.add(sessionId);
        related.forEach(p -> ids.add(p.other(sessionId)));
        List<SessionBehavior> members = ids.stream().map(correlations::session).flatMap(Optional::stream).toList();

        List<Map<String, Object>> nodes = new ArrayList<>();
        for (SessionBehavior s : members) {
            Map<String, Object> node = brief(s.id());
            node.put("kind", "session");
            node.put("anchor", s.id().equals(sessionId));
            node.put("label", s.sourceIp() != null ? s.sourceIp() : s.id());
            nodes.add(node);
        }
        List<Map<String, Object>> edges = new ArrayList<>();
        if (behavioural) {
            Set<String> seen = new LinkedHashSet<>();
            for (String id : ids) {
                for (PairResult p : analysis.pairsOf(id)) {
                    if (p.correlated() && p.score() >= minScore && ids.contains(p.sessionA())
                            && ids.contains(p.sessionB()) && seen.add(p.id())) {
                        edges.add(edge(p.id(), p.sessionA(), p.sessionB(), "behavioural",
                                "%.2f".formatted(p.score()), p.category(), p.score()));
                    }
                }
            }
        }
        if (entity) {
            addEntities(anchor, members, nodes, edges);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("anchor", sessionId);
        m.put("nodes", nodes);
        m.put("edges", edges);
        m.put("relatedSessions", members.size() - 1);
        m.put("sharedEntities", nodes.stream().filter(n -> "entity".equals(n.get("kind"))).count());
        return m;
    }

    private static Map<String, Object> edge(String id, String source, String target, String kind, String label,
                                            CorrelationCategory category, Double score) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("source", source);
        m.put("target", target);
        m.put("kind", kind);
        m.put("label", label);
        if (category != null) {
            m.put("category", category);
            m.put("score", score);
        }
        return m;
    }

    private static void addEntities(SessionBehavior anchor, List<SessionBehavior> members,
                                    List<Map<String, Object>> nodes, List<Map<String, Object>> edges) {
        record Entity(String type, String value) {
        }
        Map<Entity, List<String>> holders = new LinkedHashMap<>();
        for (SessionBehavior s : members) {
            List<Entity> own = new ArrayList<>();
            if (s.sourceIp() != null) {
                own.add(new Entity("IP", s.sourceIp()));
            }
            if (s.hassh() != null) {
                own.add(new Entity("HASSH", s.hassh()));
            }
            s.fileHashes().forEach(v -> own.add(new Entity("MALWARE", v)));
            s.downloadUrls().forEach(v -> own.add(new Entity("URL", v)));
            own.add(new Entity("HONEYPOT", s.honeypot()));
            own.forEach(e -> holders.computeIfAbsent(e, k -> new ArrayList<>()).add(s.id()));
        }
        Map<String, Integer> perType = new HashMap<>();
        holders.entrySet().stream()
                // only values that actually connect the anchor to another session
                .filter(e -> e.getValue().size() > 1 && e.getValue().contains(anchor.id()))
                .sorted(Comparator.comparingInt((Map.Entry<Entity, List<String>> e) -> e.getValue().size()).reversed())
                .filter(e -> perType.merge(e.getKey().type(), 1, Integer::sum) <= 4)
                .forEach(e -> {
                    String id = "E:" + e.getKey().type() + ":" + e.getKey().value();
                    Map<String, Object> node = new LinkedHashMap<>();
                    node.put("id", id);
                    node.put("kind", "entity");
                    node.put("entityType", e.getKey().type());
                    node.put("value", e.getKey().value());
                    String value = e.getKey().value();
                    node.put("label", value.length() > 22 ? value.substring(0, 20) + "..." : value);
                    nodes.add(node);
                    e.getValue().forEach(session ->
                            edges.add(edge(id + "|" + session, session, id, "entity", "", null, null)));
                });
    }

    // ------------------------------------------------------------------ sessions

    public Page sessions(Scope requested, String q, String honeypot, Boolean loginSuccess, boolean withCommands,
                         boolean withFiles, boolean correlatedOnly, int hours, int offset, int limit) {
        Scope scope = scope(requested);
        CorrelationService.Analysis analysis = correlations.analysis(scope);
        Instant since = hours > 0 ? newest(scope).minus(Duration.ofHours(hours)) : null;
        String needle = q == null ? "" : q.trim().toLowerCase(Locale.ROOT);
        List<SessionBehavior> matched = correlations.sessions(scope).stream()
                .filter(s -> needle.isEmpty() || contains(s, needle))
                .filter(s -> honeypot == null || honeypot.isBlank() || honeypot.equals(s.honeypot()))
                .filter(s -> loginSuccess == null || s.loginSuccess() == loginSuccess)
                .filter(s -> !withCommands || !s.commandSequence().isEmpty())
                .filter(s -> !withFiles || !s.fileHashes().isEmpty() || !s.downloadUrls().isEmpty())
                .filter(s -> since == null || !s.firstSeen().isBefore(since))
                .filter(s -> !correlatedOnly || analysis.pairsOf(s.id()).stream().anyMatch(PairResult::correlated))
                .sorted(Comparator.comparing(SessionBehavior::firstSeen).reversed().thenComparing(SessionBehavior::id))
                .toList();
        int size = Math.min(Math.max(limit, 1), 500);
        int from = Math.max(offset, 0);
        List<Map<String, Object>> items = matched.stream().skip(from).limit(size).map(s -> {
            Map<String, Object> m = brief(s.id());
            List<PairResult> found = analysis.pairsOf(s.id()).stream().filter(PairResult::correlated).toList();
            m.put("correlationCount", found.size());
            m.put("topScore", found.stream().mapToDouble(PairResult::score).max().stream().boxed().findFirst()
                    .orElse(null));
            return m;
        }).toList();
        return new Page(matched.size(), from, items);
    }

    /** The behavioural features of a session. */
    public Map<String, Object> behaviour(String id) {
        SessionBehavior s = correlations.session(id)
                .orElseThrow(() -> new NoSuchElementException("Unknown session " + id));
        Map<String, Object> m = brief(id);
        m.put("sourceSessionId", s.sourceSessionId());
        m.put("group", s.group());
        m.put("datasetId", s.datasetId());
        m.put("closed", s.closed());
        m.put("loginSuccessCount", s.loginSuccessCount());
        m.put("loginFailureCount", s.loginFailureCount());
        m.put("credentials", s.credentials().stream().distinct().limit(MAX_LISTED_VALUES).toList());
        m.put("hassh", s.hassh());
        m.put("clientVersion", s.clientVersion());
        m.put("eventSequence", s.eventSequence());
        m.put("commandSequence", s.commandSequence());
        m.put("fileHashes", s.fileHashes());
        m.put("downloadUrls", s.downloadUrls());
        m.put("destinationIps", s.destinationIps());
        m.put("destinationPorts", s.destinationPorts());
        m.put("techniques", s.commandSequence().stream().flatMap(c -> catalog.classifyCommand(c).stream())
                .distinct().sorted()
                .map(t -> Map.of("id", t, "name", catalog.find(t).map(TechniqueCatalog.Technique::name).orElse(t)))
                .toList());
        CorrelationService.Analysis analysis = correlations.analysis(s.provenance().scope());
        m.put("candidateCount", analysis.pairsOf(id).size());
        m.put("correlationCount", analysis.pairsOf(id).stream().filter(PairResult::correlated).count());
        return m;
    }
}
