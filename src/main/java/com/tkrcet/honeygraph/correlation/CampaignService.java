package com.tkrcet.honeygraph.correlation;

import com.tkrcet.honeygraph.analytics.GraphAlgorithms;
import com.tkrcet.honeygraph.correlation.ingest.StableIds;
import com.tkrcet.honeygraph.correlation.model.CorrelationCategory;
import com.tkrcet.honeygraph.correlation.model.FeatureScore;
import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.Provenance.Scope;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.ingest.TechniqueCatalog;
import com.tkrcet.honeygraph.model.Severity;
import com.tkrcet.honeygraph.service.AlertService;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

/**
 * Groups of sessions that are densely connected by HIGH and MEDIUM behavioural correlations (Louvain).
 * A group is a lead for an analyst, not a confirmed campaign or a single attacker.
 */
@Service
public class CampaignService {

    public static final String DISCLAIMER = "Groups of potentially related sessions found by clustering "
            + "behavioural correlations. They are not confirmed attacker campaigns.";
    private static final int MAX_MEMBERS_LISTED = 200;
    private static final int MAX_GROUP_ALERTS = 100;

    public record Indicator(String value, long sessions) {
    }

    public record Group(String id, String label, Scope scope, int sessionCount, List<String> sessionIds,
                        List<Indicator> sourceIps, List<Indicator> honeypots, List<Indicator> destinations,
                        List<Indicator> hassh, List<Indicator> fileHashes, List<Indicator> downloadUrls,
                        List<Indicator> commands, List<Indicator> techniques, Instant firstSeen, Instant lastSeen,
                        int correlations, long highCorrelations, double meanScore,
                        Map<FeatureType, Long> supportingFeatures, List<String> evidence, String disclaimer) {
    }

    private record Cached(CorrelationService.Analysis analysis, List<Group> groups) {
    }

    private final CorrelationService correlations;
    private final TechniqueCatalog catalog;
    private final AlertService alerts;
    private final Map<Scope, Cached> cache = new EnumMap<>(Scope.class);

    public CampaignService(CorrelationService correlations, TechniqueCatalog catalog, AlertService alerts) {
        this.correlations = correlations;
        this.catalog = catalog;
        this.alerts = alerts;
    }

    public synchronized List<Group> groups(Scope scope) {
        CorrelationService.Analysis analysis = correlations.analysis(scope);
        Cached cached = cache.get(scope);
        if (cached == null || cached.analysis() != analysis) {
            cached = new Cached(analysis, build(scope, analysis));
            cache.put(scope, cached);
        }
        return cached.groups();
    }

    public Optional<Group> group(String id) {
        for (Scope scope : Scope.values()) {
            Optional<Group> found = groups(scope).stream().filter(g -> g.id().equals(id)).findFirst();
            if (found.isPresent()) {
                return found;
            }
        }
        return Optional.empty();
    }

    private List<Group> build(Scope scope, CorrelationService.Analysis analysis) {
        List<PairResult> strong = analysis.correlations().stream()
                .filter(p -> p.category() != CorrelationCategory.LOW).toList();
        Map<String, Integer> index = new LinkedHashMap<>();
        for (PairResult p : strong) {
            index.putIfAbsent(p.sessionA(), index.size());
            index.putIfAbsent(p.sessionB(), index.size());
        }
        if (index.isEmpty()) {
            return List.of();
        }
        GraphAlgorithms.WeightedGraph graph = new GraphAlgorithms.WeightedGraph(index.size());
        for (PairResult p : strong) {
            graph.addEdge(index.get(p.sessionA()), index.get(p.sessionB()), p.evidenceBits());
        }
        int[] membership = GraphAlgorithms.louvain(graph, 42);

        Map<Integer, List<String>> members = new HashMap<>();
        index.forEach((id, i) -> members.computeIfAbsent(membership[i], k -> new ArrayList<>()).add(id));
        Map<Integer, List<PairResult>> internal = new HashMap<>();
        for (PairResult p : strong) {
            int a = membership[index.get(p.sessionA())];
            if (a == membership[index.get(p.sessionB())]) {
                internal.computeIfAbsent(a, k -> new ArrayList<>()).add(p);
            }
        }
        List<Group> groups = new ArrayList<>();
        members.forEach((community, ids) -> {
            if (ids.size() >= 2) {
                groups.add(describe(scope, ids, internal.getOrDefault(community, List.of())));
            }
        });
        groups.sort(Comparator.comparingInt(Group::sessionCount).reversed().thenComparing(Group::id));
        return List.copyOf(groups);
    }

    private Group describe(Scope scope, List<String> ids, List<PairResult> pairs) {
        List<String> sorted = ids.stream().sorted().toList();
        List<SessionBehavior> sessions = sorted.stream()
                .map(correlations::session).flatMap(Optional::stream).toList();
        List<Indicator> sources = tally(sessions, s -> single(s.sourceIp()), 50);
        List<Indicator> files = tally(sessions, SessionBehavior::fileHashes, 15);
        List<Indicator> urls = tally(sessions, SessionBehavior::downloadUrls, 15);
        List<Indicator> hassh = tally(sessions, s -> single(s.hassh()), 5);
        List<Indicator> commands = tally(sessions, SessionBehavior::commandSequence, 10);
        List<Indicator> techniques = tally(sessions, s -> s.commandSequence().stream()
                .flatMap(c -> catalog.classifyCommand(c).stream()).toList(), 12);

        Map<FeatureType, Long> supporting = new EnumMap<>(FeatureType.class);
        for (PairResult p : pairs) {
            for (FeatureScore f : p.features()) {
                if (f.counted()) {
                    supporting.merge(f.feature(), 1L, Long::sum);
                }
            }
        }
        long high = pairs.stream().filter(p -> p.category() == CorrelationCategory.HIGH).count();
        double mean = pairs.stream().mapToDouble(PairResult::score).average().orElse(0);

        List<String> evidence = new ArrayList<>();
        supporting.entrySet().stream().sorted(Map.Entry.<FeatureType, Long>comparingByValue().reversed())
                .forEach(e -> evidence.add("%s supports %d of %d internal correlations"
                        .formatted(e.getKey().label(), e.getValue(), pairs.size())));
        addShared(evidence, "HASSH", hassh, sessions.size());
        addShared(evidence, "File hash", files, sessions.size());
        addShared(evidence, "Download URL", urls, sessions.size());

        String id = StableIds.of("G-", scope, sorted.get(0));
        String trait = !files.isEmpty() && files.get(0).sessions() > 1 ? "shared file"
                : !urls.isEmpty() && urls.get(0).sessions() > 1 ? "shared download source"
                : !commands.isEmpty() && commands.get(0).sessions() > 1 ? "shared commands"
                : "similar tooling";
        return new Group(id, "%s - %d sessions, %s".formatted(id.substring(0, 8), sessions.size(), trait), scope,
                sessions.size(), sorted.stream().limit(MAX_MEMBERS_LISTED).toList(), sources,
                tally(sessions, s -> single(s.honeypot()), 20), tally(sessions, SessionBehavior::destinationIps, 15),
                hassh, files, urls, commands, techniques,
                sessions.stream().map(SessionBehavior::firstSeen).min(Comparator.naturalOrder()).orElse(null),
                sessions.stream().map(SessionBehavior::lastSeen).max(Comparator.naturalOrder()).orElse(null),
                pairs.size(), high, Math.round(mean * 10_000) / 10_000.0, supporting, evidence, DISCLAIMER);
    }

    private static void addShared(List<String> evidence, String name, List<Indicator> values, int sessions) {
        if (!values.isEmpty() && values.get(0).sessions() > 1) {
            evidence.add("%s %s appears in %d of %d sessions"
                    .formatted(name, values.get(0).value(), values.get(0).sessions(), sessions));
        }
    }

    private static List<String> single(String value) {
        return value == null ? List.of() : List.of(value);
    }

    /** The values seen in the most sessions. */
    private static List<Indicator> tally(List<SessionBehavior> sessions,
                                         Function<SessionBehavior, Collection<String>> values, int limit) {
        Map<String, Long> counts = sessions.stream()
                .flatMap(s -> values.apply(s).stream().distinct())
                .collect(Collectors.groupingBy(Function.identity(), Collectors.counting()));
        return counts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .limit(limit)
                .map(e -> new Indicator(e.getKey(), e.getValue()))
                .toList();
    }

    /** Raises one alert for each group that spans several source addresses and has a HIGH correlation. */
    public void raiseAlerts(Scope scope) {
        groups(scope).stream()
                .filter(g -> g.highCorrelations() > 0 && g.sourceIps().size() >= 2)
                .limit(MAX_GROUP_ALERTS)
                .forEach(g -> alerts.raise("BEHAVIOURAL_CORRELATION", g.id(),
                        g.sourceIps().size() >= 5 ? Severity.HIGH : Severity.MEDIUM, g.lastSeen(),
                        scope == Scope.SYNTHETIC ? Provenance.SYNTHETIC : Provenance.IMPORTED,
                        "Behaviourally correlated activity",
                        "%d sessions from %d source IPs behave alike (%d high correlations). Potentially related; not confirmed."
                                .formatted(g.sessionCount(), g.sourceIps().size(), g.highCorrelations()),
                        g.sourceIps().stream().limit(10).map(i -> "IP:" + i.value()).toList(),
                        g.sessionIds().stream().limit(25).toList(), g.evidence(), true));
    }
}
