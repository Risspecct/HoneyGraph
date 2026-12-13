package com.tkrcet.honeygraph.correlation;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.correlation.ingest.SessionMerger;
import com.tkrcet.honeygraph.correlation.ingest.StableIds;
import com.tkrcet.honeygraph.correlation.model.AnalysisSummary;
import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.Provenance.Scope;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.store.StateStore;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/** Holds session behaviour and the latest correlation analysis of each scope. */
@Service
public class CorrelationService {

    private static final Logger log = LoggerFactory.getLogger(CorrelationService.class);

    public enum Upsert { NEW, UPDATED, DUPLICATE }

    /** An immutable view of one finished analysis. */
    public static final class Analysis {
        private final AnalysisSummary summary;
        private final List<PairResult> pairs;
        private final List<PairResult> correlations;
        private final Map<String, PairResult> byId = new HashMap<>();
        private final Map<String, List<PairResult>> bySession = new HashMap<>();

        Analysis(AnalysisSummary summary, List<PairResult> results) {
            this.summary = summary;
            this.pairs = results.stream()
                    .sorted(Comparator.comparingDouble(PairResult::evidenceBits).reversed()
                            .thenComparing(PairResult::id))
                    .toList();
            this.correlations = pairs.stream().filter(PairResult::correlated).toList();
            for (PairResult p : pairs) {
                byId.put(p.id(), p);
                bySession.computeIfAbsent(p.sessionA(), k -> new ArrayList<>()).add(p);
                bySession.computeIfAbsent(p.sessionB(), k -> new ArrayList<>()).add(p);
            }
        }

        /** Null when the scope has never been analysed. */
        public AnalysisSummary summary() {
            return summary;
        }

        /** Every evaluated candidate pair, strongest evidence first. */
        public List<PairResult> pairs() {
            return pairs;
        }

        /** Only the pairs that qualified as behavioural correlations. */
        public List<PairResult> correlations() {
            return correlations;
        }

        public Optional<PairResult> pair(String id) {
            return Optional.ofNullable(byId.get(id));
        }

        public List<PairResult> pairsOf(String sessionId) {
            return bySession.getOrDefault(sessionId, List.of());
        }
    }

    private static final Analysis EMPTY = new Analysis(null, List.of());

    private final StateStore store;
    private final SimilarityCalculator calculator;
    private final ObjectMapper mapper;
    private final CorrelationEngine.Settings settings;
    private final Map<String, SessionBehavior> sessions = new ConcurrentHashMap<>();
    private final Map<String, SessionBehavior> unsaved = new LinkedHashMap<>();
    private final Map<Scope, Analysis> analyses = Collections.synchronizedMap(new EnumMap<>(Scope.class));
    private final Map<Scope, AtomicLong> counts = new EnumMap<>(Scope.class);
    private final Map<Scope, AtomicLong> eventCounts = new EnumMap<>(Scope.class);
    private final Map<Scope, Boolean> stale = new ConcurrentHashMap<>();
    private final AtomicLong version = new AtomicLong();
    private final Object analysisLock = new Object();

    public CorrelationService(StateStore store, SimilarityCalculator calculator, ObjectMapper mapper,
                              HoneyGraphProperties properties) {
        this.store = store;
        this.calculator = calculator;
        this.mapper = mapper;
        HoneyGraphProperties.Correlation c = properties.correlation();
        this.settings = new CorrelationEngine.Settings(c.maxFeatureFrequency(), c.maxCandidatePairs(),
                c.baselinePairs(), c.seed(),
                new ScoringModel.Levels(c.highPValue(), c.mediumPValue(), c.lowPValue()), c.includeTtyLogHashes());
        for (Scope scope : Scope.values()) {
            counts.put(scope, new AtomicLong());
            eventCounts.put(scope, new AtomicLong());
        }
    }

    @PostConstruct
    void load() {
        Map<String, SessionBehavior> loaded = new HashMap<>();
        store.loadSessions(b -> loaded.put(b.id(), b));
        loaded.values().forEach(b -> {
            sessions.put(b.id(), b);
            count(b, 1);
        });
        Map<Scope, List<PairResult>> pairs = new EnumMap<>(Scope.class);
        store.loadPairs(p -> pairs.computeIfAbsent(p.scope(), s -> new ArrayList<>()).add(p));
        for (Scope scope : Scope.values()) {
            AnalysisSummary summary = store.loadDocument(summaryName(scope)).map(this::readSummary).orElse(null);
            if (summary != null) {
                analyses.put(scope, new Analysis(summary, pairs.getOrDefault(scope, List.of())));
                stale.put(scope, summary.sessions() != counts.get(scope).get());
            }
        }
        if (!sessions.isEmpty()) {
            log.info("Restored {} session behaviours and {} evaluated pairs", sessions.size(),
                    pairs.values().stream().mapToInt(List::size).sum());
        }
    }

    private void count(SessionBehavior b, int direction) {
        counts.get(b.provenance().scope()).addAndGet(direction);
        eventCounts.get(b.provenance().scope()).addAndGet((long) direction * b.events().size());
    }

    public synchronized Upsert upsert(SessionBehavior behavior) {
        SessionBehavior stored = sessions.get(behavior.id());
        SessionBehavior next = stored == null ? behavior : SessionMerger.merge(stored, behavior);
        if (next == stored) {
            return Upsert.DUPLICATE;
        }
        if (stored != null) {
            count(stored, -1);
        }
        sessions.put(next.id(), next);
        count(next, 1);
        unsaved.put(next.id(), next);
        stale.put(next.provenance().scope(), true);
        version.incrementAndGet();
        return stored == null ? Upsert.NEW : Upsert.UPDATED;
    }

    @Scheduled(fixedDelay = 3_000)
    public void flush() {
        List<SessionBehavior> batch;
        synchronized (this) {
            if (unsaved.isEmpty()) {
                return;
            }
            batch = new ArrayList<>(unsaved.values());
            unsaved.clear();
        }
        try {
            store.saveSessions(batch);
        } catch (RuntimeException e) {
            synchronized (this) {
                batch.forEach(b -> unsaved.putIfAbsent(b.id(), b));
            }
            log.error("Could not persist {} sessions; they will be retried: {}", batch.size(), e.getMessage());
            throw e;
        }
    }

    @PreDestroy
    void shutdown() {
        try {
            flush();
        } catch (RuntimeException e) {
            log.error("Sessions could not be saved during shutdown: {}", e.getMessage());
        }
    }

    /** Runs a complete analysis of one scope and replaces its stored results. */
    public AnalysisSummary analyze(Scope scope, CorrelationEngine.Progress progress) {
        synchronized (analysisLock) {
            List<SessionBehavior> input = sessions(scope);
            stale.put(scope, false);
            CorrelationEngine.Result result =
                    new CorrelationEngine(calculator, settings).analyze(input, scope, progress);
            progress.update("PERSISTING", 0, 1);
            // relationships need their session nodes, so sessions are written first
            flush();
            store.savePairs(scope, StableIds.of("R-", scope, Instant.now(), System.nanoTime()), result.pairs());
            try {
                store.saveDocument(summaryName(scope), mapper.writeValueAsString(result.summary()));
            } catch (JsonProcessingException e) {
                throw new IllegalStateException(e);
            }
            analyses.put(scope, new Analysis(result.summary(), result.pairs()));
            version.incrementAndGet();
            progress.update("PERSISTING", 1, 1);
            log.info("Correlation analysis of {} sessions ({}): {} candidate pairs, {} correlations in {} ms",
                    input.size(), scope, result.summary().candidatePairs(), result.summary().correlatedPairs(),
                    result.summary().durationMs());
            return result.summary();
        }
    }

    private static String summaryName(Scope scope) {
        return "analysis-" + scope;
    }

    private AnalysisSummary readSummary(String json) {
        try {
            return mapper.readValue(json, AnalysisSummary.class);
        } catch (JsonProcessingException e) {
            log.error("Stored analysis summary is unreadable: {}", e.getOriginalMessage());
            return null;
        }
    }

    public Analysis analysis(Scope scope) {
        return analyses.getOrDefault(scope, EMPTY);
    }

    /** True when sessions arrived after the last analysis of the scope. */
    public boolean isStale(Scope scope) {
        return stale.getOrDefault(scope, counts.get(scope).get() > 0);
    }

    /** Real data when there is any, otherwise the synthetic demonstration data. */
    public Scope defaultScope() {
        return counts.get(Scope.REAL).get() > 0 || counts.get(Scope.SYNTHETIC).get() == 0
                ? Scope.REAL : Scope.SYNTHETIC;
    }

    public Optional<SessionBehavior> session(String id) {
        return Optional.ofNullable(sessions.get(id));
    }

    public Collection<SessionBehavior> allSessions() {
        return Collections.unmodifiableCollection(sessions.values());
    }

    public List<SessionBehavior> sessions(Scope scope) {
        return sessions.values().stream().filter(b -> b.provenance().scope() == scope).toList();
    }

    public long sessionCount(Scope scope) {
        return counts.get(scope).get();
    }

    public long eventCount(Scope scope) {
        return eventCounts.get(scope).get();
    }

    public long countByProvenance(Provenance provenance) {
        return sessions.values().stream().filter(b -> b.provenance() == provenance).count();
    }

    public long version() {
        return version.get();
    }

    public CorrelationEngine.Settings settings() {
        return settings;
    }

    public synchronized void clear() {
        unsaved.clear();
        sessions.clear();
        analyses.clear();
        stale.clear();
        counts.values().forEach(c -> c.set(0));
        eventCounts.values().forEach(c -> c.set(0));
        version.incrementAndGet();
    }
}
