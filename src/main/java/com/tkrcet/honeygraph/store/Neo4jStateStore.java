package com.tkrcet.honeygraph.store;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Result;
import org.neo4j.driver.Session;
import org.neo4j.driver.TransactionContext;

/**
 * Behaviour is stored on the session node ({@code :AttackSession:Session}). A behavioural correlation is
 * a {@code (:Session)-[:CORRELATED_WITH]->(:Session)} relationship, kept apart from the entity
 * relationships. Candidates that did not qualify as correlations are kept as documents only.
 */
public class Neo4jStateStore implements StateStore {

    private static final int BATCH = 500;
    private static final int PAIRS_PER_DOCUMENT = 2_000;

    private final Driver driver;
    private final ObjectMapper mapper;

    public Neo4jStateStore(Driver driver, ObjectMapper mapper) {
        this.driver = driver;
        this.mapper = mapper;
    }

    @Override
    public void saveSessions(Collection<SessionBehavior> sessions) {
        List<Map<String, Object>> rows = new ArrayList<>(BATCH);
        try (Session s = driver.session()) {
            for (SessionBehavior b : sessions) {
                Map<String, Object> row = new HashMap<>();
                row.put("id", b.id());
                row.put("provenance", b.provenance().name());
                row.put("firstSeen", b.firstSeen().toEpochMilli());
                row.put("lastSeen", b.lastSeen().toEpochMilli());
                row.put("eventCount", b.events().size());
                row.put("json", json(b));
                rows.add(row);
                if (rows.size() == BATCH) {
                    writeSessions(s, rows);
                    rows.clear();
                }
            }
            if (!rows.isEmpty()) {
                writeSessions(s, rows);
            }
        }
    }

    private void writeSessions(Session s, List<Map<String, Object>> rows) {
        s.executeWriteWithoutResult(tx -> tx.run("""
                UNWIND $rows AS r
                MERGE (s:AttackSession {id: r.id})
                SET s:Session, s.behavior = r.json, s.provenance = r.provenance, s.firstSeen = r.firstSeen,
                    s.lastSeen = r.lastSeen, s.eventCount = r.eventCount
                """, Map.of("rows", rows)).consume());
    }

    @Override
    public void loadSessions(Consumer<SessionBehavior> consumer) {
        try (Session s = driver.session()) {
            Result result = s.run("MATCH (s:Session) WHERE s.behavior IS NOT NULL RETURN s.behavior AS json");
            while (result.hasNext()) {
                consumer.accept(read(result.next().get("json").asString(), SessionBehavior.class));
            }
        }
    }

    @Override
    public void savePairs(Provenance.Scope scope, String runId, List<PairResult> pairs) {
        List<Map<String, Object>> correlations = pairs.stream().filter(PairResult::correlated)
                .map(p -> relationship(p, runId)).toList();
        List<String> others = new ArrayList<>();
        List<PairResult> rest = pairs.stream().filter(p -> !p.correlated()).toList();
        for (int i = 0; i < rest.size(); i += PAIRS_PER_DOCUMENT) {
            others.add(json(rest.subList(i, Math.min(i + PAIRS_PER_DOCUMENT, rest.size()))));
        }
        try (Session s = driver.session()) {
            // one transaction: readers never see a half replaced analysis
            s.executeWriteWithoutResult(tx -> {
                for (int i = 0; i < correlations.size(); i += BATCH) {
                    // MERGE on the ordered pair prevents duplicate relationships across runs
                    tx.run("""
                            UNWIND $rows AS r
                            MATCH (a:Session {id: r.a}), (b:Session {id: r.b})
                            MERGE (a)-[c:CORRELATED_WITH]->(b)
                            SET c = r.props
                            """, Map.of("rows", correlations.subList(i, Math.min(i + BATCH, correlations.size()))))
                            .consume();
                }
                tx.run("MATCH (:Session)-[c:CORRELATED_WITH {scope: $scope}]->(:Session) WHERE c.runId <> $run DELETE c",
                        Map.of("scope", scope.name(), "run", runId)).consume();
                tx.run("MATCH (d:HoneyGraphDocument) WHERE d.name STARTS WITH $prefix DELETE d",
                        Map.of("prefix", "candidates-" + scope + "-")).consume();
                for (int i = 0; i < others.size(); i++) {
                    writeDocument(tx, "candidates-%s-%06d".formatted(scope, i), others.get(i));
                }
            });
        }
    }

    private Map<String, Object> relationship(PairResult p, String runId) {
        Map<String, Object> props = new HashMap<>();
        props.put("id", p.id());
        props.put("scope", p.scope().name());
        props.put("runId", runId);
        props.put("score", p.score());
        props.put("agreement", p.agreement());
        props.put("coverage", p.coverage());
        props.put("evidenceBits", p.evidenceBits());
        props.put("pValue", p.pValue());
        props.put("category", p.category().name());
        props.put("featureSimilarities", json(p.features()));
        props.put("evidence", p.evidence());
        props.put("temporalDistanceSeconds", p.temporalDistanceSeconds());
        props.put("candidateSignals", p.signals().stream().map(Enum::name).toList());
        props.put("modelVersion", p.modelVersion());
        props.put("analyzedAt", p.analyzedAt().toString());
        props.put("record", json(p));
        return Map.of("a", p.sessionA(), "b", p.sessionB(), "props", props);
    }

    @Override
    public void loadPairs(Consumer<PairResult> consumer) {
        try (Session s = driver.session()) {
            Result correlations = s.run("MATCH (:Session)-[c:CORRELATED_WITH]->(:Session) RETURN c.record AS json");
            while (correlations.hasNext()) {
                consumer.accept(read(correlations.next().get("json").asString(), PairResult.class));
            }
            Result documents = s.run(
                    "MATCH (d:HoneyGraphDocument) WHERE d.name STARTS WITH 'candidates-' RETURN d.json AS json");
            while (documents.hasNext()) {
                for (PairResult p : read(documents.next().get("json").asString(), PairResult[].class)) {
                    consumer.accept(p);
                }
            }
        }
    }

    @Override
    public void saveDocument(String name, String json) {
        try (Session s = driver.session()) {
            s.executeWriteWithoutResult(tx -> writeDocument(tx, name, json));
        }
    }

    private static void writeDocument(TransactionContext tx, String name, String json) {
        tx.run("MERGE (d:HoneyGraphDocument {name: $name}) SET d.json = $json", Map.of("name", name, "json", json))
                .consume();
    }

    @Override
    public Optional<String> loadDocument(String name) {
        try (Session s = driver.session()) {
            return s.run("MATCH (d:HoneyGraphDocument {name: $name}) RETURN d.json AS json", Map.of("name", name))
                    .stream().findFirst().map(r -> r.get("json").asString());
        }
    }

    @Override
    public void clear() {
        // the entity graph and session nodes are removed by GraphPersistence.clear()
        try (Session s = driver.session()) {
            s.run("MATCH (d:HoneyGraphDocument) DELETE d").consume();
        }
    }

    private String json(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private <T> T read(String json, Class<T> type) {
        try {
            return mapper.readValue(json, type);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Stored " + type.getSimpleName() + " is unreadable", e);
        }
    }
}
