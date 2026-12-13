package com.tkrcet.honeygraph.store;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.EdgeType;
import com.tkrcet.honeygraph.model.GraphEdge;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.NodeType;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Record;
import org.neo4j.driver.Session;
import org.neo4j.driver.Value;
import org.neo4j.driver.types.Node;
import org.neo4j.driver.types.Path;
import org.neo4j.driver.types.Relationship;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingDeque;
import java.util.concurrent.LinkedBlockingDeque;
import java.util.regex.Pattern;

/**
 * Neo4j persistence for the global attack graph.
 *
 * <p>Entities are stored as {@code (:Entity:<TYPE> {id, label, hits, firstSeen, lastSeen, p_*})},
 * actions as typed, weighted relationships, and attacker sessions as {@code (:AttackSession)} nodes
 * linked {@code (ip)-[:LAUNCHED]->(session)-[:AGAINST]->(honeypot)}. Writes are batched and flushed
 * asynchronously. A failed batch is retried with back-off and, if it keeps failing, saved to a
 * failed-write log that is replayed later. Without Neo4j the same updates go to a file journal.
 */
@Component
public class GraphPersistence {

    private static final Logger log = LoggerFactory.getLogger(GraphPersistence.class);
    private static final String PROP_PREFIX = "p_";
    private static final Pattern WRITE_CLAUSE = Pattern.compile(
            "\\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|LOAD\\s+CSV|CALL\\s+\\{|FOREACH)\\b", Pattern.CASE_INSENSITIVE);

    private static final int MAX_PENDING = 20_000;
    private static final int ATTEMPTS_BEFORE_SPILL = 8;

    /** One graph update as written to the file journal and to the failed-write log. */
    public record JournalEntry(Instant at, AttackSession session, List<GraphNode> nodes,
                               List<GraphUpdate.EdgeSpec> edges) {
        static JournalEntry of(GraphUpdate u) {
            return new JournalEntry(u.at(), u.session(), u.nodes(), u.edges());
        }

        GraphUpdate toUpdate() {
            GraphUpdate u = new GraphUpdate(at, session);
            u.nodes().addAll(nodes);
            u.edges().addAll(edges);
            return u;
        }
    }

    private final StorageBackend backend;
    private final ObjectMapper mapper;
    private final GraphRepository repository;
    private final BlockingDeque<GraphUpdate> pending = new LinkedBlockingDeque<>();
    private final AppendLog<JournalEntry> journal;
    private final AppendLog<JournalEntry> failedLog;
    private final Driver driver;

    private volatile String writeError;
    private volatile long persistedBatches;
    private volatile long persistedUpdates;
    private volatile long failedAttempts;
    private volatile long spilledUpdates;
    private int consecutiveFailures;
    private volatile long retryAfter;

    public GraphPersistence(StorageBackend backend, ObjectMapper mapper, GraphRepository repository) {
        this.backend = backend;
        this.mapper = mapper;
        this.repository = repository;
        this.driver = backend.driver();
        this.journal = new AppendLog<>(backend.dataDir().resolve("state/graph.jsonl.gz"), JournalEntry.class, mapper);
        this.failedLog = new AppendLog<>(backend.dataDir().resolve("failed-writes/graph.jsonl.gz"),
                JournalEntry.class, mapper);
    }

    @PostConstruct
    void restore() {
        if (!isDurable()) {
            return;
        }
        hydrate(repository);
        recoverFailedWrites();
    }

    /** True when the graph is held in Neo4j. */
    public boolean isEnabled() {
        return backend.engine() == StorageBackend.Engine.NEO4J;
    }

    public boolean isDurable() {
        return backend.engine() != StorageBackend.Engine.MEMORY;
    }

    public String status() {
        return writeError != null ? writeError : backend.status();
    }

    public Map<String, Object> info() {
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("engine", switch (backend.engine()) {
            case NEO4J -> "Neo4j";
            case FILE -> "File";
            case MEMORY -> "In-memory";
        });
        info.put("durable", isDurable());
        info.put("status", status());
        info.put("healthy", writeError == null && spilledUpdates == 0);
        info.put("pendingWrites", pending.size());
        info.put("persistedBatches", persistedBatches);
        info.put("persistedUpdates", persistedUpdates);
        info.put("failedAttempts", failedAttempts);
        info.put("failedWritesAwaitingRecovery", spilledUpdates);
        return info;
    }

    public void enqueue(GraphUpdate update) {
        if (!isDurable()) {
            return;
        }
        // bound memory during bulk imports; while writes are failing the queue spills to disk instead
        while (pending.size() >= MAX_PENDING && writeError == null) {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        pending.add(update);
    }

    // ------------------------------------------------------------------ write path

    @Scheduled(fixedDelay = 750)
    void flush() {
        if (!isDurable() || System.currentTimeMillis() < retryAfter) {
            return;
        }
        // keep going while there is a backlog, so imports are not limited to one batch per tick
        for (int i = 0; i < 40 && !pending.isEmpty(); i++) {
            if (!flushBatch()) {
                return;
            }
        }
    }

    synchronized boolean flushBatch() {
        List<GraphUpdate> batch = new ArrayList<>();
        pending.drainTo(batch, isEnabled() ? 500 : 5_000);
        if (batch.isEmpty()) {
            return true;
        }
        try {
            write(batch);
            persistedBatches++;
            persistedUpdates += batch.size();
            consecutiveFailures = 0;
            writeError = null;
            return true;
        } catch (Exception e) {
            failedAttempts++;
            consecutiveFailures++;
            writeError = "Graph write failing: " + e.getMessage();
            log.error("Failed to persist {} graph updates (attempt {}): {}", batch.size(), consecutiveFailures,
                    e.getMessage());
            retryAfter = System.currentTimeMillis() + Math.min(60_000, 1_000L << Math.min(consecutiveFailures, 6));
            if (consecutiveFailures >= ATTEMPTS_BEFORE_SPILL) {
                spill(batch);
                consecutiveFailures = 0;
            } else {
                requeue(batch);
            }
            return false;
        }
    }

    private void requeue(List<GraphUpdate> batch) {
        for (int i = batch.size() - 1; i >= 0; i--) {
            pending.addFirst(batch.get(i));
        }
    }

    private void spill(List<GraphUpdate> batch) {
        try {
            failedLog.append(batch.stream().map(JournalEntry::of).toList());
            spilledUpdates += batch.size();
            log.error("{} graph updates saved to the failed-write log for recovery", batch.size());
        } catch (Exception e) {
            log.error("Could not save failed writes either; keeping {} updates in memory: {}", batch.size(),
                    e.getMessage());
            requeue(batch);
        }
    }

    /** Re-queues writes that could not be stored earlier. */
    public synchronized int recoverFailedWrites() {
        if (!failedLog.exists()) {
            return 0;
        }
        List<JournalEntry> entries = new ArrayList<>();
        failedLog.read(entries::add);
        for (JournalEntry entry : entries) {
            GraphUpdate update = entry.toUpdate();
            // after a restart the working copy was rebuilt from the durable store, which lacks these
            if (update.session() != null && repository.session(update.session().getId()).isEmpty()) {
                repository.merge(update);
            }
            pending.add(update);
        }
        failedLog.delete();
        spilledUpdates = 0;
        retryAfter = 0;
        if (!entries.isEmpty()) {
            log.info("Recovering {} graph updates from the failed-write log", entries.size());
        }
        return entries.size();
    }

    private void write(List<GraphUpdate> batch) {
        if (!isEnabled()) {
            journal.append(batch.stream().map(JournalEntry::of).toList());
            return;
        }
        try (Session s = driver.session()) {
            s.executeWriteWithoutResult(tx -> {
                Map<NodeType, List<Map<String, Object>>> nodeRows = new EnumMap<>(NodeType.class);
                Map<EdgeType, List<Map<String, Object>>> edgeRows = new EnumMap<>(EdgeType.class);
                List<Map<String, Object>> sessionRows = new ArrayList<>();
                for (GraphUpdate u : batch) {
                    long at = u.at().toEpochMilli();
                    for (GraphNode n : u.nodes()) {
                        Map<String, Object> props = new HashMap<>();
                        n.getProps().forEach((k, v) -> props.put(PROP_PREFIX + k, v));
                        nodeRows.computeIfAbsent(n.getType(), t -> new ArrayList<>())
                                .add(Map.of("id", n.getId(), "label", n.getLabel(), "at", at, "props", props));
                    }
                    for (GraphUpdate.EdgeSpec e : u.edges()) {
                        edgeRows.computeIfAbsent(e.type(), t -> new ArrayList<>())
                                .add(Map.of("s", e.source(), "t", e.target(), "c", e.count(), "at", at));
                    }
                    if (u.session() != null) {
                        sessionRows.add(sessionRow(u.session()));
                    }
                }
                // Labels and relationship types come from enums, never from user input.
                nodeRows.forEach((type, rows) -> tx.run("""
                        UNWIND $rows AS r
                        MERGE (n:Entity {id: r.id})
                        ON CREATE SET n:%s, n.type = '%s', n.hits = 0, n.firstSeen = r.at, n.lastSeen = r.at
                        SET n.label = r.label, n.hits = n.hits + 1, n += r.props,
                            n.firstSeen = CASE WHEN r.at < n.firstSeen THEN r.at ELSE n.firstSeen END,
                            n.lastSeen = CASE WHEN r.at > n.lastSeen THEN r.at ELSE n.lastSeen END
                        """.formatted(type.name(), type.name()), Map.of("rows", rows)).consume());
                edgeRows.forEach((type, rows) -> tx.run("""
                        UNWIND $rows AS r
                        MATCH (a:Entity {id: r.s}), (b:Entity {id: r.t})
                        MERGE (a)-[e:%s]->(b)
                        ON CREATE SET e.count = 0, e.firstSeen = r.at, e.lastSeen = r.at
                        SET e.count = e.count + r.c,
                            e.lastSeen = CASE WHEN r.at > e.lastSeen THEN r.at ELSE e.lastSeen END
                        """.formatted(type.name()), Map.of("rows", rows)).consume());
                if (!sessionRows.isEmpty()) {
                    tx.run("""
                            UNWIND $rows AS r
                            MERGE (s:AttackSession {id: r.id})
                            SET s.ts = r.ts, s.severity = r.severity, s.srcIp = r.srcIp,
                                s.honeypot = r.hp, s.json = r.json
                            WITH s, r
                            MATCH (h:Entity {id: r.hpId})
                            MERGE (s)-[:AGAINST]->(h)
                            WITH s, r
                            MATCH (ip:Entity {id: r.ipId})
                            MERGE (ip)-[:LAUNCHED]->(s)
                            """, Map.of("rows", sessionRows)).consume();
                }
            });
        }
    }

    /** Drains outstanding writes on shutdown; whatever cannot be written is kept for the next start. */
    @PreDestroy
    void drainOnShutdown() {
        if (!isDurable()) {
            return;
        }
        while (!pending.isEmpty()) {
            if (!flushBatch()) {
                break;
            }
        }
        List<GraphUpdate> remaining = new ArrayList<>();
        pending.drainTo(remaining);
        if (!remaining.isEmpty()) {
            spill(remaining);
        }
    }

    private Map<String, Object> sessionRow(AttackSession s) {
        try {
            return Map.of(
                    "id", s.getId(),
                    "ts", s.getTimestamp().toEpochMilli(),
                    "severity", s.getSeverity().name(),
                    "srcIp", s.getSrcIp(),
                    "hp", s.getHoneypotId(),
                    "ipId", NodeType.IP.id(s.getSrcIp()),
                    "hpId", NodeType.HONEYPOT.id(s.getHoneypotId()),
                    "json", mapper.writeValueAsString(s));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ read path

    /** Loads the persisted attack graph into the in-memory working copy. */
    public void hydrate(GraphRepository repository) {
        if (backend.engine() == StorageBackend.Engine.FILE) {
            long[] count = new long[1];
            journal.read(entry -> {
                repository.merge(entry.toUpdate());
                count[0]++;
            });
            if (count[0] > 0) {
                log.info("Rebuilt attack graph from {} journal entries: {} nodes, {} edges, {} sessions", count[0],
                        repository.nodeCount(), repository.edgeCount(), repository.sessionCount());
            }
            return;
        }
        if (!isEnabled()) {
            return;
        }
        try (Session s = driver.session()) {
            if (s.run("MATCH (n:Entity) RETURN count(n) AS c").single().get("c").asLong() == 0) {
                return;
            }
            List<GraphNode> nodes = s.executeRead(tx -> tx.run("MATCH (n:Entity) RETURN n").list(r -> toGraphNode(r.get("n").asNode())));
            List<GraphEdge> edges = s.executeRead(tx -> tx.run("""
                    MATCH (a:Entity)-[e]->(b:Entity)
                    RETURN a.id AS s, type(e) AS t, b.id AS d, e.count AS c, e.firstSeen AS f, e.lastSeen AS l
                    """).list(this::toGraphEdge));
            List<AttackSession> sessions = s.executeRead(tx -> tx.run("""
                    MATCH (s:AttackSession) WHERE s.json IS NOT NULL
                    RETURN s.json AS json ORDER BY s.ts DESC LIMIT 50000
                    """).list(r -> r.get("json").asString()))
                    .stream().map(this::readSession).toList();
            long total = s.executeRead(tx -> tx.run(
                    "MATCH (s:AttackSession) WHERE s.json IS NOT NULL RETURN count(s) AS c").single().get("c").asLong());
            List<AttackSession> oldestFirst = new ArrayList<>(sessions);
            Collections.reverse(oldestFirst);
            repository.restore(nodes, edges);
            repository.restoreSessions(oldestFirst, total);
            log.info("Hydrated attack graph from Neo4j: {} nodes, {} edges, {} sessions", nodes.size(), edges.size(), total);
        }
    }

    private GraphNode toGraphNode(Node n) {
        GraphNode g = new GraphNode();
        g.setId(n.get("id").asString());
        g.setType(NodeType.valueOf(n.get("type").asString()));
        g.setLabel(n.get("label").asString(g.key()));
        g.setHits(n.get("hits").asLong(0));
        g.setFirstSeen(Instant.ofEpochMilli(n.get("firstSeen").asLong(0)));
        g.setLastSeen(Instant.ofEpochMilli(n.get("lastSeen").asLong(0)));
        for (String key : n.keys()) {
            if (key.startsWith(PROP_PREFIX)) {
                g.getProps().put(key.substring(PROP_PREFIX.length()), n.get(key).asObject());
            }
        }
        return g;
    }

    private GraphEdge toGraphEdge(Record r) {
        GraphEdge e = new GraphEdge(r.get("s").asString(), EdgeType.valueOf(r.get("t").asString()), r.get("d").asString());
        e.setCount(r.get("c").asLong(1));
        e.setFirstSeen(Instant.ofEpochMilli(r.get("f").asLong(0)));
        e.setLastSeen(Instant.ofEpochMilli(r.get("l").asLong(0)));
        return e;
    }

    private AttackSession readSession(String json) {
        try {
            return mapper.readValue(json, AttackSession.class);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    public void clear() {
        pending.clear();
        journal.delete();
        failedLog.delete();
        spilledUpdates = 0;
        writeError = null;
        retryAfter = 0;
        if (isEnabled()) {
            try (Session s = driver.session()) {
                s.run("MATCH (n) WHERE n:Entity OR n:AttackSession CALL { WITH n DETACH DELETE n } IN TRANSACTIONS OF 5000 ROWS")
                        .consume();
            }
        }
    }

    // ------------------------------------------------------------------ analyst Cypher console

    /** Runs an analyst query in a read-only transaction and returns JSON-friendly rows. */
    public List<Map<String, Object>> runReadOnly(String cypher, int limit) {
        if (!isEnabled()) {
            throw new IllegalStateException("The Cypher console requires a connected Neo4j database");
        }
        if (WRITE_CLAUSE.matcher(cypher).find()) {
            throw new IllegalArgumentException("Only read-only queries are allowed in the console");
        }
        try (Session s = driver.session()) {
            return s.executeRead(tx -> tx.run(cypher).stream().limit(limit).map(r -> {
                Map<String, Object> row = new LinkedHashMap<>();
                r.keys().forEach(k -> row.put(k, toJson(r.get(k))));
                return row;
            }).toList());
        }
    }

    private Object toJson(Value v) {
        Object o = v.asObject();
        if (o instanceof Node n) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("_labels", n.labels());
            m.putAll(n.asMap(this::toJson));
            m.remove("json");
            m.remove("behavior");
            return m;
        }
        if (o instanceof Relationship r) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("_type", r.type());
            m.putAll(r.asMap(this::toJson));
            m.remove("record");
            return m;
        }
        if (o instanceof Path p) {
            List<Object> parts = new ArrayList<>();
            p.nodes().forEach(n -> parts.add(n.get("id").asString(n.elementId())));
            return parts;
        }
        if (v.type().name().equals("LIST")) {
            return v.asList(this::toJson);
        }
        return o;
    }
}
