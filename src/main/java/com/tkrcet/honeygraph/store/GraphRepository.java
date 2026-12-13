package com.tkrcet.honeygraph.store;

import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.GraphEdge;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.NodeType;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * The working copy of the global attack graph, held in memory for low-latency analytics and
 * traversal. When Neo4j is available it acts as the durable system of record: every merge is
 * mirrored to Neo4j and this repository is hydrated from it at start-up.
 */
@Repository
public class GraphRepository {

    private static final int MAX_SESSIONS = 50_000;

    private final Map<String, GraphNode> nodes = new ConcurrentHashMap<>();
    private final Map<String, GraphEdge> edges = new ConcurrentHashMap<>();
    private final Map<String, Set<String>> adjacency = new ConcurrentHashMap<>();
    private final Deque<AttackSession> sessions = new ConcurrentLinkedDeque<>();
    private final Map<String, AttackSession> sessionIndex = new ConcurrentHashMap<>();
    private final AtomicLong version = new AtomicLong();
    private final AtomicLong totalSessions = new AtomicLong();
    private int retained;

    /** Merges an attack subgraph: identical entities collapse into a single node, edges accumulate weight. */
    public void merge(GraphUpdate update) {
        Instant at = update.at();
        for (GraphNode n : update.nodes()) {
            nodes.computeIfAbsent(n.getId(), id -> {
                GraphNode fresh = new GraphNode();
                fresh.setId(id);
                fresh.setType(n.getType());
                return fresh;
            }).absorb(n, at);
        }
        for (GraphUpdate.EdgeSpec spec : update.edges()) {
            String id = spec.source() + "|" + spec.type() + "|" + spec.target();
            edges.computeIfAbsent(id, k -> {
                adjacency.computeIfAbsent(spec.source(), s -> ConcurrentHashMap.newKeySet()).add(id);
                adjacency.computeIfAbsent(spec.target(), s -> ConcurrentHashMap.newKeySet()).add(id);
                return new GraphEdge(spec.source(), spec.type(), spec.target());
            }).observe(at, spec.count());
        }
        if (update.session() != null) {
            addSession(update.session());
        }
        version.incrementAndGet();
    }

    /** Restores a node/edge exactly as persisted (used when hydrating from Neo4j). */
    public void restore(Collection<GraphNode> restoredNodes, Collection<GraphEdge> restoredEdges) {
        restoredNodes.forEach(n -> nodes.put(n.getId(), n));
        for (GraphEdge e : restoredEdges) {
            edges.put(e.getId(), e);
            adjacency.computeIfAbsent(e.getSource(), s -> ConcurrentHashMap.newKeySet()).add(e.getId());
            adjacency.computeIfAbsent(e.getTarget(), s -> ConcurrentHashMap.newKeySet()).add(e.getId());
        }
        version.incrementAndGet();
    }

    public void restoreSessions(List<AttackSession> oldestFirst, long total) {
        oldestFirst.forEach(this::addSession);
        totalSessions.set(Math.max(total, totalSessions.get()));
    }

    private synchronized void addSession(AttackSession s) {
        sessions.addFirst(s);
        retained++;
        sessionIndex.put(s.getId(), s);
        totalSessions.incrementAndGet();
        // counted here because ConcurrentLinkedDeque.size() walks the whole deque
        while (retained > MAX_SESSIONS) {
            AttackSession dropped = sessions.pollLast();
            retained--;
            if (dropped != null) {
                sessionIndex.remove(dropped.getId());
            }
        }
    }

    public Optional<GraphNode> node(String id) {
        return Optional.ofNullable(nodes.get(id));
    }

    public Collection<GraphNode> nodes() {
        return nodes.values();
    }

    public List<GraphNode> nodes(NodeType type) {
        return nodes.values().stream().filter(n -> n.getType() == type).collect(Collectors.toList());
    }

    public Collection<GraphEdge> edges() {
        return edges.values();
    }

    public List<GraphEdge> edgesOf(String nodeId) {
        Set<String> ids = adjacency.getOrDefault(nodeId, Set.of());
        List<GraphEdge> result = new ArrayList<>(ids.size());
        for (String id : ids) {
            GraphEdge e = edges.get(id);
            if (e != null) {
                result.add(e);
            }
        }
        return result;
    }

    /** Neighbouring nodes of the given type. */
    public List<GraphNode> neighbours(String nodeId, NodeType type) {
        return edgesOf(nodeId).stream()
                .map(e -> nodes.get(e.other(nodeId)))
                .filter(n -> n != null && (type == null || n.getType() == type))
                .collect(Collectors.toList());
    }

    public int degree(String nodeId) {
        return adjacency.getOrDefault(nodeId, Set.of()).size();
    }

    public List<AttackSession> sessions(int limit, Predicate<AttackSession> filter) {
        return sessions.stream().filter(filter).limit(limit).collect(Collectors.toList());
    }

    /** Snapshot of all retained sessions, newest first. */
    public List<AttackSession> allSessions() {
        return new ArrayList<>(sessions);
    }

    public Optional<AttackSession> session(String id) {
        return Optional.ofNullable(sessionIndex.get(id));
    }

    public long sessionCount() {
        return totalSessions.get();
    }

    public long version() {
        return version.get();
    }

    public int nodeCount() {
        return nodes.size();
    }

    public int edgeCount() {
        return edges.size();
    }

    public List<GraphNode> topNodes(NodeType type, int limit) {
        return nodes.values().stream()
                .filter(n -> n.getType() == type)
                .sorted(Comparator.comparingLong(GraphNode::getHits).reversed())
                .limit(limit)
                .collect(Collectors.toList());
    }

    public void clear() {
        nodes.clear();
        edges.clear();
        adjacency.clear();
        sessions.clear();
        retained = 0;
        sessionIndex.clear();
        totalSessions.set(0);
        version.incrementAndGet();
    }
}
