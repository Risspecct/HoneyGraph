package com.tkrcet.honeygraph.store;

import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.EdgeType;
import com.tkrcet.honeygraph.model.GraphNode;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** The per-attack subgraph that gets merged into the global attack graph. */
public class GraphUpdate {

    public record EdgeSpec(String source, EdgeType type, String target, long count) {
    }

    private final Instant at;
    private final AttackSession session;
    private final List<GraphNode> nodes = new ArrayList<>();
    private final List<EdgeSpec> edges = new ArrayList<>();

    public GraphUpdate(Instant at, AttackSession session) {
        this.at = at;
        this.session = session;
    }

    public GraphNode node(GraphNode node) {
        nodes.add(node);
        return node;
    }

    public void edge(GraphNode source, EdgeType type, GraphNode target) {
        edge(source, type, target, 1);
    }

    public void edge(GraphNode source, EdgeType type, GraphNode target, long count) {
        edges.add(new EdgeSpec(source.getId(), type, target.getId(), count));
    }

    public Instant at() {
        return at;
    }

    public AttackSession session() {
        return session;
    }

    public List<GraphNode> nodes() {
        return nodes;
    }

    public List<EdgeSpec> edges() {
        return edges;
    }
}
