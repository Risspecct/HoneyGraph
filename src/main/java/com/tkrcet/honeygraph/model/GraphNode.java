package com.tkrcet.honeygraph.model;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/** A unique attack entity in the global attack graph. */
public class GraphNode {

    private String id;
    private NodeType type;
    private String label;
    private Map<String, Object> props = new LinkedHashMap<>();
    private long hits;
    private Instant firstSeen;
    private Instant lastSeen;

    public GraphNode() {
    }

    public GraphNode(NodeType type, String key, String label) {
        this.id = type.id(key);
        this.type = type;
        this.label = label;
    }

    public static GraphNode of(NodeType type, String key) {
        return new GraphNode(type, key, key);
    }

    public GraphNode prop(String name, Object value) {
        if (value != null) {
            props.put(name, value);
        }
        return this;
    }

    /** Merges a freshly observed occurrence of this entity into the stored node. */
    public synchronized void absorb(GraphNode other, Instant seenAt) {
        if (other.label != null) {
            label = other.label;
        }
        props.putAll(other.props);
        hits++;
        if (firstSeen == null || seenAt.isBefore(firstSeen)) {
            firstSeen = seenAt;
        }
        if (lastSeen == null || seenAt.isAfter(lastSeen)) {
            lastSeen = seenAt;
        }
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public NodeType getType() { return type; }
    public void setType(NodeType type) { this.type = type; }
    public String getLabel() { return label; }
    public void setLabel(String label) { this.label = label; }
    public Map<String, Object> getProps() { return props; }
    public void setProps(Map<String, Object> props) { this.props = props; }
    public long getHits() { return hits; }
    public void setHits(long hits) { this.hits = hits; }
    public Instant getFirstSeen() { return firstSeen; }
    public void setFirstSeen(Instant firstSeen) { this.firstSeen = firstSeen; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }

    /** The natural key, i.e. the id without the type prefix. */
    public String key() {
        return id.substring(id.indexOf(':') + 1);
    }
}
