package com.tkrcet.honeygraph.model;

import java.time.Instant;

/** A weighted, time-stamped relationship between two attack entities. */
public class GraphEdge {

    private String id;
    private String source;
    private String target;
    private EdgeType type;
    private long count;
    private Instant firstSeen;
    private Instant lastSeen;

    public GraphEdge() {
    }

    public GraphEdge(String source, EdgeType type, String target) {
        this.id = source + "|" + type + "|" + target;
        this.source = source;
        this.type = type;
        this.target = target;
    }

    public synchronized void observe(Instant at, long times) {
        count += times;
        if (firstSeen == null || at.isBefore(firstSeen)) {
            firstSeen = at;
        }
        if (lastSeen == null || at.isAfter(lastSeen)) {
            lastSeen = at;
        }
    }

    public String other(String nodeId) {
        return source.equals(nodeId) ? target : source;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getTarget() { return target; }
    public void setTarget(String target) { this.target = target; }
    public EdgeType getType() { return type; }
    public void setType(EdgeType type) { this.type = type; }
    public long getCount() { return count; }
    public void setCount(long count) { this.count = count; }
    public Instant getFirstSeen() { return firstSeen; }
    public void setFirstSeen(Instant firstSeen) { this.firstSeen = firstSeen; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }
}
