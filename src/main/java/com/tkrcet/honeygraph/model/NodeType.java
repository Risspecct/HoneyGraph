package com.tkrcet.honeygraph.model;

/**
 * Entity categories of the global attack graph. Each attack is decomposed into these unique
 * entities; identical entities captured by different honeypots are merged into a single node.
 */
public enum NodeType {
    IP("Attacker IP", "#ffb4ab"),
    HONEYPOT("Honeypot", "#ffbd5c"),
    SERVICE("Service", "#a4d4b0"),
    TECHNIQUE("ATT&CK Technique", "#d3a6c4"),
    MALWARE("Malware", "#ee7259"),
    URL("Download URL", "#ffb597"),
    COUNTRY("Country", "#7fa886"),
    ASN("Autonomous System", "#c2a878"),
    CREDENTIAL("Credential", "#e0d3bd");

    private final String displayName;
    private final String color;

    NodeType(String displayName, String color) {
        this.displayName = displayName;
        this.color = color;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getColor() {
        return color;
    }

    /** Builds the canonical node id, e.g. {@code IP:45.12.8.1}. */
    public String id(String key) {
        return name() + ":" + key;
    }
}
