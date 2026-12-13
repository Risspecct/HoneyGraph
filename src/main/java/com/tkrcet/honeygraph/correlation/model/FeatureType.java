package com.tkrcet.honeygraph.correlation.model;

/**
 * Comparable behavioural features. Features that measure closely related things share a family; the
 * scoring model counts only the strongest member of a family so dependent evidence is not counted twice.
 */
public enum FeatureType {
    COMMAND("Command sequence", Family.BEHAVIOUR, "LCS"),
    EVENT("Event sequence", Family.BEHAVIOUR, "LCS"),
    FILE_HASH("File hashes", Family.PAYLOAD, "Jaccard"),
    HASSH("HASSH fingerprint", Family.TOOLING, "Exact"),
    CLIENT_VERSION("SSH client version", Family.TOOLING, "Exact"),
    DOWNLOAD_URL("Download URLs", Family.PAYLOAD, "Jaccard"),
    DESTINATION_IP("Destination IPs", Family.INFRASTRUCTURE, "Jaccard"),
    DESTINATION_PORT("Destination ports", Family.INFRASTRUCTURE, "Jaccard"),
    LOGIN_BEHAVIOR("Login behaviour", Family.BEHAVIOUR, "Outcome difference");

    public enum Family { BEHAVIOUR, PAYLOAD, TOOLING, INFRASTRUCTURE }

    private final String label;
    private final Family family;
    private final String method;

    FeatureType(String label, Family family, String method) {
        this.label = label;
        this.family = family;
        this.method = method;
    }

    public String label() {
        return label;
    }

    public Family family() {
        return family;
    }

    public String method() {
        return method;
    }
}
