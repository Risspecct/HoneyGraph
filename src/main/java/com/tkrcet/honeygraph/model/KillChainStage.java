package com.tkrcet.honeygraph.model;

/** Lockheed Martin Cyber Kill Chain, used to present each attack as an ordered chain of events. */
public enum KillChainStage {
    RECONNAISSANCE("Reconnaissance", "Port scans and service fingerprinting"),
    WEAPONIZATION("Weaponization", "Payload and tooling preparation"),
    DELIVERY("Delivery", "Credential brute force and exploit delivery"),
    EXPLOITATION("Exploitation", "Successful login or exploited vulnerability"),
    INSTALLATION("Installation", "Malware download and persistence"),
    COMMAND_AND_CONTROL("Command & Control", "Callback to attacker infrastructure"),
    ACTIONS_ON_OBJECTIVES("Actions on Objectives", "Mining, DDoS, data theft, lateral movement");

    private final String displayName;
    private final String description;

    KillChainStage(String displayName, String description) {
        this.displayName = displayName;
        this.description = description;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getDescription() {
        return description;
    }
}
