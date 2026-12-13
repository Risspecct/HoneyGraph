package com.tkrcet.honeygraph.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import java.time.Instant;
import java.util.List;

/**
 * An alert raised by the detection rules.
 *
 * @param entities graph entity ids involved
 * @param sessions affected session ids
 * @param evidence the observations that triggered the rule
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Alert(
        String id,
        String rule,
        String title,
        String description,
        Severity severity,
        Instant timestamp,
        List<String> entities,
        List<String> sessions,
        List<String> evidence,
        Provenance provenance,
        boolean acknowledged,
        Instant acknowledgedAt,
        String acknowledgedBy) {

    public Alert acknowledge(String user) {
        return new Alert(id, rule, title, description, severity, timestamp, entities, sessions, evidence, provenance,
                true, Instant.now(), user);
    }
}
