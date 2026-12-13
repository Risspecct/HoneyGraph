package com.tkrcet.honeygraph.correlation.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.time.Instant;
import java.util.List;

/**
 * Behavioural features of one reconstructed honeypot session.
 *
 * @param id              stable platform id, identical when the same session is imported again
 * @param sourceSessionId the session id used by the honeypot
 * @param credentials     "username / pw#fingerprint" pairs; passwords are never retained
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record SessionBehavior(
        String id,
        String sourceSessionId,
        String sourceIp,
        String honeypotIp,
        String sensor,
        Integer group,
        Instant firstSeen,
        Instant lastSeen,
        List<TimelineEvent> events,
        List<String> eventSequence,
        List<String> commandSequence,
        int loginSuccessCount,
        int loginFailureCount,
        List<String> credentials,
        String hassh,
        String clientVersion,
        List<String> fileHashes,
        List<String> downloadUrls,
        List<String> destinationIps,
        List<Integer> destinationPorts,
        boolean closed,
        Provenance provenance,
        String datasetId) {

    public SessionBehavior {
        events = events == null ? List.of() : events;
        eventSequence = eventSequence == null ? List.of() : eventSequence;
        commandSequence = commandSequence == null ? List.of() : commandSequence;
        credentials = credentials == null ? List.of() : credentials;
        fileHashes = fileHashes == null ? List.of() : fileHashes;
        downloadUrls = downloadUrls == null ? List.of() : downloadUrls;
        destinationIps = destinationIps == null ? List.of() : destinationIps;
        destinationPorts = destinationPorts == null ? List.of() : destinationPorts;
        provenance = provenance == null ? Provenance.IMPORTED : provenance;
    }

    @JsonIgnore
    public boolean loginSuccess() {
        return loginSuccessCount > 0;
    }

    @JsonIgnore
    public boolean loginFailure() {
        return loginFailureCount > 0;
    }

    /** The honeypot this session hit, by whichever identity the data carries. */
    @JsonIgnore
    public String honeypot() {
        return sensor != null ? sensor : honeypotIp != null ? honeypotIp : "unknown-sensor";
    }
}
