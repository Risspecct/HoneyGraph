package com.tkrcet.honeygraph.correlation.ingest;

/** The fields of one Cowrie JSON event that the platform uses. */
public record CowrieEvent(long at, String eventId, String session, String sensor, Integer group, String srcIp,
                          String honeypotIp, String dstIp, Integer dstPort, String username, String password,
                          String input, String url, String shasum, String hassh, String version) {

    public CowrieEvent withSensor(String name) {
        return new CowrieEvent(at, eventId, session, name, group, srcIp, honeypotIp, dstIp, dstPort, username,
                password, input, url, shasum, hassh, version);
    }

    /** Never print the password, even from a debugger or a log statement. */
    @Override
    public String toString() {
        return "CowrieEvent[" + eventId + ", session=" + session + "]";
    }
}
