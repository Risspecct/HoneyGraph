package com.tkrcet.honeygraph.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.time.Instant;
import java.util.List;

/** A honeypot sensor known to the platform. */
@JsonIgnoreProperties(ignoreUnknown = true)
public class HoneypotSensor {

    public enum Origin {
        /** Built-in sensor used by the simulator; its data is synthetic. */
        DEMO,
        /** Discovered in an imported dataset; historical data only. */
        DATASET,
        /** Registered by an operator. */
        REGISTERED,
        /** Created automatically on first contact (only when auto registration is enabled). */
        AUTO
    }

    private String id;
    private String name;
    private String type;          // cowrie, dionaea, conpot, glastopf, redis-honeypot ...
    private String location;
    private String countryCode;
    private double lat;
    private double lon;
    private List<String> services;
    private Instant lastSeen;
    private long events;
    private long sessions;
    private long rejected;
    private String honeypotAddress;
    private Origin origin = Origin.REGISTERED;

    public HoneypotSensor() {
    }

    public HoneypotSensor(String id, String name, String type, String location, String countryCode,
                          double lat, double lon, List<String> services) {
        this.id = id;
        this.name = name;
        this.type = type;
        this.location = location;
        this.countryCode = countryCode;
        this.lat = lat;
        this.lon = lon;
        this.services = services;
    }

    public synchronized void heartbeat(Instant at, long eventCount) {
        sessions++;
        events += eventCount;
        if (lastSeen == null || at.isAfter(lastSeen)) {
            lastSeen = at;
        }
    }

    public synchronized void reject() {
        rejected++;
    }

    /**
     * ONLINE if the sensor reported within the last 5 minutes, IDLE within an hour, else OFFLINE.
     * Sensors known only from a dataset are HISTORICAL: they have no live connection to judge.
     */
    public String getStatus() {
        if (origin == Origin.DATASET) {
            return "HISTORICAL";
        }
        if (lastSeen == null) {
            return "OFFLINE";
        }
        long age = Instant.now().getEpochSecond() - lastSeen.getEpochSecond();
        return age < 300 ? "ONLINE" : age < 3600 ? "IDLE" : "OFFLINE";
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getType() { return type; }
    public void setType(String type) { this.type = type; }
    public String getLocation() { return location; }
    public void setLocation(String location) { this.location = location; }
    public String getCountryCode() { return countryCode; }
    public void setCountryCode(String countryCode) { this.countryCode = countryCode; }
    public double getLat() { return lat; }
    public void setLat(double lat) { this.lat = lat; }
    public double getLon() { return lon; }
    public void setLon(double lon) { this.lon = lon; }
    public List<String> getServices() { return services; }
    public void setServices(List<String> services) { this.services = services; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }
    public long getEvents() { return events; }
    public void setEvents(long events) { this.events = events; }
    public long getSessions() { return sessions; }
    public void setSessions(long sessions) { this.sessions = sessions; }
    public long getRejected() { return rejected; }
    public void setRejected(long rejected) { this.rejected = rejected; }
    public String getHoneypotAddress() { return honeypotAddress; }
    public void setHoneypotAddress(String honeypotAddress) { this.honeypotAddress = honeypotAddress; }
    public Origin getOrigin() { return origin; }
    public void setOrigin(Origin origin) { this.origin = origin; }
}
