package com.tkrcet.honeygraph.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.model.HoneypotSensor;
import com.tkrcet.honeygraph.model.HoneypotSensor.Origin;
import com.tkrcet.honeygraph.store.StateStore;
import jakarta.annotation.PreDestroy;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/** Registry of the honeypot sensors feeding the platform, and the gate that validates their identity. */
@Service
public class SensorRegistry {

    public static final Pattern VALID_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,63}");
    private static final Logger log = LoggerFactory.getLogger(SensorRegistry.class);
    private static final String DOCUMENT = "sensors";

    /** A sensor id that may not submit events. */
    public static class SensorRejectedException extends IllegalArgumentException {
        public SensorRejectedException(String message) {
            super(message);
        }
    }

    private final Map<String, HoneypotSensor> sensors = new ConcurrentHashMap<>();
    private final AtomicLong unknownRejections = new AtomicLong();
    private final HoneyGraphProperties properties;
    private final StateStore store;
    private final ObjectMapper mapper;
    private volatile boolean dirty;

    public SensorRegistry(HoneyGraphProperties properties, StateStore store, ObjectMapper mapper) {
        this.properties = properties;
        this.store = store;
        this.mapper = mapper;
        store.loadDocument(DOCUMENT).ifPresent(json -> {
            try {
                mapper.readValue(json, new TypeReference<List<HoneypotSensor>>() { })
                        .forEach(s -> sensors.put(s.getId(), s));
            } catch (JsonProcessingException e) {
                log.error("Stored sensor registry is unreadable: {}", e.getOriginalMessage());
            }
        });
        if (properties.simulator().enabled()) {
            registerDemoSensors();
        }
    }

    private void registerDemoSensors() {
        demo("hp-hyd-ssh", "Hyderabad SSH Trap", "cowrie", "Hyderabad, India", "IN", 17.385, 78.4867, List.of("SSH", "Telnet"));
        demo("hp-mum-iot", "Mumbai IoT Telnet", "cowrie", "Mumbai, India", "IN", 19.076, 72.8777, List.of("Telnet", "Telnet :2323"));
        demo("hp-fra-web", "Frankfurt Web Decoy", "glastopf", "Frankfurt, Germany", "DE", 50.1109, 8.6821, List.of("HTTP", "HTTPS"));
        demo("hp-vir-smb", "Virginia SMB Sensor", "dionaea", "Ashburn, USA", "US", 39.0438, -77.4874, List.of("SMB :445", "MSSQL :1433", "FTP :21"));
        demo("hp-sgp-db", "Singapore DB Lure", "redis-honeypot", "Singapore", "SG", 1.3521, 103.8198, List.of("Redis :6379", "MySQL :3306"));
        demo("hp-sao-ics", "São Paulo ICS Decoy", "conpot", "São Paulo, Brazil", "BR", -23.5505, -46.6333, List.of("Modbus :502", "HTTP"));
    }

    private void demo(String id, String name, String type, String location, String cc, double lat, double lon,
                      List<String> services) {
        HoneypotSensor s = new HoneypotSensor(id, name, type, location, cc, lat, lon, services);
        s.setOrigin(Origin.DEMO);
        sensors.putIfAbsent(id, s);
    }

    public static String validateId(String id) {
        String trimmed = id == null ? "" : id.trim();
        if (!VALID_ID.matcher(trimmed).matches()) {
            throw new SensorRejectedException(
                    "Invalid sensor id: use 1-64 letters, digits, '.', '_', ':' or '-'");
        }
        return trimmed;
    }

    /** Operator registration through the API. */
    public HoneypotSensor register(HoneypotSensor sensor) {
        sensor.setId(validateId(sensor.getId()));
        if (sensor.getName() == null || sensor.getName().isBlank()) {
            sensor.setName(sensor.getId());
        }
        if (sensor.getType() == null || sensor.getType().isBlank()) {
            sensor.setType("generic");
        }
        HoneypotSensor existing = sensors.get(sensor.getId());
        sensor.setOrigin(Origin.REGISTERED);
        // activity counters are measured by the platform, never taken from the request
        sensor.setEvents(existing == null ? 0 : existing.getEvents());
        sensor.setSessions(existing == null ? 0 : existing.getSessions());
        sensor.setRejected(existing == null ? 0 : existing.getRejected());
        sensor.setLastSeen(existing == null ? null : existing.getLastSeen());
        sensors.put(sensor.getId(), sensor);
        dirty = true;
        save();
        return sensor;
    }

    /** Identifies the sensor behind an incoming event, or rejects the event. */
    public HoneypotSensor resolve(String id, String type, Provenance provenance) {
        String valid = validateId(id);
        HoneypotSensor known = sensors.get(valid);
        if (known != null) {
            if (known.getOrigin() == Origin.DEMO && provenance != Provenance.SYNTHETIC) {
                known.setOrigin(Origin.REGISTERED);
                dirty = true;
            }
            return known;
        }
        if (provenance != Provenance.SYNTHETIC && !properties.sensor().autoRegister()) {
            unknownRejections.incrementAndGet();
            throw new SensorRejectedException("Unknown sensor '" + valid
                    + "'. Register it first, or enable honeygraph.sensor.auto-register.");
        }
        return create(valid, type != null ? type : "generic",
                provenance == Provenance.SYNTHETIC ? Origin.DEMO : Origin.AUTO, null);
    }

    /** A honeypot named by an imported dataset. Returns a transient record if registration is disabled. */
    public HoneypotSensor resolveDataset(String id, String address) {
        HoneypotSensor known = sensors.get(id);
        if (known != null) {
            return known;
        }
        if (!properties.imports().registerSensors()) {
            return new HoneypotSensor(id, id, "cowrie", "Imported dataset", "XX", 0, 0, new ArrayList<>());
        }
        return create(id, "cowrie", Origin.DATASET, address);
    }

    private HoneypotSensor create(String id, String type, Origin origin, String address) {
        return sensors.computeIfAbsent(id, k -> {
            HoneypotSensor s = new HoneypotSensor(k, k, type,
                    origin == Origin.DATASET ? "Imported dataset" : "Unregistered", "XX", 0, 0, new ArrayList<>());
            s.setOrigin(origin);
            s.setHoneypotAddress(address);
            dirty = true;
            return s;
        });
    }

    public void heartbeat(String id, Instant at, long eventCount) {
        HoneypotSensor s = sensors.get(id);
        if (s != null) {
            s.heartbeat(at, eventCount);
            dirty = true;
        }
    }

    public Optional<HoneypotSensor> find(String id) {
        return Optional.ofNullable(sensors.get(id));
    }

    public List<HoneypotSensor> all() {
        return sensors.values().stream().sorted(Comparator.comparing(HoneypotSensor::getId)).toList();
    }

    public long unknownRejections() {
        return unknownRejections.get();
    }

    public void resetCounters() {
        sensors.values().removeIf(s -> s.getOrigin() == Origin.DATASET || s.getOrigin() == Origin.AUTO);
        sensors.values().forEach(s -> {
            s.setEvents(0);
            s.setSessions(0);
            s.setRejected(0);
            s.setLastSeen(null);
        });
        dirty = true;
    }

    @Scheduled(fixedDelay = 5_000)
    @PreDestroy
    public synchronized void save() {
        if (!dirty) {
            return;
        }
        dirty = false;
        try {
            store.saveDocument(DOCUMENT, mapper.writeValueAsString(sensors.values()));
        } catch (Exception e) {
            dirty = true;
            log.error("Could not save the sensor registry: {}", e.getMessage());
        }
    }
}
