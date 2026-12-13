package com.tkrcet.honeygraph.ingest;

import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.HoneypotSensor;
import com.tkrcet.honeygraph.model.RawEvent;
import com.tkrcet.honeygraph.service.AlertService;
import com.tkrcet.honeygraph.service.LiveStreamService;
import com.tkrcet.honeygraph.service.SensorRegistry;
import com.tkrcet.honeygraph.store.GraphPersistence;
import com.tkrcet.honeygraph.store.GraphRepository;
import com.tkrcet.honeygraph.store.GraphUpdate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.stereotype.Service;

/**
 * Centralised processing pipeline: normalise -> decompose into a subgraph -> merge into the global
 * attack graph -> persist -> alert -> record behaviour for correlation -> stream to analysts.
 */
@Service
public class IngestionService {

    private final EventNormalizer normalizer;
    private final BehaviorMapper behaviors;
    private final GraphRepository graph;
    private final GraphPersistence persistence;
    private final SensorRegistry sensors;
    private final AlertService alerts;
    private final LiveStreamService stream;
    private final CorrelationService correlations;
    private final AtomicLong ingested = new AtomicLong();

    public IngestionService(EventNormalizer normalizer, BehaviorMapper behaviors, GraphRepository graph,
                            GraphPersistence persistence, SensorRegistry sensors, AlertService alerts,
                            LiveStreamService stream, CorrelationService correlations) {
        this.normalizer = normalizer;
        this.behaviors = behaviors;
        this.graph = graph;
        this.persistence = persistence;
        this.sensors = sensors;
        this.alerts = alerts;
        this.stream = stream;
        this.correlations = correlations;
    }

    public AttackSession ingest(RawEvent event) {
        return ingest(event, true);
    }

    /**
     * Processes a session record from a sensor or the simulator. A record seen before is acknowledged
     * without being counted twice.
     *
     * @param live false for historical back-fill, which skips pushing every session to dashboards
     */
    public synchronized AttackSession ingest(RawEvent event, boolean live) {
        HoneypotSensor sensor = sensors.resolve(event.getSensorId(), event.getSensorType(), event.getProvenance());
        AttackSession session = normalizer.normalize(event);
        AttackSession known = graph.session(session.getId()).orElse(null);
        if (known != null || correlations.session(session.getId()).isPresent()) {
            return known != null ? known : session;
        }
        if (session.getSensorType() == null) {
            session.setSensorType(sensor.getType());
        }
        SessionBehavior behavior = behaviors.fromRawEvent(event, session);
        apply(session, event, sensor, behavior.events().size(), live);
        correlations.upsert(behavior);
        return session;
    }

    /** Validates every sensor first, so a batch is accepted or rejected as a whole. */
    public List<AttackSession> ingestAll(List<RawEvent> events) {
        events.forEach(e -> sensors.resolve(e.getSensorId(), e.getSensorType(), e.getProvenance()));
        return events.stream().map(this::ingest).toList();
    }

    /**
     * Adds a reconstructed session. Only a session not seen before enters the entity graph, so importing
     * a dataset again cannot inflate counts or duplicate alerts.
     */
    public synchronized CorrelationService.Upsert ingestBehavior(SessionBehavior behavior, boolean live) {
        boolean isNew = correlations.session(behavior.id()).isEmpty() && graph.session(behavior.id()).isEmpty();
        if (isNew && behavior.sourceIp() != null) {
            String sensorId = sensorId(behavior.honeypot());
            HoneypotSensor sensor = sensors.resolveDataset(sensorId, behavior.honeypotIp());
            RawEvent event = behaviors.toRawEvent(behavior, sensor.getId());
            AttackSession session = normalizer.normalize(event);
            session.setId(behavior.id());
            apply(session, event, sensor, behavior.events().size(), live);
        }
        // stored last: if anything above fails, a retry processes the session again
        return correlations.upsert(behavior);
    }

    private static String sensorId(String name) {
        String clean = name.replaceAll("[^A-Za-z0-9._:-]", "-").replaceAll("^[^A-Za-z0-9]+", "");
        return clean.isEmpty() ? "unknown-sensor" : clean.substring(0, Math.min(64, clean.length()));
    }

    private void apply(AttackSession session, RawEvent event, HoneypotSensor sensor, long eventCount, boolean live) {
        GraphUpdate update = normalizer.decompose(session, event, sensor);
        graph.merge(update);
        persistence.enqueue(update);
        sensors.heartbeat(sensor.getId(), session.getTimestamp(), eventCount);
        alerts.evaluate(session, live);
        ingested.incrementAndGet();
        if (live) {
            stream.publish("attack", summary(session, event));
        }
    }

    public long ingestedSinceStart() {
        return ingested.get();
    }

    private Map<String, Object> summary(AttackSession s, RawEvent e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.getId());
        m.put("ts", s.getTimestamp());
        m.put("srcIp", s.getSrcIp());
        m.put("country", s.getCountry());
        m.put("countryCode", s.getCountryCode());
        m.put("lat", e.getLat());
        m.put("lon", e.getLon());
        m.put("honeypot", s.getHoneypotId());
        sensors.find(s.getHoneypotId()).ifPresent(h -> {
            m.put("hpLat", h.getLat());
            m.put("hpLon", h.getLon());
        });
        m.put("service", s.getService());
        m.put("severity", s.getSeverity());
        m.put("techniques", s.getTechniques());
        m.put("stages", s.getStages());
        m.put("downloads", s.getDownloads().size());
        m.put("provenance", s.getProvenance());
        return m;
    }
}
