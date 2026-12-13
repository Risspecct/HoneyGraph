package com.tkrcet.honeygraph.web.api;

import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.ExceptionHandler;
import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.dataset.DatasetService;
import com.tkrcet.honeygraph.store.StateStore;
import java.security.Principal;
import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService;
import com.tkrcet.honeygraph.model.Alert;
import com.tkrcet.honeygraph.model.HoneypotSensor;
import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.model.Severity;
import com.tkrcet.honeygraph.service.AlertService;
import com.tkrcet.honeygraph.service.LiveStreamService;
import com.tkrcet.honeygraph.service.SensorRegistry;
import com.tkrcet.honeygraph.simulator.AttackSimulator;
import com.tkrcet.honeygraph.store.GraphPersistence;
import com.tkrcet.honeygraph.store.GraphRepository;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Sensors, alerts, live stream, simulator control and administration. */
@RestController
@RequestMapping("/api/v1")
@Tag(name = "Operations", description = "Sensors, alerts, live stream, simulator and administration")
public class OperationsController {

    private static final Logger log = LoggerFactory.getLogger(OperationsController.class);

    private final SensorRegistry sensors;
    private final AlertService alerts;
    private final LiveStreamService stream;
    private final AttackSimulator simulator;
    private final GraphRepository graph;
    private final GraphPersistence persistence;
    private final ThreatAnalyticsService analytics;
    private final CorrelationService correlations;
    private final DatasetService datasets;
    private final StateStore store;
    private final HoneyGraphProperties properties;

    public OperationsController(SensorRegistry sensors, AlertService alerts, LiveStreamService stream,
                                AttackSimulator simulator, GraphRepository graph, GraphPersistence persistence,
                                ThreatAnalyticsService analytics, CorrelationService correlations,
                                DatasetService datasets, StateStore store, HoneyGraphProperties properties) {
        this.correlations = correlations;
        this.datasets = datasets;
        this.store = store;
        this.properties = properties;
        this.sensors = sensors;
        this.alerts = alerts;
        this.stream = stream;
        this.simulator = simulator;
        this.graph = graph;
        this.persistence = persistence;
        this.analytics = analytics;
    }

    // ---- sensors

    @GetMapping("/sensors")
    @Operation(summary = "Honeypot sensors with identity, origin (demo or real), status, volume and ingestion health")
    public List<Map<String, Object>> sensors() {
        return sensors.all().stream().map(s -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("sensor", s);
            m.put("status", s.getStatus());
            m.put("demo", s.getOrigin() == HoneypotSensor.Origin.DEMO);
            String id = NodeType.HONEYPOT.id(s.getId());
            m.put("uniqueAttackers", graph.neighbours(id, NodeType.IP).size());
            m.put("sessions", s.getSessions());
            m.put("events", s.getEvents());
            m.put("compromises", graph.sessions(5000, x -> x.getHoneypotId().equals(s.getId()) && x.isLoginSuccess()).size());
            m.put("payloads", graph.sessions(5000, x -> x.getHoneypotId().equals(s.getId()) && !x.getDownloads().isEmpty()).size());
            m.put("health", s.getRejected() > 0 ? "REJECTIONS" : s.getSessions() == 0 ? "NO_DATA" : "OK");
            return m;
        }).toList();
    }

    @GetMapping("/sensors/health")
    @Operation(summary = "Ingestion health: rejected unknown sensors and whether auto registration is on")
    public Map<String, Object> sensorHealth() {
        return Map.of("rejectedUnknownSensorEvents", sensors.unknownRejections(),
                "autoRegister", properties.sensor().autoRegister(),
                "sensorKeyConfigured", !properties.sensor().apiKey().isBlank());
    }

    @PostMapping("/sensors")
    @Operation(summary = "Register a new honeypot sensor")
    public HoneypotSensor register(@org.springframework.web.bind.annotation.RequestBody HoneypotSensor sensor) {
        return sensors.register(sensor);
    }

    // ---- alerts

    @GetMapping("/alerts")
    @Operation(summary = "Correlation alerts, newest first")
    public List<Alert> alerts(@RequestParam(defaultValue = "200") int limit,
                              @RequestParam(required = false) Severity severity,
                              @RequestParam(required = false) String rule,
                              @RequestParam(defaultValue = "false") boolean openOnly) {
        return alerts.list(Math.min(limit, 2000), a ->
                (severity == null || a.severity() == severity)
                        && (rule == null || rule.isBlank() || rule.equals(a.rule()))
                        && (!openOnly || !a.acknowledged()));
    }

    @PostMapping("/alerts/{id}/ack")
    @Operation(summary = "Acknowledge an alert")
    public ResponseEntity<Void> acknowledge(@PathVariable String id, Principal user) {
        return alerts.acknowledge(id, user == null ? "unknown" : user.getName()) ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
    }

    // ---- live stream

    @GetMapping(path = "/stream", produces = "text/event-stream")
    @Operation(summary = "Server-Sent Events stream of live attacks and alerts")
    public SseEmitter stream() {
        return stream.subscribe();
    }

    /** A dashboard closing its event stream is normal, not a server error. */
    @ExceptionHandler(IOException.class)
    public void streamClosed(IOException e) {
        log.debug("Live stream client disconnected: {}", e.getMessage());
    }

    // ---- simulator

    @GetMapping("/simulator")
    @Operation(summary = "Simulator status")
    public Map<String, Object> simulatorStatus() {
        return simulator.status();
    }

    @PostMapping("/simulator/start")
    @Operation(summary = "Start streaming simulated live attacks")
    public Map<String, Object> start(@RequestParam(defaultValue = "2500") long intervalMs) {
        simulator.start(intervalMs);
        return simulator.status();
    }

    @PostMapping("/simulator/stop")
    @Operation(summary = "Stop the live simulator")
    public Map<String, Object> stop() {
        simulator.stop();
        return simulator.status();
    }

    @PostMapping("/simulator/burst")
    @Operation(summary = "Inject a burst of attack sessions immediately")
    public Map<String, Object> burst(@RequestParam(defaultValue = "25") int count) {
        return Map.of("queued", simulator.burst(count));
    }

    // ---- administration

    @PostMapping("/admin/reset")
    @Operation(summary = "Permanently delete all sessions, graph, correlations, alerts and import history - ADMIN only")
    public Map<String, Object> reset(@RequestParam(defaultValue = "0") int reseed) {
        if (reseed > 0 && !properties.simulator().enabled()) {
            throw new IllegalArgumentException("Re-seeding needs the simulator, which is disabled");
        }
        datasets.clear();
        boolean wasRunning = simulator.isRunning();
        simulator.stop();
        correlations.clear();
        graph.clear();
        persistence.clear();
        store.clear();
        alerts.clear();
        sensors.resetCounters();
        analytics.invalidate();
        datasets.save();
        if (reseed > 0) {
            simulator.backfill(Math.min(reseed, 20_000), Duration.ofHours(24));
        }
        if (wasRunning) {
            simulator.start((Long) simulator.status().get("intervalMs"));
        }
        return Map.of("nodes", graph.nodeCount(), "edges", graph.edgeCount(), "sessions", graph.sessionCount());
    }

    @PostMapping("/admin/storage/recover")
    @Operation(summary = "Replay graph writes that previously failed - ADMIN only")
    public Map<String, Object> recover() {
        return Map.of("requeued", persistence.recoverFailedWrites());
    }
}
