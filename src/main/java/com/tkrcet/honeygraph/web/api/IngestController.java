package com.tkrcet.honeygraph.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.correlation.ingest.CowrieEvent;
import com.tkrcet.honeygraph.correlation.ingest.CowrieParser;
import com.tkrcet.honeygraph.correlation.ingest.SessionReconstructor;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.security.CredentialProtector;
import com.tkrcet.honeygraph.service.SensorRegistry;
import java.util.ArrayList;
import com.tkrcet.honeygraph.ingest.IngestionService;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.RawEvent;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/** Collection endpoint for distributed honeypot sensors (authenticate with the X-Sensor-Key header). */
@RestController
@Validated
@RequestMapping("/api/v1/ingest")
@Tag(name = "Ingestion", description = "Sensor endpoints feeding the centralised processing pipeline")
public class IngestController {

    private final IngestionService ingestion;
    private final CredentialProtector credentials;
    private final SensorRegistry sensors;
    private final HoneyGraphProperties properties;

    public IngestController(IngestionService ingestion, CredentialProtector credentials, SensorRegistry sensors,
                            HoneyGraphProperties properties) {
        this.ingestion = ingestion;
        this.credentials = credentials;
        this.sensors = sensors;
        this.properties = properties;
    }

    @PostMapping("/events")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Submit one normalised attack session")
    public AttackSession ingest(@Valid @RequestBody RawEvent event) {
        return ingestion.ingest(event);
    }

    @PostMapping("/batch")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Submit up to 1000 attack sessions")
    public Map<String, Object> batch(@RequestBody @Size(max = 1000) List<@Valid RawEvent> events) {
        List<AttackSession> sessions = ingestion.ingestAll(events);
        return Map.of("accepted", sessions.size(), "ids", sessions.stream().map(AttackSession::getId).toList());
    }

    @PostMapping("/cowrie")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Submit raw Cowrie JSON events (array); they are grouped into sessions automatically")
    public Map<String, Object> cowrie(@RequestBody JsonNode events, @RequestParam(required = false) String sensorId) {
        if (!events.isArray()) {
            throw new IllegalArgumentException("Expected a JSON array of Cowrie events");
        }
        List<SessionBehavior> sessions = new ArrayList<>();
        SessionReconstructor reconstructor = new SessionReconstructor(credentials, Provenance.SENSOR, null,
                properties.correlation().includeTtyLogHashes(), properties.imports().maxEventsPerSession(),
                sessions::add);
        int skipped = 0;
        for (JsonNode event : events) {
            try {
                CowrieEvent parsed = CowrieParser.parse(event);
                reconstructor.accept(sensorId == null ? parsed : parsed.withSensor(sensorId));
            } catch (CowrieParser.SkippedEvent e) {
                skipped++;
            }
        }
        reconstructor.finish();
        // validate every sensor first, so the request is accepted or rejected as a whole
        sessions.forEach(s -> sensors.resolve(s.honeypot(), "cowrie", Provenance.SENSOR));
        int duplicates = 0;
        for (SessionBehavior session : sessions) {
            if (ingestion.ingestBehavior(session, true) == CorrelationService.Upsert.DUPLICATE) {
                duplicates++;
            }
        }
        return Map.of("accepted", sessions.size(), "duplicates", duplicates, "skippedEvents", skipped,
                "ids", sessions.stream().map(SessionBehavior::id).distinct().toList());
    }
}
