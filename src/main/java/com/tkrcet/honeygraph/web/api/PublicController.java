package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.service.SensorRegistry;
import com.tkrcet.honeygraph.store.GraphRepository;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Anonymous, aggregate-only counters shown on the landing page. */
@RestController
@RequestMapping("/api/v1/public")
@Tag(name = "Public", description = "Aggregate counters for the landing page")
public class PublicController {

    private final GraphRepository graph;
    private final SensorRegistry sensors;

    public PublicController(GraphRepository graph, SensorRegistry sensors) {
        this.graph = graph;
        this.sensors = sensors;
    }

    @GetMapping("/stats")
    @Operation(summary = "Landing page counters")
    public Map<String, Object> stats() {
        return Map.of(
                "sessions", graph.sessionCount(),
                "attackers", graph.nodes(NodeType.IP).size(),
                "malware", graph.nodes(NodeType.MALWARE).size(),
                "countries", graph.nodes(NodeType.COUNTRY).size(),
                "relationships", graph.edgeCount(),
                "sensors", sensors.all().size());
    }
}
