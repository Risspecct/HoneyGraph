package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.service.GraphQueryService;
import com.tkrcet.honeygraph.service.GraphQueryService.Filter;
import com.tkrcet.honeygraph.service.GraphQueryService.GraphView;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@RestController
@RequestMapping("/api/v1/graph")
@Tag(name = "Attack graph", description = "Projections, neighbourhoods, paths and export of the global attack graph")
public class GraphController {

    private final GraphQueryService graph;

    public GraphController(GraphQueryService graph) {
        this.graph = graph;
    }

    @GetMapping
    @Operation(summary = "Filtered projection of the global attack graph")
    public GraphView overview(@RequestParam(required = false) Set<NodeType> types,
                              @RequestParam(defaultValue = "60") int limit,
                              @RequestParam(required = false) String honeypot,
                              @RequestParam(required = false) String country,
                              @RequestParam(defaultValue = "0") int sinceHours,
                              @RequestParam(defaultValue = "0") int minRisk,
                              @RequestParam(required = false) Integer community) {
        return graph.overview(new Filter(types == null ? EnumSet.allOf(NodeType.class) : types,
                limit, honeypot, country, sinceHours, minRisk, community));
    }

    @GetMapping("/node")
    @Operation(summary = "Entity details with its neighbours grouped by type")
    public ResponseEntity<Map<String, Object>> node(@RequestParam String id) {
        Map<String, Object> details = graph.details(id);
        return details == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(details);
    }

    @GetMapping("/ego")
    @Operation(summary = "Neighbourhood (ego network) of an entity")
    public GraphView ego(@RequestParam String id, @RequestParam(defaultValue = "1") int depth,
                         @RequestParam(defaultValue = "150") int limit) {
        return graph.ego(id, Math.min(Math.max(depth, 1), 3), limit);
    }

    @GetMapping("/path")
    @Operation(summary = "Shortest connection between two entities (hidden-link discovery)")
    public GraphView path(@RequestParam String from, @RequestParam String to) {
        return graph.path(from, to);
    }

    @GetMapping("/search")
    @Operation(summary = "Search entities by IP, hash, URL, credential, technique ...")
    public List<Map<String, Object>> search(@RequestParam String q, @RequestParam(defaultValue = "15") int limit) {
        return graph.search(q, limit);
    }

    @GetMapping("/export")
    @Operation(summary = "Export a graph projection as GEXF (Gephi) or JSON")
    public ResponseEntity<?> export(@RequestParam(defaultValue = "gexf") String format,
                                    @RequestParam(required = false) Set<NodeType> types,
                                    @RequestParam(defaultValue = "150") int limit,
                                    @RequestParam(required = false) String honeypot,
                                    @RequestParam(required = false) Integer community) {
        GraphView view = graph.overview(new Filter(types == null ? EnumSet.allOf(NodeType.class) : types,
                limit, honeypot, null, 0, 0, community));
        if ("json".equalsIgnoreCase(format)) {
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=honeygraph-attack-graph.json")
                    .body(view);
        }
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=honeygraph-attack-graph.gexf")
                .contentType(MediaType.APPLICATION_XML)
                .body(graph.toGexf(view));
    }
}
