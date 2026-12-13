package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.service.IocExportService;
import com.tkrcet.honeygraph.store.GraphPersistence;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Locale;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "Threat intelligence sharing", description = "IOC feeds (CSV, STIX 2.1) and the Neo4j Cypher console")
public class IntelController {

    private final IocExportService iocs;
    private final GraphPersistence persistence;

    public IntelController(IocExportService iocs, GraphPersistence persistence) {
        this.iocs = iocs;
        this.persistence = persistence;
    }

    @GetMapping("/iocs")
    @Operation(summary = "Indicators with timestamps, provenance and associated sessions, paged")
    public Map<String, Object> list(@RequestParam(defaultValue = "0") int minRisk,
                                    @RequestParam(defaultValue = "false") boolean includeSynthetic,
                                    @RequestParam(required = false) String type,
                                    @RequestParam(required = false) String q,
                                    @RequestParam(defaultValue = "0") int offset,
                                    @RequestParam(defaultValue = "100") int limit) {
        String needle = q == null ? "" : q.trim().toLowerCase(Locale.ROOT);
        List<IocExportService.Indicator> matched = iocs.indicators(minRisk, includeSynthetic).stream()
                .filter(i -> type == null || type.isBlank() || type.equals(i.type()))
                .filter(i -> needle.isEmpty() || i.value().toLowerCase(Locale.ROOT).contains(needle))
                .toList();
        return Map.of("total", matched.size(), "items",
                matched.stream().skip(Math.max(offset, 0)).limit(Math.min(Math.max(limit, 1), 500)).toList());
    }

    @GetMapping("/iocs/csv")
    @Operation(summary = "IOC feed as CSV (IPs above a risk threshold, file hashes, URLs)")
    public ResponseEntity<String> csv(@RequestParam(defaultValue = "0") int minRisk,
                                      @RequestParam(defaultValue = "false") boolean includeSynthetic) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=honeygraph-iocs.csv")
                .contentType(new MediaType("text", "csv"))
                .body(iocs.csv(minRisk, includeSynthetic));
    }

    @GetMapping("/iocs/stix")
    @Operation(summary = "IOC feed as a STIX 2.1 bundle")
    public ResponseEntity<Map<String, Object>> stix(@RequestParam(defaultValue = "25") int minRisk,
                                                    @RequestParam(defaultValue = "false") boolean includeSynthetic) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=honeygraph-stix21.json")
                .body(iocs.stixBundle(minRisk, includeSynthetic));
    }

    public record CypherRequest(String query) {
    }

    @PostMapping("/cypher")
    @Operation(summary = "Run a read-only Cypher query against Neo4j (requires Neo4j storage)")
    public Map<String, Object> cypher(@RequestBody CypherRequest request) {
        long start = System.currentTimeMillis();
        List<Map<String, Object>> rows = persistence.runReadOnly(request.query(), 200);
        return Map.of("rows", rows, "count", rows.size(), "tookMs", System.currentTimeMillis() - start);
    }

    @GetMapping("/storage")
    @Operation(summary = "Graph storage engine status")
    public Map<String, Object> storage() {
        return persistence.info();
    }
}
