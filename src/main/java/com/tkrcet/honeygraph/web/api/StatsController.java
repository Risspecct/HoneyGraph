package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.service.StatsService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/stats")
@Tag(name = "Statistics", description = "Dashboard aggregates over the attack graph")
public class StatsController {

    private final StatsService stats;

    public StatsController(StatsService stats) {
        this.stats = stats;
    }

    @GetMapping("/overview")
    @Operation(summary = "Headline KPIs: sessions, attackers, malware, campaigns, alerts, storage")
    public Map<String, Object> overview() {
        return stats.overview();
    }

    @GetMapping("/activity")
    @Operation(summary = "Sessions and correlated pairs over time, ending at the newest session (hours=0: all)")
    public Map<String, Object> activity(@RequestParam(defaultValue = "0") int hours) {
        return stats.activity(Math.max(hours, 0));
    }

    @GetMapping("/timeline")
    @Operation(summary = "Sessions per time bucket split by severity")
    public Map<String, Object> timeline(@RequestParam(defaultValue = "24") int hours) {
        return stats.timeline(hours);
    }

    @GetMapping("/killchain")
    @Operation(summary = "Number of sessions reaching each Cyber Kill Chain stage")
    public List<Map<String, Object>> killChain() {
        return stats.killChain();
    }

    @GetMapping("/top")
    @Operation(summary = "Most frequent entities of a type (IP, MALWARE, CREDENTIAL, ...)")
    public List<Map<String, Object>> top(@RequestParam NodeType type, @RequestParam(defaultValue = "10") int limit) {
        return stats.top(type, Math.min(limit, 100));
    }

    @GetMapping("/geo")
    @Operation(summary = "Attack origins by country and sensor locations")
    public Map<String, Object> geo() {
        return stats.geo();
    }

    @GetMapping("/techniques")
    @Operation(summary = "MITRE ATT&CK techniques observed across the honeynet")
    public List<Map<String, Object>> techniques() {
        return stats.techniqueMatrix();
    }

    @GetMapping("/breakdown")
    @Operation(summary = "Severity, service and malware-family breakdowns")
    public Map<String, Object> breakdown(@RequestParam(defaultValue = "24") int hours) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("severity", stats.severityBreakdown(hours));
        m.put("services", stats.serviceBreakdown());
        m.put("malwareFamilies", stats.malwareFamilies());
        m.put("nodeTypes", stats.nodeTypeCounts());
        return m;
    }
}
