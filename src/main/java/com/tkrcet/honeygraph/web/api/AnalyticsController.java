package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService;
import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService.Community;
import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService.Similar;
import com.tkrcet.honeygraph.model.NodeType;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/analytics")
@Tag(name = "Graph analytics", description = "PageRank, Louvain community detection and attacker similarity")
public class AnalyticsController {

    private final ThreatAnalyticsService analytics;

    public AnalyticsController(ThreatAnalyticsService analytics) {
        this.analytics = analytics;
    }

    @GetMapping("/communities")
    @Operation(summary = "Attacker communities (candidate botnets / coordinated campaigns) found by Louvain")
    public Map<String, Object> communities() {
        List<Community> list = analytics.communities();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("modularity", Math.round(analytics.modularity() * 1000) / 1000.0);
        m.put("count", list.size());
        m.put("communities", list);
        return m;
    }

    @GetMapping("/pagerank")
    @Operation(summary = "Most central entities of a type by weighted PageRank (e.g. URL = malware distribution servers)")
    public List<Map<String, Object>> pageRank(@RequestParam(defaultValue = "URL") NodeType type,
                                              @RequestParam(defaultValue = "10") int limit) {
        return analytics.ranking(type, Math.min(limit, 100));
    }

    @GetMapping("/similar/{ip}")
    @Operation(summary = "Attackers sharing infrastructure/behaviour with the given IP (weighted Jaccard)")
    public List<Similar> similar(@PathVariable String ip, @RequestParam(defaultValue = "10") int limit) {
        return analytics.similarAttackers(ip, Math.min(limit, 50));
    }

    @GetMapping("/relations")
    @Operation(summary = "Number of relationships per relationship type")
    public Map<String, Long> relations() {
        return analytics.edgeTypeCounts();
    }
}
