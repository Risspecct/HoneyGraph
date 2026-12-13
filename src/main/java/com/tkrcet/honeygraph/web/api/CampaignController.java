package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.correlation.CampaignService;
import com.tkrcet.honeygraph.correlation.CorrelationQueryService;
import com.tkrcet.honeygraph.correlation.model.Provenance.Scope;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/campaigns")
@Tag(name = "Campaigns and communities", description = "Groups of potentially related sessions. Attacker (IP) "
        + "communities over shared infrastructure are at /api/v1/analytics/communities.")
public class CampaignController {

    private final CampaignService campaigns;
    private final CorrelationQueryService queries;

    public CampaignController(CampaignService campaigns, CorrelationQueryService queries) {
        this.campaigns = campaigns;
        this.queries = queries;
    }

    @GetMapping
    @Operation(summary = "Groups of behaviourally correlated sessions, largest first")
    public Map<String, Object> list(@RequestParam(required = false) Scope scope,
                                    @RequestParam(defaultValue = "50") int limit) {
        Scope effective = queries.scope(scope);
        List<CampaignService.Group> groups = campaigns.groups(effective);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("scope", effective);
        m.put("count", groups.size());
        m.put("disclaimer", CampaignService.DISCLAIMER);
        m.put("groups", groups.stream().limit(Math.min(Math.max(limit, 1), 200)).toList());
        return m;
    }

    @GetMapping("/{id}")
    @Operation(summary = "A group with its infrastructure, indicators, techniques, time range and evidence")
    public CampaignService.Group get(@PathVariable String id) {
        return campaigns.group(id).orElseThrow(() -> new NoSuchElementException("Unknown group " + id));
    }
}
