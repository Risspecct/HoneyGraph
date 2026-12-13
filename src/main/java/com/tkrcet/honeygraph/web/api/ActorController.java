package com.tkrcet.honeygraph.web.api;

import com.tkrcet.honeygraph.service.ActorService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/actors")
@Tag(name = "Threat actors", description = "Recurring attackers, their risk and attribution hints")
public class ActorController {

    private final ActorService actors;

    public ActorController(ActorService actors) {
        this.actors = actors;
    }

    @GetMapping
    @Operation(summary = "List attacker IPs (sort: risk | sessions | recent | honeypots)")
    public List<Map<String, Object>> list(@RequestParam(defaultValue = "risk") String sort,
                                          @RequestParam(required = false) String q,
                                          @RequestParam(required = false) String level,
                                          @RequestParam(defaultValue = "200") int limit) {
        return actors.list(sort, q, level, limit);
    }

    @GetMapping("/{ip}")
    @Operation(summary = "Full actor profile: risk factors, TTPs, payloads, credentials, sessions, similar actors")
    public ResponseEntity<Map<String, Object>> profile(@PathVariable String ip) {
        Map<String, Object> p = actors.profile(ip);
        return p == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(p);
    }
}
