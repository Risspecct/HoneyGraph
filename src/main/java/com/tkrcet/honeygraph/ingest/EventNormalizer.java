package com.tkrcet.honeygraph.ingest;

import com.tkrcet.honeygraph.correlation.ingest.StableIds;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.security.CredentialProtector;
import com.tkrcet.honeygraph.ingest.TechniqueCatalog.Technique;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.EdgeType;
import com.tkrcet.honeygraph.model.GraphNode;
import com.tkrcet.honeygraph.model.HoneypotSensor;
import com.tkrcet.honeygraph.model.KillChainStage;
import com.tkrcet.honeygraph.model.NodeType;
import com.tkrcet.honeygraph.model.RawEvent;
import com.tkrcet.honeygraph.model.Severity;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;

import com.tkrcet.honeygraph.store.GraphUpdate;

/**
 * Normalisation stage of the processing pipeline: turns a raw sensor record into an enriched
 * {@link AttackSession} and decomposes it into the entity/action subgraph merged into the global graph.
 */
@Component
public class EventNormalizer {

    private static final int MAX_CREDENTIALS_IN_GRAPH = 12;
    private static final Pattern WEB_EXPLOIT = Pattern.compile(
            "\\.\\./|/cgi-bin/|/shell|wget|curl|;\\s*sh|\\$\\{jndi:|/boaform|/HNAP1|/setup\\.cgi|phpunit|/actuator|\\.env|wp-login|/GponForm",
            Pattern.CASE_INSENSITIVE);
    private static final Map<Integer, String> PORT_SERVICES = Map.ofEntries(
            Map.entry(21, "FTP"), Map.entry(22, "SSH"), Map.entry(23, "Telnet"), Map.entry(25, "SMTP"),
            Map.entry(80, "HTTP"), Map.entry(443, "HTTPS"), Map.entry(445, "SMB"), Map.entry(502, "Modbus"),
            Map.entry(1433, "MSSQL"), Map.entry(2222, "SSH"), Map.entry(2323, "Telnet"), Map.entry(2375, "Docker API"),
            Map.entry(3306, "MySQL"), Map.entry(3389, "RDP"), Map.entry(5060, "SIP"), Map.entry(5900, "VNC"),
            Map.entry(6379, "Redis"), Map.entry(8080, "HTTP"), Map.entry(9200, "Elasticsearch"), Map.entry(27017, "MongoDB"));
    private static final Map<Pattern, String> MALWARE_FAMILIES = new LinkedHashMap<>();

    static {
        MALWARE_FAMILIES.put(Pattern.compile("mirai|sora|okiru", Pattern.CASE_INSENSITIVE), "Mirai");
        MALWARE_FAMILIES.put(Pattern.compile("gafgyt|bashlite|qbot", Pattern.CASE_INSENSITIVE), "Gafgyt");
        MALWARE_FAMILIES.put(Pattern.compile("xmrig|kinsing|kdevtmpfsi|miner", Pattern.CASE_INSENSITIVE), "CoinMiner");
        MALWARE_FAMILIES.put(Pattern.compile("tsunami|kaiten", Pattern.CASE_INSENSITIVE), "Tsunami");
        MALWARE_FAMILIES.put(Pattern.compile("dota|\\.rsync", Pattern.CASE_INSENSITIVE), "Dota3");
        MALWARE_FAMILIES.put(Pattern.compile("mozi", Pattern.CASE_INSENSITIVE), "Mozi");
        MALWARE_FAMILIES.put(Pattern.compile("\\.sh$|^sh$|bins|loader", Pattern.CASE_INSENSITIVE), "Dropper Script");
        // bare IoT architecture suffixes last, so named families (gafgyt.x86) win
        MALWARE_FAMILIES.put(Pattern.compile("\\.(arm7?|mips|mpsl|x86|m68k|ppc|sh4)$", Pattern.CASE_INSENSITIVE), "Mirai");
    }

    private final TechniqueCatalog catalog;

    private final CredentialProtector protector;

    public EventNormalizer(TechniqueCatalog catalog, CredentialProtector protector) {
        this.catalog = catalog;
        this.protector = protector;
    }

    public AttackSession normalize(RawEvent e) {
        AttackSession s = new AttackSession();
        s.setId(sessionId(e));
        s.setProvenance(e.getProvenance());
        s.setDatasetId(e.getDatasetId());
        s.setHoneypotId(e.getSensorId().trim());
        s.setSensorType(e.getSensorType());
        s.setSrcIp(e.getSrcIp().trim());
        s.setTimestamp(e.getTimestamp() != null ? e.getTimestamp() : Instant.now());
        s.setCountry(blankTo(e.getCountry(), "Unknown"));
        s.setCountryCode(blankTo(e.getCountryCode(), "XX").toUpperCase(Locale.ROOT));
        s.setAsn(e.getAsn());
        s.setPort(e.getDstPort());
        s.setProtocol(e.getProtocol() != null ? e.getProtocol().toLowerCase(Locale.ROOT) : null);
        s.setService(serviceName(e.getProtocol(), e.getDstPort()));
        s.setDurationSec(e.getDurationSec());
        s.setCommands(e.getCommands().stream().map(protector::redactCommand).toList());
        s.setDownloads(e.getDownloads());
        s.setHttpRequests(e.getHttpRequests());
        s.setExploit(e.getExploit());
        s.setLoginAttempts(e.getLogins().size());
        s.setLoginSuccess(e.getLogins().stream().anyMatch(RawEvent.Login::success));
        // passwords never leave this method: only their keyed fingerprint is kept
        if (e.getProtectedCredentials().isEmpty()) {
            e.getLogins().forEach(l -> s.getCredentials().add(protector.credential(l.username(), l.password())));
        } else {
            s.getCredentials().addAll(e.getProtectedCredentials());
        }

        Set<String> t = s.getTechniques();
        boolean interactive = !e.getLogins().isEmpty() || !e.getCommands().isEmpty()
                || !e.getHttpRequests().isEmpty() || e.getExploit() != null;
        if (!interactive) {
            t.add("T1595");
            t.add("T1046");
        } else {
            t.add("T1046");
        }
        int attempts = e.getLogins().size();
        if (attempts >= 10) {
            t.add("T1110.001");
        } else if (attempts > 0) {
            t.add("T1110.004");
        }
        if (s.isLoginSuccess()) {
            t.add("T1078");
        }
        if (e.getExploit() != null || e.getHttpRequests().stream().anyMatch(r -> WEB_EXPLOIT.matcher(r).find())) {
            t.add("T1190");
        }
        e.getCommands().forEach(c -> t.addAll(catalog.classifyCommand(c)));
        if (!e.getDownloads().isEmpty()) {
            t.add("T1105");
            t.add("T1071.001");
            if (e.getDownloads().stream().anyMatch(d -> port(d.url()) > 0 && port(d.url()) != 80 && port(d.url()) != 443)) {
                t.add("T1571");
            }
        }

        Severity severity = Severity.LOW;
        for (String id : t) {
            Technique tech = catalog.find(id).orElse(null);
            if (tech != null) {
                s.getStages().add(tech.stage());
                severity = severity.max(tech.severity());
            }
        }
        if (!e.getDownloads().isEmpty()) {
            s.getStages().add(KillChainStage.WEAPONIZATION);
            if (s.isLoginSuccess() || e.getExploit() != null) {
                severity = Severity.CRITICAL;
            }
        }
        // keep stages in kill-chain order
        s.setStages(new java.util.TreeSet<>(s.getStages()));
        s.setSeverity(severity);
        return s;
    }

    /** Decomposes a session into unique entities (nodes) and attacker actions (edges). */
    public GraphUpdate decompose(AttackSession s, RawEvent e, HoneypotSensor sensor) {
        GraphUpdate u = new GraphUpdate(s.getTimestamp(), s);

        GraphNode ip = u.node(GraphNode.of(NodeType.IP, s.getSrcIp())
                .prop("country", s.getCountry()).prop("countryCode", s.getCountryCode())
                .prop("city", e.getCity()).prop("lat", e.getLat()).prop("lon", e.getLon())
                .prop("asn", e.getAsn()).prop("asnOrg", e.getAsnOrg()).prop("client", e.getClientVersion()));

        GraphNode honeypot = u.node(new GraphNode(NodeType.HONEYPOT, sensor.getId(), sensor.getName())
                .prop("sensorType", sensor.getType()).prop("location", sensor.getLocation())
                .prop("lat", sensor.getLat()).prop("lon", sensor.getLon()));
        u.edge(ip, EdgeType.ATTACKED, honeypot);

        GraphNode service = u.node(new GraphNode(NodeType.SERVICE, s.getService(), s.getService())
                .prop("port", s.getPort()).prop("protocol", s.getProtocol()));
        u.edge(ip, EdgeType.TARGETED, service);
        u.edge(honeypot, EdgeType.EXPOSES, service);

        // datasets without geolocation must not create an "unknown country" hub linking every attacker
        if (!"XX".equals(s.getCountryCode())) {
            GraphNode country = u.node(new GraphNode(NodeType.COUNTRY, s.getCountryCode(), s.getCountry()));
            u.edge(ip, EdgeType.LOCATED_IN, country);
        }

        if (e.getAsn() != null && !e.getAsn().isBlank()) {
            String label = e.getAsnOrg() != null ? e.getAsn() + " · " + e.getAsnOrg() : e.getAsn();
            GraphNode asn = u.node(new GraphNode(NodeType.ASN, e.getAsn(), label).prop("org", e.getAsnOrg()));
            u.edge(ip, EdgeType.BELONGS_TO, asn);
        }

        for (String techId : s.getTechniques()) {
            catalog.find(techId).ifPresent(tech -> {
                GraphNode tn = u.node(new GraphNode(NodeType.TECHNIQUE, tech.id(), tech.id() + " · " + tech.name())
                        .prop("name", tech.name()).prop("tactic", tech.tactic())
                        .prop("stage", tech.stage().name()).prop("severity", tech.severity().name()));
                u.edge(ip, EdgeType.USED_TECHNIQUE, tn);
            });
        }

        Map<String, Long> credCounts = new LinkedHashMap<>();
        s.getCredentials().forEach(c -> credCounts.merge(c, 1L, Long::sum));
        credCounts.entrySet().stream().limit(MAX_CREDENTIALS_IN_GRAPH).forEach(entry -> {
            String[] parts = entry.getKey().split(" / ", 2);
            GraphNode cred = u.node(new GraphNode(NodeType.CREDENTIAL, entry.getKey(), entry.getKey())
                    .prop("username", parts[0]).prop("passwordFingerprint", parts.length > 1 ? parts[1] : null));
            u.edge(ip, EdgeType.TRIED_CREDENTIAL, cred, entry.getValue());
        });

        for (RawEvent.Download d : s.getDownloads()) {
            boolean hasUrl = d.url() != null && !d.url().isBlank();
            GraphNode url = !hasUrl ? null : u.node(new GraphNode(NodeType.URL, d.url(), d.url())
                    .prop("host", host(d.url())).prop("port", port(d.url()) > 0 ? port(d.url()) : null));
            if (d.sha256() == null || d.sha256().isBlank()) {
                // no file was hashed: record the request, never invent a hash from the URL
                if (url != null) {
                    u.edge(ip, EdgeType.REQUESTED, url);
                }
                continue;
            }
            String hash = d.sha256().toLowerCase(Locale.ROOT);
            String filename = d.filename() != null ? d.filename() : hasUrl ? fileNameOf(d.url()) : null;
            String label = filename != null ? filename : hash.substring(0, Math.min(12, hash.length()));
            GraphNode malware = u.node(new GraphNode(NodeType.MALWARE, hash, label)
                    .prop("sha256", hash).prop("filename", filename).prop("size", d.size())
                    .prop("family", family(filename)));
            u.edge(ip, EdgeType.DOWNLOADED, malware);
            if (url != null) {
                u.edge(malware, EdgeType.HOSTED_ON, url);
            }
        }
        // both flags accumulate on a node that real and synthetic sessions share
        String origin = s.getProvenance() == Provenance.SYNTHETIC ? "seenSynthetic" : "seenReal";
        u.nodes().forEach(node -> node.prop(origin, true));
        return u;
    }

    /** The same observation always gets the same id, so a retransmission is recognised. */
    private String sessionId(RawEvent e) {
        if (e.getTimestamp() == null) {
            return "S-" + UUID.randomUUID().toString().replace("-", "").substring(0, 16).toUpperCase(Locale.ROOT);
        }
        return StableIds.of("S-", e.getSensorId().trim(), e.getSrcIp().trim(), e.getTimestamp(), e.getSrcPort(),
                e.getDstPort(), e.getCommands(),
                e.getLogins().stream().map(l -> protector.credential(l.username(), l.password()) + l.success()).toList(),
                e.getDownloads(), e.getHttpRequests(), e.getExploit());
    }

    public static String family(String filename) {
        if (filename == null) {
            return "Unknown";
        }
        for (Map.Entry<Pattern, String> f : MALWARE_FAMILIES.entrySet()) {
            if (f.getKey().matcher(filename).find()) {
                return f.getValue();
            }
        }
        return "Unknown";
    }

    static String serviceName(String protocol, Integer port) {
        if (port != null && PORT_SERVICES.containsKey(port)) {
            return PORT_SERVICES.get(port) + (port == 22 || port == 23 || port == 80 || port == 443 ? "" : " :" + port);
        }
        if (protocol != null && !protocol.isBlank()) {
            return protocol.toUpperCase(Locale.ROOT) + (port != null ? " :" + port : "");
        }
        return port != null ? "TCP :" + port : "Unknown";
    }

    private static String host(String url) {
        try {
            return URI.create(url).getHost();
        } catch (Exception ex) {
            return null;
        }
    }

    private static int port(String url) {
        try {
            return url == null ? -1 : URI.create(url).getPort();
        } catch (Exception ex) {
            return -1;
        }
    }

    private static String fileNameOf(String url) {
        if (url == null) {
            return "unknown.bin";
        }
        String path = url.replaceAll("[?#].*$", "");
        int i = path.lastIndexOf('/');
        return i >= 0 && i < path.length() - 1 ? path.substring(i + 1) : path;
    }

    private static String blankTo(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value.trim();
    }
}
