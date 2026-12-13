package com.tkrcet.honeygraph.simulator;

import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.dataset.DatasetService;
import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.ingest.IngestionService;
import com.tkrcet.honeygraph.model.RawEvent;
import com.tkrcet.honeygraph.simulator.ThreatScenarios.Origin;
import com.tkrcet.honeygraph.simulator.ThreatScenarios.Payload;
import com.tkrcet.honeygraph.simulator.ThreatScenarios.Scenario;
import com.tkrcet.honeygraph.store.GraphRepository;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Simulates a distributed honeypot network under attack, emitting sensor records through exactly
 * the same ingestion pipeline that real sensors use. Attackers are drawn from persistent pools per
 * threat actor so that recurring attackers, shared malware infrastructure and cross-sensor
 * campaigns emerge naturally in the graph.
 */
@Component
public class AttackSimulator {

    private static final Logger log = LoggerFactory.getLogger(AttackSimulator.class);

    private static final Map<String, List<Integer>> SENSOR_PORTS = Map.of(
            "hp-hyd-ssh", List.of(22, 2222, 23),
            "hp-mum-iot", List.of(23, 2323),
            "hp-fra-web", List.of(80, 443, 8080),
            "hp-vir-smb", List.of(445, 1433, 21),
            "hp-sgp-db", List.of(6379, 3306),
            "hp-sao-ics", List.of(502, 80));
    private static final List<String> SENSORS = List.copyOf(SENSOR_PORTS.keySet());
    private static final Set<Integer> LOGIN_PORTS = Set.of(21, 22, 23, 2222, 2323, 1433, 3306, 6379);
    private static final Map<Integer, String> PROTOCOLS = Map.ofEntries(
            Map.entry(21, "ftp"), Map.entry(22, "ssh"), Map.entry(2222, "ssh"), Map.entry(23, "telnet"),
            Map.entry(2323, "telnet"), Map.entry(80, "http"), Map.entry(8080, "http"), Map.entry(443, "https"),
            Map.entry(445, "smb"), Map.entry(1433, "mssql"), Map.entry(3306, "mysql"), Map.entry(6379, "redis"),
            Map.entry(502, "modbus"));

    private record Attacker(String ip, Origin origin, double lat, double lon) {
    }

    private final IngestionService ingestion;
    private final GraphRepository graph;
    private final HoneyGraphProperties.Simulator config;
    private final Random random = new Random(20240611L);
    private final Map<String, List<Attacker>> pools = new LinkedHashMap<>();
    private final ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "honeypot-simulator");
        t.setDaemon(true);
        return t;
    });
    private final AtomicLong generated = new AtomicLong();
    private volatile ScheduledFuture<?> liveTask;
    private volatile long intervalMs;

    private final CorrelationService correlations;
    private final DatasetService correlationJobs;

    public AttackSimulator(IngestionService ingestion, GraphRepository graph, HoneyGraphProperties properties,
                           CorrelationService correlations, DatasetService correlationJobs) {
        this.correlations = correlations;
        this.correlationJobs = correlationJobs;
        this.ingestion = ingestion;
        this.graph = graph;
        this.config = properties.simulator();
        this.intervalMs = Math.max(200, config.intervalMs());
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        if (!config.enabled()) {
            return;
        }
        if (hasRealData()) {
            log.warn("Real data is present: the simulator will not generate synthetic activity on its own");
            return;
        }
        if (graph.nodeCount() == 0 && config.backfillSessions() > 0) {
            backfill(config.backfillSessions(), Duration.ofHours(24));
            correlationJobs.analyze(Provenance.Scope.SYNTHETIC);
        }
        if (config.autoStart()) {
            start(intervalMs);
        }
    }

    private boolean hasRealData() {
        return correlations.sessionCount(Provenance.Scope.REAL) > 0;
    }

    private void requireEnabled() {
        if (!config.enabled()) {
            throw new IllegalStateException(
                    "The simulator is disabled. Set honeygraph.simulator.enabled=true (HONEYGRAPH_SIMULATOR=true).");
        }
    }

    /** Generates historical sessions spread over the given window (with a day/night activity curve). */
    public synchronized int backfill(int sessions, Duration window) {
        requireEnabled();
        Instant now = Instant.now();
        List<Instant> times = new ArrayList<>(sessions);
        long span = window.toSeconds();
        while (times.size() < sessions) {
            long offset = (long) (random.nextDouble() * span);
            Instant t = now.minusSeconds(offset);
            double hour = (t.getEpochSecond() / 3600.0) % 24;
            double activity = 0.55 + 0.45 * Math.sin((hour - 6) / 24 * 2 * Math.PI); // diurnal curve
            if (random.nextDouble() < activity) {
                times.add(t);
            }
        }
        times.sort(null);
        for (Instant t : times) {
            ingestion.ingest(next(t), false);
            generated.incrementAndGet();
        }
        log.info("Simulator back-filled {} historical honeypot sessions", sessions);
        return sessions;
    }

    public synchronized void start(long everyMs) {
        requireEnabled();
        stop();
        intervalMs = Math.max(200, everyMs);
        liveTask = executor.scheduleWithFixedDelay(this::tick, 500, intervalMs, TimeUnit.MILLISECONDS);
        log.info("Simulator streaming live attacks every ~{} ms", intervalMs);
    }

    public synchronized void stop() {
        if (liveTask != null) {
            liveTask.cancel(false);
            liveTask = null;
        }
    }

    public boolean isRunning() {
        return liveTask != null && !liveTask.isCancelled();
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", config.enabled());
        m.put("running", isRunning());
        m.put("intervalMs", intervalMs);
        m.put("generated", generated.get());
        m.put("scenarios", ThreatScenarios.ALL.stream().map(Scenario::name).toList());
        return m;
    }

    /** Fires a burst of live sessions at once (useful in demos to trigger campaign alerts). */
    public int burst(int count) {
        requireEnabled();
        int n = Math.min(Math.max(count, 1), 500);
        executor.execute(() -> {
            for (int i = 0; i < n; i++) {
                emitLive();
            }
        });
        return n;
    }

    private void tick() {
        try {
            emitLive();
            if (random.nextDouble() < 0.12) { // occasional mini-bursts from the same botnet
                for (int i = 0; i < 2 + random.nextInt(4); i++) {
                    emitLive();
                }
            }
        } catch (Exception e) {
            log.warn("Simulator tick failed: {}", e.getMessage());
        }
    }

    private void emitLive() {
        synchronized (this) {
            ingestion.ingest(next(Instant.now()), true);
        }
        generated.incrementAndGet();
    }

    // ------------------------------------------------------------------ generation

    RawEvent next(Instant at) {
        Scenario sc = pickScenario();
        Attacker attacker = pickAttacker(sc);

        String sensor = random.nextDouble() < 0.15 ? pick(SENSORS) : pick(sc.targets());
        List<Integer> sensorPorts = SENSOR_PORTS.get(sensor);
        List<Integer> usable = sc.ports().stream().filter(sensorPorts::contains).toList();
        int port = usable.isEmpty() ? pick(sensorPorts) : pick(usable);

        RawEvent e = new RawEvent();
        e.setSensorId(sensor);
        e.setTimestamp(at);
        e.setSrcIp(attacker.ip());
        e.setSrcPort(1024 + random.nextInt(64000));
        e.setDstPort(port);
        e.setProtocol(PROTOCOLS.getOrDefault(port, "tcp"));
        e.setCountry(attacker.origin().country());
        e.setCountryCode(attacker.origin().countryCode());
        e.setLat(attacker.lat());
        e.setLon(attacker.lon());
        e.setAsn(attacker.origin().asn());
        e.setAsnOrg(attacker.origin().asnOrg());
        e.setClientVersion(sc.clientVersion());
        e.setProvenance(Provenance.SYNTHETIC);
        // a stable made-up fingerprint per synthetic tool
        e.setHassh(sc.clientVersion() == null ? null
                : sha256("synthetic-hassh|" + sc.name() + sc.clientVersion()).substring(0, 32));
        e.setDurationSec(Math.round((0.5 + random.nextDouble() * 90) * 10) / 10.0);

        boolean scannerOnly = sc.name().startsWith("Internet-wide") && random.nextDouble() < 0.7;
        if (scannerOnly) {
            return e;
        }

        boolean success = false;
        if (LOGIN_PORTS.contains(port) && !sc.credentials().isEmpty()) {
            int attempts = sc.minLogins() + random.nextInt(Math.max(1, sc.maxLogins() - sc.minLogins() + 1));
            if (random.nextDouble() < 0.08) {
                attempts += 25 + random.nextInt(40); // occasional heavy brute force
            }
            success = random.nextDouble() < sc.successRate();
            List<RawEvent.Login> logins = new ArrayList<>();
            for (int i = 0; i < attempts; i++) {
                String cred = random.nextDouble() < 0.7 ? pick(sc.credentials()) : pick(ThreatScenarios.COMMON_CREDS);
                String[] p = cred.split(":", 2);
                boolean last = i == attempts - 1;
                logins.add(new RawEvent.Login(p[0], p.length > 1 ? p[1] : "", last && success));
            }
            e.setLogins(logins);
        }

        boolean exploited = false;
        if (!sc.httpRequests().isEmpty() && (port == 80 || port == 443 || port == 8080)) {
            int n = 1 + random.nextInt(4);
            List<String> reqs = new ArrayList<>();
            String host = sc.distributionHosts().isEmpty() ? "198.51.100.7" : pick(sc.distributionHosts());
            for (int i = 0; i < n; i++) {
                reqs.add(pick(sc.httpRequests()).replace("{host}", host));
            }
            e.setHttpRequests(reqs);
        }
        if (!sc.exploits().isEmpty() && random.nextDouble() < 0.55) {
            e.setExploit(pick(sc.exploits()));
            exploited = true;
        }

        boolean deliver = (success || exploited) && !sc.payloads().isEmpty() && random.nextDouble() < sc.payloadRate();
        if (deliver) {
            String host = pick(sc.distributionHosts());
            Payload payload = pick(sc.payloads());
            // some distribution servers listen on a fixed non-standard port
            String hostPort = Math.abs(host.hashCode()) % 3 == 0 ? ":" + (8000 + Math.abs(host.hashCode()) % 900) : "";
            String url = "http://" + host + hostPort + payload.path() + payload.filename();
            // most samples are identical across a campaign; some are re-packed variants
            String variant = random.nextDouble() < 0.12 ? "#v" + random.nextInt(3) : "";
            e.setDownloads(List.of(new RawEvent.Download(url, sha256(sc.name() + payload.filename() + variant),
                    payload.filename(), 40_000L + random.nextInt(2_000_000))));
            if (success) {
                List<String> commands = new ArrayList<>();
                for (List<String> script : sc.commandScripts()) {
                    for (String c : script) {
                        commands.add(c.replace("{host}", host).replace("{path}", payload.path()).replace("{file}", payload.filename()));
                    }
                }
                e.setCommands(commands);
            }
        } else if (success && !sc.commandScripts().isEmpty()) {
            e.setCommands(new ArrayList<>(sc.commandScripts().get(0))); // reconnaissance only
        }
        return e;
    }

    private Scenario pickScenario() {
        int total = ThreatScenarios.ALL.stream().mapToInt(Scenario::weight).sum();
        int r = random.nextInt(total);
        for (Scenario s : ThreatScenarios.ALL) {
            r -= s.weight();
            if (r < 0) {
                return s;
            }
        }
        return ThreatScenarios.ALL.get(0);
    }

    private Attacker pickAttacker(Scenario sc) {
        List<Attacker> pool = pools.computeIfAbsent(sc.name(), k -> new ArrayList<>());
        // grow the pool gradually; returning attackers are drawn with a heavy-tailed preference
        if (pool.size() < sc.poolSize() && (pool.isEmpty() || random.nextDouble() < 0.35)) {
            Origin o = pick(sc.origins());
            String ip = o.prefix() + "." + random.nextInt(256) + "." + (1 + random.nextInt(254));
            pool.add(new Attacker(ip, o, o.lat() + random.nextGaussian() * 1.2, o.lon() + random.nextGaussian() * 1.2));
        }
        int idx = (int) Math.floor(Math.pow(random.nextDouble(), 1.8) * pool.size());
        return pool.get(Math.min(idx, pool.size() - 1));
    }

    private <T> T pick(List<T> list) {
        return list.get(random.nextInt(list.size()));
    }

    private static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    @PreDestroy
    void shutdown() {
        executor.shutdownNow();
    }
}
