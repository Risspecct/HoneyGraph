package com.tkrcet.honeygraph.correlation.ingest;

import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.correlation.model.TimelineEvent;
import com.tkrcet.honeygraph.security.CredentialProtector;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Rebuilds sessions from an event stream. Events of different sessions may be interleaved; a session is
 * emitted when {@code cowrie.session.closed} arrives, and anything still open is emitted at end of file.
 * Only the compact features of open sessions are held in memory, never the raw events. Not thread safe.
 */
public final class SessionReconstructor {

    public static final String CLOSED = "cowrie.session.closed";
    private static final int MAX_DETAIL = 2_000;

    private final CredentialProtector credentials;
    private final Provenance provenance;
    private final String datasetId;
    private final boolean includeTtyLogHashes;
    private final int maxEventsPerSession;
    private final Consumer<SessionBehavior> sink;
    private final Map<String, Accumulator> open = new LinkedHashMap<>();
    private final Map<String, String> pool = new HashMap<>();
    private long truncatedEvents;
    private long openAtEndOfFile;

    public SessionReconstructor(CredentialProtector credentials, Provenance provenance, String datasetId,
                                boolean includeTtyLogHashes, int maxEventsPerSession, Consumer<SessionBehavior> sink) {
        this.credentials = credentials;
        this.provenance = provenance;
        this.datasetId = datasetId;
        this.includeTtyLogHashes = includeTtyLogHashes;
        this.maxEventsPerSession = maxEventsPerSession;
        this.sink = sink;
    }

    public void accept(CowrieEvent e) {
        String key = (e.sensor() == null ? "" : e.sensor()) + '\u0000' + e.session();
        Accumulator a = open.computeIfAbsent(key, k -> new Accumulator(e.session()));
        a.add(e);
        if (CLOSED.equals(e.eventId())) {
            open.remove(key);
            a.closed = true;
            sink.accept(a.build());
        }
    }

    /** Emits every session that never received a close event. */
    public void finish() {
        openAtEndOfFile += open.size();
        open.values().forEach(a -> sink.accept(a.build()));
        open.clear();
    }

    public int openSessions() {
        return open.size();
    }

    public long openAtEndOfFile() {
        return openAtEndOfFile;
    }

    public long truncatedEvents() {
        return truncatedEvents;
    }

    /** Shares one instance of each frequently repeated string. */
    private String intern(String value) {
        if (value == null || value.length() > 512) {
            return value;
        }
        String existing = pool.get(value);
        if (existing != null) {
            return existing;
        }
        if (pool.size() < 500_000) {
            pool.put(value, value);
        }
        return value;
    }

    private static String clip(String value) {
        return value == null || value.length() <= MAX_DETAIL ? value : value.substring(0, MAX_DETAIL);
    }

    private record Entry(TimelineEvent event, String command, String credential, String hassh, String version,
                         String hash, String url, String dstIp, Integer dstPort, String srcIp, String honeypotIp,
                         String sensor, Integer group) {
    }

    private final class Accumulator {
        private final String sessionId;
        private final List<Entry> entries = new ArrayList<>(12);
        private boolean closed;

        Accumulator(String sessionId) {
            this.sessionId = sessionId;
        }

        void add(CowrieEvent e) {
            if (entries.size() >= maxEventsPerSession && !CLOSED.equals(e.eventId())) {
                truncatedEvents++;
                return;
            }
            String type = intern(e.eventId());
            boolean login = type.equals("cowrie.login.success") || type.equals("cowrie.login.failed");
            String command = type.equals("cowrie.command.input") && e.input() != null && !e.input().isBlank()
                    ? intern(clip(credentials.redactCommand(e.input()))) : null;
            String credential = login ? intern(credentials.credential(e.username(), e.password())) : null;
            // cowrie.log.* carries the hash of the terminal recording, which is not a file the attacker handled
            boolean ttyLog = type.startsWith("cowrie.log.");
            String hash = e.shasum() != null && (includeTtyLogHashes || !ttyLog)
                    ? intern(e.shasum().toLowerCase(Locale.ROOT)) : null;
            String url = intern(clip(e.url()));
            String hassh = intern(e.hassh());
            String version = intern(clip(e.version()));
            String detail = command != null ? command
                    : credential != null ? credential
                    : url != null ? (hash != null ? url + " -> " + hash : url)
                    : hash != null ? hash
                    : hassh != null ? hassh
                    : version != null ? version
                    : e.dstIp() != null ? intern(e.dstIp() + (e.dstPort() != null ? ":" + e.dstPort() : "")) : null;
            entries.add(new Entry(new TimelineEvent(e.at(), type, detail), command, credential, hassh, version, hash,
                    url, intern(e.dstIp()), e.dstPort(), intern(e.srcIp()), intern(e.honeypotIp()),
                    intern(e.sensor()), e.group()));
        }

        SessionBehavior build() {
            // stable sort: events sharing a timestamp keep their file order
            entries.sort(Comparator.comparingLong(x -> x.event().at()));
            List<TimelineEvent> events = new ArrayList<>(entries.size());
            List<String> eventSequence = new ArrayList<>(entries.size());
            List<String> commands = new ArrayList<>();
            List<String> creds = new ArrayList<>();
            Set<String> hashes = new LinkedHashSet<>();
            Set<String> urls = new LinkedHashSet<>();
            Set<String> ips = new LinkedHashSet<>();
            Set<Integer> ports = new LinkedHashSet<>();
            int ok = 0;
            int failed = 0;
            String srcIp = null;
            String honeypotIp = null;
            String sensor = null;
            String hassh = null;
            String version = null;
            Integer group = null;
            for (Entry x : entries) {
                events.add(x.event());
                eventSequence.add(x.event().type());
                if (x.command() != null) {
                    commands.add(x.command());
                }
                if (x.credential() != null) {
                    creds.add(x.credential());
                    if (x.event().type().endsWith("success")) {
                        ok++;
                    } else {
                        failed++;
                    }
                }
                include(hashes, x.hash());
                include(urls, x.url());
                include(ips, x.dstIp());
                if (x.dstPort() != null) {
                    ports.add(x.dstPort());
                }
                srcIp = first(srcIp, x.srcIp());
                honeypotIp = first(honeypotIp, x.honeypotIp());
                sensor = first(sensor, x.sensor());
                hassh = first(hassh, x.hassh());
                version = first(version, x.version());
                group = group != null ? group : x.group();
            }
            return new SessionBehavior(StableIds.session(sensor, honeypotIp, sessionId), sessionId, srcIp, honeypotIp,
                    sensor, group, Instant.ofEpochMilli(events.get(0).at()),
                    Instant.ofEpochMilli(events.get(events.size() - 1).at()), List.copyOf(events),
                    List.copyOf(eventSequence), List.copyOf(commands), ok, failed, List.copyOf(creds), hassh, version,
                    List.copyOf(hashes), List.copyOf(urls), List.copyOf(ips), List.copyOf(ports), closed, provenance,
                    datasetId);
        }
    }

    private static void include(Set<String> set, String value) {
        if (value != null) {
            set.add(value);
        }
    }

    private static String first(String current, String candidate) {
        return current != null ? current : candidate;
    }
}
