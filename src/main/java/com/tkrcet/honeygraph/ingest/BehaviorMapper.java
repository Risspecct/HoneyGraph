package com.tkrcet.honeygraph.ingest;

import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.correlation.model.TimelineEvent;
import com.tkrcet.honeygraph.model.AttackSession;
import com.tkrcet.honeygraph.model.RawEvent;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/** Converts between reconstructed sessions and the entity-graph pipeline's session records. */
@Component
public class BehaviorMapper {

    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    /** Prepares an imported session for normalisation into the entity graph. */
    public RawEvent toRawEvent(SessionBehavior b, String sensorId) {
        RawEvent e = new RawEvent();
        e.setSensorId(sensorId);
        e.setSensorType("cowrie");
        e.setSrcIp(b.sourceIp());
        e.setTimestamp(b.firstSeen());
        e.setProvenance(b.provenance());
        e.setDatasetId(b.datasetId());
        int port = honeypotPort(b);
        e.setDstPort(port);
        e.setProtocol(port == 23 || port == 2323 ? "telnet" : "ssh");
        e.setClientVersion(b.clientVersion());
        e.setHassh(b.hassh());
        e.setDurationSec((b.lastSeen().toEpochMilli() - b.firstSeen().toEpochMilli()) / 1000.0);
        e.setCommands(new ArrayList<>(b.commandSequence()));
        List<RawEvent.Login> logins = new ArrayList<>();
        for (int i = 0; i < b.loginFailureCount(); i++) {
            logins.add(new RawEvent.Login("", "", false));
        }
        for (int i = 0; i < b.loginSuccessCount(); i++) {
            logins.add(new RawEvent.Login("", "", true));
        }
        e.setLogins(logins);
        e.setProtectedCredentials(b.credentials());
        e.setDownloads(downloads(b));
        return e;
    }

    private static int honeypotPort(SessionBehavior b) {
        for (TimelineEvent event : b.events()) {
            if (event.type().equals("cowrie.session.connect") && event.detail() != null) {
                int colon = event.detail().lastIndexOf(':');
                if (colon >= 0) {
                    try {
                        return Integer.parseInt(event.detail().substring(colon + 1));
                    } catch (NumberFormatException ignored) {
                        // the detail is not an address:port pair
                    }
                }
            }
        }
        return 22;
    }

    /** Files and URLs of a session. A hash is only ever one the honeypot computed over real content. */
    private static List<RawEvent.Download> downloads(SessionBehavior b) {
        Set<RawEvent.Download> found = new LinkedHashSet<>();
        Set<String> hashes = new LinkedHashSet<>(b.fileHashes());
        Set<String> urls = new LinkedHashSet<>(b.downloadUrls());
        for (TimelineEvent event : b.events()) {
            if (!event.type().startsWith("cowrie.session.file_") || event.detail() == null) {
                continue;
            }
            String detail = event.detail();
            int arrow = detail.lastIndexOf(" -> ");
            String url = arrow >= 0 ? detail.substring(0, arrow) : null;
            String tail = arrow >= 0 ? detail.substring(arrow + 4) : detail;
            String hash = SHA256.matcher(tail).matches() ? tail : null;
            if (url == null && hash == null && urls.contains(detail)) {
                url = detail;
            }
            if (url != null || hash != null) {
                found.add(new RawEvent.Download(url, hash, null, null));
                hashes.remove(hash);
                urls.remove(url);
            }
        }
        urls.forEach(u -> found.add(new RawEvent.Download(u, null, null, null)));
        return new ArrayList<>(found);
    }

    /** Behaviour of a session submitted as one record by a sensor or the simulator. */
    public SessionBehavior fromRawEvent(RawEvent e, AttackSession s) {
        Instant start = s.getTimestamp();
        long at = start.toEpochMilli();
        long step = 1;
        List<TimelineEvent> events = new ArrayList<>();
        events.add(new TimelineEvent(at, "cowrie.session.connect",
                e.getDstPort() != null ? "port:" + e.getDstPort() : null));
        if (e.getClientVersion() != null) {
            events.add(new TimelineEvent(at + step++, "cowrie.client.version", e.getClientVersion()));
        }
        if (e.getHassh() != null) {
            events.add(new TimelineEvent(at + step++, "cowrie.client.kex", e.getHassh()));
        }
        int ok = 0;
        int failed = 0;
        for (int i = 0; i < e.getLogins().size(); i++) {
            boolean success = e.getLogins().get(i).success();
            ok += success ? 1 : 0;
            failed += success ? 0 : 1;
            events.add(new TimelineEvent(at + step++, success ? "cowrie.login.success" : "cowrie.login.failed",
                    i < s.getCredentials().size() ? s.getCredentials().get(i) : null));
        }
        for (String command : s.getCommands()) {
            events.add(new TimelineEvent(at + step++, "cowrie.command.input", command));
        }
        Set<String> hashes = new LinkedHashSet<>();
        Set<String> urls = new LinkedHashSet<>();
        for (RawEvent.Download d : s.getDownloads()) {
            String hash = d.sha256() == null || d.sha256().isBlank() ? null : d.sha256().toLowerCase(Locale.ROOT);
            if (hash != null) {
                hashes.add(hash);
            }
            if (d.url() != null && !d.url().isBlank()) {
                urls.add(d.url());
            }
            events.add(new TimelineEvent(at + step++, "cowrie.session.file_download",
                    d.url() != null && hash != null ? d.url() + " -> " + hash : d.url() != null ? d.url() : hash));
        }
        long durationMs = e.getDurationSec() == null ? step : Math.max(step, Math.round(e.getDurationSec() * 1000));
        events.add(new TimelineEvent(at + durationMs, "cowrie.session.closed", null));
        return new SessionBehavior(s.getId(), s.getId(), s.getSrcIp(), null, s.getHoneypotId(), null, start,
                Instant.ofEpochMilli(at + durationMs), List.copyOf(events),
                events.stream().map(TimelineEvent::type).toList(), List.copyOf(s.getCommands()), ok, failed,
                List.copyOf(s.getCredentials()), e.getHassh(), e.getClientVersion(), List.copyOf(hashes),
                List.copyOf(urls), List.of(),
                e.getDstPort() == null ? List.of() : List.of(e.getDstPort()), true, s.getProvenance(),
                s.getDatasetId());
    }
}
