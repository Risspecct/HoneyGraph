package com.tkrcet.honeygraph.correlation.ingest;

import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.correlation.model.TimelineEvent;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Combines two views of one session: events logged after the close event, or the same session split
 * across files. Importing identical data again returns the stored instance unchanged.
 */
public final class SessionMerger {

    private SessionMerger() {
    }

    public static SessionBehavior merge(SessionBehavior stored, SessionBehavior incoming) {
        Set<TimelineEvent> known = new LinkedHashSet<>(stored.events());
        List<TimelineEvent> fresh = incoming.events().stream().filter(e -> !known.contains(e)).toList();
        if (fresh.isEmpty()) {
            return stored;
        }
        List<TimelineEvent> events = new ArrayList<>(stored.events());
        events.addAll(fresh);
        events.sort(Comparator.comparingLong(TimelineEvent::at));

        List<String> commands = events.stream()
                .filter(e -> e.type().equals("cowrie.command.input") && e.detail() != null)
                .map(TimelineEvent::detail).toList();
        List<String> credentials = events.stream()
                .filter(e -> e.type().startsWith("cowrie.login.") && e.detail() != null)
                .map(TimelineEvent::detail).toList();
        int ok = (int) events.stream().filter(e -> e.type().equals("cowrie.login.success")).count();
        int failed = (int) events.stream().filter(e -> e.type().equals("cowrie.login.failed")).count();

        return new SessionBehavior(stored.id(), stored.sourceSessionId(), or(stored.sourceIp(), incoming.sourceIp()),
                or(stored.honeypotIp(), incoming.honeypotIp()), or(stored.sensor(), incoming.sensor()),
                stored.group() != null ? stored.group() : incoming.group(),
                Instant.ofEpochMilli(events.get(0).at()), Instant.ofEpochMilli(events.get(events.size() - 1).at()),
                List.copyOf(events), events.stream().map(TimelineEvent::type).toList(), commands, ok, failed,
                credentials, or(stored.hassh(), incoming.hassh()),
                or(stored.clientVersion(), incoming.clientVersion()),
                union(stored.fileHashes(), incoming.fileHashes()),
                union(stored.downloadUrls(), incoming.downloadUrls()),
                union(stored.destinationIps(), incoming.destinationIps()),
                union(stored.destinationPorts(), incoming.destinationPorts()),
                stored.closed() || incoming.closed(), stored.provenance(), stored.datasetId());
    }

    private static String or(String a, String b) {
        return a != null ? a : b;
    }

    private static <T> List<T> union(List<T> a, List<T> b) {
        LinkedHashSet<T> set = new LinkedHashSet<>(a);
        set.addAll(b);
        return List.copyOf(set);
    }
}
