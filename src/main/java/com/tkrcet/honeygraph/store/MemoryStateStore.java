package com.tkrcet.honeygraph.store;

import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/** Keeps nothing but operational documents, and only for the life of the process. */
public class MemoryStateStore implements StateStore {

    private final Map<String, String> documents = new ConcurrentHashMap<>();

    @Override
    public void saveSessions(Collection<SessionBehavior> sessions) {
    }

    @Override
    public void loadSessions(Consumer<SessionBehavior> consumer) {
    }

    @Override
    public void savePairs(Provenance.Scope scope, String runId, List<PairResult> pairs) {
    }

    @Override
    public void loadPairs(Consumer<PairResult> consumer) {
    }

    @Override
    public void saveDocument(String name, String json) {
        documents.put(name, json);
    }

    @Override
    public Optional<String> loadDocument(String name) {
        return Optional.ofNullable(documents.get(name));
    }

    @Override
    public void clear() {
        documents.clear();
    }
}
