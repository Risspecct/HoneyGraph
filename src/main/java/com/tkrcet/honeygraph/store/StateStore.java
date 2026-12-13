package com.tkrcet.honeygraph.store;

import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

/** Durable state other than the entity graph: session behaviour, correlations and operational records. */
public interface StateStore {

    /** Inserts or updates sessions by id. */
    void saveSessions(Collection<SessionBehavior> sessions);

    /** Streams stored sessions; a later record for the same id supersedes an earlier one. */
    void loadSessions(Consumer<SessionBehavior> consumer);

    /** Replaces every evaluated pair of the scope. */
    void savePairs(Provenance.Scope scope, String runId, List<PairResult> pairs);

    void loadPairs(Consumer<PairResult> consumer);

    void saveDocument(String name, String json);

    Optional<String> loadDocument(String name);

    void clear();
}
