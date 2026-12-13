package com.tkrcet.honeygraph.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

public class FileStateStore implements StateStore {

    private final Path dir;
    private final AppendLog<SessionBehavior> sessions;
    private final ObjectMapper mapper;

    public FileStateStore(Path dataDir, ObjectMapper mapper) {
        this.dir = dataDir.resolve("state");
        this.mapper = mapper;
        this.sessions = new AppendLog<>(dir.resolve("sessions.jsonl.gz"), SessionBehavior.class, mapper);
    }

    private AppendLog<PairResult> pairs(Provenance.Scope scope) {
        return new AppendLog<>(dir.resolve("pairs-" + scope + ".jsonl.gz"), PairResult.class, mapper);
    }

    @Override
    public void saveSessions(Collection<SessionBehavior> batch) {
        sessions.append(batch);
    }

    @Override
    public void loadSessions(Consumer<SessionBehavior> consumer) {
        sessions.read(consumer);
    }

    @Override
    public void savePairs(Provenance.Scope scope, String runId, List<PairResult> results) {
        pairs(scope).replace(results);
    }

    @Override
    public void loadPairs(Consumer<PairResult> consumer) {
        for (Provenance.Scope scope : Provenance.Scope.values()) {
            pairs(scope).read(consumer);
        }
    }

    @Override
    public synchronized void saveDocument(String name, String json) {
        try {
            Files.createDirectories(dir);
            Path temp = dir.resolve(name + ".json.tmp");
            Files.writeString(temp, json);
            AppendLog.move(temp, dir.resolve(name + ".json"));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public synchronized Optional<String> loadDocument(String name) {
        Path file = dir.resolve(name + ".json");
        try {
            return Files.exists(file) ? Optional.of(Files.readString(file)) : Optional.empty();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public void clear() {
        sessions.delete();
        for (Provenance.Scope scope : Provenance.Scope.values()) {
            pairs(scope).delete();
        }
        if (!Files.isDirectory(dir)) {
            return;
        }
        try (var files = Files.newDirectoryStream(dir, "*.json")) {
            for (Path file : files) {
                Files.delete(file);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
