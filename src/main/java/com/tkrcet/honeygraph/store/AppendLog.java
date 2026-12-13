package com.tkrcet.honeygraph.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.function.Consumer;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Gzip compressed JSON-lines file. Each append adds one gzip member. A tail torn by a crash is detected
 * on read; the readable records are kept and the file is rewritten so later appends stay readable.
 */
public final class AppendLog<T> {

    private static final Logger log = LoggerFactory.getLogger(AppendLog.class);

    private final Path file;
    private final Class<T> type;
    private final ObjectMapper mapper;

    public AppendLog(Path file, Class<T> type, ObjectMapper mapper) {
        this.file = file;
        this.type = type;
        this.mapper = mapper;
    }

    public synchronized void append(Collection<? extends T> records) {
        if (records.isEmpty()) {
            return;
        }
        try {
            Files.createDirectories(file.getParent());
            try (OutputStream out = Files.newOutputStream(file, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                write(out, records);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write " + file, e);
        }
    }

    /** Atomically replaces the whole content. */
    public synchronized void replace(Collection<? extends T> records) {
        try {
            Files.createDirectories(file.getParent());
            Path temp = file.resolveSibling(file.getFileName() + ".tmp");
            try (OutputStream out = Files.newOutputStream(temp)) {
                write(out, records);
            }
            move(temp, file);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write " + file, e);
        }
    }

    static void move(Path from, Path to) throws IOException {
        try {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private void write(OutputStream out, Collection<? extends T> records) throws IOException {
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new GZIPOutputStream(out, 1 << 16), StandardCharsets.UTF_8))) {
            for (T record : records) {
                writer.write(mapper.writeValueAsString(record));
                writer.write('\n');
            }
        }
    }

    public synchronized void read(Consumer<T> consumer) {
        if (!Files.exists(file)) {
            return;
        }
        List<T> readable = new ArrayList<>();
        boolean damaged = false;
        try (InputStream in = Files.newInputStream(file);
             BufferedReader reader = new BufferedReader(
                     new InputStreamReader(new GZIPInputStream(in, 1 << 16), StandardCharsets.UTF_8))) {
            for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                readable.add(mapper.readValue(line, type));
            }
        } catch (IOException e) {
            damaged = true;
            log.error("{} is damaged after {} records ({}); keeping the readable part", file, readable.size(),
                    e.getClass().getSimpleName());
        }
        if (damaged) {
            try {
                Files.copy(file, file.resolveSibling(file.getFileName() + ".damaged"),
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                log.warn("Could not keep a copy of the damaged file: {}", e.getMessage());
            }
            replace(readable);
        }
        readable.forEach(consumer);
    }

    public boolean exists() {
        return Files.exists(file);
    }

    public synchronized void delete() {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot delete " + file, e);
        }
    }
}
