package com.tkrcet.honeygraph.correlation.ingest;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.LongConsumer;
import java.util.zip.GZIPInputStream;
import org.springframework.stereotype.Component;

/**
 * Streams a Cowrie JSONL file (optionally gzip compressed) one line at a time. A bad line is reported
 * and skipped; it never aborts the import. Error reports never quote file content, which may hold
 * captured passwords.
 */
@Component
public class CowrieJsonlReader {

    static final int MAX_LINE_CHARS = 1_000_000;

    public interface Listener {
        void event(CowrieEvent event);

        void malformed(long line, String reason);

        void skipped(long line, String reason);
    }

    private final ObjectMapper mapper;

    public CowrieJsonlReader(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    /**
     * @param bytesRead receives the number of bytes of the file consumed so far, for progress reporting
     * @return the number of non-blank lines
     */
    public long read(Path file, Listener listener, LongConsumer bytesRead) throws IOException {
        try (CountingInputStream counter = new CountingInputStream(Files.newInputStream(file));
             Reader reader = new InputStreamReader(decompress(counter), StandardCharsets.UTF_8)) {
            LineSplitter lines = new LineSplitter(reader);
            long number = 0;
            long records = 0;
            for (String line = lines.next(); line != null; line = lines.next()) {
                number++;
                if (lines.overflow) {
                    records++;
                    listener.malformed(number, "Line longer than " + MAX_LINE_CHARS + " characters");
                } else if (!line.isBlank()) {
                    records++;
                    parse(number, line, listener);
                }
                if ((number & 4095) == 0) {
                    bytesRead.accept(counter.count);
                }
            }
            bytesRead.accept(counter.count);
            return records;
        }
    }

    private void parse(long number, String line, Listener listener) {
        CowrieEvent event;
        try {
            String json = number == 1 && line.startsWith("﻿") ? line.substring(1) : line;
            event = CowrieParser.parse(mapper.readTree(json));
        } catch (CowrieParser.SkippedEvent e) {
            listener.skipped(number, e.getMessage());
            return;
        } catch (JsonProcessingException e) {
            int column = e.getLocation() == null ? -1 : e.getLocation().getColumnNr();
            listener.malformed(number, "Invalid JSON" + (column > 0 ? " near column " + column : ""));
            return;
        }
        listener.event(event);
    }

    private static InputStream decompress(InputStream in) throws IOException {
        BufferedInputStream buffered = new BufferedInputStream(in, 1 << 16);
        buffered.mark(2);
        int first = buffered.read();
        int second = buffered.read();
        buffered.reset();
        return first == 0x1f && second == 0x8b ? new GZIPInputStream(buffered, 1 << 16) : buffered;
    }

    /** readLine with a length bound, so a file without newlines cannot exhaust the heap. */
    private static final class LineSplitter {
        private final Reader reader;
        private final char[] buffer = new char[1 << 16];
        private final StringBuilder line = new StringBuilder(1024);
        private int position;
        private int limit;
        boolean overflow;

        LineSplitter(Reader reader) {
            this.reader = reader;
        }

        String next() throws IOException {
            line.setLength(0);
            overflow = false;
            boolean any = false;
            while (true) {
                if (position >= limit) {
                    limit = reader.read(buffer);
                    position = 0;
                    if (limit < 0) {
                        limit = 0;
                        return any ? line.toString() : null;
                    }
                }
                int start = position;
                while (position < limit && buffer[position] != '\n') {
                    position++;
                }
                any = true;
                if (!overflow) {
                    if (line.length() + position - start > MAX_LINE_CHARS) {
                        overflow = true;
                        line.setLength(0);
                    } else {
                        line.append(buffer, start, position - start);
                    }
                }
                if (position < limit) {
                    position++;
                    int end = line.length();
                    if (end > 0 && line.charAt(end - 1) == '\r') {
                        line.setLength(end - 1);
                    }
                    return line.toString();
                }
            }
        }
    }

    private static final class CountingInputStream extends FilterInputStream {
        long count;

        CountingInputStream(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            int b = super.read();
            if (b >= 0) {
                count++;
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = super.read(b, off, len);
            if (n > 0) {
                count += n;
            }
            return n;
        }
    }
}
