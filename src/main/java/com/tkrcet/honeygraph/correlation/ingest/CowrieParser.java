package com.tkrcet.honeygraph.correlation.ingest;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoField;

/**
 * Reads both the standard Cowrie field {@code timestamp} (ISO-8601) and the exported form {@code ts}
 * ({@code yyyy-MM-dd HH:mm:ss.SSSSSS}, taken as UTC).
 */
public final class CowrieParser {

    private static final DateTimeFormatter LOCAL = new DateTimeFormatterBuilder()
            .appendPattern("yyyy-MM-dd HH:mm:ss")
            .optionalStart().appendFraction(ChronoField.NANO_OF_SECOND, 1, 9, true).optionalEnd()
            .toFormatter();

    private CowrieParser() {
    }

    /** Thrown for valid JSON that cannot be attributed to a session. */
    public static final class SkippedEvent extends RuntimeException {
        public SkippedEvent(String reason) {
            super(reason, null, false, false);
        }
    }

    public static CowrieEvent parse(JsonNode n) {
        if (n == null || !n.isObject()) {
            throw new SkippedEvent("Record is not a JSON object");
        }
        String session = text(n, "session");
        if (session == null) {
            throw new SkippedEvent("Missing session id");
        }
        String eventId = text(n, "eventid");
        if (eventId == null) {
            throw new SkippedEvent("Missing eventid");
        }
        String ts = text(n, "ts") != null ? text(n, "ts") : text(n, "timestamp");
        if (ts == null) {
            throw new SkippedEvent("Missing timestamp");
        }
        return new CowrieEvent(timestamp(ts), eventId, session, text(n, "sensor"), integer(n, "group"),
                text(n, "src_ip"), text(n, "honeypot_ip"), text(n, "dst_ip"), integer(n, "dst_port"),
                text(n, "username"), raw(n, "password"), text(n, "input"), text(n, "url"), text(n, "shasum"),
                text(n, "hassh"), text(n, "version"));
    }

    static long timestamp(String value) {
        try {
            if (value.length() > 10 && value.charAt(10) == ' ') {
                return LocalDateTime.parse(value, LOCAL).toInstant(ZoneOffset.UTC).toEpochMilli();
            }
            if (value.endsWith("Z")) {
                return Instant.parse(value).toEpochMilli();
            }
            if (value.indexOf('+', 10) > 0 || value.lastIndexOf('-') > 10) {
                return OffsetDateTime.parse(value).toInstant().toEpochMilli();
            }
            return LocalDateTime.parse(value).toInstant(ZoneOffset.UTC).toEpochMilli();
        } catch (DateTimeParseException e) {
            throw new SkippedEvent("Unreadable timestamp");
        }
    }

    private static String text(JsonNode n, String field) {
        String v = raw(n, field);
        return v == null || v.isBlank() ? null : v;
    }

    private static String raw(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v == null || v.isNull() || v.isContainerNode() ? null : v.asText();
    }

    private static Integer integer(JsonNode n, String field) {
        JsonNode v = n.get(field);
        if (v == null || v.isNull()) {
            return null;
        }
        if (v.isNumber()) {
            return v.intValue();
        }
        try {
            return Integer.valueOf(v.asText().trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
