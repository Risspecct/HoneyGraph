package com.tkrcet.honeygraph.dataset;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A background job. Written by the single job thread and read by API threads. */
@JsonIgnoreProperties(ignoreUnknown = true)
@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE)
public class Job {

    public enum Type { IMPORT, ANALYSIS }

    public enum Status { QUEUED, RUNNING, COMPLETED, FAILED }

    public enum Stage { QUEUED, PARSING, INGESTING, CANDIDATES, BASELINE, SCORING, PERSISTING, DONE }

    /** Line numbers and reasons only: file content may contain captured passwords. */
    public record RecordError(long line, String kind, String reason) {
    }

    private static final int MAX_ERRORS_KEPT = 100;

    String id;
    Type type;
    String datasetId;
    String fileName;
    Provenance.Scope scope;
    volatile Status status = Status.QUEUED;
    volatile Stage stage = Stage.QUEUED;
    /** Percentage of the current stage, null when it cannot be measured. */
    volatile Double progress;
    Instant createdAt;
    volatile Instant startedAt;
    volatile Instant finishedAt;

    volatile long records;
    volatile long events;
    volatile long malformedRecords;
    volatile long skippedRecords;
    volatile long sessions;
    volatile long newSessions;
    volatile long updatedSessions;
    volatile long duplicateSessions;
    volatile long lateFragments;
    volatile long openAtEndOfFile;
    volatile long truncatedEvents;
    volatile long sessionsWithoutSourceIp;
    volatile Long candidatePairs;
    volatile Long correlations;

    private final Map<String, Long> errorCounts = new LinkedHashMap<>();
    private final List<RecordError> errorSamples = new ArrayList<>();
    private final List<String> warnings = new ArrayList<>();
    volatile String failure;
    volatile boolean retryable;
    int attempts;

    synchronized void recordError(long line, String kind, String reason) {
        String key = kind + ": " + reason.replaceAll(" near column \\d+", "");
        errorCounts.merge(key, 1L, Long::sum);
        if (errorSamples.size() < MAX_ERRORS_KEPT) {
            errorSamples.add(new RecordError(line, kind, reason));
        }
    }

    synchronized void warn(String message) {
        warnings.add(message);
    }

    /** Clears the outcome of a previous attempt. */
    synchronized void reset() {
        status = Status.QUEUED;
        stage = Stage.QUEUED;
        progress = null;
        startedAt = null;
        finishedAt = null;
        records = events = malformedRecords = skippedRecords = sessions = 0;
        newSessions = updatedSessions = duplicateSessions = lateFragments = 0;
        openAtEndOfFile = truncatedEvents = sessionsWithoutSourceIp = 0;
        candidatePairs = null;
        correlations = null;
        errorCounts.clear();
        errorSamples.clear();
        warnings.clear();
        failure = null;
        retryable = false;
    }

    public String getId() {
        return id;
    }

    public Status getStatus() {
        return status;
    }
}
