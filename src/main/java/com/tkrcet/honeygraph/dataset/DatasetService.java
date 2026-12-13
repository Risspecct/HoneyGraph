package com.tkrcet.honeygraph.dataset;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.analytics.ThreatAnalyticsService;
import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.correlation.CampaignService;
import com.tkrcet.honeygraph.correlation.CorrelationService;
import com.tkrcet.honeygraph.correlation.ingest.CowrieEvent;
import com.tkrcet.honeygraph.correlation.ingest.CowrieJsonlReader;
import com.tkrcet.honeygraph.correlation.ingest.SessionMerger;
import com.tkrcet.honeygraph.correlation.ingest.SessionReconstructor;
import com.tkrcet.honeygraph.correlation.model.AnalysisSummary;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.ingest.IngestionService;
import com.tkrcet.honeygraph.security.CredentialProtector;
import com.tkrcet.honeygraph.service.LiveStreamService;
import com.tkrcet.honeygraph.store.StateStore;
import com.tkrcet.honeygraph.store.StorageBackend;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

/**
 * Dataset uploads and the background jobs that process them. Jobs run one at a time. An import is safe to
 * repeat: sessions have stable ids and are only counted once.
 */
@Service
public class DatasetService {

    private static final Logger log = LoggerFactory.getLogger(DatasetService.class);

    private final CowrieJsonlReader reader;
    private final CredentialProtector credentials;
    private final IngestionService ingestion;
    private final CorrelationService correlations;
    private final CampaignService campaigns;
    private final ThreatAnalyticsService analytics;
    private final LiveStreamService stream;
    private final StateStore store;
    private final ObjectMapper mapper;
    private final HoneyGraphProperties properties;
    private final Path uploads;
    private final Map<String, Dataset> datasets = new LinkedHashMap<>();
    private final Map<String, Job> jobs = new LinkedHashMap<>();
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(20), r -> {
        Thread t = new Thread(r, "dataset-jobs");
        t.setDaemon(true);
        return t;
    });

    public DatasetService(CowrieJsonlReader reader, CredentialProtector credentials, IngestionService ingestion,
                          CorrelationService correlations, CampaignService campaigns, LiveStreamService stream,
                          StateStore store, ObjectMapper mapper, StorageBackend backend,
                          HoneyGraphProperties properties, ThreatAnalyticsService analytics) {
        this.analytics = analytics;
        this.reader = reader;
        this.credentials = credentials;
        this.ingestion = ingestion;
        this.correlations = correlations;
        this.campaigns = campaigns;
        this.stream = stream;
        this.store = store;
        this.mapper = mapper;
        this.properties = properties;
        this.uploads = backend.dataDir().resolve("uploads");
        restore();
    }

    private void restore() {
        try {
            Optional<String> saved = store.loadDocument("datasets");
            if (saved.isPresent()) {
                mapper.readValue(saved.get(), new TypeReference<List<Dataset>>() { })
                        .forEach(d -> datasets.put(d.id(), d));
            }
            Optional<String> savedJobs = store.loadDocument("jobs");
            if (savedJobs.isPresent()) {
                for (Job job : mapper.readValue(savedJobs.get(), new TypeReference<List<Job>>() { })) {
                    if (job.status == Job.Status.RUNNING || job.status == Job.Status.QUEUED) {
                        job.status = Job.Status.FAILED;
                        job.failure = "Interrupted by an application restart";
                        job.retryable = job.type == Job.Type.ANALYSIS || Files.exists(upload(job.datasetId));
                        job.finishedAt = Instant.now();
                    }
                    jobs.put(job.id, job);
                }
            }
        } catch (IOException e) {
            log.error("Import history is unreadable: {}", e.getMessage());
        }
    }

    private Path upload(String datasetId) {
        return uploads.resolve(datasetId + ".data");
    }

    public Job importUpload(MultipartFile file, String user) throws IOException {
        if (file.isEmpty()) {
            throw new IllegalArgumentException("The uploaded file is empty");
        }
        String id = "DS-" + shortId();
        Files.createDirectories(uploads);
        file.transferTo(upload(id));
        return createImport(id, displayName(file.getOriginalFilename()), file.getSize(), user);
    }

    private Job createImport(String datasetId, String name, long size, String user) {
        Job job = newJob(Job.Type.IMPORT);
        job.datasetId = datasetId;
        job.fileName = name;
        job.scope = Provenance.Scope.REAL;
        job.retryable = false;
        synchronized (this) {
            datasets.put(datasetId, new Dataset(datasetId, name, size, null, job.createdAt, user, job.id));
        }
        submit(job);
        return job;
    }

    /** Re-runs correlation over the sessions already stored. */
    public Job analyze(Provenance.Scope scope) {
        synchronized (this) {
            Optional<Job> active = jobs.values().stream()
                    .filter(j -> j.type == Job.Type.ANALYSIS && j.scope == scope
                            && (j.status == Job.Status.QUEUED || j.status == Job.Status.RUNNING))
                    .findFirst();
            if (active.isPresent()) {
                return active.get();
            }
        }
        Job job = newJob(Job.Type.ANALYSIS);
        job.scope = scope;
        submit(job);
        return job;
    }

    public Job retry(String jobId) {
        Job job = job(jobId).orElseThrow(() -> new IllegalArgumentException("Unknown job " + jobId));
        synchronized (job) {
            if (job.status != Job.Status.FAILED || !job.retryable) {
                throw new IllegalStateException("This job cannot be retried");
            }
            if (job.type == Job.Type.IMPORT && !Files.exists(upload(job.datasetId))) {
                throw new IllegalStateException("The uploaded file is no longer available; upload it again");
            }
            job.reset();
        }
        submit(job);
        return job;
    }

    private static Job newJob(Job.Type type) {
        Job job = new Job();
        job.id = "J-" + shortId();
        job.type = type;
        job.createdAt = Instant.now();
        return job;
    }

    private static String shortId() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 12).toUpperCase();
    }

    private static String displayName(String original) {
        String name = original == null ? "dataset.jsonl" : original.replaceAll("^.*[/\\\\]", "");
        name = name.replaceAll("[\\p{Cntrl}]", "");
        return name.length() > 120 ? name.substring(0, 120) : name.isBlank() ? "dataset.jsonl" : name;
    }

    private void submit(Job job) {
        synchronized (this) {
            jobs.put(job.id, job);
        }
        try {
            executor.execute(() -> run(job));
        } catch (RejectedExecutionException e) {
            fail(job, "Too many jobs are waiting; retry later", true);
        }
        save();
    }

    private void run(Job job) {
        job.status = Job.Status.RUNNING;
        job.startedAt = Instant.now();
        job.attempts++;
        save();
        try {
            if (job.type == Job.Type.IMPORT) {
                runImport(job);
            } else {
                runAnalysis(job);
            }
            job.status = Job.Status.COMPLETED;
            job.stage = Job.Stage.DONE;
            job.progress = 100.0;
            job.finishedAt = Instant.now();
            if (job.type == Job.Type.IMPORT) {
                Files.deleteIfExists(upload(job.datasetId));
            }
        } catch (ImportFailure e) {
            fail(job, e.getMessage(), e.retryable);
        } catch (IOException e) {
            log.error("Job {} could not read its input", job.id, e);
            fail(job, "The file could not be read (" + e.getClass().getSimpleName()
                    + "). Check that it is JSON Lines, optionally gzip compressed.", true);
        } catch (OutOfMemoryError e) {
            fail(job, "Out of memory. Start the application with a larger heap (-Xmx) and retry.", true);
        } catch (Exception e) {
            log.error("Job {} failed", job.id, e);
            fail(job, e.getClass().getSimpleName() + ": " + e.getMessage(), true);
        }
        save();
        stream.publish("job", Map.of("id", job.id, "status", job.status));
    }

    private static final class ImportFailure extends RuntimeException {
        private final boolean retryable;

        ImportFailure(String message, boolean retryable) {
            super(message);
            this.retryable = retryable;
        }
    }

    private void fail(Job job, String message, boolean retryable) {
        job.status = Job.Status.FAILED;
        job.failure = message;
        job.retryable = retryable;
        job.finishedAt = Instant.now();
    }

    private void runImport(Job job) throws IOException {
        Path file = upload(job.datasetId);
        long size = Math.max(1, Files.size(file));
        String hash = sha256(file);
        synchronized (this) {
            if (datasets.values().stream()
                    .anyMatch(d -> !d.id().equals(job.datasetId) && hash.equals(d.sha256()))) {
                job.warn("A file with identical content was imported before; known sessions will not be counted twice.");
            }
            datasets.computeIfPresent(job.datasetId, (k, d) -> d.withSha256(hash));
        }

        job.stage = Job.Stage.PARSING;
        Map<String, SessionBehavior> reconstructed = new LinkedHashMap<>();
        SessionReconstructor reconstructor = new SessionReconstructor(credentials, Provenance.IMPORTED, job.datasetId,
                properties.correlation().includeTtyLogHashes(), properties.imports().maxEventsPerSession(),
                session -> {
                    SessionBehavior earlier = reconstructed.get(session.id());
                    if (earlier == null) {
                        reconstructed.put(session.id(), session);
                    } else {
                        // events logged after the close event belong to the same session
                        job.lateFragments++;
                        reconstructed.put(session.id(), SessionMerger.merge(earlier, session));
                    }
                    job.sessions = reconstructed.size();
                });
        job.records = reader.read(file, new CowrieJsonlReader.Listener() {
            @Override
            public void event(CowrieEvent event) {
                job.events++;
                job.records++;
                reconstructor.accept(event);
            }

            @Override
            public void malformed(long line, String reason) {
                job.malformedRecords++;
                job.recordError(line, "Malformed", reason);
            }

            @Override
            public void skipped(long line, String reason) {
                job.skippedRecords++;
                job.recordError(line, "Skipped", reason);
            }
        }, bytes -> job.progress = Math.min(100.0, 100.0 * bytes / size));
        reconstructor.finish();
        job.openAtEndOfFile = reconstructor.openAtEndOfFile();
        job.truncatedEvents = reconstructor.truncatedEvents();
        job.sessions = reconstructed.size();
        if (reconstructed.isEmpty()) {
            throw new ImportFailure("No Cowrie events with a session id, eventid and timestamp were found", false);
        }

        job.stage = Job.Stage.INGESTING;
        job.progress = 0.0;
        List<SessionBehavior> ordered = new ArrayList<>(reconstructed.values());
        ordered.sort(Comparator.comparing(SessionBehavior::firstSeen));
        reconstructed.clear();
        for (int i = 0; i < ordered.size(); i++) {
            SessionBehavior session = ordered.get(i);
            if (session.sourceIp() == null) {
                job.sessionsWithoutSourceIp++;
            }
            switch (ingestion.ingestBehavior(session, false)) {
                case NEW -> job.newSessions++;
                case UPDATED -> job.updatedSessions++;
                case DUPLICATE -> job.duplicateSessions++;
            }
            if ((i & 255) == 0) {
                job.progress = 100.0 * i / ordered.size();
            }
        }
        ordered.clear();
        correlations.flush();
        // computed here so that the first dashboard visit does not wait for graph analytics
        analytics.invalidate();
        analytics.modularity();

        if (job.newSessions + job.updatedSessions == 0 && !correlations.isStale(Provenance.Scope.REAL)) {
            AnalysisSummary current = correlations.analysis(Provenance.Scope.REAL).summary();
            if (current != null) {
                job.warn("No new data: the existing correlation analysis is still current.");
                report(job, current);
                return;
            }
        }
        runAnalysis(job);
    }

    private void runAnalysis(Job job) {
        if (correlations.sessionCount(job.scope) == 0) {
            throw new ImportFailure("There are no " + job.scope.name().toLowerCase() + " sessions to analyse", true);
        }
        AnalysisSummary summary = correlations.analyze(job.scope, (stage, done, total) -> {
            job.stage = Job.Stage.valueOf(stage);
            // only scoring and parsing have a measurable amount of work
            job.progress = job.stage == Job.Stage.SCORING && total > 0 ? 100.0 * done / total : null;
        });
        report(job, summary);
        summary.warnings().forEach(job::warn);
        campaigns.raiseAlerts(job.scope);
    }

    private static void report(Job job, AnalysisSummary summary) {
        job.candidatePairs = summary.candidatePairs();
        job.correlations = summary.correlatedPairs();
    }

    private static String sha256(Path file) throws IOException {
        try (InputStream in = new DigestInputStream(Files.newInputStream(file), MessageDigest.getInstance("SHA-256"))) {
            in.transferTo(java.io.OutputStream.nullOutputStream());
            return HexFormat.of().formatHex(((DigestInputStream) in).getMessageDigest().digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Snapshot of a job as JSON, taken under the job's lock. */
    public JsonNode view(Job job) {
        synchronized (job) {
            return mapper.valueToTree(job);
        }
    }

    public synchronized Optional<Job> job(String id) {
        return Optional.ofNullable(jobs.get(id));
    }

    /** Newest first. */
    public synchronized List<Job> jobs() {
        return jobs.values().stream().sorted(Comparator.comparing((Job j) -> j.createdAt).reversed()).toList();
    }

    public synchronized List<Dataset> datasets() {
        return datasets.values().stream().sorted(Comparator.comparing(Dataset::uploadedAt).reversed()).toList();
    }

    public synchronized Optional<Dataset> dataset(String id) {
        return Optional.ofNullable(datasets.get(id));
    }

    public synchronized boolean busy() {
        return jobs.values().stream().anyMatch(j -> j.status == Job.Status.RUNNING || j.status == Job.Status.QUEUED);
    }

    public synchronized void clear() {
        if (busy()) {
            throw new IllegalStateException("Wait for running jobs to finish");
        }
        datasets.clear();
        jobs.clear();
    }

    /** Persists progress so the history survives a restart. */
    @Scheduled(fixedDelay = 5_000)
    void saveWhileRunning() {
        if (busy()) {
            save();
        }
    }

    public synchronized void save() {
        try {
            store.saveDocument("datasets", mapper.writeValueAsString(datasets.values()));
            List<JsonNode> views = jobs.values().stream().map(this::view).toList();
            store.saveDocument("jobs", mapper.writeValueAsString(views));
        } catch (Exception e) {
            log.error("Could not save the import history: {}", e.getMessage());
        }
    }

    @PreDestroy
    void shutdown() {
        executor.shutdownNow();
    }
}
