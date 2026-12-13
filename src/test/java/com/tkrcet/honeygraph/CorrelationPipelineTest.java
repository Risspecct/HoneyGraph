package com.tkrcet.honeygraph;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.correlation.CandidateGenerator;
import com.tkrcet.honeygraph.correlation.CorrelationEngine;
import com.tkrcet.honeygraph.correlation.ScoringModel;
import com.tkrcet.honeygraph.correlation.SimilarityCalculator;
import com.tkrcet.honeygraph.correlation.ingest.CowrieEvent;
import com.tkrcet.honeygraph.correlation.ingest.CowrieJsonlReader;
import com.tkrcet.honeygraph.correlation.ingest.SessionMerger;
import com.tkrcet.honeygraph.correlation.ingest.SessionReconstructor;
import com.tkrcet.honeygraph.correlation.model.CandidateSignal;
import com.tkrcet.honeygraph.correlation.model.ComparisonState;
import com.tkrcet.honeygraph.correlation.model.CorrelationCategory;
import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.correlation.model.Similarity;
import com.tkrcet.honeygraph.security.CredentialProtector;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CorrelationPipelineTest {

    private final CredentialProtector protector = new CredentialProtector("test-pepper");
    private final CowrieJsonlReader reader = new CowrieJsonlReader(new ObjectMapper());
    private final SimilarityCalculator calculator = new SimilarityCalculator();

    private static final class Collected implements CowrieJsonlReader.Listener {
        final List<CowrieEvent> events = new ArrayList<>();
        final List<String> malformed = new ArrayList<>();
        final List<String> skipped = new ArrayList<>();

        @Override
        public void event(CowrieEvent event) {
            events.add(event);
        }

        @Override
        public void malformed(long line, String reason) {
            malformed.add(line + " " + reason);
        }

        @Override
        public void skipped(long line, String reason) {
            skipped.add(line + " " + reason);
        }
    }

    private List<SessionBehavior> reconstruct(Path file) throws IOException {
        List<SessionBehavior> sessions = new ArrayList<>();
        SessionReconstructor r = new SessionReconstructor(protector, Provenance.IMPORTED, "DS-1", false, 20_000,
                sessions::add);
        Collected collected = new Collected();
        reader.read(file, collected, bytes -> { });
        collected.events.forEach(r::accept);
        r.finish();
        return sessions;
    }

    private static String event(String session, String eventId, String time, String extra) {
        return "{\"session\":\"" + session + "\",\"eventid\":\"" + eventId + "\",\"sensor\":\"s1\",\"ts\":\"2025-06-27 "
                + time + ".000000\"" + (extra.isEmpty() ? "" : "," + extra) + "}";
    }

    @Test
    void rebuildsInterleavedSessionsAndFinalisesAtEndOfFile(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("events.jsonl");
        Files.write(file, List.of(
                event("a", "cowrie.session.connect", "10:00:00", "\"src_ip\":\"1.1.1.1\",\"dst_port\":2222"),
                event("b", "cowrie.session.connect", "10:00:01", "\"src_ip\":\"2.2.2.2\""),
                event("a", "cowrie.command.input", "10:00:03", "\"input\":\"whoami\""),
                // written late but earlier in time: the sequence follows timestamps
                event("a", "cowrie.login.success", "10:00:02", "\"username\":\"root\",\"password\":\"hunter2\""),
                "{not json",
                "{\"eventid\":\"cowrie.command.input\"}",
                "",
                event("a", "cowrie.session.closed", "10:00:04", ""),
                event("b", "cowrie.command.input", "10:00:05", "\"input\":\"ls\"")));
        Collected collected = new Collected();
        reader.read(file, collected, bytes -> { });
        assertThat(collected.malformed).singleElement().asString().startsWith("5 Invalid JSON");
        assertThat(collected.skipped).singleElement().asString().contains("Missing session id");

        List<SessionBehavior> sessions = reconstruct(file);
        assertThat(sessions).extracting(SessionBehavior::sourceSessionId).containsExactly("a", "b");
        SessionBehavior a = sessions.get(0);
        assertThat(a.closed()).isTrue();
        assertThat(a.eventSequence()).containsExactly("cowrie.session.connect", "cowrie.login.success",
                "cowrie.command.input", "cowrie.session.closed");
        assertThat(a.commandSequence()).containsExactly("whoami");
        assertThat(a.loginSuccess()).isTrue();
        assertThat(a.loginFailure()).isFalse();
        assertThat(a.destinationPorts()).containsExactly(2222);
        assertThat(sessions.get(1).closed()).isFalse();
        assertThat(a.toString()).doesNotContain("hunter2");
        assertThat(a.credentials()).singleElement().asString().startsWith("root / pw#");
    }

    @Test
    void extractsEveryFeatureAndKeepsTerminalLogHashesOutOfFileHashes(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("events.jsonl");
        Files.write(file, List.of(
                event("a", "cowrie.client.version", "10:00:00", "\"version\":\"SSH-2.0-Go\""),
                event("a", "cowrie.client.kex", "10:00:01", "\"hassh\":\"abc\""),
                event("a", "cowrie.session.file_download", "10:00:02",
                        "\"url\":\"http://x/y\",\"shasum\":\"AA11\""),
                event("a", "cowrie.session.file_download", "10:00:03",
                        "\"url\":\"http://x/y\",\"shasum\":\"aa11\""),
                event("a", "cowrie.direct-tcpip.request", "10:00:04", "\"dst_ip\":\"9.9.9.9\",\"dst_port\":443"),
                event("a", "cowrie.log.closed", "10:00:05", "\"shasum\":\"ttyhash\"")));
        SessionBehavior s = reconstruct(file).get(0);
        assertThat(s.hassh()).isEqualTo("abc");
        assertThat(s.clientVersion()).isEqualTo("SSH-2.0-Go");
        assertThat(s.fileHashes()).containsExactly("aa11");
        assertThat(s.downloadUrls()).containsExactly("http://x/y");
        assertThat(s.destinationIps()).containsExactly("9.9.9.9");
        assertThat(s.destinationPorts()).containsExactly(443);
    }

    @Test
    void readsGzipAndGivesStableIdsAndMergesLateEvents(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("events.jsonl.gz");
        String lines = event("a", "cowrie.session.connect", "10:00:00", "") + "\n"
                + event("a", "cowrie.session.closed", "10:00:01", "") + "\n"
                + event("a", "cowrie.log.closed", "10:00:02", "") + "\n";
        try (OutputStream out = new GZIPOutputStream(Files.newOutputStream(file))) {
            out.write(lines.getBytes(StandardCharsets.UTF_8));
        }
        List<SessionBehavior> first = reconstruct(file);
        List<SessionBehavior> again = reconstruct(file);
        assertThat(first).hasSize(2);
        assertThat(first).extracting(SessionBehavior::id).containsOnly(again.get(0).id());
        SessionBehavior merged = SessionMerger.merge(first.get(0), first.get(1));
        assertThat(merged.events()).hasSize(3);
        assertThat(merged.closed()).isTrue();
        assertThat(SessionMerger.merge(merged, again.get(0))).isSameAs(merged);
    }

    @Test
    void masksPasswordsSetFromTheShellButKeepsEqualCommandsEqual() {
        String command = "echo \"root:Pa55word\"|chpasswd";
        assertThat(protector.redactCommand(command)).doesNotContain("Pa55word").contains("pw#")
                .isEqualTo(protector.redactCommand(command));
        assertThat(protector.redactCommand("echo -e \"Pa55word\\nPa55word\\n\"|passwd")).doesNotContain("Pa55word");
        assertThat(protector.redactCommand("cat /etc/passwd")).isEqualTo("cat /etc/passwd");
        assertThat(protector.fingerprint("a")).isNotEqualTo(protector.fingerprint("b"));
    }

    // ------------------------------------------------------------------ similarity

    private static SessionBehavior session(String id, List<String> commands, List<String> hashes, String hassh,
                                           int ok, int failed) {
        Instant at = Instant.parse("2025-06-27T10:00:00Z");
        return new SessionBehavior(id, id, "1.1.1.1", null, "s1", null, at, at, List.of(),
                List.of("cowrie.session.connect"), commands, ok, failed, List.of(), hassh, null, hashes, List.of(),
                List.of(), List.of(), true, Provenance.IMPORTED, null);
    }

    @Test
    void emptyDataIsNotComparableRatherThanSimilar() {
        Similarity s = calculator.compare(session("a", List.of(), List.of(), null, 0, 0),
                session("b", List.of(), List.of(), null, 0, 0));
        for (FeatureType f : FeatureType.values()) {
            if (f != FeatureType.EVENT) {
                assertThat(s.state(f)).as(f.name()).isEqualTo(ComparisonState.NOT_COMPARABLE);
            }
        }
        Similarity oneSided = calculator.compare(session("a", List.of("ls"), List.of("h"), "x", 1, 0),
                session("b", List.of(), List.of(), null, 0, 0));
        assertThat(oneSided.state(FeatureType.COMMAND)).isEqualTo(ComparisonState.NOT_COMPARABLE);
        assertThat(oneSided.state(FeatureType.HASSH)).isEqualTo(ComparisonState.NOT_COMPARABLE);
    }

    @Test
    void usesLcsJaccardExactAndLoginComparison() {
        assertThat(SimilarityCalculator.sequence(List.of("a", "b", "c", "d"), List.of("a", "c", "d"))).isEqualTo(0.75);
        assertThat(SimilarityCalculator.jaccard(List.of("a", "b"), List.of("b", "c"))).isEqualTo(1.0 / 3);
        assertThat(SimilarityCalculator.exact("x", "y")).isZero();
        assertThat(SimilarityCalculator.login(session("a", List.of(), List.of(), null, 1, 3),
                session("b", List.of(), List.of(), null, 4, 1))).isEqualTo(1.0);
        assertThat(SimilarityCalculator.login(session("a", List.of(), List.of(), null, 1, 1),
                session("b", List.of(), List.of(), null, 0, 1))).isEqualTo(0.5);
    }

    // ------------------------------------------------------------------ candidates

    @Test
    void candidatesAreDeduplicatedRecordSignalsAndRespectTheFrequencyLimit() {
        List<SessionBehavior> sessions = new ArrayList<>();
        sessions.add(session("a", List.of("wget x", "wget x"), List.of("h"), "rare", 1, 0));
        sessions.add(session("b", List.of("wget x"), List.of("h"), "rare", 1, 0));
        for (int i = 0; i < 4; i++) {
            sessions.add(session("c" + i, List.of(), List.of(), "popular", 0, 0));
        }
        CandidateGenerator.Candidates c = new CandidateGenerator(3, 100).generate(sessions);
        assertThat(c.pairs()).hasSize(1);
        int mask = c.pairs().values().iterator().next();
        for (CandidateSignal s : List.of(CandidateSignal.HASSH, CandidateSignal.FILE_HASH, CandidateSignal.COMMAND)) {
            assertThat(mask & CandidateGenerator.bit(s)).as(s.name()).isNotZero();
        }
        assertThat(c.signalPairs().get(CandidateSignal.HASSH)).isEqualTo(1);
        assertThat(new CandidateGenerator(4, 100).generate(sessions).pairs()).hasSize(7);
        assertThat(new CandidateGenerator(4, 2).generate(sessions).truncated()).isTrue();
    }

    // ------------------------------------------------------------------ scoring

    private static Similarity similarity(double... overrides) {
        double[] v = new double[FeatureType.values().length];
        Arrays.fill(v, Double.NaN);
        for (int i = 0; i < overrides.length; i += 2) {
            v[(int) overrides[i]] = overrides[i + 1];
        }
        return new Similarity(v, 0);
    }

    /** Unrelated pairs: ports always agree, HASSH agrees one time in a hundred, files never. */
    private static ScoringModel model() {
        List<Similarity> baseline = new ArrayList<>();
        for (int i = 0; i < 2_000; i++) {
            baseline.add(similarity(FeatureType.DESTINATION_PORT.ordinal(), 1,
                    FeatureType.HASSH.ordinal(), i % 100 == 0 ? 1 : 0,
                    FeatureType.CLIENT_VERSION.ordinal(), i % 50 == 0 ? 1 : 0,
                    FeatureType.FILE_HASH.ordinal(), 0));
        }
        return new ScoringModel(baseline, new ScoringModel.Levels(0.001, 0.01, 0.05));
    }

    @Test
    void commonAgreementIsWorthNothingAndRareAgreementMuch() {
        ScoringModel model = model();
        ScoringModel.Score ports = model.score(similarity(FeatureType.DESTINATION_PORT.ordinal(), 1));
        assertThat(ports.bits()).isZero();
        assertThat(ports.category()).isEqualTo(CorrelationCategory.INSUFFICIENT);

        ScoringModel.Score file = model.score(similarity(FeatureType.FILE_HASH.ordinal(), 1));
        assertThat(file.bits()).isGreaterThan(10);
        assertThat(file.category()).isEqualTo(CorrelationCategory.HIGH);
        assertThat(file.agreement()).isEqualTo(1.0);
        assertThat(file.score()).isBetween(0.1, 0.99);
    }

    @Test
    void dependentFeaturesCountOnceAndMissingDiffersFromMismatch() {
        ScoringModel model = model();
        double hassh = model.score(similarity(FeatureType.HASSH.ordinal(), 1)).bits();
        double both = model.score(similarity(FeatureType.HASSH.ordinal(), 1,
                FeatureType.CLIENT_VERSION.ordinal(), 1)).bits();
        assertThat(both).isEqualTo(hassh);

        ScoringModel.Score missing = model.score(similarity(FeatureType.HASSH.ordinal(), 1));
        ScoringModel.Score mismatch = model.score(similarity(FeatureType.HASSH.ordinal(), 1,
                FeatureType.FILE_HASH.ordinal(), 0));
        // neither adds evidence, but only the mismatch lowers agreement
        assertThat(mismatch.score()).isEqualTo(missing.score());
        assertThat(mismatch.agreement()).isLessThan(missing.agreement());
        assertThat(mismatch.coverage()).isEqualTo(missing.coverage() + 1);
    }

    @Test
    void engineFindsPlantedFamiliesAndIsReproducible(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("events.jsonl");
        CowrieTestData.write(file, 1_500, 7);
        List<SessionBehavior> sessions = reconstruct(file);
        assertThat(sessions.stream().map(SessionBehavior::id).distinct()).hasSize(1_500);

        CorrelationEngine engine = new CorrelationEngine(calculator, CorrelationEngine.Settings.defaults());
        CorrelationEngine.Result result = engine.analyze(sessions, Provenance.Scope.REAL, (s, d, t) -> { });
        assertThat(result.summary().calibrated()).isTrue();
        assertThat(result.summary().candidatePairs()).isEqualTo(result.pairs().size());
        assertThat(result.summary().correlatedPairs()).isPositive();
        assertThat(result.pairs()).extracting(PairResult::id).doesNotHaveDuplicates();
        assertThat(result.pairs().stream().filter(PairResult::correlated))
                .allSatisfy(p -> assertThat(p.evidence()).isNotEmpty());
        assertThat(result.pairs().stream().filter(p -> p.category() == CorrelationCategory.HIGH)).isNotEmpty();

        List<SessionBehavior> shuffled = new ArrayList<>(sessions);
        java.util.Collections.shuffle(shuffled);
        CorrelationEngine.Result again = engine.analyze(shuffled, Provenance.Scope.REAL, (s, d, t) -> { });
        assertThat(again.pairs()).extracting(PairResult::id, PairResult::evidenceBits, PairResult::category)
                .containsExactlyElementsOf(result.pairs().stream()
                        .map(p -> org.assertj.core.groups.Tuple.tuple(p.id(), p.evidenceBits(), p.category()))
                        .toList());
    }

    @Test
    void tinyDataIsReportedAsUncalibrated() {
        CorrelationEngine.Result result = new CorrelationEngine(calculator, CorrelationEngine.Settings.defaults())
                .analyze(List.of(session("a", List.of("x"), List.of(), "h", 1, 0),
                        session("b", List.of("x"), List.of(), "h", 1, 0)), Provenance.Scope.REAL, (s, d, t) -> { });
        assertThat(result.summary().calibrated()).isFalse();
        assertThat(result.summary().warnings()).isNotEmpty();
        assertThat(result.summary().correlatedPairs()).isZero();
    }
}
