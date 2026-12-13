package com.tkrcet.honeygraph.correlation;

import com.tkrcet.honeygraph.correlation.ingest.StableIds;
import com.tkrcet.honeygraph.correlation.model.AnalysisSummary;
import com.tkrcet.honeygraph.correlation.model.CandidateSignal;
import com.tkrcet.honeygraph.correlation.model.CorrelationCategory;
import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.PairResult;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.correlation.model.Similarity;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;

/** Candidate generation, baseline sampling, calibration and scoring over one set of sessions. */
public final class CorrelationEngine {

    public record Settings(int maxFeatureFrequency, int maxCandidatePairs, int baselinePairs, long seed,
                           ScoringModel.Levels levels, boolean includeTtyLogHashes) {
        public static Settings defaults() {
            return new Settings(100, 2_000_000, 50_000, 42, new ScoringModel.Levels(0.001, 0.01, 0.05), false);
        }
    }

    public record Result(List<PairResult> pairs, AnalysisSummary summary) {
    }

    public interface Progress {
        void update(String stage, long done, long total);
    }

    private final SimilarityCalculator calculator;
    private final Settings settings;

    public CorrelationEngine(SimilarityCalculator calculator, Settings settings) {
        this.calculator = calculator;
        this.settings = settings;
    }

    public Result analyze(List<SessionBehavior> input, Provenance.Scope scope, Progress progress) {
        long started = System.currentTimeMillis();
        // a fixed order makes the baseline sample, and therefore every score, reproducible
        List<SessionBehavior> sessions = input.stream().sorted(Comparator.comparing(SessionBehavior::id)).toList();
        List<String> warnings = new ArrayList<>();

        progress.update("CANDIDATES", 0, 1);
        CandidateGenerator.Candidates candidates =
                new CandidateGenerator(settings.maxFeatureFrequency(), settings.maxCandidatePairs()).generate(sessions);
        progress.update("CANDIDATES", 1, 1);
        if (candidates.truncated()) {
            warnings.add("Candidate limit of " + settings.maxCandidatePairs()
                    + " pairs reached; some pairs were not evaluated");
        }

        progress.update("BASELINE", 0, 1);
        List<Similarity> baseline = Arrays.stream(sample(sessions.size(), candidates.pairs().keySet(),
                        settings.baselinePairs(), settings.seed()))
                .parallel()
                .mapToObj(k -> calculator.compare(sessions.get(CandidateGenerator.first(k)),
                        sessions.get(CandidateGenerator.second(k))))
                .toList();
        ScoringModel model = new ScoringModel(baseline, settings.levels());
        if (!model.calibrated()) {
            warnings.add(("Only %d unrelated pairs are available for calibration (%d needed). "
                    + "Strict categories may be unreachable and scores are unstable.")
                    .formatted(baseline.size(), ScoringModel.MIN_CALIBRATION_PAIRS));
        }
        progress.update("BASELINE", 1, 1);

        Instant now = Instant.now();
        String version = ScoringModel.VERSION + "+" + StableIds.of("", settings, sessions.size(), baseline.size())
                .substring(0, 8).toLowerCase(Locale.ROOT);
        long[] keys = candidates.pairs().keySet().stream().mapToLong(Long::longValue).sorted().toArray();
        List<PairResult> pairs = new ArrayList<>(keys.length);
        double[] sums = new double[FeatureType.values().length];
        long[] counts = new long[sums.length];
        long[] distances = new long[keys.length];
        Map<CorrelationCategory, Long> categories = new EnumMap<>(CorrelationCategory.class);
        for (CorrelationCategory c : CorrelationCategory.values()) {
            categories.put(c, 0L);
        }
        for (int i = 0; i < keys.length; i++) {
            SessionBehavior a = sessions.get(CandidateGenerator.first(keys[i]));
            SessionBehavior b = sessions.get(CandidateGenerator.second(keys[i]));
            Similarity similarity = calculator.compare(a, b);
            for (FeatureType f : FeatureType.values()) {
                if (similarity.comparable(f)) {
                    sums[f.ordinal()] += similarity.value(f);
                    counts[f.ordinal()]++;
                }
            }
            distances[i] = similarity.temporalDistanceSeconds();
            ScoringModel.Score score = model.score(similarity);
            categories.merge(score.category(), 1L, Long::sum);
            Set<CandidateSignal> signals = signals(candidates.pairs().get(keys[i]));
            boolean correlated = score.category().isCorrelation();
            pairs.add(new PairResult(StableIds.of("C-", a.id(), b.id()), a.id(), b.id(), score.score(),
                    score.agreement(), score.coverage(), score.bits(), score.pValue(), score.category(), signals,
                    score.features(), correlated ? EvidenceBuilder.build(score.features(), signals, a, b) : List.of(),
                    similarity.temporalDistanceSeconds(), version, now, scope));
            if ((i & 1023) == 0) {
                progress.update("SCORING", i, keys.length);
            }
        }
        progress.update("SCORING", keys.length, keys.length);

        List<AnalysisSummary.FeatureStats> features = new ArrayList<>();
        for (FeatureType f : FeatureType.values()) {
            double[] base = baseline.stream().filter(s -> s.comparable(f)).mapToDouble(s -> s.value(f)).toArray();
            features.add(new AnalysisSummary.FeatureStats(f,
                    counts[f.ordinal()] == 0 ? null : sums[f.ordinal()] / counts[f.ordinal()], counts[f.ordinal()],
                    base.length == 0 ? null : Arrays.stream(base).sum() / base.length, base.length,
                    model.fullMatchBits(f)));
        }
        long total = (long) sessions.size() * (sessions.size() - 1) / 2;
        AnalysisSummary summary = new AnalysisSummary(scope, version, now, System.currentTimeMillis() - started,
                sessions.size(), Math.max(0, total), pairs.size(), candidates.signalPairs(), candidates.uniqueBySignal(),
                settings.maxFeatureFrequency(), settings.includeTtyLogHashes(), baseline.size(), settings.seed(),
                model.calibrated(), categories,
                pairs.size() - categories.get(CorrelationCategory.INSUFFICIENT), features,
                median(distances),
                median(baseline.stream().mapToLong(Similarity::temporalDistanceSeconds).toArray()), warnings);
        return new Result(pairs, summary);
    }

    private static Set<CandidateSignal> signals(int mask) {
        Set<CandidateSignal> set = EnumSet.noneOf(CandidateSignal.class);
        for (CandidateSignal s : CandidateSignal.values()) {
            if ((mask & CandidateGenerator.bit(s)) != 0) {
                set.add(s);
            }
        }
        return set;
    }

    /** Distinct random pairs that are not candidates. */
    static long[] sample(int sessions, Set<Long> candidates, int size, long seed) {
        if (sessions < 2) {
            return new long[0];
        }
        long total = (long) sessions * (sessions - 1) / 2;
        long available = total - candidates.size();
        int wanted = (int) Math.min(size, available);
        if (wanted <= 0) {
            return new long[0];
        }
        if (available <= 2L * wanted) {
            // small data: shuffle all non-candidate pairs instead of rejection sampling
            List<Long> all = new ArrayList<>();
            for (int i = 0; i < sessions; i++) {
                for (int j = i + 1; j < sessions; j++) {
                    long k = CandidateGenerator.key(i, j);
                    if (!candidates.contains(k)) {
                        all.add(k);
                    }
                }
            }
            Collections.shuffle(all, new Random(seed));
            return all.stream().limit(wanted).mapToLong(Long::longValue).sorted().toArray();
        }
        Random random = new Random(seed);
        Set<Long> chosen = new HashSet<>(wanted * 2);
        while (chosen.size() < wanted) {
            int a = random.nextInt(sessions);
            int b = random.nextInt(sessions);
            if (a == b) {
                continue;
            }
            long k = CandidateGenerator.key(a, b);
            if (!candidates.contains(k)) {
                chosen.add(k);
            }
        }
        return chosen.stream().mapToLong(Long::longValue).sorted().toArray();
    }

    private static Double median(long[] values) {
        if (values.length == 0) {
            return null;
        }
        long[] sorted = values.clone();
        Arrays.sort(sorted);
        int mid = sorted.length / 2;
        return sorted.length % 2 == 1 ? (double) sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2.0;
    }
}
