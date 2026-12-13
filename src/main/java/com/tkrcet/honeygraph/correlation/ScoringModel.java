package com.tkrcet.honeygraph.correlation;

import com.tkrcet.honeygraph.correlation.model.ComparisonState;
import com.tkrcet.honeygraph.correlation.model.CorrelationCategory;
import com.tkrcet.honeygraph.correlation.model.FeatureScore;
import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.Similarity;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Evidence-rarity scoring, calibrated on a random sample of pairs that candidate generation did not
 * select (the "unrelated" baseline). No feature has a hand-chosen weight.
 *
 * <ol>
 *   <li>A feature agreeing with similarity s &gt; 0 is worth {@code -log2 p} bits, where p is the share of
 *       baseline pairs (add-one smoothed) that agree on it at least as strongly. Agreement that unrelated
 *       pairs show all the time is therefore worth almost nothing. This is the u-probability idea of
 *       Fellegi-Sunter record linkage.</li>
 *   <li>Mismatching and non-comparable features are worth 0 bits.</li>
 *   <li>Dependent features share a family and only the strongest one counts.</li>
 *   <li>The pair's p-value is the share of baseline pairs with at least as many total bits; the category
 *       follows from conventional significance levels.</li>
 * </ol>
 *
 * Without labelled ground truth this measures how unusual the shared behaviour is, not the probability
 * that two sessions belong to the same attacker.
 */
public final class ScoringModel {

    public static final String VERSION = "evidence-rarity-1.0";
    /** Smallest baseline able to resolve the strictest default significance level. */
    public static final int MIN_CALIBRATION_PAIRS = 1_000;

    /** Significance levels of the categories. */
    public record Levels(double high, double medium, double low) {
        public Levels {
            if (!(high > 0 && high <= medium && medium <= low && low < 1)) {
                throw new IllegalArgumentException("Significance levels must satisfy 0 < high <= medium <= low < 1");
            }
        }
    }

    public record Score(double score, double agreement, int coverage, double bits, double pValue,
                        CorrelationCategory category, List<FeatureScore> features) {
    }

    private final int baselineSize;
    private final double[][] sortedByFeature = new double[FeatureType.values().length][];
    private final double[] fullMatchBits = new double[FeatureType.values().length];
    private final double maxBits;
    private final double[] sortedBaselineBits;
    private final Levels levels;

    public ScoringModel(List<Similarity> baseline, Levels levels) {
        this.baselineSize = baseline.size();
        this.levels = levels;
        for (FeatureType f : FeatureType.values()) {
            sortedByFeature[f.ordinal()] = baseline.stream().filter(s -> s.comparable(f))
                    .mapToDouble(s -> s.value(f)).sorted().toArray();
        }
        Map<FeatureType.Family, Double> max = new EnumMap<>(FeatureType.Family.class);
        for (FeatureType f : FeatureType.values()) {
            fullMatchBits[f.ordinal()] = bits(f, 1.0);
            max.merge(f.family(), fullMatchBits[f.ordinal()], Math::max);
        }
        this.maxBits = max.values().stream().mapToDouble(Double::doubleValue).sum();
        this.sortedBaselineBits = baseline.stream().mapToDouble(this::totalBits).sorted().toArray();
    }

    /** Share of baseline pairs agreeing on f at least as strongly as similarity s, add-one smoothed. */
    public double atLeast(FeatureType f, double s) {
        return (1.0 + countAtLeast(sortedByFeature[f.ordinal()], s - 1e-12)) / (1.0 + baselineSize);
    }

    private double bits(FeatureType f, double s) {
        return Double.isNaN(s) || s <= 0 || baselineSize == 0 ? 0 : -log2(atLeast(f, s));
    }

    private double totalBits(Similarity s) {
        double[] best = new double[FeatureType.Family.values().length];
        for (FeatureType f : FeatureType.values()) {
            int i = f.family().ordinal();
            best[i] = Math.max(best[i], bits(f, s.value(f)));
        }
        return Arrays.stream(best).sum();
    }

    public Score score(Similarity s) {
        FeatureType[] types = FeatureType.values();
        double[] bits = new double[types.length];
        FeatureType[] strongest = new FeatureType[FeatureType.Family.values().length];
        double[] attainable = new double[strongest.length];
        for (FeatureType f : types) {
            int family = f.family().ordinal();
            bits[f.ordinal()] = bits(f, s.value(f));
            if (s.comparable(f)) {
                attainable[family] = Math.max(attainable[family], fullMatchBits[f.ordinal()]);
            }
            if (bits[f.ordinal()] > 0
                    && (strongest[family] == null || bits[f.ordinal()] > bits[strongest[family].ordinal()])) {
                strongest[family] = f;
            }
        }
        double total = 0;
        for (FeatureType f : strongest) {
            total += f == null ? 0 : bits[f.ordinal()];
        }
        double available = Arrays.stream(attainable).sum();
        List<FeatureScore> features = new ArrayList<>(types.length);
        for (FeatureType f : types) {
            double v = s.value(f);
            features.add(new FeatureScore(f, ComparisonState.of(v, s.comparable(f)), s.comparable(f) ? v : null,
                    round(bits[f.ordinal()]), bits[f.ordinal()] > 0 ? atLeast(f, v) : null,
                    strongest[f.family().ordinal()] == f));
        }
        double p = (1.0 + countAtLeast(sortedBaselineBits, total - 1e-9)) / (1.0 + baselineSize);
        return new Score(ratio(total, maxBits), ratio(total, available), s.comparableCount(), round(total), p,
                category(total, p), features);
    }

    private CorrelationCategory category(double bits, double p) {
        if (bits <= 0) {
            return CorrelationCategory.INSUFFICIENT;
        }
        return p <= levels.high() ? CorrelationCategory.HIGH
                : p <= levels.medium() ? CorrelationCategory.MEDIUM
                : p <= levels.low() ? CorrelationCategory.LOW : CorrelationCategory.INSUFFICIENT;
    }

    public double fullMatchBits(FeatureType f) {
        return round(fullMatchBits[f.ordinal()]);
    }

    public boolean calibrated() {
        return baselineSize >= MIN_CALIBRATION_PAIRS;
    }

    private static int countAtLeast(double[] sorted, double value) {
        int low = 0;
        int high = sorted.length;
        while (low < high) {
            int mid = (low + high) >>> 1;
            if (sorted[mid] < value) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        return sorted.length - low;
    }

    private static double ratio(double a, double b) {
        return b <= 0 ? 0 : Math.round(Math.min(1, a / b) * 10_000) / 10_000.0;
    }

    private static double round(double v) {
        return Math.round(v * 1_000) / 1_000.0;
    }

    private static double log2(double v) {
        return Math.log(v) / Math.log(2);
    }
}
