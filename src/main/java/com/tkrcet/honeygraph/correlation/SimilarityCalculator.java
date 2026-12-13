package com.tkrcet.honeygraph.correlation;

import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import com.tkrcet.honeygraph.correlation.model.Similarity;
import java.time.Duration;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Feature similarities between two sessions. A feature is comparable only when both sessions carry the
 * information, so two empty feature sets are never treated as agreement.
 */
@Component
public class SimilarityCalculator {

    /** Longest sequence compared by LCS; longer ones are compared on their first elements. */
    static final int MAX_SEQUENCE = 4_000;

    public Similarity compare(SessionBehavior a, SessionBehavior b) {
        double[] v = new double[FeatureType.values().length];
        v[FeatureType.COMMAND.ordinal()] = sequence(a.commandSequence(), b.commandSequence());
        v[FeatureType.EVENT.ordinal()] = sequence(a.eventSequence(), b.eventSequence());
        v[FeatureType.FILE_HASH.ordinal()] = jaccard(a.fileHashes(), b.fileHashes());
        v[FeatureType.HASSH.ordinal()] = exact(a.hassh(), b.hassh());
        v[FeatureType.CLIENT_VERSION.ordinal()] = exact(a.clientVersion(), b.clientVersion());
        v[FeatureType.DOWNLOAD_URL.ordinal()] = jaccard(a.downloadUrls(), b.downloadUrls());
        v[FeatureType.DESTINATION_IP.ordinal()] = jaccard(a.destinationIps(), b.destinationIps());
        v[FeatureType.DESTINATION_PORT.ordinal()] = jaccard(a.destinationPorts(), b.destinationPorts());
        v[FeatureType.LOGIN_BEHAVIOR.ordinal()] = login(a, b);
        long distance = Math.abs(Duration.between(a.firstSeen(), b.firstSeen()).getSeconds());
        return new Similarity(v, distance);
    }

    /** Longest common subsequence length divided by the longer sequence length. */
    public static double sequence(List<String> a, List<String> b) {
        if (a.isEmpty() || b.isEmpty()) {
            return Double.NaN;
        }
        List<String> x = a.size() > MAX_SEQUENCE ? a.subList(0, MAX_SEQUENCE) : a;
        List<String> y = b.size() > MAX_SEQUENCE ? b.subList(0, MAX_SEQUENCE) : b;
        if (x.equals(y)) {
            return 1.0;
        }
        int[] previous = new int[y.size() + 1];
        int[] current = new int[y.size() + 1];
        for (String s : x) {
            for (int j = 1; j <= y.size(); j++) {
                current[j] = s.equals(y.get(j - 1)) ? previous[j - 1] + 1 : Math.max(previous[j], current[j - 1]);
            }
            int[] swap = previous;
            previous = current;
            current = swap;
        }
        return (double) previous[y.size()] / Math.max(x.size(), y.size());
    }

    public static <T> double jaccard(Collection<T> a, Collection<T> b) {
        if (a.isEmpty() || b.isEmpty()) {
            return Double.NaN;
        }
        Set<T> left = new HashSet<>(a);
        Set<T> right = new HashSet<>(b);
        int shared = 0;
        for (T t : left) {
            if (right.contains(t)) {
                shared++;
            }
        }
        return (double) shared / (left.size() + right.size() - shared);
    }

    public static double exact(String a, String b) {
        if (a == null || a.isBlank() || b == null || b.isBlank()) {
            return Double.NaN;
        }
        return a.equals(b) ? 1.0 : 0.0;
    }

    /**
     * Compares which login outcomes (success, failure) occurred in each session: one minus the number of
     * differing outcomes over the number of outcomes seen in either. A session without any login attempt
     * makes the pair not comparable.
     */
    public static double login(SessionBehavior a, SessionBehavior b) {
        int s1 = a.loginSuccess() ? 1 : 0;
        int f1 = a.loginFailure() ? 1 : 0;
        int s2 = b.loginSuccess() ? 1 : 0;
        int f2 = b.loginFailure() ? 1 : 0;
        if (s1 + f1 == 0 || s2 + f2 == 0) {
            return Double.NaN;
        }
        int max = Math.max(s1, s2) + Math.max(f1, f2);
        return 1.0 - (double) (Math.abs(s1 - s2) + Math.abs(f1 - f2)) / max;
    }
}
