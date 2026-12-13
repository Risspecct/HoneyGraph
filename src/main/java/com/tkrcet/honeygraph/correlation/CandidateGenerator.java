package com.tkrcet.honeygraph.correlation;

import com.tkrcet.honeygraph.correlation.model.CandidateSignal;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Selects pairs worth comparing through an inverted index over HASSH, file hashes, commands and
 * download URLs, avoiding the quadratic all-pairs comparison. A value shared by more than
 * {@code maxFeatureFrequency} sessions is too common to nominate pairs.
 */
public final class CandidateGenerator {

    /**
     * @param pairs          unique pair key to the bit mask of the signals that produced it
     * @param signalPairs    per signal, pairs counted once per shared value (before any deduplication)
     * @param uniqueBySignal per signal, distinct pairs it produced
     * @param truncated      true when the safety limit on unique pairs was reached
     */
    public record Candidates(Map<Long, Integer> pairs, Map<CandidateSignal, Long> signalPairs,
                             Map<CandidateSignal, Long> uniqueBySignal, boolean truncated) {
    }

    private final int maxFeatureFrequency;
    private final int maxPairs;

    public CandidateGenerator(int maxFeatureFrequency, int maxPairs) {
        if (maxFeatureFrequency < 2) {
            throw new IllegalArgumentException("Maximum feature frequency must be at least 2");
        }
        this.maxFeatureFrequency = maxFeatureFrequency;
        this.maxPairs = maxPairs;
    }

    public Candidates generate(List<SessionBehavior> sessions) {
        Map<Long, Integer> pairs = new HashMap<>();
        Map<CandidateSignal, Long> counts = new EnumMap<>(CandidateSignal.class);
        boolean[] truncated = new boolean[1];
        index(sessions, CandidateSignal.FILE_HASH, SessionBehavior::fileHashes, pairs, counts, truncated);
        index(sessions, CandidateSignal.DOWNLOAD_URL, SessionBehavior::downloadUrls, pairs, counts, truncated);
        index(sessions, CandidateSignal.COMMAND, SessionBehavior::commandSequence, pairs, counts, truncated);
        index(sessions, CandidateSignal.HASSH,
                s -> s.hassh() == null || s.hassh().isBlank() ? List.of() : List.of(s.hassh()), pairs, counts, truncated);

        Map<CandidateSignal, Long> unique = new EnumMap<>(CandidateSignal.class);
        for (CandidateSignal s : CandidateSignal.values()) {
            counts.putIfAbsent(s, 0L);
            unique.put(s, 0L);
        }
        for (int mask : pairs.values()) {
            for (CandidateSignal s : CandidateSignal.values()) {
                if ((mask & bit(s)) != 0) {
                    unique.merge(s, 1L, Long::sum);
                }
            }
        }
        return new Candidates(pairs, counts, unique, truncated[0]);
    }

    private void index(List<SessionBehavior> sessions, CandidateSignal signal,
                       Function<SessionBehavior, Collection<String>> values, Map<Long, Integer> pairs,
                       Map<CandidateSignal, Long> counts, boolean[] truncated) {
        Map<String, List<Integer>> byValue = new LinkedHashMap<>();
        for (int i = 0; i < sessions.size(); i++) {
            for (String value : new HashSet<>(values.apply(sessions.get(i)))) {
                List<Integer> list = byValue.computeIfAbsent(value, k -> new ArrayList<>(2));
                // one element past the limit is enough to know the value is too common
                if (list.size() <= maxFeatureFrequency) {
                    list.add(i);
                }
            }
        }
        for (List<Integer> list : byValue.values()) {
            if (list.size() < 2 || list.size() > maxFeatureFrequency) {
                continue;
            }
            counts.merge(signal, (long) list.size() * (list.size() - 1) / 2, Long::sum);
            for (int i = 0; i < list.size(); i++) {
                for (int j = i + 1; j < list.size(); j++) {
                    long key = key(list.get(i), list.get(j));
                    Integer mask = pairs.get(key);
                    if (mask != null) {
                        pairs.put(key, mask | bit(signal));
                    } else if (pairs.size() < maxPairs) {
                        pairs.put(key, bit(signal));
                    } else {
                        truncated[0] = true;
                    }
                }
            }
        }
    }

    public static long key(int a, int b) {
        return ((long) Math.min(a, b) << 32) | Math.max(a, b);
    }

    public static int first(long key) {
        return (int) (key >>> 32);
    }

    public static int second(long key) {
        return (int) key;
    }

    public static int bit(CandidateSignal s) {
        return 1 << s.ordinal();
    }
}
