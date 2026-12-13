package com.tkrcet.honeygraph.correlation;

import com.tkrcet.honeygraph.correlation.model.CandidateSignal;
import com.tkrcet.honeygraph.correlation.model.FeatureScore;
import com.tkrcet.honeygraph.correlation.model.FeatureType;
import com.tkrcet.honeygraph.correlation.model.SessionBehavior;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Human-readable statements about why two sessions resemble each other. */
public final class EvidenceBuilder {

    private EvidenceBuilder() {
    }

    /** The values both sessions have for a feature (for sequences, the shared distinct elements). */
    public static List<String> shared(FeatureType f, SessionBehavior a, SessionBehavior b) {
        return switch (f) {
            case COMMAND -> common(a.commandSequence(), b.commandSequence());
            case EVENT -> common(a.eventSequence(), b.eventSequence());
            case FILE_HASH -> common(a.fileHashes(), b.fileHashes());
            case DOWNLOAD_URL -> common(a.downloadUrls(), b.downloadUrls());
            case DESTINATION_IP -> common(a.destinationIps(), b.destinationIps());
            case DESTINATION_PORT -> common(a.destinationPorts(), b.destinationPorts());
            case HASSH -> SimilarityCalculator.exact(a.hassh(), b.hassh()) == 1 ? List.of(a.hassh()) : List.of();
            case CLIENT_VERSION -> SimilarityCalculator.exact(a.clientVersion(), b.clientVersion()) == 1
                    ? List.of(a.clientVersion()) : List.of();
            case LOGIN_BEHAVIOR -> {
                List<String> outcomes = new ArrayList<>();
                if (a.loginSuccess() && b.loginSuccess()) {
                    outcomes.add("successful login");
                }
                if (a.loginFailure() && b.loginFailure()) {
                    outcomes.add("failed login");
                }
                yield outcomes;
            }
        };
    }

    private static <T> List<String> common(Collection<T> a, Collection<T> b) {
        Set<T> other = new HashSet<>(b);
        Set<String> result = new LinkedHashSet<>();
        for (T t : a) {
            if (other.contains(t)) {
                result.add(String.valueOf(t));
            }
        }
        return List.copyOf(result);
    }

    public static String describe(FeatureScore score, SessionBehavior a, SessionBehavior b) {
        FeatureType f = score.feature();
        List<String> shared = shared(f, a, b);
        String sample = shared.isEmpty() ? "" : abbreviate(shared.get(0));
        String text = switch (f) {
            case COMMAND -> "%d distinct shell command(s) in common, e.g. \"%s\"".formatted(shared.size(), sample);
            case EVENT -> "event sequences align at %d%%".formatted(Math.round(score.similarity() * 100));
            case FILE_HASH -> "%d identical file hash(es), e.g. %s".formatted(shared.size(), sample);
            case DOWNLOAD_URL -> "%d identical download URL(s), e.g. %s".formatted(shared.size(), sample);
            case HASSH -> "identical SSH client fingerprint " + sample;
            case CLIENT_VERSION -> "identical SSH client version " + sample;
            case DESTINATION_IP -> "%d destination address(es) in common, e.g. %s".formatted(shared.size(), sample);
            case DESTINATION_PORT -> "destination port(s) in common: " + String.join(", ", shared);
            case LOGIN_BEHAVIOR -> shared.isEmpty() ? "different login outcomes"
                    : "both sessions had a " + String.join(" and a ", shared);
        };
        if (score.baselineAtLeast() != null) {
            text += " (%s of unrelated pairs agree this strongly)".formatted(percent(score.baselineAtLeast()));
        }
        return f.label() + ": " + text;
    }

    public static List<String> build(List<FeatureScore> scores, Set<CandidateSignal> signals, SessionBehavior a,
                                     SessionBehavior b) {
        List<String> evidence = new ArrayList<>();
        scores.stream().filter(s -> s.bits() > 0)
                .sorted((x, y) -> Double.compare(y.bits(), x.bits()))
                .forEach(s -> evidence.add(describe(s, a, b)));
        evidence.add("Candidate because of shared: " + String.join(", ", signals.stream().map(Enum::name).toList()));
        return evidence;
    }

    static String percent(double share) {
        double p = share * 100;
        return String.format(Locale.ROOT, p >= 10 ? "%.0f%%" : p >= 0.1 ? "%.1f%%" : "%.3f%%", p);
    }

    private static String abbreviate(String s) {
        return s.length() > 90 ? s.substring(0, 87) + "..." : s;
    }
}
