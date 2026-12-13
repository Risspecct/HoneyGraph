package com.tkrcet.honeygraph.config;

import java.nio.file.Path;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties(prefix = "honeygraph")
public record HoneyGraphProperties(@DefaultValue Storage storage, @DefaultValue Sensor sensor,
                                   @DefaultValue Simulator simulator, @DefaultValue Users users,
                                   @DefaultValue Security security, @DefaultValue Correlation correlation,
                                   @DefaultValue Imports imports) {

    public enum StorageMode { AUTO, NEO4J, FILE, MEMORY }

    /**
     * AUTO uses Neo4j when reachable and otherwise persists to files in {@code dataDir}. MEMORY keeps
     * nothing across restarts.
     */
    public record Storage(@DefaultValue("AUTO") StorageMode mode, @DefaultValue("data") String dataDir) {
        public Path dataPath() {
            return Path.of(dataDir).toAbsolutePath();
        }
    }

    /**
     * @param apiKey       shared secret sensors send in {@code X-Sensor-Key}; blank disables key access
     * @param autoRegister accept events from sensor ids that have not been registered
     */
    public record Sensor(@DefaultValue("") String apiKey, @DefaultValue("false") boolean autoRegister) {
    }

    /**
     * Synthetic traffic generator, off unless explicitly enabled.
     *
     * @param autoStart        stream live synthetic attacks on boot
     * @param intervalMs       delay between simulated sessions while live
     * @param backfillSessions synthetic history generated when the platform holds no data at all
     */
    public record Simulator(@DefaultValue("false") boolean enabled, @DefaultValue("true") boolean autoStart,
                            @DefaultValue("2500") long intervalMs, @DefaultValue("1200") int backfillSessions) {
    }

    /**
     * Blank passwords are replaced by random ones written to {@code <dataDir>/initial-credentials.txt}.
     *
     * @param registration      let visitors create their own accounts at {@code /register}
     * @param adminRegistration let them choose the admin role; has no effect when registration is off
     */
    public record Users(@DefaultValue("") String adminPassword, @DefaultValue("") String analystPassword,
                        @DefaultValue("true") boolean registration,
                        @DefaultValue("false") boolean adminRegistration) {
    }

    /** @param credentialPepper key for password fingerprints; generated and kept in dataDir when blank */
    public record Security(@DefaultValue("") String credentialPepper) {
    }

    /**
     * Behavioural correlation. The p-values are significance levels against the unrelated-pair baseline,
     * not feature weights.
     */
    public record Correlation(@DefaultValue("100") int maxFeatureFrequency,
                              @DefaultValue("2000000") int maxCandidatePairs,
                              @DefaultValue("50000") int baselinePairs, @DefaultValue("42") long seed,
                              @DefaultValue("0.001") double highPValue, @DefaultValue("0.01") double mediumPValue,
                              @DefaultValue("0.05") double lowPValue,
                              @DefaultValue("false") boolean includeTtyLogHashes) {
    }

    /**
     * @param registerSensors     create sensor records for honeypots found in imported datasets
     * @param maxEventsPerSession further events of one session are counted but not retained
     */
    public record Imports(@DefaultValue("true") boolean registerSensors,
                          @DefaultValue("20000") int maxEventsPerSession) {
    }
}
