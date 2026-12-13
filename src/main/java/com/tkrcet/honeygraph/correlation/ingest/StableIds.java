package com.tkrcet.honeygraph.correlation.ingest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Deterministic identifiers, so importing the same data twice yields the same records. */
public final class StableIds {

    private StableIds() {
    }

    public static String of(String prefix, Object... parts) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (Object part : parts) {
                digest.update(String.valueOf(part).getBytes(StandardCharsets.UTF_8));
                digest.update((byte) 0);
            }
            return prefix + HexFormat.of().formatHex(digest.digest(), 0, 8).toUpperCase();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String session(String sensor, String honeypotIp, String sourceSessionId) {
        return of("CW-", sensor == null ? honeypotIp : sensor, sourceSessionId);
    }
}
