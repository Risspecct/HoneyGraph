package com.tkrcet.honeygraph.security;

import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Replaces captured passwords with a keyed fingerprint (HMAC-SHA256). Equal passwords keep equal
 * fingerprints, so reuse can still be analysed, but the password is never stored, returned or logged.
 */
@Component
public class CredentialProtector {

    /** {@code echo "root:secret" | chpasswd} */
    private static final Pattern CHPASSWD = Pattern.compile(
            "(echo\\s+(?:-[a-zA-Z]+\\s+)?[\"']?[A-Za-z_][\\w.-]*:)([^\"'|\\s]+)([\"']?\\s*\\|\\s*(?:sudo\\s+)?chpasswd)");
    /** {@code echo -e "secret\nsecret\n" | passwd} */
    private static final Pattern PASSWD_PIPE = Pattern.compile(
            "(echo\\s+(?:-[a-zA-Z]+\\s+)?)([\"'][^\"'|]+[\"'])(\\s*\\|\\s*(?:sudo\\s+)?passwd\\b)");

    private final SecretKeySpec key;

    @Autowired
    public CredentialProtector(HoneyGraphProperties properties) {
        this(loadPepper(properties));
    }

    public CredentialProtector(String pepper) {
        this.key = new SecretKeySpec(pepper.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    private static String loadPepper(HoneyGraphProperties properties) {
        String configured = properties.security() == null ? null : properties.security().credentialPepper();
        if (configured != null && !configured.isBlank()) {
            return configured;
        }
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        String generated = HexFormat.of().formatHex(random);
        if (properties.storage().mode() == HoneyGraphProperties.StorageMode.MEMORY) {
            return generated;
        }
        // keep the generated key so fingerprints stay comparable after a restart
        Path file = properties.storage().dataPath().resolve("credential.key");
        try {
            if (Files.exists(file)) {
                return Files.readString(file).trim();
            }
            Files.createDirectories(file.getParent());
            Files.writeString(file, generated);
            return generated;
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read or create " + file, e);
        }
    }

    public String fingerprint(String secret) {
        if (secret == null || secret.isEmpty()) {
            return "pw#empty";
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return "pw#" + HexFormat.of().formatHex(mac.doFinal(secret.getBytes(StandardCharsets.UTF_8)), 0, 6);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** "username / pw#fingerprint" */
    public String credential(String username, String password) {
        return (username == null ? "" : username) + " / " + fingerprint(password);
    }

    /** Masks passwords that attackers set from the shell, keeping identical commands identical. */
    public String redactCommand(String command) {
        if (command == null || !command.contains("passwd")) {
            return command;
        }
        return mask(PASSWD_PIPE, mask(CHPASSWD, command));
    }

    private String mask(Pattern pattern, String command) {
        Matcher m = pattern.matcher(command);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(out, Matcher.quoteReplacement(m.group(1) + fingerprint(m.group(2)) + m.group(3)));
        }
        m.appendTail(out);
        return out.toString();
    }
}
