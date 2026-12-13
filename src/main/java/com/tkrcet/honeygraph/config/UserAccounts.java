package com.tkrcet.honeygraph.config;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;

/**
 * Self-registered accounts, kept next to the built-in ones. Only roles and BCrypt hashes are written, to
 * {@code <dataDir>/users.json}; in MEMORY storage mode nothing is written. Whether a visitor may choose
 * ADMIN is decided by the caller.
 */
public class UserAccounts {

    /** An admin can also do everything an analyst can. */
    public enum Role {
        ANALYST("ANALYST"), ADMIN("ADMIN", "ANALYST");

        private final String[] authorities;

        Role(String... authorities) {
            this.authorities = authorities;
        }
    }

    private record Account(Role role, String password) {
    }

    private static final Pattern USERNAME = Pattern.compile("[a-z0-9._-]{3,32}");
    private static final Set<String> RESERVED = Set.of("admin", "analyst", "sensor", "system", "unknown", "anonymoususer");
    private static final int MIN_PASSWORD = 8;
    /** BCrypt ignores everything after 72 bytes. */
    private static final int MAX_PASSWORD_BYTES = 72;

    private final InMemoryUserDetailsManager users;
    private final PasswordEncoder encoder;
    private final Path file;
    private final ObjectMapper json = new ObjectMapper();
    private final Map<String, Account> registered = new LinkedHashMap<>();

    /** @param file where registered accounts are kept, or {@code null} to keep them in memory only */
    UserAccounts(InMemoryUserDetailsManager users, PasswordEncoder encoder, Path file) {
        this.users = users;
        this.encoder = encoder;
        this.file = file;
        load();
    }

    /**
     * Creates an account with the given role.
     *
     * @throws IllegalArgumentException with a message fit to show the user when the input is not acceptable
     */
    public synchronized String register(String username, String password, String confirmation, Role role) {
        String name = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        if (!USERNAME.matcher(name).matches()) {
            throw new IllegalArgumentException("Username must be 3 to 32 characters: letters, digits, dot, dash or underscore.");
        }
        if (password == null || password.length() < MIN_PASSWORD) {
            throw new IllegalArgumentException("Password must be at least " + MIN_PASSWORD + " characters.");
        }
        if (password.getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES) {
            throw new IllegalArgumentException("Password is too long (limit " + MAX_PASSWORD_BYTES + " bytes).");
        }
        if (!password.equals(confirmation)) {
            throw new IllegalArgumentException("Passwords do not match.");
        }
        if (RESERVED.contains(name) || users.userExists(name)) {
            throw new IllegalArgumentException("That username is not available.");
        }
        Account account = new Account(role, encoder.encode(password));
        registered.put(name, account);
        try {
            save();
        } catch (UncheckedIOException e) {
            registered.remove(name);
            throw e;
        }
        users.createUser(details(name, account));
        return name;
    }

    private static UserDetails details(String name, Account account) {
        return User.withUsername(name).password(account.password()).roles(account.role().authorities).build();
    }

    private void load() {
        if (file == null || !Files.exists(file)) {
            return;
        }
        try {
            Map<String, JsonNode> stored = json.readValue(file.toFile(), new TypeReference<LinkedHashMap<String, JsonNode>>() { });
            for (Map.Entry<String, JsonNode> entry : stored.entrySet()) {
                if (!RESERVED.contains(entry.getKey())) {
                    // a plain string is the earlier format: the password hash of an analyst
                    Account account = entry.getValue().isTextual()
                            ? new Account(Role.ANALYST, entry.getValue().asText())
                            : json.treeToValue(entry.getValue(), Account.class);
                    registered.put(entry.getKey(), account);
                    users.createUser(details(entry.getKey(), account));
                }
            }
        } catch (IOException e) {
            // starting without them would let the next registration overwrite the file
            throw new UncheckedIOException("Cannot read " + file, e);
        }
    }

    private void save() {
        if (file == null) {
            return;
        }
        try {
            Files.createDirectories(file.getParent());
            Path temp = file.resolveSibling(file.getFileName() + ".tmp");
            json.writerWithDefaultPrettyPrinter().writeValue(temp.toFile(), registered);
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write " + file, e);
        }
    }
}
