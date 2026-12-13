package com.tkrcet.honeygraph.config;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;

import static org.assertj.core.api.Assertions.assertThat;

class UserAccountsTest {

    private final PasswordEncoder encoder = new BCryptPasswordEncoder();

    @Test
    void accountsSurviveARestartAndOnlyHashesAreStored(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("users.json");
        new UserAccounts(new InMemoryUserDetailsManager(), encoder, file).register("ravi", "s3cret-pass", "s3cret-pass", UserAccounts.Role.ADMIN);
        new UserAccounts(new InMemoryUserDetailsManager(), encoder, file).register("meena", "other-pass-1", "other-pass-1", UserAccounts.Role.ANALYST);

        InMemoryUserDetailsManager restarted = new InMemoryUserDetailsManager();
        new UserAccounts(restarted, encoder, file);

        assertThat(encoder.matches("s3cret-pass", restarted.loadUserByUsername("ravi").getPassword())).isTrue();
        assertThat(restarted.loadUserByUsername("ravi").getAuthorities()).extracting(Object::toString)
                .containsExactlyInAnyOrder("ROLE_ADMIN", "ROLE_ANALYST");
        assertThat(restarted.loadUserByUsername("meena").getAuthorities()).extracting(Object::toString)
                .containsExactly("ROLE_ANALYST");
        assertThat(Files.readString(file)).doesNotContain("s3cret-pass").doesNotContain("other-pass-1");
    }

    @Test
    void accountsSavedBeforeRolesExistedStayAnalysts(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("users.json");
        Files.writeString(file, "{\"old\" : \"" + encoder.encode("s3cret-pass") + "\"}");

        InMemoryUserDetailsManager users = new InMemoryUserDetailsManager();
        new UserAccounts(users, encoder, file);

        assertThat(encoder.matches("s3cret-pass", users.loadUserByUsername("old").getPassword())).isTrue();
        assertThat(users.loadUserByUsername("old").getAuthorities()).extracting(Object::toString)
                .containsExactly("ROLE_ANALYST");
    }
}
