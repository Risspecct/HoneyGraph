package com.tkrcet.honeygraph.config;

import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandlerImpl;
import org.springframework.security.web.csrf.CsrfException;
import java.util.Set;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);

    public static final String SENSOR_KEY_HEADER = "X-Sensor-Key";

    private static final Set<String> FORM_PATHS = Set.of("/login", "/logout", "/register");

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, HoneyGraphProperties props) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/login", "/register", "/error", "/css/**", "/js/**", "/img/**", "/favicon.svg").permitAll()
                        .requestMatchers("/api/v1/public/**", "/actuator/health").permitAll()
                        .requestMatchers("/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs/**").permitAll()
                        .requestMatchers("/api/v1/ingest/**").hasAnyRole("SENSOR", "ADMIN", "ANALYST")
                        .requestMatchers("/api/v1/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .formLogin(form -> form
                        .loginPage("/login")
                        .defaultSuccessUrl("/app/dashboard", true)
                        .permitAll())
                .logout(logout -> logout.logoutSuccessUrl("/?logout").permitAll())
                .httpBasic(basic -> { })
                // REST clients and sensors don't carry a CSRF token; browser pages send it as a header
                .csrf(csrf -> csrf
                        .ignoringRequestMatchers("/api/v1/ingest/**")
                        .ignoringRequestMatchers(req -> req.getHeader("Authorization") != null))
                // REST clients get 401, everything else is sent to the login page
                .exceptionHandling(ex -> ex
                        .accessDeniedHandler(accessDeniedHandler())
                        .defaultAuthenticationEntryPointFor(
                                new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED), new AntPathRequestMatcher("/api/**"))
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint("/login"), AnyRequestMatcher.INSTANCE))
                .addFilterBefore(new SensorKeyFilter(props.sensor().apiKey()), UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * A form left open across a restart or past the session timeout posts a stale CSRF token. Send the
     * browser back to a fresh form instead of showing a 403 page. Everything else stays forbidden.
     */
    private static AccessDeniedHandler accessDeniedHandler() {
        AccessDeniedHandler forbidden = new AccessDeniedHandlerImpl();
        return (request, response, denied) -> {
            String path = request.getRequestURI().substring(request.getContextPath().length());
            if (denied instanceof CsrfException && FORM_PATHS.contains(path)) {
                String form = path.equals("/register") ? "/register" : "/login";
                response.sendRedirect(request.getContextPath() + form + "?expired");
                return;
            }
            forbidden.handle(request, response, denied);
        };
    }

    @Bean
    InMemoryUserDetailsManager users(HoneyGraphProperties props, PasswordEncoder encoder) {
        Map<String, String> generated = new LinkedHashMap<>();
        String admin = configuredOrGenerated("admin", props.users().adminPassword(), generated);
        String analyst = configuredOrGenerated("analyst", props.users().analystPassword(), generated);
        if (!generated.isEmpty()) {
            publish(generated, props);
        }
        return new InMemoryUserDetailsManager(
                User.withUsername("admin").password(encoder.encode(admin)).roles("ADMIN", "ANALYST").build(),
                User.withUsername("analyst").password(encoder.encode(analyst)).roles("ANALYST").build());
    }

    @Bean
    UserAccounts userAccounts(InMemoryUserDetailsManager users, PasswordEncoder encoder, HoneyGraphProperties props) {
        Path file = props.storage().mode() == HoneyGraphProperties.StorageMode.MEMORY
                ? null : props.storage().dataPath().resolve("users.json");
        return new UserAccounts(users, encoder, file);
    }

    private static String configuredOrGenerated(String user, String configured, Map<String, String> generated) {
        if (configured != null && !configured.isBlank()) {
            return configured;
        }
        byte[] random = new byte[15];
        new SecureRandom().nextBytes(random);
        String password = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        generated.put(user, password);
        return password;
    }

    /** Generated passwords go to a local file, never to the log. They change on every start. */
    private static void publish(Map<String, String> generated, HoneyGraphProperties props) {
        Path file = props.storage().dataPath().resolve("initial-credentials.txt");
        StringBuilder text = new StringBuilder("""
                HoneyGraph generated these passwords because none were configured.
                They are replaced at every start. Set HONEYGRAPH_ADMIN_PASSWORD and HONEYGRAPH_ANALYST_PASSWORD
                to choose your own.

                """);
        generated.forEach((user, password) -> text.append(user).append(" : ").append(password).append('\n'));
        try {
            Files.createDirectories(file.getParent());
            Files.writeString(file, text);
            log.warn("No password configured for {}. Generated passwords were written to {}", generated.keySet(), file);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write " + file, e);
        }
    }

    /** Authenticates honeypot sensors by a shared API key so they can push events without a user session. */
    static final class SensorKeyFilter extends OncePerRequestFilter {

        private final byte[] expected;

        SensorKeyFilter(String apiKey) {
            this.expected = apiKey == null ? new byte[0] : apiKey.getBytes(StandardCharsets.UTF_8);
        }

        @Override
        protected boolean shouldNotFilter(HttpServletRequest request) {
            return !request.getRequestURI().startsWith("/api/v1/ingest/");
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String key = request.getHeader(SENSOR_KEY_HEADER);
            if (key != null && expected.length > 0
                    && MessageDigest.isEqual(expected, key.getBytes(StandardCharsets.UTF_8))) {
                var auth = new UsernamePasswordAuthenticationToken("sensor", null,
                        List.of(new SimpleGrantedAuthority("ROLE_SENSOR")));
                SecurityContextHolder.getContext().setAuthentication(auth);
            }
            chain.doFilter(request, response);
        }
    }
}
