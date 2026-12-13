package com.tkrcet.honeygraph;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import java.util.zip.GZIPInputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.web.context.WebApplicationContext;

/** Imports a dataset through the API with file persistence, then restarts the application. */
class ImportAndRestartTest {

    @TempDir
    static Path dataDir;

    private MockMvc mvc;
    private ObjectMapper mapper;

    /** The application is started by hand so that it can be stopped and started again. */
    private static ConfigurableApplicationContext start() {
        return new SpringApplicationBuilder(HoneyGraphApplication.class)
                .web(WebApplicationType.SERVLET)
                .run("--server.port=0", "--honeygraph.storage.mode=FILE",
                        "--honeygraph.storage.data-dir=" + dataDir,
                        "--honeygraph.users.admin-password=test-admin",
                        "--honeygraph.users.analyst-password=test-analyst");
    }

    private static MockMvc mockMvc(ConfigurableApplicationContext context) {
        return MockMvcBuilders.webAppContextSetup((WebApplicationContext) context)
                .apply(SecurityMockMvcConfigurers.springSecurity()).build();
    }

    private final StringBuilder responses = new StringBuilder();

    private JsonNode json(String path) throws Exception {
        return read(mvc.perform(get(path).with(user("analyst").roles("ANALYST"))), 200);
    }

    private JsonNode read(ResultActions result, int expected) throws Exception {
        var response = result.andReturn().getResponse();
        String body = response.getContentAsString(StandardCharsets.UTF_8);
        assertThat(response.getStatus()).as(body).isEqualTo(expected);
        responses.append(body);
        return mapper.readTree(body);
    }

    private JsonNode importFile(byte[] content) throws Exception {
        JsonNode job = read(mvc.perform(multipart("/api/v1/datasets/import")
                .file(new MockMultipartFile("file", "../../cowrie.jsonl", "application/octet-stream", content))
                .with(user("analyst").roles("ANALYST")).with(csrf())), 202);
        for (int i = 0; i < 600; i++) {
            JsonNode current = json("/api/v1/jobs/" + job.get("id").asText());
            String status = current.get("status").asText();
            if (status.equals("COMPLETED") || status.equals("FAILED")) {
                return current;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("Job did not finish");
    }

    @Test
    void importCorrelateReimportAndSurviveRestart(@TempDir Path work) throws Exception {
        ConfigurableApplicationContext context = start();
        mvc = mockMvc(context);
        mapper = context.getBean(ObjectMapper.class);
        Path file = work.resolve("events.jsonl");
        long events = CowrieTestData.write(file, 1_500, 11);
        Files.writeString(file, "this is not json\n{\"eventid\":\"x\"}\n", java.nio.file.StandardOpenOption.APPEND);
        byte[] content = Files.readAllBytes(file);

        JsonNode job = importFile(content);
        assertThat(job.get("status").asText()).as(job.toString()).isEqualTo("COMPLETED");
        assertThat(job.get("fileName").asText()).isEqualTo("cowrie.jsonl");
        assertThat(job.get("events").asLong()).isEqualTo(events);
        assertThat(job.get("sessions").asLong()).isEqualTo(1_500);
        assertThat(job.get("newSessions").asLong()).isEqualTo(1_500);
        assertThat(job.get("openAtEndOfFile").asLong()).isPositive();
        assertThat(job.get("malformedRecords").asLong()).isEqualTo(1);
        assertThat(job.get("skippedRecords").asLong()).isEqualTo(1);
        assertThat(job.get("errorSamples")).hasSize(2);
        assertThat(job.get("candidatePairs").asLong()).isPositive();
        assertThat(job.get("correlations").asLong()).isPositive();

        JsonNode overview = json("/api/v1/stats/overview");
        long graphSessions = overview.get("totalSessions").asLong();
        assertThat(overview.at("/correlation/scope").asText()).isEqualTo("REAL");
        assertThat(overview.at("/correlation/syntheticSessions").asLong()).isZero();

        JsonNode list = json("/api/v1/correlations?limit=5");
        assertThat(list.get("total").asLong()).isEqualTo(job.get("correlations").asLong());
        String correlationId = list.at("/items/0/id").asText();
        String sessionId = list.at("/items/0/sessionA/id").asText();
        JsonNode detail = json("/api/v1/correlations/" + correlationId);
        assertThat(detail.get("features")).hasSize(9);
        assertThat(detail.get("evidence")).isNotEmpty();

        assertThat(json("/api/v1/candidates?limit=1").get("total").asLong())
                .isEqualTo(job.get("candidatePairs").asLong());
        assertThat(json("/api/v1/sessions/" + sessionId + "/behavior").get("commandSequence")).isNotEmpty();
        assertThat(json("/api/v1/sessions/" + sessionId + "/timeline").get("events")).isNotEmpty();
        assertThat(json("/api/v1/sessions/" + sessionId + "/correlations").get("total").asLong()).isPositive();
        assertThat(json("/api/v1/sessions/" + sessionId + "/graph").get("nodes")).isNotEmpty();
        assertThat(json("/api/v1/sessions/search?q=" + sessionId).get("total").asLong()).isEqualTo(1);
        JsonNode graph = json("/api/v1/correlations/graph?sessionId=" + sessionId);
        assertThat(graph.get("edges").findValuesAsText("kind")).contains("behavioural", "entity");
        assertThat(json("/api/v1/correlations/graph?sessionId=" + sessionId + "&layer=behavioural")
                .get("edges").findValuesAsText("kind")).containsOnly("behavioural");
        JsonNode campaigns = json("/api/v1/campaigns");
        assertThat(campaigns.get("groups")).isNotEmpty();
        assertThat(json("/api/v1/campaigns/" + campaigns.at("/groups/0/id").asText()).get("evidence")).isNotEmpty();
        assertThat(json("/api/v1/alerts?rule=BEHAVIOURAL_CORRELATION")).isNotEmpty();
        assertThat(json("/api/v1/iocs").get("total").asLong()).isPositive();
        assertThat(json("/api/v1/correlations/validation").get("comparableDataset").asBoolean()).isFalse();
        json("/api/v1/correlations/summary");
        json("/api/v1/correlations/model");
        json("/api/v1/stats/activity");
        json("/api/v1/sensors");
        json("/api/v1/datasets");
        json("/api/v1/graph?limit=50");
        json("/api/v1/iocs/stix?minRisk=0");
        mvc.perform(get("/api/v1/correlations/unknown").with(user("analyst").roles("ANALYST")))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isNotFound());

        String alertId = json("/api/v1/alerts?limit=1").get(0).get("id").asText();
        mvc.perform(post("/api/v1/alerts/" + alertId + "/ack").with(user("analyst").roles("ANALYST")).with(csrf()))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isNoContent());

        // importing the same file again must not create or double count anything
        JsonNode again = importFile(content);
        assertThat(again.get("status").asText()).isEqualTo("COMPLETED");
        assertThat(again.get("newSessions").asLong()).isZero();
        assertThat(again.get("duplicateSessions").asLong()).isEqualTo(1_500);
        assertThat(json("/api/v1/stats/overview").get("totalSessions").asLong()).isEqualTo(graphSessions);
        assertThat(json("/api/v1/correlations?limit=1").get("total").asLong()).isEqualTo(list.get("total").asLong());

        JsonNode failed = importFile("hello\nworld\n".getBytes(StandardCharsets.UTF_8));
        assertThat(failed.get("status").asText()).isEqualTo("FAILED");
        assertThat(failed.get("failure").asText()).contains("No Cowrie events");

        // the API description and every page render
        JsonNode docs = json("/v3/api-docs");
        for (String path : List.of("/api/v1/datasets/import", "/api/v1/datasets", "/api/v1/jobs/{id}",
                "/api/v1/sessions/{id}/behavior", "/api/v1/sessions/{id}/timeline", "/api/v1/correlations",
                "/api/v1/correlations/{id}", "/api/v1/sessions/{id}/correlations", "/api/v1/candidates",
                "/api/v1/correlations/graph", "/api/v1/campaigns")) {
            assertThat(docs.get("paths").has(path)).as(path).isTrue();
        }
        for (String page : List.of("dashboard", "correlations", "sessions", "graph", "campaigns", "alerts", "iocs",
                "sensors", "datasets", "jobs", "actors", "intel")) {
            var response = mvc.perform(get("/app/" + page).with(user("analyst").roles("ANALYST")))
                    .andReturn().getResponse();
            assertThat(response.getStatus()).as(page).isEqualTo(200);
            assertThat(response.getContentAsString()).as(page).contains("HoneyGraph").contains("</html>");
        }

        assertThat(responses.toString()).doesNotContain(CowrieTestData.PASSWORD_MARKER);

        // restart on the same data directory
        context.close();
        assertNoPasswordOnDisk(dataDir);
        try (ConfigurableApplicationContext restarted = start()) {
            mvc = mockMvc(restarted);
            assertThat(json("/api/v1/stats/overview").get("totalSessions").asLong()).isEqualTo(graphSessions);
            assertThat(json("/api/v1/correlations?limit=1").get("total").asLong())
                    .isEqualTo(list.get("total").asLong());
            assertThat(json("/api/v1/correlations/" + correlationId).get("evidence")).isNotEmpty();
            assertThat(json("/api/v1/datasets")).hasSize(3);
            JsonNode alerts = json("/api/v1/alerts?limit=5000");
            assertThat(Stream.iterate(0, i -> i < alerts.size(), i -> i + 1).map(alerts::get)
                    .filter(a -> a.get("id").asText().equals(alertId)))
                    .singleElement().satisfies(a -> assertThat(a.get("acknowledged").asBoolean()).isTrue());
        }
    }

    private static void assertNoPasswordOnDisk(Path dir) throws IOException {
        try (Stream<Path> files = Files.walk(dir)) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                try (InputStream raw = Files.newInputStream(file);
                     InputStream in = file.toString().endsWith(".gz") ? new GZIPInputStream(raw) : raw) {
                    // failed uploads are kept for retry and still hold the original file
                    if (!file.getParent().endsWith("uploads")) {
                        assertThat(new String(in.readAllBytes(), StandardCharsets.UTF_8)).as(file.toString())
                                .doesNotContain(CowrieTestData.PASSWORD_MARKER);
                    }
                }
            }
        }
    }
}
