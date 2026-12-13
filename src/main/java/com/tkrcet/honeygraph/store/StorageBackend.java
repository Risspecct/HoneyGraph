package com.tkrcet.honeygraph.store;

import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.config.HoneyGraphProperties.StorageMode;
import java.nio.file.Path;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Session;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

/** Decides at start-up where state is persisted. */
@Component
public class StorageBackend {

    private static final Logger log = LoggerFactory.getLogger(StorageBackend.class);

    public enum Engine { NEO4J, FILE, MEMORY }

    private final Engine engine;
    private final Driver driver;
    private final Path dataDir;
    private final String status;

    public StorageBackend(HoneyGraphProperties properties, ObjectProvider<Driver> driverProvider) {
        this.dataDir = properties.storage().dataPath();
        StorageMode mode = properties.storage().mode();
        Driver connected = null;
        String problem = null;
        if (mode == StorageMode.AUTO || mode == StorageMode.NEO4J) {
            try {
                Driver candidate = driverProvider.getIfAvailable();
                if (candidate == null) {
                    throw new IllegalStateException("No Neo4j driver configured");
                }
                candidate.verifyConnectivity();
                createSchema(candidate);
                connected = candidate;
            } catch (Exception e) {
                if (mode == StorageMode.NEO4J) {
                    throw new IllegalStateException("honeygraph.storage.mode=NEO4J but Neo4j is unreachable", e);
                }
                problem = e.getMessage();
            }
        }
        this.driver = connected;
        if (connected != null) {
            this.engine = Engine.NEO4J;
            this.status = "Neo4j connected";
            log.info("Neo4j connected - state is persisted to the graph database");
        } else if (mode == StorageMode.MEMORY) {
            this.engine = Engine.MEMORY;
            this.status = "In memory only (nothing survives a restart)";
        } else {
            this.engine = Engine.FILE;
            this.status = problem == null ? "File storage" : "File storage (Neo4j unreachable)";
            if (problem != null) {
                log.warn("Neo4j unreachable ({}). Persisting to files in {}", problem, dataDir);
            } else {
                log.info("Persisting to files in {}", dataDir);
            }
        }
    }

    private static void createSchema(Driver driver) {
        try (Session s = driver.session()) {
            s.run("CREATE CONSTRAINT entity_id IF NOT EXISTS FOR (n:Entity) REQUIRE n.id IS UNIQUE").consume();
            s.run("CREATE CONSTRAINT session_id IF NOT EXISTS FOR (s:AttackSession) REQUIRE s.id IS UNIQUE").consume();
            s.run("CREATE CONSTRAINT behaviour_session_id IF NOT EXISTS FOR (s:Session) REQUIRE s.id IS UNIQUE")
                    .consume();
            s.run("CREATE INDEX session_ts IF NOT EXISTS FOR (s:AttackSession) ON (s.ts)").consume();
            s.run("CREATE CONSTRAINT document_name IF NOT EXISTS FOR (d:HoneyGraphDocument) REQUIRE d.name IS UNIQUE")
                    .consume();
        }
    }

    public Engine engine() {
        return engine;
    }

    /** Null unless the engine is Neo4j. */
    public Driver driver() {
        return driver;
    }

    public Path dataDir() {
        return dataDir;
    }

    public String status() {
        return status;
    }
}
