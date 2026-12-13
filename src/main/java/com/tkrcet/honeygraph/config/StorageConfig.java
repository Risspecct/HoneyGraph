package com.tkrcet.honeygraph.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tkrcet.honeygraph.store.FileStateStore;
import com.tkrcet.honeygraph.store.MemoryStateStore;
import com.tkrcet.honeygraph.store.Neo4jStateStore;
import com.tkrcet.honeygraph.store.StateStore;
import com.tkrcet.honeygraph.store.StorageBackend;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class StorageConfig {

    @Bean
    StateStore stateStore(StorageBackend backend, ObjectMapper mapper) {
        return switch (backend.engine()) {
            case NEO4J -> new Neo4jStateStore(backend.driver(), mapper);
            case FILE -> new FileStateStore(backend.dataDir(), mapper);
            case MEMORY -> new MemoryStateStore();
        };
    }
}
