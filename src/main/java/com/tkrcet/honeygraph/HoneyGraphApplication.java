package com.tkrcet.honeygraph;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * HoneyGraph - Graph-Based Threat Intelligence Platform for Distributed Honeypot Networks.
 *
 * <p>Pipeline: distributed honeypot sensors -> ingestion/normalisation -> graph store (Neo4j or
 * in-memory) -> graph analytics (PageRank, community detection, similarity) -> REST API + dashboard.
 *
 * <p>Neo4j is accessed directly through the Bolt driver with hand-written Cypher.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class HoneyGraphApplication {

    public static void main(String[] args) {
        SpringApplication.run(HoneyGraphApplication.class, args);
    }
}
