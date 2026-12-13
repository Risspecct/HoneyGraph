# Validation record

Updated 13 December 2026. This document distinguishes current automated test results, historical development records and reported manual checks. Historical figures are not independently rerun for the current commit.

## Current automated baseline

On 13 December 2026, after the admin-registration hardening commit `dab6c74`, the project owner reported the output of `mvnw.cmd clean test`:

| Tests | Failures | Errors | Skipped | Duration |
|---:|---:|---:|---:|---:|
| 30 | 0 | 0 | 0 | 65 seconds |

Maven reported BUILD SUCCESS. The suite covers session reconstruction, candidate generation, correlation scoring, graph algorithms, API security, registration, file-backed imports and restart behaviour. This is not a live Neo4j integration test.

## Historical dataset processing (11 December 2026)

The development research notes record the following results using local file storage. Dataset B's final row is cumulative across its three imports; rows are not additive.

| Dataset / run | Events | Sessions | Candidate pairs | Correlations |
|---|---:|---:|---:|---:|
| A — Salty Seagull | 5,624 | 1,871 | 0 | 0 |
| B — final cumulative import | 56,102 | 10,673 | 3,464 | 0 |

Dataset B also recorded seven attacker communities (modularity 0.333). These are processing and exploration results, not ground-truth validation.

A later development conversation reported Dataset C processing of 114,411 events, 24,528 sessions and 2,082 correlations, with 67 alerts. The underlying run export and exact source revision have not been archived in this repository. Treat these as historical reported values, not independently reproducible benchmarks.

A controlled S01 evaluation was also reported with precision and recall of 1.0 (F1 = 1.0). The complete labelled fixture and evaluation procedure are not archived here. This figure applies only to the reported controlled scenario and must not be extrapolated to real traffic.

## Reported manual integration checks (11 December 2026)

Earlier project testing notes report the following:

- Two live Cowrie instances submitted 15 and 14 events respectively (29 total) through authenticated ingestion.
- A separate Neo4j instance was connected via `bolt://127.0.0.1:7688`, correcting an earlier host-port mismatch.
- Restart persistence was reported working.

The original terminal output, exact source revision, Neo4j relationship counts and data consistency comparison are not available in this repository. These are reported smoke checks, not a fully reproduced integration suite. A later startup error involving storage initialization is recorded in development history without a confirmed resolution in the recovered evidence. The full application Docker image build remains unconfirmed.

## Earlier development validation

The initial implementation documentation recorded:

- Browser end-to-end run (headless Edge) over the packaged application, before and after a restart.
- Artificial load run, 6 GB Windows laptop, JVM `-Xmx3g`, file storage: 2,067,486 events, 295,000 sessions, 233,380 candidates, approximately two minutes and 2.7 GB peak process memory. Restart time at this scale was not measured.

The artificial data deliberately contained identical tool families, so all its candidates qualified as correlations. This exercises throughput and plumbing, not real-world accuracy. The figures are historical, hardware-specific and not independently benchmarked here.

## Original research results — not reproduced

The reference dataset (`2025-06-27-events.json`, approximately 1.7 million events) was unavailable when this version was built. The reference figures have not been reproduced. The earlier and newer implementations have not been compared side by side on identical input.

To reproduce:

1. Import the reference file through Dataset Imports with sufficient JVM heap.
2. Compare the validation table (also `GET /api/v1/correlations/validation`) against the reference figures.
3. For closer comparison, repeat with `honeygraph.correlation.include-tty-log-hashes=true` in a fresh data directory and investigate the remaining differences.

Reference figures are comparison targets only and never influence scoring. See [SCORING_MODEL.md](SCORING_MODEL.md).

## Remaining verification

- Build the complete Docker Compose application image and archive startup and health output.
- Repeat Neo4j ingestion and restart on a recorded commit with explicit NEO4J storage mode (no file fallback).
- Capture counts before and after restart, including behavioural correlation links using a fixture that produces nonzero links.
- Compare equivalent FILE and NEO4J datasets; test failed writes, retry and recovery after database outages.
- Archive sanitized fixtures, run configurations, labelled evaluation data and outputs; measure precision and recall on independently labelled real traffic.
- Reproduce original research results and review bibliography provenance.

Useful read-only Cypher checks:

```cypher
MATCH (n:Entity) RETURN count(n) AS entities;
MATCH (s:AttackSession) RETURN count(s) AS sessions;
MATCH (:Session)-[c:CORRELATED_WITH]->(:Session) RETURN count(c) AS correlations;
```

Counts alone do not prove complete data integrity. Compare representative records, relationship properties and application-level results as well.
