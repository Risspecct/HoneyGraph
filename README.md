# HoneyGraph

[![CI](https://github.com/Risspecct/HoneyGraph/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Risspecct/HoneyGraph/actions/workflows/ci.yml)

**Graph-based threat intelligence for distributed honeypot networks.**

HoneyGraph turns honeypot telemetry into an interconnected attack graph and an investigation console. Instead of reviewing isolated log entries, analysts can explore shared infrastructure, compare session behaviour, identify unusual similarities and investigate potentially related activity across sensors.

Built as a B.Tech cybersecurity project at TKR College of Engineering & Technology (Batch D12).

**Stack:** Java 17 · Spring Boot 3.3 · Spring Security · Neo4j 5 · Thymeleaf · Cytoscape.js · Chart.js · Leaflet · Maven · Docker Compose

## Application showcase

> Both screenshots were captured in synthetic demonstration mode. The displayed events, indicators and correlations illustrate the interface, not observed real-world attacks.

### Dashboard

![HoneyGraph dashboard showing activity trends, sensor health and correlation findings](docs/screenshots/dashboard.webp)

### Correlation Explorer

![HoneyGraph correlation explorer showing session relationships and supporting behavioural evidence](docs/screenshots/correlation-explorer.webp)

## What it does

| Capability | Implementation |
|---|---|
| Distributed ingestion | Authenticated sensor API, normalized JSON events and Cowrie session ingestion |
| Dataset processing | Streaming Cowrie JSONL / gzip imports, session reconstruction, background jobs and duplicate handling |
| Knowledge graph | Attack entities, sessions and typed relationships; in-memory queries with Neo4j or file persistence |
| Behavioural correlation | Indexed candidate generation, sequence/set similarity and empirical evidence-rarity scoring |
| Threat analytics | PageRank, Louvain clustering, weighted Jaccard, shortest paths and actor risk scoring |
| Investigation console | Dashboard, graph explorer, sessions, correlation evidence, candidate campaign groups and alerts |
| Intelligence export | IOC, CSV, STIX and GEXF exports; real and synthetic evidence kept distinguishable |
| Access control | Analyst/admin roles, BCrypt account hashes, sensor API keys and credential fingerprints |

## Architecture

```mermaid
flowchart TD
    subgraph Sources[Telemetry sources]
        A[Distributed Cowrie sensors]
        B[Other sensors sending normalized JSON]
        C[Cowrie JSONL or gzip datasets]
        D[Synthetic demo generator]
    end
    A --> E[Authenticated ingestion API]
    B --> E
    C --> F[Dataset import and background jobs]
    D --> G[Normalization and session processing]
    E --> G
    F --> G
    subgraph Core[Spring Boot application]
        G --> H[Entity and relationship graph]
        G --> I[Session behavioural features]
        I --> J[Candidate generation and evidence scoring]
        J --> K[Potential campaign groups]
        H --> L[Graph analytics and alerts]
        H --> M[Storage abstraction]
        J --> M
        K --> N[REST APIs and SSE]
        L --> N
    end
    M <--> O[(Neo4j)]
    M <--> P[(File storage)]
    M <--> Q[Memory mode]
    N --> R[Thymeleaf investigation console]
```

Neo4j, file and memory modes are alternative storage backends, not simultaneous database replicas. Cowrie has dedicated parsing support; other sensor types must supply the normalized event format. The repository is the analysis platform, not a bundled deployment of every honeypot framework.

### Graph model
Nodes: `IP`, `HONEYPOT`, `SERVICE`, `TECHNIQUE` (MITRE ATT&CK), `MALWARE`, `URL`, `COUNTRY`, `ASN`, `CREDENTIAL`
(each stored as `:Entity:<TYPE>`), plus `:AttackSession` nodes.
Relationships: `ATTACKED`, `TARGETED`, `EXPOSES`, `USED_TECHNIQUE`, `DOWNLOADED`, `HOSTED_ON`, `LOCATED_IN`,
`BELONGS_TO`, `TRIED_CREDENTIAL`, `LAUNCHED`, `AGAINST`. Each relationship records a `count` and first/last-seen times.

### Analytics
| Technique | Purpose |
|---|---|
| Weighted **PageRank** | Rank central malware distribution servers and payloads |
| **Louvain** community detection on an attacker projection (IPs linked by shared malware, URLs, rare credentials, ASNs) | Detect botnets / campaigns (modularity Q reported) |
| Weighted **Jaccard** similarity | "Attackers like this one" (attribution hints) |
| **BFS** shortest path (ignoring hub nodes) | Hidden-link finder between any two indicators |
| Risk model (activity, spread, tactics, payloads, credentials, recency) | 0–100 actor score |
| Rule-based ATT&CK mapping (20 techniques) | TTPs and Cyber Kill Chain stage per session |

## Behavioural correlation

1. Reconstruct sessions using sensor identity and session ID, including late-arriving events.
2. Generate candidate pairs with an inverted index over HASSH, file hashes, commands and download URLs; suppress overly common candidate signals.
3. Compare command/event sequences (LCS), sets (Jaccard), client fingerprints and login outcomes. Missing features remain non-comparable.
4. Estimate how unusual each agreement is against sampled non-candidate pairs. Combine the strongest evidence per feature family and classify pairs by empirical significance thresholds.
5. Preserve qualifying links as `(:Session)-[:CORRELATED_WITH]->(:Session)` in Neo4j mode and cluster high/medium links into potential campaign groups.

The score measures unusual shared behaviour, not the probability of a shared attacker. Campaign groups are investigative leads, not confirmed attribution. The model is an explainable statistical approach, not a trained GAT or knowledge graph completion system.

See [scoring methodology](docs/SCORING_MODEL.md) for feature definitions, calibration, threshold choices and limitations.

## Evaluation snapshot

| Check | Outcome |
|---|---|
| Automated Maven suite (13 Dec 2026) | 30 passed, 0 failures, 0 errors, 0 skipped |
| Historical Cowrie datasets | Import, session reconstruction and correlation processing exercised |
| Two-sensor live ingestion and Neo4j restart | Reported successful in prior manual checks; raw logs not archived here |
| Artificial load run (earlier development) | 2.07 million events, 295,000 sessions, 233,380 candidates; not an accuracy benchmark |
| Original research benchmark | Not reproduced |

See [validation record](docs/VALIDATION.md) for dataset metrics, evidence provenance and remaining verification work. No real-world precision or recall, production scalability or confirmed attack attribution is claimed.

## Quick start

Requirements: JDK 17+, internet access for the Maven wrapper and browser libraries. No database is required for the file-backed demo.

```powershell
$env:SERVER_ADDRESS = "127.0.0.1"
$env:HONEYGRAPH_STORAGE = "FILE"
$env:HONEYGRAPH_DATA_DIR = "data-demo"
$env:HONEYGRAPH_SIMULATOR = "true"
$env:HONEYGRAPH_REGISTRATION = "false"
.\mvnw.cmd spring-boot:run
```

Open [http://localhost:8080](http://localhost:8080). If passwords are not configured, the generated `admin` and `analyst` credentials are written to `data-demo/initial-credentials.txt` and change on each start.

For real data, use a fresh PowerShell window, a separate data directory (`data`), and keep `HONEYGRAPH_SIMULATOR=false`. Upload a Cowrie JSONL or gzip file through **Dataset Imports**, monitor **Processing Jobs**, then open **Correlation Explorer**.

### Neo4j mode

Copy `.env.example` to `.env`, fill in the required passwords, disable public registration for shared deployments, and run:

```sh
docker compose up --build
```

The app is served at `localhost:8080`; Neo4j Browser is at `localhost:7474`. Full application image build validation is still outstanding; see the validation record.

| `HONEYGRAPH_STORAGE` | Behaviour |
|---|---|
| `AUTO` (default) | Neo4j if reachable, otherwise files in `data/` |
| `NEO4J` | require Neo4j |
| `FILE` | files only |
| `MEMORY` | nothing survives a restart |

File and Neo4j storage do not migrate into each other.

### Run tests

```powershell
.\mvnw.cmd clean test
```

On Linux/macOS use `sh ./mvnw clean test`.

CI runs the Maven `clean verify` lifecycle on Java 17 for pushes to `main`, pull requests targeting `main`, and manual runs. Test reports are available as workflow artifacts. CI does not currently start Neo4j or validate the Docker image.

Full instructions: [run guide](docs/RUN_GUIDE.md).

## Investigation views

| View | What to explore |
|---|---|
| Dashboard | Activity, severity, geographic distribution and alerts |
| Graph Explorer | Entity neighbourhoods, paths and relationships |
| Correlation Explorer | Pair-level evidence, similarity and confidence category |
| Campaigns | Potentially related session groups and supporting signals |
| Dataset Imports / Processing Jobs | Data provenance and asynchronous processing |



## APIs

Interactive API documentation: `/swagger-ui.html`.

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/datasets/import`, `GET /api/v1/datasets` | upload and history |
| `GET /api/v1/jobs`, `GET /api/v1/jobs/{id}`, `POST /api/v1/jobs/{id}/retry` | background jobs |
| `GET /api/v1/sessions/search`, `/sessions/{id}/behavior`, `/timeline`, `/correlations` | sessions |
| `GET /api/v1/correlations`, `/{id}`, `/{id}/export`, `/graph`, `/summary`, `/model`, `/validation` | correlations |
| `POST /api/v1/correlations/analyze`, `GET /api/v1/candidates` | re-analysis, candidates |
| `GET /api/v1/campaigns`, `/{id}` | groups of potentially related sessions |
| `GET /api/v1/iocs`, `/iocs/csv`, `/iocs/stix` | indicators (synthetic excluded unless requested) |

## Connecting a real honeypot

Set `HONEYGRAPH_SENSOR_KEY` and register the sensor on the **Honeypot Sensors** page (unknown sensors are
rejected unless `HONEYGRAPH_SENSOR_AUTO_REGISTER=true`), then send records with that key:

```bash
curl -X POST http://localhost:8080/api/v1/ingest/events \
  -H "Content-Type: application/json" -H "X-Sensor-Key: $HONEYGRAPH_SENSOR_KEY" \
  -d '{"sensorId":"my-sensor","srcIp":"203.0.113.45","dstPort":22,"protocol":"ssh","commands":["uname -a"]}'
```

Cowrie events can be posted as a JSON array to `/api/v1/ingest/cowrie?sensorId=<id>`; send all events of a
session together. After live ingestion, run correlation from **Processing Jobs**. API: **/swagger-ui.html**.

## Configuration and security

`HONEYGRAPH_ADMIN_PASSWORD`, `HONEYGRAPH_ANALYST_PASSWORD`, `HONEYGRAPH_SENSOR_KEY`,
`HONEYGRAPH_REGISTRATION`, `HONEYGRAPH_ADMIN_REGISTRATION`, `HONEYGRAPH_SENSOR_AUTO_REGISTER`, `HONEYGRAPH_CREDENTIAL_PEPPER`, `HONEYGRAPH_SIMULATOR`,
`HONEYGRAPH_STORAGE`, `HONEYGRAPH_DATA_DIR`, `HONEYGRAPH_MAX_UPLOAD`, `NEO4J_URI`, `NEO4J_USERNAME`,
`NEO4J_PASSWORD`, `PORT`. They can also go in `config/secrets.properties` (not committed).

**Security notes.** Passwords captured by honeypots are stored only as keyed fingerprints, including those set
through `chpasswd` or `passwd` pipes. Other text in attacker commands or URLs is kept as logged. A failed
import keeps the uploaded raw file in `data/uploads/` for retry; delete it if you will not retry. A database
created by the previous version may contain plaintext passwords: start with an empty one. Serve over HTTPS.

Admin self-registration is disabled by default; analyst registration remains enabled unless explicitly disabled. Set `HONEYGRAPH_REGISTRATION=false` before sharing an instance. Only opt into admin self-registration for an isolated demo. Existing accounts are not revoked by changing this setting.

Run honeypots in isolated environments, keep secrets and raw telemetry out of version control, and use HTTPS for remote access. HoneyGraph is a research prototype, not a replacement for an enterprise SIEM or IDS/IPS.

## Project layout

```
src/main/java/com/tkrcet/honeygraph
├── model/        Graph entities, sessions, alerts, sensors, kill chain
├── correlation/  Cowrie JSONL pipeline, similarity, candidates, scoring, campaigns
├── dataset/      Uploads and background jobs
├── ingest/       Normaliser, ATT&CK technique catalog, ingestion pipeline
├── store/        In-memory graph repository + Neo4j persistence (batched Cypher MERGE)
├── analytics/    PageRank, Louvain, WCC, modularity, similarity, risk, shortest path
├── service/      Stats, graph queries, actors, alerts, sensors, SSE, IOC/STIX export
├── simulator/    Distributed honeypot traffic simulator (threat actor profiles)
├── config/       Security (form login, HTTP Basic, sensor API key), OpenAPI
└── web/          Page controller + REST controllers
src/main/resources
├── templates/    Thymeleaf: landing, login, console pages
└── static/       CSS design system, JS (Cytoscape.js, Chart.js, Leaflet)
```

## Documentation

| Document | Contents |
|---|---|
| [Run guide](docs/RUN_GUIDE.md) | Setup, demo, real datasets and Neo4j |
| [Scoring model](docs/SCORING_MODEL.md) | Correlation methodology and limitations |
| [Validation record](docs/VALIDATION.md) | Test results, evidence status and reproduction checklist |

## Research and credits

HoneyGraph applies graph representation and explainable behavioural correlation to distributed honeypot telemetry. The existing project documentation cites M. Rabzelj et al., *Cyberattack Graph Modeling for Visual Analytics*, IEEE Access (2023), DOI `10.1109/ACCESS.2023.3304640`, as implementation background. The academic project also draws on honeypot taxonomy, cyber deception and cybersecurity knowledge graph research. Research references and benchmark provenance require a final bibliography review before publication.

Developed by **Rishik Garg, Vasam Sandeep and Rathnavath Devender**.

Academic research prototype. Simulator-generated IP addresses, hashes and events are synthetic, not evidence of real attacks.
