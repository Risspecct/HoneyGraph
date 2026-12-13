# HoneyGraph: Graph-Based Threat Intelligence Platform for Distributed Honeypot Networks

B.Tech project · Cybersecurity · Dept. of CSE, TKR College of Engineering & Technology · **Batch D12**
Rishik Garg · Vasam Sandeep · Rathnavath Devender

Base paper: M. Rabzelj et al., *Cyberattack Graph Modeling for Visual Analytics*, IEEE Access, 2023 (DOI 10.1109/ACCESS.2023.3304640).

HoneyGraph collects attack sessions from distributed honeypots, splits each attack into **entities (nodes)** and
**actions (edges)**, and merges them into one **global attack graph** stored in Neo4j. Graph analytics then
surface recurring attackers, botnets, malware distribution infrastructure and coordinated campaigns. Analysts
explore the results in a web console.

---

## Quick start

Full step-by-step instructions: [docs/RUN_GUIDE.md](docs/RUN_GUIDE.md).

Requirements: **Java 17+**. The bundled Maven wrapper downloads Maven.

```powershell
$env:HONEYGRAPH_ADMIN_PASSWORD   = "choose-one"
$env:HONEYGRAPH_ANALYST_PASSWORD = "choose-one"
.\mvnw.cmd spring-boot:run
```

Open **http://localhost:8080** and sign in as `admin` or `analyst`. If you set no password, a random one is
written to `data/initial-credentials.txt` at every start.

New users can sign up at **/register** as analysts by default. Only roles and password hashes are saved in
`users.json` in the data directory. Admin self-registration is disabled by default in all deployment modes.
Before exposing the app to others, set `HONEYGRAPH_REGISTRATION=false` to disable public sign-up entirely.
Only set `HONEYGRAPH_ADMIN_REGISTRATION=true` for an isolated demo: anyone who can reach the app could
then create an admin account and delete all data. Changing this setting does not revoke existing accounts.

The platform starts **empty**. Upload a Cowrie JSONL file (`.gz` is fine) under **Dataset Imports**, then
open the **Correlation Explorer**. For a demo with labelled synthetic traffic also set
`$env:HONEYGRAPH_SIMULATOR = "true"` (use a separate `HONEYGRAPH_DATA_DIR`).
For large datasets build with `.\mvnw.cmd package` and run `java -Xmx3g -jar target/honeygraph-1.0.0.jar`.

### With Neo4j
Copy `.env.example` to `.env`, fill it in, then run `docker compose up --build`.
Neo4j support has not yet been run against a live server: see [docs/VALIDATION.md](docs/VALIDATION.md).

| `HONEYGRAPH_STORAGE` | Behaviour |
|---|---|
| `AUTO` (default) | Neo4j if reachable, otherwise files in `data/` |
| `NEO4J` | require Neo4j |
| `FILE` | files only |
| `MEMORY` | nothing survives a restart |

File and Neo4j storage do not migrate into each other.

## Behavioural correlation

Cowrie JSONL, session reconstruction, behavioural features, candidates, evidence-rarity scoring, then
`(:Session)-[:CORRELATED_WITH]->(:Session)`. See [docs/SCORING_MODEL.md](docs/SCORING_MODEL.md) and
[docs/VALIDATION.md](docs/VALIDATION.md). This is separate from the weighted Jaccard similarity of attacker
graph neighbourhoods (`/api/v1/analytics/similar/{ip}`).

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/datasets/import`, `GET /api/v1/datasets` | upload and history |
| `GET /api/v1/jobs`, `GET /api/v1/jobs/{id}`, `POST /api/v1/jobs/{id}/retry` | background jobs |
| `GET /api/v1/sessions/search`, `/sessions/{id}/behavior`, `/timeline`, `/correlations` | sessions |
| `GET /api/v1/correlations`, `/{id}`, `/{id}/export`, `/graph`, `/summary`, `/model`, `/validation` | correlations |
| `POST /api/v1/correlations/analyze`, `GET /api/v1/candidates` | re-analysis, candidates |
| `GET /api/v1/campaigns`, `/{id}` | groups of potentially related sessions |
| `GET /api/v1/iocs`, `/iocs/csv`, `/iocs/stix` | indicators (synthetic excluded unless requested) |

---

## Architecture

```
 Distributed sensors          Processing pipeline (Spring Boot)          Storage            Presentation
 ┌───────────────┐  HTTPS   ┌──────────────────────────────────────┐   ┌──────────┐   ┌──────────────────┐
 │ Cowrie SSH    │─────────▶│ Ingest API (X-Sensor-Key)            │   │  Neo4j   │   │ Landing page     │
 │ Dionaea SMB   │  JSON    │ Cowrie adapter → Normaliser          │──▶│ (durable)│   │ Dashboard + map  │
 │ Glastopf web  │          │ ATT&CK mapper → Kill-chain stages    │   └────┬─────┘   │ Graph explorer   │
 │ Redis / MySQL │          │ Decompose → merge into global graph  │        │         │ Actors/Campaigns │
 │ Conpot ICS    │          │ Correlation alert engine             │◀───────┘         │ Attack browser   │
 └───────────────┘          │ Analytics: PageRank, Louvain,        │──── REST + SSE ─▶│ STIX/CSV/GEXF    │
                            │ Jaccard similarity, BFS, risk model  │                  └──────────────────┘
                            └──────────────────────────────────────┘
```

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

### Correlation alerts
`COMPROMISE`, `MALWARE_CAMPAIGN` (3+ / 10+ distributors), `MULTI_SENSOR` (3+ / 5+ honeypots), `PERSISTENCE`,
`NEW_MALWARE`, `BRUTE_FORCE`. Alerts are pushed live to the console over Server-Sent Events.

---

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

## Configuration

`HONEYGRAPH_ADMIN_PASSWORD`, `HONEYGRAPH_ANALYST_PASSWORD`, `HONEYGRAPH_SENSOR_KEY`,
`HONEYGRAPH_REGISTRATION`, `HONEYGRAPH_ADMIN_REGISTRATION`, `HONEYGRAPH_SENSOR_AUTO_REGISTER`, `HONEYGRAPH_CREDENTIAL_PEPPER`, `HONEYGRAPH_SIMULATOR`,
`HONEYGRAPH_STORAGE`, `HONEYGRAPH_DATA_DIR`, `HONEYGRAPH_MAX_UPLOAD`, `NEO4J_URI`, `NEO4J_USERNAME`,
`NEO4J_PASSWORD`, `PORT`. They can also go in `config/secrets.properties` (not committed).

**Security notes.** Passwords captured by honeypots are stored only as keyed fingerprints, including those set
through `chpasswd` or `passwd` pipes. Other text in attacker commands or URLs is kept as logged. A failed
import keeps the uploaded raw file in `data/uploads/` for retry; delete it if you will not retry. A database
created by the previous version may contain plaintext passwords: start with an empty one. Serve over HTTPS.

---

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

Tests: `mvnw test` covers the correlation pipeline, graph algorithms, API security and an import-and-restart run.

> The simulator produces **synthetic** data for demonstration. IP addresses and hashes it generates do not
> describe real activity.
