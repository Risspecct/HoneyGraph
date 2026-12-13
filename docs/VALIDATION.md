# Validation status

## Not validated: the research results
The research data set (`2025-06-27-events.json`, about 1.7 million events) was not available while this
version was built, so **none of the reference figures has been reproduced**. To do it:

1. Dataset Imports: upload the file (give Java enough memory, e.g. `-Xmx3g` or more).
2. Read the "Validation against earlier research" table (also `GET /api/v1/correlations/validation`).
3. For the closest comparison, also run once with `honeygraph.correlation.include-tty-log-hashes=true` on an
   empty data directory, then investigate the remaining differences (see SCORING_MODEL.md).

Reference values are shown for comparison only and never influence scoring.
The earlier and new code have also not been run side by side on identical input.

## Tested
* `mvnw test`: pipeline, comparability, candidates, scoring, reproducibility, API security, and an
  import, re-import and restart run with file storage that checks no password is returned or stored.
* Browser end-to-end run (headless Edge) over the packaged application, before and after a restart.
* Load run on **artificial** data, 6 GB Windows laptop, `-Xmx3g`, file storage: 2,067,486 events and
  295,000 sessions gave 233,380 candidates in about 2 minutes, 2.7 GB peak process memory. Real data has
  different value frequencies, so time and memory will differ. Restart time at this size was not measured.

The artificial data contains deliberately identical tool families, so its candidates all score as
correlations. That checks the plumbing; it says nothing about how well the model separates real attacks.

## Not tested
* **Neo4j.** No Neo4j server was running, so the Neo4j queries (including `CORRELATED_WITH`) compile but
  have never been executed. Verify with `docker compose up --build`: import a file, restart, and run
  `MATCH (:Session)-[c:CORRELATED_WITH]->(:Session) RETURN count(c)`.
* The Docker image build.
* Failed-write retry and recovery against a database that goes down.
