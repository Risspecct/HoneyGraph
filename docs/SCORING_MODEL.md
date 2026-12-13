# Behavioural correlation model (`evidence-rarity-1.0`)

## Pipeline
1. **Reconstruction.** Cowrie JSONL is streamed line by line. Interleaved sessions are rebuilt and emitted on
   `cowrie.session.closed` or at end of file. Events logged after the close are merged into the same session.
2. **Candidates.** Inverted index over HASSH, file hashes, commands and download URLs. A value shared by more
   than 100 sessions nominates nothing. Pairs are de-duplicated and keep all their signals.
3. **Similarity.** LCS (commands, events), Jaccard (file hashes, URLs, destination IPs and ports), exact
   (HASSH, client version) and login-outcome comparison. Temporal distance is reported but **not scored**.
4. **Comparability.** A feature is comparable only if both sessions carry it. Otherwise it has no value: it
   is neither agreement nor disagreement.

## Scoring
There is no independently labelled real-world ground truth for the evaluation of this model. Fitting weights to "candidate vs non-candidate" would be circular, because
candidates are *selected* on HASSH, hashes, commands and URLs. So the model only measures **how unusual the
shared behaviour is among unrelated pairs** (the u-probability idea of Fellegi-Sunter record linkage).

* Baseline: up to 50,000 random pairs that are not candidates (seed 42).
* For a feature agreeing with similarity `s > 0`:
  `p = (1 + baseline pairs with similarity >= s) / (1 + baseline size)`, worth `-log2 p` bits.
  Common agreement is worth almost nothing, with no hand-set weight.
* Mismatching and non-comparable features are worth 0 bits.
* Dependent features form families and only the strongest counts: behaviour (commands, events, login),
  payload (hashes, URLs), tooling (HASSH, client version), infrastructure (IPs, ports).
* `score` = bits / the most bits the model can observe. `agreement` = bits / the most bits attainable from the
  comparable features (a mismatch lowers it; missing data does not). `coverage` = comparable features.
* The pair's p-value is the share of baseline pairs with at least as many bits.
  HIGH p <= 0.001, MEDIUM p <= 0.01, LOW p <= 0.05, otherwise the candidate is **not** a correlation.
  These are conventional significance levels (configurable), not fitted thresholds.
* With fewer than 1,000 baseline pairs the result is marked uncalibrated.

## Judgement calls
The feature families and the three significance levels were chosen, not learned. Changing them changes results.

## Limitations
* A correlation is **not** proof of a common attacker.
* No real-world precision or recall can be claimed without independently labelled real-world data. Controlled scenarios do not establish generalization. To measure real-world performance, hand-label a sample of pairs
  from each category and from the rejected candidates.
* Weights reflect how often unrelated pairs agree on a *feature*, not how rare the particular shared *value*
  is. A rare HASSH counts the same as a more common one.
* p-values are per pair, with no correction for the number of pairs tested. With tens of thousands of
  candidates, a 5% level will admit some chance agreements; prefer HIGH for conclusions.
* Calibration is relative to the analysed data set, so scores from different runs are not directly comparable.
* Sessions sent as one record to `/api/v1/ingest/events` have a synthesised event sequence.
* LCS compares the first 4,000 elements of very long sequences.

## Differences from the earlier backend
| Topic | Earlier | Now |
|---|---|---|
| `shasum` on `cowrie.log.*` (terminal recording) | counted as a file hash | excluded (`include-tty-log-hashes=true` restores it) |
| Events after session close | a second session with the same id | merged into one session |
| Session grouping key | session id | sensor + session id |
| A bad JSON line | aborted the run | counted, reported, skipped |
| Sessions without any login | similarity 1.0, flagged non-comparable | no value |
| Passwords | present in raw events | keyed fingerprint only |

These can move session counts, candidate counts and file-hash means away from the reference results.
