# Validation compatibility fixtures

These representative HTTP fixtures cover the request forms reported for Stage 1. The external eight-case test set was not available to run.

## Releases

`POST /releases` accepts a package/version pair without a caller-supplied release id, for example `{"package":"libz","version":"1.0.0","day":0}`. The service assigns the stable id `libz@1.0.0`; callers that provide `id` retain that id.

## Deployment changes

`POST /deployments/d1/changes` accepts and stores `criticality` as supplied and accepts `windows` as an array. A representative compatibility fixture is `{"day":0,"criticality":{"level":"urgent","score":9},"windows":["window-a"]}`. The values are test examples only; no enum or nested windows schema is imposed because none was present in the available contract.

## Tokens and reset fixtures

`POST /tokens` can omit `caller` for a non-team role; the role name remains the caller scope for replacement. A team credential may use `team_id` as the caller alias, e.g. `{"role":"team","team_id":"team-a","token":"team-a-2","day":0}`. Reset fixtures accept team and deployment records as arrays or id-keyed objects. A deployment's `team_id` is normalized to its team owner for scoped reads.

## Validation and idempotency

Malformed JSON, unknown fields, invalid field types, and invalid `Idempotency-Key` lengths return HTTP 422 with `error.code` equal to `validation_failed`. Idempotency keys are 1–200 characters; header names follow HTTP's case-insensitive rules while key values are case-sensitive and preserve interior spaces after HTTP parsing. Replays are checked before stale-time rejection.
