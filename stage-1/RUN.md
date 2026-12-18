# Exposure Stage 1

Build and run without network access at runtime:

```sh
docker build -t exposure-stage1 stage-1
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage1
```

Dependencies are installed during `docker build`; the running container only reads and writes `/data/state.json`.

Planning uses a bounded default policy when the contract does not provide a
custom scheduler: a plan can schedule at most 100 exposures, prioritizes
exploited advisories and then the nearest `fix_by` date (stable exposure ID
breaks ties), and records assignments without changing an exposure's `fix_by`.
An exposure receives `fix_by = opened_day + 7` on its first matching scan; later
scans do not move that deadline. The summary marks it overdue only when the
highest accepted day is greater than `fix_by`.
