# Reproducible performance baseline

Run on an otherwise idle machine with the pinned Go toolchain:

```sh
make benchmark-report
```

This writes `/tmp/oidcgate-benchmark.txt` (override `BENCHMARK_REPORT`) with toolchain metadata and five
samples of the in-process reverse-proxy benchmark. Compare commits using
`benchstat`; retain the raw report with release evidence. The benchmark uses a
local upstream, so it measures OIDCGate overhead without provider or network
latency. Release candidates must show p95-equivalent sample latency below 10 ms
and document the host when validating the 500 requests/second and 1,000-stream
working targets. These targets are validation baselines, not production SLOs.
