# Observability

[Docs index](README.md)

ShitSpeak exposes operational signals through structured logs, optional Loki shipping, S2S status pages, Prometheus text metrics, remote write, and Grafana provisioning examples.

## Local Logging

Use `RUST_LOG` while developing:

```powershell
$env:RUST_LOG = "debug"
cargo run
```

## Loki Logging

Enable `[logging.loki]` in `config.toml` or set equivalent
`SHITSPEAK_LOGGING__LOKI__*` environment variables:

```toml
[logging.loki]
enabled = true
url = "http://localhost:3100"
filter = "shitspeak_rs=debug"
labels = { environment = "dev" }
```

If `filter` is omitted, Loki shipping defaults to `shitspeak_rs=<level>`, so dependency logs are not sent unless the directive is widened. Failed pushes are retried from a bounded in-memory cache. Loki streams automatically include a `node_id` label with the resolved S2S node id.

Useful tuning:

```toml
batch_size = 128
flush_interval_ms = 1000
queue_capacity = 4096
retry_cache_capacity = 4096
retry_initial_interval_ms = 1000
retry_max_interval_ms = 30000
```

## S2S Status Page

When clustering config includes:

```toml
[s2s]
status_http_listen = "0.0.0.0:64750"
```

the node exposes a local status page with topology, route, link, S2S queue,
packet IO, and compression views.

The same listener serves Prometheus metrics on `/metrics` and `/s2s/metrics`,
including `shitspeak_s2s_queue_status` for incoming and outgoing queue depth,
capacity, high watermark, samples, and full samples. S2S transport queue depth,
capacity, and high watermark are reported as bytes because those queues are
adaptive byte-budgeted queues.

### Advertised link load metrics

Per advertised link, labelled like the other `shitspeak_s2s_link_*` series
(`source`, `target`, `transport`). All values are 0 for legacy advertisers.

| Metric | Extra labels | Meaning |
| --- | --- | --- |
| `shitspeak_s2s_link_datagram_queue_delay_us` | | Advertised datagram-lane queueing delay. |
| `shitspeak_s2s_link_stream_queue_delay_us` | | Advertised stream-lane queueing delay. |
| `shitspeak_s2s_link_congested` | `level=best_effort\|reliable_low_latency\|reliable` | 1 while the origin has latched congestion for that service level. |
| `shitspeak_s2s_link_delivery_rate_bps` | | Advertised passive delivery-rate estimate in bytes/sec (windowed max over the best stream transport; 0 = no estimate). |
| `shitspeak_s2s_link_utilization_ppm` | | Advertised utilization: wire-level sent rate of that transport over the estimate, clamped to 1 000 000 ppm; 0 when that ratio is above 1.25 (the estimate is too low to judge by) and when there is no estimate. It rises at once and falls by `route_congestion_decay_half_life_ms` decay. Receivers apply the capacity cost term only above `route_capacity_knee_pct` (default 70%) and only when the estimate is non-zero. |

### Direct delivery-rate metrics

Local, per direct peer and transport (labels `source`, `peer`, `transport`). The
estimate is measured passively from acknowledged bytes (TCP on Linux) or sent
minus lost bytes (QUIC) over intervals where the sender was backlogged; there are
no probes. KCP, UDP datagrams and non-Linux TCP never produce an estimate.

| Metric | Extra labels | Meaning |
| --- | --- | --- |
| `shitspeak_s2s_direct_metric_delivery_rate_bps` | | Windowed-max delivery rate in bytes/sec. Absent while there is no estimate (an idle link never has one). |
| `shitspeak_s2s_direct_metric_delivery_samples` | `result=valid\|app_limited` | Samples used for the estimate, and samples discarded because the sender was not backlogged at both ends of the interval. |

### Direct-link Hello and LSDB sync metrics

Exported from `overlay/link_metrics.rs` on the same `/metrics` endpoints. Labels
are bounded: `peer` is the node id, all other labels are fixed. Fixed-label
counters are exported at zero before the first event.

- `shitspeak_s2s_hello_messages_sent_total{kind=hello|ack|confirm}` and
  `shitspeak_s2s_hello_bytes_sent_total{kind}`: Hello-class traffic this node sent.
- `shitspeak_s2s_hello_exchanges_total{role=initiator|responder|legacy,result=completed|timeout}`:
  Hello exchange outcomes.
- `shitspeak_s2s_hello_suppressed_total{reason=peer_initiates|in_flight|passive_proof}`:
  Hellos not sent, counted at most once per peer per exchange window (one
  cadence), not per ticker tick. `peer_initiates`: the peer runs the periodic
  exchange; `in_flight`: our previous Hello is still unanswered; `passive_proof`:
  Hello-class silence alone would have started suspect probes, but overlay
  traffic from the peer proves it alive.
- `shitspeak_s2s_hello_passive_saves_total`: episodes where overlay traffic kept a
  link up while its Hello-class silence had already passed the dead threshold.
- `shitspeak_s2s_hello_detect_seconds_{bucket,sum,count}` (`le` = 1, 2, 3, 4, 5,
  7, 10, 15, +Inf): silence observed at the moment a link was declared down.
- `shitspeak_s2s_hello_link_mode{peer,mode=new|stable|degraded}` (value 1 for the
  current mode), `shitspeak_s2s_hello_link_interval_ms{peer}` and
  `shitspeak_s2s_hello_peer_proto{peer,proto=unknown|legacy|v2}`: per-peer link
  state while the link is up, removed when the link goes down or the peer is
  removed.
- `shitspeak_s2s_link_transitions_total{peer,direction=up|down}`: link state changes.
- `shitspeak_s2s_lsdb_sync_bytes_total{direction=tx|rx,kind=request|response}` and
  `shitspeak_s2s_lsdb_sync_lsas_total{direction=tx|rx}`: LSDB sync volume.
- `shitspeak_s2s_lsdb_link_up_sync_total{decision=immediate|deferred|coalesced}`:
  link-up sync damper decisions.
- `shitspeak_s2s_overlay_transport_policy_drops_total{body}`: overlay bodies
  dropped because they arrived over a transport they may not ride (anything
  but best-effort `OverlayData` over UDP). Honest nodes never trigger it; a
  non-zero value means a peer sends control or reliable traffic over UDP.

Fixed-label series appear at zero until the first event.

#### Rollout / canary

Deploy HK first. While it runs, watch urgent Control-lane floods, Hello expiry
(`shitspeak_s2s_hello_detect_seconds`, `link_transitions_total{direction=down}`),
and route exclusion / quarantine behavior. Rollback is `hello_v2_enabled = false`
in `[s2s.overlay]`, which is wire-identical to the legacy Hello.

### Transport session lifecycle metrics

Rendered by `session_metric_samples` in `status.rs` from
`shitspeak_s2s_transport::session_metrics_snapshot()`. All are counters. Fixed
label sets are exported at zero before the first event; `peer` is the node id,
or `other` for dial attempts that overflowed the per-peer tracking cap.

- `shitspeak_s2s_transport_keepalive_total{transport,result=sent|sent_standby|suppressed_active}`:
  keepalive pings sent or suppressed.
- `shitspeak_s2s_transport_mtu_probe_total{result=sent|lost|confirmed|stopped}`:
  UDP path-MTU probe outcomes.
- `shitspeak_s2s_transport_udp_kex_total{event}`: UDP Noise NNpsk0 handshake
  events on this node. Initiator: `init_sent`, `resp_received`,
  `resp_decrypt_failed`, `resp_unexpected`. Responder: `init_received`,
  `init_no_binding` (no live post-quantum stream to the sender carries the
  init's binding id), `init_replayed`, `init_decrypt_failed`, `init_yielded`
  (this node, the higher id, gave up its own init), `init_ignored` (this
  node, the lower id, kept its own init), `resp_sent`, `resp_resent`,
  `candidate_confirmed`, `candidate_expired`. Both roles: `kex_rate_limited`,
  `legacy_kind_dropped` (an old-protocol KeyOffer/KeyReady arrived; expected
  only while versions are mixed), `exchange_promoted`, `exchange_exhausted`.
  A peer whose `init_sent` climbs while this side's `init_received` stays flat
  is losing the init on the path; a rising `init_no_binding` means the two
  nodes share no live post-quantum TCP/KCP stream.
- `shitspeak_s2s_transport_udp_binding_total{result=pq|classical|unverifiable}`:
  established streams by whether they can key the UDP handshake. `pq`: the
  TCP/KCP TLS session negotiated an ML-KEM hybrid group and exported a
  binding; `classical`: TCP/KCP without ML-KEM (no binding); `unverifiable`:
  QUIC, whose negotiated group quinn does not expose, or a PQ TCP/KCP session
  whose keying-material export failed (no binding either way). Raw UDP to
  a peer needs at least one live `pq` stream.
- `shitspeak_s2s_transport_redundant_sessions_closed_total{transport}`: duplicate
  sessions closed.
- `shitspeak_s2s_transport_dial_attempts_total{transport}`: outbound dial attempts.
- `shitspeak_s2s_transport_dial_attempts_by_peer_total{peer,transport}`: dial
  attempts per peer (bounded, overflow under `peer="other"`).
- `shitspeak_s2s_transport_dial_results_total{transport,result=success|failure}`:
  dial outcomes.
- `shitspeak_s2s_transport_handshake_failures_total{transport,direction=inbound|outbound,reason,known_peer_ip=true|false}`:
  handshake failures by coarse reason (`eof`, `aborted_by_peer`, `reset`,
  `timeout`, `cert_rejected`, `self_loop`, `duplicate_identity`, `cap_reached`,
  `protocol`, `other`).
- `shitspeak_s2s_transport_handshake_elapsed_bucket_count{transport,direction,le}`:
  elapsed time of failed handshakes in ms (`le` = 100, 500, 1000, 2000, 5000,
  10000, +Inf). Buckets are NON-cumulative (each failure counted in exactly one
  bucket), matching the existing `*_bucket_total` series, so do not use
  `histogram_quantile` on it directly.

## Metrics Server

The dedicated observability metrics endpoint is configured separately:

```toml
[observability.metrics]
enabled = true
listen = "0.0.0.0:64751"
path = "/metrics"
```

`/health` returns a simple health response.

The endpoint also emits `shitspeak_build_info`, a gauge with value `1` and
labels for the local node, app name, app version, commit hash, commit date, and
build date. Use it to compare deployed binary versions across scraped nodes.

## Memory Metrics

The metrics endpoint and remote write also publish three layers of memory
metrics, so a heap that grew can be explained without a profiler build. All of
them carry a `node` label. The `/proc` and cgroup families are Linux only; the
allocator family exists only when the binary's global allocator is jemalloc (the
default Linux build). The samples are collected at most once every five seconds
and `shitspeak_memory_scrape_seconds` reports what a collection cost.

### Process, host and cgroup

| Metric | Labels | Meaning |
| --- | --- | --- |
| `shitspeak_process_memory_bytes` | `kind` = `rss_anon`, `rss_file`, `rss_shmem`, `swap`, `hwm`, `anon_huge`, `vm_size`, `vm_data` | `/proc/self` memory. `anon_huge` is the part of the anonymous heap backed by transparent huge pages. |
| `shitspeak_process_threads`, `shitspeak_process_open_fds` | | OS threads and open descriptors. |
| `shitspeak_host_memory_bytes` | `kind` = `total`, `available`, `active_anon`, `inactive_anon`, `anon_pages`, `anon_huge`, `cached`, `swap_total`, `swap_free` | `/proc/meminfo`. |
| `shitspeak_host_memory_events_total` | `event` = `oom_kill`, `thp_fault_alloc`, `thp_collapse_alloc`, `thp_split_page`, `pgmajfault`, `swap_in`, `swap_out` | `/proc/vmstat` counters. Alert on `increase(...{event="oom_kill"}[1h]) > 0`. |
| `shitspeak_host_memory_pressure_ratio`, `shitspeak_host_memory_pressure_stall_seconds_total` | `scope` = `some`/`full`, `window` = `10`/`60`/`300` | Memory pressure stall information (PSI). |
| `shitspeak_host_thp_info` | `enabled`, `defrag`, `max_ptes_none` | The host's transparent huge page policy. |
| `shitspeak_cgroup_memory_bytes`, `shitspeak_cgroup_memory_events_total` | `kind` / `event` | The service's cgroup v2 `memory.*` files, when readable. |

### Allocator (jemalloc)

`shitspeak_allocator_memory_bytes{kind=...}` separates live data from memory the
allocator keeps:

* `allocated`: bytes the program asked for and still holds (live data).
* `active`: pages that hold live data; `active - allocated` is slab and extent
  fragmentation.
* `resident`: pages the allocator keeps resident; `resident - active` is freed
  memory not yet returned, of which `dirty` and `muzzy` are the not-yet-purged
  parts.
* `retained`: address space kept for reuse; it is not resident.
* `mapped`, `metadata`, `small_allocated`, `large_allocated`.

If `allocated` is far below `resident`, the heap is retention, not live data; if
`allocated` itself is large, `shitspeak_memory_component_*` and the size-class
families below say what holds it.

* `shitspeak_allocator_info{allocator,background_thread,dirty_decay_ms,muzzy_decay_ms,narenas}`:
  the purge configuration in effect. Without a background thread, dirty pages
  are purged only when an arena allocates or frees.
* `shitspeak_allocator_purge_total{kind}`: purge runs and purged pages.
* `shitspeak_allocator_size_class_bytes{class,size,kind}` (`kind` = `live` or
  `slab`) and `shitspeak_allocator_size_class_objects{class,size}`: live bytes
  and objects per size class. `slab - live` is the waste inside a class. Large
  classes are limited to the 40 biggest holders.

jemalloc does not account for C libraries that use the C runtime's own heap
(bundled SQLite, zstd, aws-lc), so they appear in `rss_anon` but not here.

### Components

`shitspeak_memory_component_items{component,scope}` and
`shitspeak_memory_component_bytes{component,scope}` report the size of
individual in-memory structures. They come from probes registered through
`shitspeak_core::memory`. A probe must be cheap (read a length or a counter, or
loop over a small, capped collection), must not wait on a hot lock, and holds
only a weak reference to its owner. `bytes` is a lower bound for structures that
hold shared buffers (it is the payload length, not the size of the buffer they
pin); `transport_udp_fragment_cache` is the exception and is an upper bound,
because it sums the frame sizes declared in fragment headers.

A probe skips its component for a scrape when the lock it needs is busy, so a
series can have gaps; it never reports a partial sum.

| Component | Items | Bytes | Notes |
| --- | --- | --- | --- |
| `overlay_ordered_pending` | packets retained until ACK, all `(destination, lane)` windows | payload bytes | Capped at 1024 packets per window. |
| `overlay_repair_cache` | packets in the repair cache | payload bytes | Slices may pin larger read buffers than their length. |
| `overlay_ordered_inbound_buffered` | out-of-order inbound packets held | body bytes | |
| `overlay_ordered_dedupe` | keys in the three delivery dedupe sets | | |
| `overlay_distribution_trees`, `_versions`, `_candidates`, `_scope_activity` | entries in the voice distribution plane maps | | No idle expiry: growth here means groups that are never pruned. |
| `overlay_distribution_unknown_tree_frames` | frames waiting for their tree | payload bytes | |
| `overlay_attachment_cache` | tree-hint attachments | chunk bytes | At most 64 entries. |
| `voice_reorder_senders`, `voice_reorder_pending_frames` | tracked speakers, frames buffered | | |
| `voice_fec_receiver_mirrors`, `voice_fec_sender_streams` | FEC mirrors and sender streams | | |
| `replication_inbox_depth` | frames queued in the unbounded replication inbox | | Depth is a counter kept beside the channel. |
| `strict_terminal_journal_records`, `strict_terminal_journal_merkle_nodes` | journal records, Merkle nodes | | `scope` = topic. Unbounded by design and identical on every node. |
| `strict_state_terminal_decisions`, `_committed_ids`, `_committed_ts_final`, `_applied_operations`, `_terminal_decision_identities`, `_proposals`, `_commit_buffer`, `_pending_proposes` | entries in each strict state map | | `scope` = topic. |
| `strict_terminal_catchup_snapshots` | records in cached catchup images | | `scope` = topic. |
| `strict_snapshot_transfers`, `strict_snapshot_receivers` | transfers or receivers in flight | snapshot bytes | `scope` = topic. |
| `owner_pending_buffers` | out-of-order owner operations buffered | | `scope` = topic. |
| `channel_log_entries`, `channel_count`, `channel_strict_applied_ops` | channel log entries, channels (all servers), applied strict op ids | | |
| `client_local_log_entries`, `client_remote_log_entries` | client state log entries, local and summed over remote origins | | |
| `client_deferred_commit_queue` | commits enqueued but not finished | | Includes the commit in flight. |
| `loki_logger_queue`, `loki_logger_pending`, `loki_logger_retry_cache` | log entries queued, being batched, cached for retry | | Grows when Loki is slow or unreachable. |
| `transport_udp_fragment_cache` | in-flight UDP reassemblies, all sockets and sessions | upper bound: declared frame sizes | |
| `transport_udp_key_exchanges` | pending UDP Noise handshakes (in-flight inits and unconfirmed responder candidates) | | |
| `transport_kcp_sessions` | live sessions in the KCP listeners (capped at 512, 32 per IP) | | Includes sessions still in the TLS handshake. |

## Remote Write

Remote write can send the metrics samples to Prometheus-compatible receivers such as Grafana Mimir:

```toml
[observability.metrics.remote_write]
enabled = true
url = "http://localhost:9009/api/v1/push"
labels = { environment = "local" }
interval_ms = 15000
batch_size = 4096
```

Authentication options:

```toml
tenant_id = "tenant"
username = "user"
password = "secret"
# bearer_token = "token"
```

If `bearer_token` is set, it takes precedence over basic auth.

## Grafana Artifacts

Grafana and Prometheus examples live under `deploy/grafana`:

- `dashboards/shitspeak-s2s-topology.json`
- `provisioning/dashboards/shitspeak-s2s.yaml`
- `provisioning/datasources/mimir.yaml`
- `prometheus/prometheus.yml`

The topology globe uses the `volkovlabs-echarts-panel` Grafana plugin, also published as Business Charts. See the [Grafana provisioning notes](../deploy/grafana/README.md).
