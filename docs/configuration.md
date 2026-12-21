# Configuration

[Docs index](README.md)

ShitSpeak reads `config.toml` from the current working directory. The checked-in `config.toml` is a local-development reference with comments for most available settings.

This page explains how the file is loaded, what the major settings do, and gives copyable examples for common deployment shapes.

## Loading Rules

The server loads:

1. `config.toml` from the process working directory.
2. Environment variable overrides with the `SHITSPEAK_` prefix.

Use a double underscore between TOML table levels and retain single
underscores inside key names:

```powershell
$env:SHITSPEAK_LISTEN = "0.0.0.0:64738"
$env:SHITSPEAK_MAX_USERS = "250"
$env:SHITSPEAK_AUTHENTICATOR__BACKEND = "wasm"
$env:SHITSPEAK_AUTHENTICATOR__WASM__PATH = "auth/auth.wasm"
$env:SHITSPEAK_PRIVACY__CERTIFICATE_HASH_SECRET = "replace-with-a-long-random-secret"
```

TOML remains the clearest format for arrays and tables. Environment variables are best for simple scalar values and secrets.

The older single-underscore nesting form remains accepted for compatibility,
but it is ambiguous when a key itself contains underscores. Prefer the
double-underscore form above. Unknown keys are ignored, so review spelling and
nesting carefully when an override appears to have no effect.

## Minimal Local Config

These are the required top-level fields plus a small practical baseline:

```toml
listen = "0.0.0.0:64738"
register_name = "ShitSpeak Local"

cert_path = "tls/server-cert.pem"
key_path = "tls/server-key.pem"

send_version = true
send_build_info = true
send_os_info = true

allowed_proxies = []
min_client_version = 0
max_users = 100

welcome_text = "Welcome to ShitSpeak"
root_channel_name = "Root"
default_channel = 0

blob_storage_dir = "state"

[authenticator]
backend = "demo"
```

Provide a TLS certificate and key at the configured paths before starting the
server.

## Production-Style Single Node

This example keeps the shape small while showing the settings that usually matter first:

```toml
listen = "0.0.0.0:64738"
register_name = "Example Voice"

cert_path = "/etc/shitspeak-rs/tls/server-cert.pem"
key_path = "/etc/shitspeak-rs/tls/server-key.pem"

send_version = true
send_build_info = false
send_os_info = false

allowed_proxies = ["10.0.0.10/32"]
min_client_version = 0
max_users = 250

welcome_text = "Welcome"
max_bandwidth = 72000
allow_html = true
recording_allowed = true
max_text_message_length = 5000
max_image_message_length = 131072

root_channel_name = "Lobby"
default_channel = 0
cert_required = true

udp_voice_enabled = true
udp_ping_enabled = true
udp_ping_user_count_scope = "local"
udp_channel_size = 4096

client_idle_timeout_secs = 30
authenticate_timeout_ms = 30000
# Set to 0 to disable the login queue and concurrency limit.
# Default when omitted: floor(3rd root(active CPU count)), minimum 1.
# auth_finalization_concurrency = 1
pending_delete_timeout_ms = 5000

blob_storage_dir = "/var/lib/shitspeak-rs"

required_groups = ["member"]
send_permission_info = true
hide_users_without_traverse = true
hide_channels_without_traverse = true
show_node_id_for_superusers = true

[authenticator]
backend = "wasm"

[authenticator.wasm]
path = "/etc/shitspeak-rs/auth/auth.wasm"

[privacy]
protect_certificate_hashes = "irreversible"
certificate_hash_secret = "replace-with-a-long-random-cluster-secret"
# Prefer SHITSPEAK_PRIVACY__CERTIFICATE_HASH_SECRET for real deployments.

[acl]
debug_acl_enter = false
explicit_enter_deny_overrides_write = true
preserve_write_acl_on_edit = false
grant_temp_channel_creator_acl = true
reevaluate_speak_on_acl_change = true
allow_move_without_traverse = false
reveal_users_in_current_and_linked_channels_without_traverse = false
```

## Top-Level Server Settings

### Listener And TLS

```toml
listen = "0.0.0.0:64738"
cert_path = "tls/server-cert.pem"
key_path = "tls/server-key.pem"
```

`listen` is the default client TCP and UDP address. The server binds TCP and UDP on the same socket address. If the port is `0`, the server chooses an available dynamic port pair.

`cert_path` and `key_path` are the TLS identity used for Mumble client connections. New handshakes can pick up changed certificate/key files through hot reload.

### Public Registration

Public Mumble server-list registration activates only when the required fields are complete:

```toml
register_name = "Example Voice"
register_password = "registry-password"
register_url = "mumble://voice.example.com:64738"
register_hostname = "voice.example.com"
register_location = "Dallas, USA"
```

Keep `udp_ping_enabled = true` for normal public-list behavior.

### Version Disclosure

```toml
send_version = true
send_build_info = false
send_os_info = false
```

These control how much server version/build/platform information is advertised to clients.

### Client Limits

```toml
min_client_version = 0
max_users = 100
max_bandwidth = 72000
max_text_message_length = 5000
max_image_message_length = 131072
```

`max_bandwidth` is the default per-client bandwidth value advertised to clients, in bits per second. Authenticators can override it per user by returning `max_bandwidth`. When the value changes, the server resets each client limiter and allows a five-second grace period before enforcing the new cap. The limiter also permits short bursts up to twice the configured rate, while protocol-violation detection requires sustained traffic above three times the rate.

### Channel Defaults

```toml
welcome_text = "Welcome to ShitSpeak"
allow_html = true
recording_allowed = true
root_channel_name = "Root"
default_channel = 0
```

`recording_allowed` (default `true`) is advertised to clients in `ServerConfig`; Mumble clients disable their recording feature when it is `false`. Changes are pushed to connected clients on config reload.

`default_channel` is the channel id used for new sessions when no persisted last/listening channel restoration applies.

`cert_required = true` rejects native clients that do not present a TLS client
certificate. It checks certificate presence, not whether the certificate chains
to a trusted client CA.

### Localization

```toml
default_language = "en"
# force_language = "de"
```

Server-generated text (login rejections, permission denials, and other server
messages) is localized per client. The language is resolved in this order:

1. `force_language`, when set.
2. The `language` returned by the authenticator for that user.
3. `default_language`.

`default_language` therefore covers both users whose authenticator returns no
`language` and text sent before authentication completes, such as a rejected
login. `force_language` overrides every other source, including the
authenticator, which is useful for a single-locale deployment.

Both values accept any BCP-47 language tag, and Weblate-style codes such as
`pt_BR`. Tags are matched against the catalogs available at the time the text
is generated, so `es-MX` is served by Spanish and `zh-CN` by Simplified
Chinese. Only malformed tags are rejected at load. A well-formed tag with no
catalog yet is accepted, because catalogs can arrive later from Weblate, and it
falls back to English until one exists.

Two optional sections connect the server to Weblate: `[translation_sync]` for
live updates of the server's own text, and `[channel_name_translation]` for
translating channel names per client. See [Localization](localization.md) for
the Weblate setup:

```toml
[translation_sync]
url = "https://weblate.example.org"
project = "shitspeak"
component = "server"
poll_interval_secs = 300
cache_path = "data/localization/server.json"

[channel_name_translation]
url = "https://names.weblate.example.org"
project = "community"
component = "channel-names"
token = "wlu_..."
poll_interval_secs = 60
push_names = true
cache_path = "data/localization/channel_names.json"
```

Both sections take `enabled = false` to keep the settings but stop using them.

## PROXY Protocol

Configure trusted upstream proxies with `allowed_proxies`:

```toml
allowed_proxies = [
  "127.0.0.1/32",
  "10.0.0.0/24",
]
```

Only list addresses that are allowed to send PROXY protocol connection metadata. Do not include broad untrusted networks.

## UDP

```toml
udp_voice_enabled = true
udp_ping_enabled = true
udp_ping_user_count_scope = "cluster" # cluster, local
udp_channel_size = 2048
```

`udp_voice_enabled = false` keeps the UDP loop available for ping behavior but drops UDP voice packets.

`udp_ping_user_count_scope` controls whether UDP ping responses report clusterwide users/max users or only users/max users on this node. It does not affect `ServerConfig`: the `max_users` advertised to connected clients is always the clusterwide sum of `max_users` over alive, reachable nodes (this node's value when S2S is disabled), and is re-sent to connected clients whenever a node joins or leaves or a node's `max_users` changes.

## Voice

The `[voice]` table controls when delayed voice work is discarded and how long
Linux UDP batch sends may wait through transient socket backpressure. These
settings are latency and load-shedding controls; they do not resize queues or
act as a jitter buffer.

```toml
[voice]
max_udp_packet_age_ms = 250
max_routing_queue_age_ms = 250
udp_send_retry_budget_ms = 2
```

| Setting | Default | Meaning |
| --- | ---: | --- |
| `max_udp_packet_age_ms` | `250` ms | Maximum time a native UDP packet may wait in the UDP processing queue before decode and decrypt. Older packets are dropped at the `udp_packet` stage. |
| `max_routing_queue_age_ms` | `250` ms | Maximum accepted age for decoded audio in the per-sender routing queue and the local-fanout queue. The local-fanout check uses accumulated routing, resolution, and fanout-queue age. |
| `udp_send_retry_budget_ms` | `2` ms | On Linux, maximum elapsed time a UDP `sendmmsg` batch may spend retrying `WouldBlock`. `0` fails fast. This setting is ignored by the non-Linux per-datagram send path. |

The age limits are checked when workers dequeue an item. Increasing a limit
can reduce stale-drop counts during short stalls, but it permits older audio to
continue through the pipeline and makes workers spend time on a backlog instead
of newer packets. Decreasing a limit sheds load sooner at the cost of more
audible gaps. A value of `0` effectively rejects work that experiences any
measurable queue delay.

`max_routing_queue_age_ms` is shared by two stages. A packet can pass the
routing-queue check and still be discarded later if recipient resolution plus
local-fanout waiting pushes its accumulated age over the same limit. Queue
capacity can therefore remain available while stale drops occur.

`max_udp_packet_age_ms` applies only to native UDP ingress, not TCP-tunneled
voice. `max_routing_queue_age_ms` applies to decoded local-client voice from
either ingress transport; S2S frames use their separate S2S voice pipeline.

Increasing `udp_send_retry_budget_ms` can ride through brief socket send
pressure, but the affected voice flush waits for the retry and can add pressure
to upstream queues. Keep it small relative to both age limits.

The three `[voice]` values above are read from the hot-reloaded configuration.
Changes under `[voice.dispatch]` require a restart because the dispatch plan is
resolved once during startup.

Use `shitspeak_voice_stale_drops_total{stage="udp_packet"}` and
`shitspeak_voice_stale_drops_total{stage=~"routing_queue|local_fanout_queue"}`
to observe the age limits. UDP retry exhaustion is reported by
`shitspeak_voice_udp_send_events_total{result="retry_budget_exhausted"}`.

### Dispatch Calibration

The server calibrates UDP voice encryption fan-out before it starts accepting
connections. It learns independent cost models and partition policies
for payloads up to and including 512 bytes and payloads above 512 bytes.

```toml
[voice.dispatch]
mode = "startup_calibrated" # startup_calibrated, sequential, fixed

# Used only when mode = "fixed".
small_payload_rayon_threshold = 512
small_payload_rayon_min_len = 256
large_payload_rayon_threshold = 512
large_payload_rayon_min_len = 256
```

`startup_calibrated` measures sequential execution and every available Rayon
partition count at representative fanouts from 8 to 8192 listeners, with
geometric coverage through 512. It fits
nonnegative cost models for both payload classes, including dispatch, encryption,
working-set growth, partition, and merge costs. For each actual fanout, it
minimizes predicted latency over all usable integer partition counts and selects
Rayon only when that minimum beats sequential by at least 5%. The optimal
partition count can therefore change with fanout. Larger counts extrapolate the
fitted costs.

Independent fanouts validate the selected action against measured alternatives.
Validation errors contribute additional fitting samples for up to two refinement
rounds, rather than disabling Rayon for the whole payload class. Startup logs
include the model, validation error, and calibration duration. Existing breakpoint
metrics summarize the first model transitions; they do not restrict dispatch.
If Rayon has fewer than two workers, the server selects sequential dispatch.
An operational calibration failure logs a warning and uses a conservative fallback.
See [the standalone benchmark](../benches/voice_dispatch_model.md) for the model
equations, measurement scope, and timing report.

`sequential` disables Rayon voice fan-out. `fixed` is an operational override
for controlled experiments or recovery. In fixed mode, each
`*_rayon_threshold` is the recipient count at which Rayon dispatch begins, and
each `*_rayon_min_len` is the target recipient-run size for parallel work, not
a per-packet task. Runs are balanced, so their actual size can be smaller than
the target when that permits useful parallelism. Dispatch creates no more runs
than there are Rayon workers. All four values must be at least `1`, and a
target run length cannot exceed its corresponding threshold. The four numeric
settings are ignored outside fixed mode.

## Timeouts

```toml
client_idle_timeout_secs = 30
authenticate_timeout_ms = 30000
# Set to 0 to disable the login queue and concurrency limit.
# Default when omitted: floor(3rd root(active CPU count)), minimum 1.
# auth_finalization_concurrency = 1
pending_delete_timeout_ms = 5000
```

`authenticate_timeout_ms` starts after TLS setup. Positive `auth_finalization_concurrency` values limit how many clients can concurrently create UDP crypt setup state, run authenticator backend work, and perform the initial sync/publish path. Authenticator calls run on a bounded background-priority runtime (nice `+10` on Linux, lowest thread priority on Windows); bulk ACL refresh evaluation uses a separate one-worker runtime with the same background priority, while ordinary ACL checks remain on their existing path. Setting `auth_finalization_concurrency` to `0` bypasses the login queue and admission limit. When omitted, it defaults to `floor(3rd root(active CPU count))` with a minimum of 1. `pending_delete_timeout_ms` controls completion retries for abandoned deletes from the legacy two-phase protocol. New deletions use one irreversible operation and do not use this timer. See [channel deletion](channel-deletion.md).

Client projection delivery uses a bounded outbound writer queue. A client that
cannot drain that queue is disconnected when the queue fills so it cannot
block other clients assigned to the same projection shard.

## Persistence

```toml
blob_storage_dir = "state"
user_channel_cache_record_remote_sessions = false
channel_log_max_entries = 10000
client_log_max_entries = 10000
channel_snapshot_every_ops = 10
channel_snapshot_every_secs = 60
channel_wal_compaction_expire_count = 2000
```

`client_log_max_entries` bounds the replay history retained in memory for each
client-state origin and defaults to `2000` when omitted. It is read when the
client repository is created, so a hot-reload change takes effect only after
restart. A shorter history saves memory but makes a lagging projection rebase
from the materialized client snapshot more often. The client-state log is not
written under `blob_storage_dir` and is rebuilt from live and S2S activity
after every process start.

`blob_storage_dir` stores channel snapshots, write-ahead logs, channel blobs,
session blob cache data, user channel cache data, and WASM authenticator
durable state.

`user_channel_cache_record_remote_sessions` controls whether
`user_channel_cache.db` also records current/listening channel state for
sessions hosted on remote S2S nodes. It defaults to `false`, so the database
only records sessions logged in to this server. Enable it when each node should
retain remote session channel state as well.

See [Persistence](persistence.md) for backup guidance.

## Authentication

Select the backend under `[authenticator]`:

```toml
[authenticator]
backend = "demo" # demo, wasm, exec
```

### Demo Authenticator

```toml
[authenticator]
backend = "demo"
```

Use this only for local development.

### WASM Authenticator

```toml
[authenticator]
backend = "wasm"

[authenticator.wasm]
path = "auth/auth.wasm"
file_access_dir = ["auth/files"]
working_dir = "auth/files"
```

The server keeps a reusable pool of WASM instances and creates more as queued authenticator work needs them. Positive `auth_finalization_concurrency` values control how many login authenticator calls can run at once and also throttle per-client UDP crypt setup. Setting it to `0` bypasses that queue and limit, although WASM instance creation itself remains serialized. `file_access_dir` bounds file access from the WASM raw stream imports. When it is empty, file stream imports are unavailable.

### Exec Authenticator

```toml
[authenticator]
backend = "exec"

[authenticator.exec]
mode = "exec_long_running" # exec_ephemeral, exec_long_running
long_running_request_mode = "serialized" # serialized, async
command = "auth-helper"
args = ["--config", "auth/config.toml"]
environment = { AUTH_ENDPOINT = "https://auth.example", AUTH_MODE = "production" }
working_dir = "auth"
timeout_ms = 30000
max_response_bytes = 16777216
# uid = 1001
# gid = 1001
```

Exec authenticators exchange JSON over stdin/stdout. `environment` adds or overrides variables in the helper process environment; other variables are inherited from the server, and configured values are literal. `long_running_request_mode = "serialized"` keeps one request in flight at a time for compatibility. `async` allows multiple in-flight requests and requires each response to echo the request's `request_id`. See [Authentication](authentication.md) for request/response contracts and WASM imports.

## Access Control

### Required Groups

```toml
required_groups = ["member", "admin"]
```

If this list is empty, any authenticated user can connect. If it is non-empty, the authenticated user must belong to at least one listed group.

### Permission Visibility

```toml
send_permission_info = true
hide_users_without_traverse = true
hide_channels_without_traverse = true
show_node_id_for_superusers = true
```

`send_permission_info` includes per-client channel enter hints in `ChannelState` messages. `hide_users_without_traverse` hides users and listeners whose channels the viewer cannot traverse. `hide_channels_without_traverse` separately hides channels the viewer cannot traverse; enable both options to hide the channel and its users/listeners together. The server rejects `hide_channels_without_traverse = true` unless `hide_users_without_traverse = true`. Visibility is reevaluated for affected channels and online users when ACLs or the viewer's user, group, token, or superuser state changes. `show_node_id_for_superusers` appends a compact node marker such as `[n2]` to display names in `UserState` messages sent to superusers.

### ACL Behavior Toggles

```toml
[acl]
debug_acl_enter = false
explicit_enter_deny_overrides_write = true
preserve_write_acl_on_edit = false
grant_temp_channel_creator_acl = true
reevaluate_speak_on_acl_change = true
allow_move_without_traverse = false
```

- `debug_acl_enter`: when true, superusers ignore channel Enter denies.
- `explicit_enter_deny_overrides_write`: when true, explicit Enter denies remain denied even if Write would otherwise imply Enter.
- `preserve_write_acl_on_edit`: when true, registered non-superuser ACL editors keep a personal Write fallback if their edit would remove their own Write permission.
- `grant_temp_channel_creator_acl`: when true, temporary channel creators receive local ACL grants for missing Write, Enter, and Speak permissions.
- `reevaluate_speak_on_acl_change`: when true, ACL edits reevaluate Speak for clients currently in the changed channel subtree and update their `UserState.suppress` state.
- `allow_move_without_traverse`: when true, a moderator with the required Move permissions may move another user into a channel the target cannot traverse. It does not change self-move authorization. Hidden destination ancestors are revealed to the moved client only while needed and revoked after departure. The default is false.
- `reveal_users_in_current_and_linked_channels_without_traverse`: when true, a user temporarily retained in a channel they cannot traverse also sees the users in that channel, its directly linked channels, and users in those linked channels. It also reveals otherwise inaccessible directly linked channels and their users when the user can traverse their current channel. The temporary channel trace remains limited to those channels and their ancestors. The default is false.

The checked-in development config sets stricter values than the code defaults for some ACL toggles.

## Privacy

Certificate-hash privacy changes how non-superuser clients see other users' `UserState.hash` values:

```toml
[privacy]
protect_certificate_hashes = "irreversible" # false, true, irreversible, reversible
certificate_hash_secret = "replace-with-a-long-random-cluster-secret"
```

Supported values:

- `false`, `"disabled"`, `"disable"`, `"off"`, or `"none"`: disabled.
- `true` or `"irreversible"`: stable one-way remap.
- `"reversible"`: stable AES-based remap that can be restored with the shared secret.

The viewer's own certificate hash is sent unchanged. In clusters, every node must use the same secret.

Prefer storing the secret in the environment:

```powershell
$env:SHITSPEAK_PRIVACY__CERTIFICATE_HASH_SECRET = "replace-with-a-long-random-cluster-secret"
```

## GeoIP

```toml
[geoip]
enabled = true
maxmind_database_path = "."
cache_ttl_secs = 86400
cache_capacity = 4096
```

`maxmind_database_path` is the directory containing both `GeoLite2-City.mmdb` and
`GeoLite2-ASN.mmdb`. The City database supplies location/country data and the ASN
database supplies autonomous-system data for ASN ACLs and bans. For compatibility,
a `GeoLite2-City.mmdb` file path is also accepted; its containing directory is used
to locate `GeoLite2-ASN.mmdb`.

This is used for shared GeoIP resolution such as ACL IP masks. S2S topology observability can use manual `[s2s.geo]` coordinates or egress probing separately.

Disable GeoIP when no database is available:

```toml
[geoip]
enabled = false
```

## Virtual Entrypoints

`[[server_entrypoints]]` can add per-tenant listener ports and SNI mappings:

```toml
[[server_entrypoints]]
server_id = "tenant-a"
listen = "0.0.0.0:64748"
udp_ping_status_server_id = "tenant-a"
sni = ["tenant-a.example.com", "voice-a.example.com"]

[[server_entrypoints]]
server_id = "tenant-b"
sni = ["tenant-b.example.com"]
```

If `listen` is omitted, the entrypoint only contributes SNI routing. An authenticator can also return `virtual_server_id` to route a user into a virtual server.

Ports must not collide with the default listener or with each other.

## Server-To-Server

S2S is explicit opt-in. Disabled configs do not need S2S certificate or listener settings.

```toml
[s2s]
enabled = true
ca_path = "s2s/ca.pem"
cert_path = "s2s/node-1-cert.pem"
key_path = "s2s/node-1-key.pem"
persistence_dir = "state/s2s"

tcp_listen = "0.0.0.0:64739"
kcp_listen = "0.0.0.0:64740"
quic_listen = "0.0.0.0:64740"
udp_listen = "0.0.0.0:64740"

tcp_advertise = "node-1.example.com:64739"
kcp_advertise = "node-1.example.com:64740"
quic_advertise = "node-1.example.com:64740"
udp_advertise = "node-1.example.com:64740"

status_http_listen = "0.0.0.0:64750"

seed_addresses = [
  { transport = "tcp", addr = "node-2.example.com:64739" },
  { transport = "quic", addr = "node-3.example.com:64741" },
]
```

KCP, QUIC, and packet-encrypted UDP may share one local UDP port. The server
binds one UDP socket and demultiplexes protocol frames in userspace using
`0x81` for KCP, `0x82` for QUIC, and `0x80` for UDP. Upgrade participating
nodes together because legacy unprefixed UDP-family traffic is rejected.

Listen fields accept a single socket address or an array:

```toml
[s2s]
tcp_listen = ["0.0.0.0:64739", "[::]:64739"]
```

Advertisement fields accept a single value or an array. Advertised addresses must not be unspecified addresses such as `0.0.0.0`.

Common LAN/VPN options:

```toml
[s2s]
advertise_private_ips = true
local_interface_advertise = ["tailscale0", "Tailscale"]
```

Manual dashboard coordinates:

```toml
[s2s.geo]
latitude = 32.7767
longitude = -96.7970
city = "Dallas"
region = "TX"
country = "US"
source = "manual"
```

Without `[s2s.geo]`, the server probes Cloudflare's check-perf endpoint for
the egress location. Failed probes retry with exponential backoff from one
second to a five-minute cap; the first valid result is used for the rest of
the process lifetime.

Transport and replication tuning examples:

```toml
[s2s.transport]
latency_ewma_alpha = 0.2
jitter_ewma_alpha = 0.0625
packet_loss_ewma_alpha = 0.02
ping_interval_secs = 2
idle_ping_interval_secs = 10
native_stats_interval_secs = 10
# Close the redundant one of two opposite-direction sessions of the same stream
# transport to one peer, after the grace delay. QUIC closes it with application
# close code 0x104 (redundant session closed). Off by default: the election is
# local and not negotiated, so enable it only once every peer runs a build with
# dedupe. Against an older peer it closes that peer's dialled session on every
# install and the peer redials each backoff, dropping data queued on it.
# Capability negotiation is future work.
dedupe_redundant_sessions = false
redundant_session_close_grace_ms = 2000
# Pings a busy TCP/KCP session may skip in a row (0 = never skip);
# keepalive_suppress_udp applies the same suppression to UDP sessions.
keepalive_max_consecutive_suppressed = 1
keepalive_suppress_udp = false
# Activity-free time after which a TCP/KCP session pings at the standby
# interval instead (0 on either disables standby). standby_ping_interval_secs
# must not exceed 30 (a third of the 90 s KCP idle-session expiry; QUIC is
# exempt from standby) and standby_after_secs must not be below
# idle_ping_interval_secs.
standby_after_secs = 30
standby_ping_interval_secs = 15
# Stop UDP MTU probing after this many consecutive lost probes (0 = never).
udp_mtu_probe_max_consecutive_losses = 3
# Safety cap on one best-effort datagram send lane's queued bytes (0 = no cap; expired frames are still purged).
datagram_lane_max_bytes = 1048576
# Cap on one peer's outbound queue budget in bytes (0 = legacy sizing; nonzero values are raised to at least 1 MiB).
outbound_queue_peer_max_bytes = 8388608
# Passive delivery-rate estimate per peer and stream transport (kill switch: delivery_rate_enabled=false).
delivery_rate_enabled = true
# Sampling interval in ms (0 disables) and max-filter window in seconds (clamped to >= 5).
delivery_rate_sample_interval_ms = 1000
delivery_rate_window_secs = 30
# Valid samples inside the current window (and bytes/sec) needed before an estimate is published.
delivery_rate_min_samples = 3
delivery_rate_min_bytes_per_sec = 8192
# Maximum write deadline for TCP/QUIC streams. KCP uses its native
# no-progress watchdog unless `no_progress_close_ms` is zero.
stream_write_timeout_ms = 1000
# Deadline for establishing and acknowledging all required QUIC v2 lanes.
quic_session_setup_timeout_ms = 10000
# QUIC unreliable DATAGRAM queue budgets. Zero disables that local direction,
# not the s2s/2 ALPN offer; keep both nonzero for normal v2 operation.
# Nonzero values must be at least 1200 bytes.
quic_datagram_send_buffer_bytes = 65536
quic_datagram_receive_buffer_bytes = 262144
max_pending_pings = 64
recent_probe_retry_cap_secs = 30
stale_probe_retry_cap_secs = 600
stale_probe_age_secs = 3600
unconfirmed_address_retry_floor_secs = 300
unconfirmed_address_retry_cap_secs = 1800
unconfirmed_address_decay_failures = 5
# A dial only clears an address's accumulated failures when the session it
# opened then holds. If the same address has to be dialled again within 5
# minutes of its last session coming up, the previous one collapsed, so the
# failures the re-dials accumulated stand — otherwise a link that connects and
# dies never reaches the unreachable threshold, its datagram lane is never
# marked blocked, and voice keeps being steered onto it. A peer that restarts
# still clears every address outright, since those failures were recorded
# against listeners that no longer exist.
dial_attempt_timeout_secs = 10
self_seed_quarantine_secs = 3600
unselected_link_probe_interval_secs = 30
max_dial_attempts_per_peer_tick = 1
max_outgoing_connections = 1024
# UDP-family sampling and health gates. Unhealthy datagram candidates are
# excluded; streams remain the fallback when no viable datagram path exists.
udp_family_min_samples = 32
udp_family_probe_loss_block_count = 3
udp_family_block_loss_ppm = 250000
udp_family_loss_excess_over_tcp_ppm = 50000
# A live stream on a transport outranks our record of dial failures against the
# peer's advertised address, and a session that has held for longer than 5
# minutes clears those failures outright. A datagram peer commonly dials us from
# an ephemeral port, so the session it opens matches no address in our book and
# credits none of them, while any live UDP stream stops us re-dialling the
# advertised address — so failures recorded before that session came up would
# otherwise freeze, unclearable and unretried, and read as unreachable for as
# long as the transport kept working. A transport with no session of its own
# still keeps its failures.
# Observe separate BestEffort datagram states. Raw UDP uses weighted effective
# loss. QUIC DATAGRAM uses path-local enqueue rejection and writer-failure
# evidence; suspect or blocked paths are removed from BestEffort candidates.
# Pressure, too-large, and ingress counters remain diagnostic only; KCP is
# unaffected.
best_effort_datagram_effective_loss_suspect_ppm = 5000
best_effort_datagram_effective_loss_recover_ppm = 2500
best_effort_quic_datagram_health_suspect_ppm = 100000
best_effort_quic_datagram_health_recover_ppm = 10000
best_effort_datagram_suspect_bad_windows = 3
best_effort_datagram_recover_healthy_ms = 10000
large_rtt_threshold_ms = 100
lossy_link_threshold_ppm = 20000
bulk_payload_threshold_bytes = 65536
bulk_backlog_threshold_bytes = 262144
# Every BestEffort route prefers eligible raw UDP and fitting s2s/2 QUIC
# DATAGRAM paths over reliable streams. This percentage controls sticky
# challenger changes between otherwise comparable voice paths.
transport_switch_improvement_pct = 15
# Penalize KCP's measured cost for every BestEffort route while retaining it as
# the final fallback. Reliable traffic is unaffected.
best_effort_kcp_cost_penalty_pct = 25
# Soft voice-path stickiness prevents frame-by-frame path oscillation. An eligible
# datagram path may replace a reliable incumbent immediately; timing rules
# continue to govern other path changes.
voice_path_stickiness_enabled = true
voice_path_min_hold_ms = 750
voice_path_challenger_confirm_ms = 500
voice_path_idle_reset_ms = 2000
transport_metric_stale_after_ms = 1500
# Legacy queue capacity hints. Adaptive byte budgets use available memory;
# these only raise the per-lane minimum budget.
inbound_control_capacity = 16384
inbound_high_capacity = 32768
inbound_regular_capacity = 32768
outbound_capacity = 131072
compression_enabled = true
compression_min_bytes = 1024
compression_min_savings_percent = 10
compression_level = 1
compression_adaptive_dictionary_enabled = true
# Optional; all participating UDP peers must use identical dictionary bytes.
# compression_dictionary_path = "s2s-transport.zdict"

[s2s.transport.kcp]
nodelay = true
interval_ms = 10
fast_resend = 2
no_congestion = false
flush_write = true
flush_acks_input = true
failaway_with_alternative_ms = 250
failaway_without_alternative_ms = 750
no_progress_close_ms = 1500

Authentication delegation has two independent switches:

- `[authenticator].delegate = true` is the auth-layer switch. It allows this
  node to delegate a client authentication attempt to another cluster node and
  requires a non-empty `[authenticator].delegate_tag`.
- `[s2s.application.auth_delegation].accept = true` is the S2S-layer switch.
  It makes this node advertise its accept tag and accept delegated
  authentication requests whose requester tag matches that value. It also
  requires a non-empty `tag`.

A peer is eligible for outbound delegation when its S2S accept `tag` equals
this node's `[authenticator].delegate_tag`. The two tags belong to independent
layers; a node's own S2S accept tag does not have to equal its outbound
`delegate_tag`.

Only a `network_error` authenticator outcome (or a local authenticator attempt
exceeding `s2s.application.auth_delegation.request_timeout_ms`) triggers
delegation. Other transient failures such as `retry_later` do not. The exact
original `username`, `password`, and `auxiliary_data` are delegated. Only alive,
routable peers advertising the same tag are selected, and inbound requests
must carry the receiver's tag. The authenticators on the two nodes do not need
to be the same implementation or configuration.

Peer attempts are strictly sequential: one peer must complete or fail before
the next is contacted, and success or a definitive rejection (for example
`wrong_password`) stops the sequence. The peer returns its authenticator result
unchanged. A node receiving a delegated request runs its own authenticator
directly and does not delegate again.

[s2s.application.voice]
# "broadcast" is the default. "targeted" scopes voice fan-out by
# (server_id, channel_id) and requires fresh client replication state.
# A VoiceTarget for channel 0 with children enabled is treated as a
# whole-server shout: root permissions are checked once and recipients are
# filtered directly from server users. In targeted mode, whole-server and
# recursive targets fall back to broadcast until the recipient snapshot covers
# every current voice member.
delivery_strategy = "broadcast"
# Applies to both broadcast and targeted recipient sets. Enable only after
# every relay in the cluster understands distribution-tree forwarding.
# Broadcast uses the reserved group 0. Targeted traffic keeps a stable group
# for its server/channel target and changes its group version only when the
# resolved recipient-node set changes.
tree_delivery_enabled = true
reorder_max_delay_ms = 40
# Optional extra repair wait, sharing the total adaptive_jitter_max_delay_ms cap.
chunk_hold_budget_ms = 0
reorder_max_buffered_frames = 48
reorder_max_total_buffer = 4096
reorder_idle_reset_ms = 2000
reorder_disabled = false
# How long after a deadline flush released past a missing sequence the earliest
# surviving copy of it may still emit, out of order (0 through 200). Whichever
# copy kind arrives first fills the hole; 0 disables late fills. A default
# Mumble client plays a 10 ms margin on top of a delay it adapts to the jitter
# it observes, so a fill lands in time on a clean edge only within ~10 ms of
# the release, and somewhat later on a jittery one.
voice_late_fill_window_ms = 40
adaptive_jitter_enabled = true
adaptive_jitter_min_delay_ms = 40
adaptive_jitter_max_delay_ms = 120
adaptive_jitter_target_percentile = 95
adaptive_jitter_histogram_forgetting_factor = 0.995
adaptive_jitter_histogram_bucket_ms = 5
adaptive_jitter_min_samples = 20
adaptive_jitter_decay_step_ms = 10
repair_enabled = true
transport_ttl_ms = 1500
repair_transport_ttl_ms = 1500
repair_cache_ms = 3000
repair_loss_start_ppm = 10000
repair_full_dup_loss_ppm = 30000
repair_jitter_start_ms = 40
# At most two proactive copies may be requested per frame. The default is one.
# This caps demand; conserved-credit overflow is ranked separately by marginal
# on-time utility and destination fairness.
repair_max_extra_copies_per_frame = 1
# Interleaved Reed-Solomon FEC on unreliable voice links. Consecutive frames
# are dealt across voice_fec_interleave_depth blocks; each block of
# voice_fec_block_size frames gets voice_fec_parity_blocks parity frames, and
# any voice_fec_block_size frames of a block recover all of it.
voice_fec_enabled = true
voice_fec_block_size = 3
voice_fec_parity_blocks = 3
voice_fec_interleave_depth = 2
# Frames and parity equations mirrored per speaker for recovery (1 through 512).
voice_fec_receiver_window = 32
# Toward recipients that all advertise it, every data frame is followed at once
# by one sliding-window parity over the last this-many frames instead of block
# parity. 0, or 2 through 16; 0 stops sending and advertising it.
voice_fec_sliding_window = 4

[authenticator]
# Auth-layer switches. Defaults to false/unset.
delegate = false
# Required when delegate = true. Delegates only to peers whose S2S accept tag
# equals this exact value.
delegate_tag = "region-a"

[s2s.application.auth_delegation]
# S2S-layer switch: accept delegated requests and advertise this node's accept
# tag. Defaults to false. Outbound delegation is controlled by
# [authenticator].delegate and [authenticator].delegate_tag independently.
accept = false
# Required when accept = true. Only inbound requests whose requester tag equals
# this exact value are served. The tag is advertised in the node's upper-layer
# capability envelope; no other authenticator configuration is compared
# between nodes.
tag = "region-a"
# Local attempt timeout and per-peer attempt timeout. Only network_error
# outcomes (and local timeouts) delegate. Callers wait one extra second for
# the receiver's own timeout to finish before moving to the next peer, so
# attempts never overlap.
request_timeout_ms = 5000

[s2s.overlay]
hello_interval_ms = 1000
hello_dead_interval_ms = 4000
# Hello v2 switch. false is the rollback: wire-identical to the legacy Hello.
# Canary on HK first (see docs/observability.md, Rollout / canary).
hello_v2_enabled = true
lsa_max_age_ms = 120000
lsdb_sync_max_response_lsas = 2048
# Base damping window for link-up LSDB syncs. A link-up sends a digest request
# rather than a full pull+push. The window doubles per flap up to a 30 s cap;
# the flap count resets after 6x this value of quiet.
lsdb_link_up_sync_damp_ms = 5000
# Milliseconds to coalesce LSA floods before sending (default is now 200).
lsa_flood_pacing_interval_ms = 200
lsa_flood_max_batch_lsas = 4096
lsa_refresh_reduction_enabled = true
lsa_unchanged_refresh_interval_secs = 90
routing_dynamic_spf_enabled = true
cost_rerun_min_interval_ms = 5000
cost_rerun_loss_ppm = 100000
# Per-service-level loss (ppm) at or above which a confidently measured
# (>= 32 samples) link is excluded: BestEffort 100000, ReliableLowLatency
# 150000, Reliable 250000. Each is capped by the legacy max_route_packet_loss_ppm
# ceiling (500000). Setting all three to 500000 moves the thresholds back to the
# legacy bar but does not restore the old behaviour: the origin quarantine latch
# (confirm, hold, flap doubling, advertised excluded_levels and the legacy-field
# floors) still runs at that bar, and Reliable still switches from a TCP metric
# that is over its threshold to the best viable KCP/QUIC metric. There is no
# switch that restores the old single bar.
# When every path to a destination is excluded at Reliable or
# ReliableLowLatency, those lookups fall back to a last-resort table filtered
# only by max_route_packet_loss_ppm (a link with excluded_levels set skips the
# loss check there, since its advertised loss is floored), so reliable traffic
# still flows at degraded cost. BestEffort (voice) never uses that table.
route_exclusion_loss_ppm_best_effort = 100000
route_exclusion_loss_ppm_rll = 150000
route_exclusion_loss_ppm_reliable = 250000
# Origin quarantine latch: exit threshold as a percent of the enter threshold
# (50 = exit at half), the time loss must stay over the enter threshold before
# latching, the base/max hold (hold doubles per flap), and the window within
# which a re-entry counts as a flap.
route_exclusion_exit_ratio_pct = 50
route_exclusion_confirm_ms = 1000
route_quarantine_hold_ms = 5000
route_quarantine_hold_max_ms = 120000
route_quarantine_flap_window_ms = 60000
# Minimum spacing of urgent (exclusion / recovery / full-dup) LSA emits.
lsa_urgent_min_interval_ms = 1000
# Congestion advertisement: a node floods the standing send-queue delay and an
# origin-latched congested bit per service level; route_congestion_advertise=false
# is the kill switch (LSAs wire-identical to before).
route_congestion_advertise = true
# Honor advertised congestion when routing; route_congestion_honor=false is the receive-side kill switch.
route_congestion_honor = true
# Standing queue delay (ms) that latches congestion: datagram lane (BestEffort), stream lanes (RLL, Reliable).
route_congestion_delay_ms_best_effort = 60
route_congestion_delay_ms_rll = 500
route_congestion_delay_ms_reliable = 2000
# Datagram frames shed within 1 s that latch BestEffort congestion.
route_congestion_sheds_best_effort = 10
# How often the origin samples congestion evidence (clamped to >= 100 ms).
route_congestion_sample_interval_ms = 500
# Half-life of the advertised queue delay and link utilization after they fall (clamped to >= 1000 ms).
route_congestion_decay_half_life_ms = 10000
# Delivery-capacity cost term; route_capacity_enabled=false is the kill switch.
# The advertised delivery-rate estimate does not by itself trigger an LSA when
# its magnitude changes: receivers only test it for presence, and all capacity
# cost effects follow the utilization gate. An LSA is re-emitted when the
# estimate appears or disappears or when the utilization gate moves, and any
# emitted LSA carries the current rate. cost_rerun_throughput_pct therefore no
# longer applies to the delivery rate (it still governs observed sent throughput).
route_capacity_enabled = true
# Utilization percent (1..=99) above which the capacity term applies.
route_capacity_knee_pct = 70
# Upper bound of the capacity cost multiplier, percent (100..=1000).
route_capacity_max_factor_pct = 400
# Voice (BestEffort / ConversationalQuality) route stability. Only the
# ConversationalQuality edge cost is affected; Reliable / ReliableLowLatency
# cost terms are unchanged.
# true = legacy: charge the usage-driven throughput impairment (own sent rate
# below ~24 kB/s costs up to +20 points, so idle links lose to busy ones).
# false (default) = no throughput impairment in the voice routing cost; the
# capacity term above covers real capacity.
route_voice_usage_throughput_term_enabled = false
# Latency-stretch cap: a voice route whose path latency exceeds
# max(min_latency * pct / 100, min_latency + extra) is replaced by the cheapest
# route within the cap (else the minimum-latency route); an active distribution tree over the cap is replaced
# by the compliant tree even when that costs more. pct = 0 disables the cap
# (otherwise clamped to 100..=1000); extra delay is clamped to <= 5000 ms.
route_voice_max_stretch_pct = 150
route_voice_max_extra_delay_ms = 30
# Next-hop hysteresis: keep the previous voice next hop unless the new best
# route is cheaper by more than max(this many impairment points, 5%).
# 0 disables (clamped to <= 100). The hold is refused when the held neighbour's
# own best first hop to the destination is this node (it would be a 2-node loop),
# and a relay is never held over a direct best route that is also faster.
route_voice_switch_margin_points = 3
# Per-hop penalty: impairment points added to the voice cost of EVERY edge, so
# a relay must beat the direct path by more than one point per extra hop and
# cost noise cannot pick needless detours. 0 disables (clamped to 0..=20).
route_voice_hop_penalty_points = 1.0
route_transit_messages = true
ordered_lane_cap = 64
ordered_pending_window_packets = 1024
ordered_reorder_buffer_packets = 1024
ordered_repair_cache_packets = 1024
ordered_ack_timeout_ms = 250
ordered_retry_initial_ms = 250
ordered_retry_max_ms = 2000
ordered_retry_max_age_ms = 30000
ordered_retry_max_attempts = 16

[s2s.replications]
fallback_clock_tick_ms = 250
min_clock_tick_ms = 100
max_clock_tick_ms = 5000
delivery_tick_interval_ms = 50
propose_ttl_ms = 10000
propose_semaphore_size = 32
strict_max_catchup_ops = 256
# Must accommodate every persisted terminal decision plus its authenticated
# catchup envelope. If startup quarantines an old decision, raise the
# effective frame budget or migrate/compact the terminal journal and restart.
strict_max_catchup_bytes = 524288
# Aggregate retained-image bound for all resumable v2 strict snapshot source
# pins and receiver assemblies in one strict-topic runtime. This is not a
# capability switch; size it for concurrent transfers and the durable
# Channel/Ban state, not just one snapshot.
strict_max_snapshot_transfer_bytes = 67108864
strict_bootstrap_retry_interval_ms = 500
# Base cadence for directed, evidence-driven V4 durable-head retries. They
# continue while the strict repository log is quiet until exact acknowledgement.
strict_steady_state_catchup_interval_ms = 5000
pending_propose_ttl_ms = 20000
recovery_ttl_ms = 10000
owner_catchup_timeout_ms = 5000
# Retained for configuration compatibility; periodic owner anti-entropy is
# disabled in favor of bootstrap, membership, and observed-gap repair.
owner_anti_entropy_interval_ms = 30000
owner_max_catchup_ops = 256
catchup_max_in_flight_total = 8
catchup_max_in_flight_per_peer = 1
client_replication_max_in_flight = 32
blob_chunk_size = 65536
blob_request_timeout_ms = 10000
blob_offer_wait_ms = 250
blob_retry_interval_ms = 500
blob_max_parallel_peers = 3
blob_decay_interval_ms = 60000
blob_unused_grace_ms = 600000
bulk_retry_delay_ms = 250
bulk_max_in_flight_per_peer = 1
```

### QUIC S2S Protocol And Delivery

QUIC advertises `[s2s/2, s2s/1]` through ALPN. Upgraded peers select `s2s/2`.
A peer that supports only `s2s/1` uses the unchanged legacy single reliable
stream, including BestEffort traffic on that stream.

`s2s/2` uses three persistent reliable streams plus QUIC DATAGRAM:

| Requested service level and class | Delivery |
|---|---|
| `BestEffort`, any class | QUIC DATAGRAM |
| Non-BestEffort `Control` | Control stream |
| Non-BestEffort `HighPriority` | HighPriority stream |
| Non-BestEffort `Regular` | Regular stream |

BestEffort overrides the class for delivery selection, while the frame retains
the class for inbound queue selection. FIFO ordering applies within each
reliable lane only; there is no cross-lane ordering guarantee. The reliable
lanes have equal Quinn priority, and session Ping, Pong, KeepAlive, and Bye
traffic is confined to Control.

Each QUIC DATAGRAM contains exactly one frame without a stream length prefix.
DATAGRAM is unreliable and may be lost or reordered. It is not retransmitted,
fragmented, or automatically repaired by the transport, and an oversized item
is never moved to a reliable lane after enqueue. BestEffort application
sequencing and repair remain responsible where applicable. Under queue
pressure, older DATAGRAM traffic is evicted to retain the newest traffic.

DATAGRAM may use configured stateless L1 compression when permitted by the
send options, but does not negotiate or use adaptive dictionaries. The three
reliable lanes maintain independent adaptive dictionary state. Streams and
DATAGRAM share the same congestion controller and path capacity, and Quinn
schedules queued DATAGRAM frames before stream frames; the separate lanes are
not bandwidth reservations.

QUIC application close codes: 0x100 setup protocol failure, 0x101 required lane
failed, 0x102 local shutdown, 0x103 duplicate node (acceptor refused a dialer
whose node id is held by a live session from a known endpoint), 0x104 redundant
session closed (`dedupe_redundant_sessions`).

The setup timeout applies after v2 has been negotiated. A v2 lane or DATAGRAM
capability failure closes the connection rather than retrying `s2s/1` inside
that connection. Existing v1 sessions stay v1 until reconnect. During a rolling
upgrade, retain dual-stack support for at least one rollback window and remove
v1 only after active-v1 and newly-negotiated-v1 metrics have both remained zero
for that entire window.

The DATAGRAM buffer values default to 65536 send bytes and 262144 receive
bytes; nonzero values below 1200 are rejected. Zero disables that local Quinn
DATAGRAM direction, but ALPN still offers `s2s/2`, so zero is not a protocol
rollback switch. A zero receive buffer prevents advertising the DATAGRAM
support required by v2. A zero send buffer also prevents the complete v2
mapping. Negotiated v2 setup therefore fails when either buffer is zero. Keep
both values nonzero for normal v2 operation. Legacy
peers that advertise only `s2s/1` can still negotiate v1.

For every `BestEffort` route, raw UDP and the DATAGRAM delivery path on an
eligible `s2s/2` QUIC session form the preferred datagram tier when the
complete frame fits. The requested routing metric chooses between eligible raw
UDP and QUIC DATAGRAM paths, giving them equal tier priority. Eligible datagram
paths stay ahead of TCP, KCP, and legacy `s2s/1` QUIC streams. Reliable
fallback is used only when datagrams are unavailable, do not fit the frame, or
have degraded or blocked health. Probing and viable datagram paths remain
eligible; lack of samples alone does not force reliable fallback. Strict
`s2s/2` streams never carry BestEffort; TCP and KCP provide compatible reliable
fallback when no legacy QUIC stream is available.

QUIC DATAGRAM is a delivery path on the existing QUIC session, not a separate
physical `TransportKind`; it shares that connection's network path, congestion
controller, and capacity. For BestEffort, only a legacy `s2s/1` QUIC stream is
eligible as a QUIC reliable fallback alongside TCP and KCP. An item is sent on
a reliable lane only after routing selects that delivery path; DATAGRAM enqueue
failure does not silently convert it to a reliable lane.

The Prometheus counter `shitspeak_s2s_delivery_path_selections_total`
distinguishes logical selections with bounded `path` values such as
`quic_datagram` and `quic_stream`. Physical QUIC RTT, packet loss, and health
metrics remain shared under `TransportKind::Quic`; delivery-path telemetry does
not model DATAGRAM as a second physical link.

BestEffort datagram health is a hysteretic state (`probing`, `healthy`,
`suspect`, or `blocked`). Suspect and blocked QUIC DATAGRAM paths are removed
from BestEffort delivery candidates, allowing the normal stream fallback. Raw
UDP uses the `best_effort_datagram_effective_loss_*_ppm` weighted effective-loss
thresholds, not raw-loss cutoffs. QUIC DATAGRAM instead uses path-local app
queue rejection and writer failure. Quinn buffer pressure, too-large events,
and ingress validation remain separate diagnostic counters. No DATAGRAM ACK,
on-time delivery, or end-to-end packet-loss signal exists. Aggregate QUIC
stream RTT/loss does not drive the QUIC DATAGRAM state, and the gate does not
alter KCP selection.

QUIC DATAGRAM requires `best_effort_datagram_suspect_bad_windows` distinct
completed one-second bad windows before entering `suspect`; up to 64 completed
windows are replayed in order. Recovery requires new completed healthy windows
spanning `best_effort_datagram_recover_healthy_ms`. Repeated reads of one window
do not advance either gate. Stale evidence returns the observer to `probing`
without clearing the recovery latch. Session replacement starts a tokenized
evidence generation and ignores late outcomes from the replaced session.
Status reports the last scored generation separately from newer
diagnostic-only generations. JSON status and bounded
`shitspeak_s2s_datagram_path_*` Prometheus gauges expose state, reason, score,
confidence, window counters, pending temporal progress, transitions, and
freshness.

The preference does not weaken admission checks. Unhealthy or otherwise
unusable datagram paths are excluded, and the QUIC DATAGRAM path is not a
candidate when the encoded frame exceeds its current maximum DATAGRAM size.
If no eligible datagram candidate remains, normal stream fallback applies. For
every BestEffort route, KCP's measured cost is increased by
`best_effort_kcp_cost_penalty_pct` (25% by default), while unmeasured KCP is
ordered after QUIC and TCP. KCP remains available when its adjusted metric
wins or it is the only fallback. `Reliable` traffic is unaffected. After KCP
fails away or closes for no forward progress, expiring high-priority
conversational voice requires fresh KCP acknowledgement/RTT progress before
admitting it again. An unexpected QUIC DATAGRAM enqueue failure still does not
convert the item to a reliable lane within that connection.

Voice-path stickiness applies to expiring conversational voice traffic. The
timing values must be nonzero, and `voice_path_idle_reset_ms` must be at least
the larger of the hold and challenger-confirmation values. These settings are
loaded at startup; restart the node after changing them. Set
`voice_path_stickiness_enabled = false` and restart to use the legacy routing
behavior as a rollback/kill switch. An eligible datagram path may replace a
reliable incumbent immediately. Minimum hold and challenger confirmation
continue to govern other path changes, and an unusable incumbent can still be
escaped immediately.

Receivers release past a missing voice frame within one packet period, so a
frame overtaken by its successors on a faster route is lost. Tree edges
therefore change which routes carry a speaker's voice between talk spurts (a
new spurt starts after 250 ms without a frame on the edge). A challenger that
is only cheaper waits for the next spurt, or at most 3 s after it is confirmed
for a stream that never pauses. An incumbent with hard loss, receiver gaps, or
no usable lane is still left mid-spurt, as is one whose datagram lane is
*losing* frames (sheds at the send path, or a standing send queue). A lane that
is congested only in the sense that its smoothed RTT sits above its empty-queue
baseline is not treated as urgent: the frames still go out, and a QUIC DATAGRAM
lane sharing its connection's congestion window with bulk streams can sit above
baseline for hours, so treating it as urgent re-decides the route on every frame
of a talk spurt. The queueing still raises the lane's pressure, and so its
loaded route cost, and a cheaper challenger still takes the edge through the
normal confirm window. During a switch, the
old route's redundant copy and, with `voice_path_split_mode`, the route of an
interior split are drawn once per talk spurt rather than per frame. Receiver
gap reports are not held against a route for 1 s after the edge changes routes,
because they still describe the route it left. A tree edge idle for
`voice_path_idle_reset_ms` is re-picked at its next spurt by the same loaded
cost the challenger gate uses, skipping first hops excluded for failing that
edge unless no other route is usable, so the pick is not overturned mid-spurt.

S2S inbound and outbound transport queues are adaptive and byte-budgeted. The
old `inbound_*_capacity` and `outbound_capacity` knobs are still accepted for
compatibility, but they act as minimum budget hints rather than hard message
counts.

Voice admission and reorder protection scale from the live top-level
`max_users` value at each new reservation; changing it does not rebuild queues
or evict already admitted work. The primary voice ingress budget is
`clamp(max_users * 512 B, 256 KiB, 4 MiB)`. The proactive lane is one eighth of
that, clamped to `32 KiB..512 KiB`; tracked reorder speakers are
`clamp(max_users * 2, 1024, 16384)`; and the proactive credit burst is
`clamp(primary / 32, 16 KiB, 128 KiB)`. At `max_users = 5000`, that yields a
2.5 MiB primary lane, 320 KiB proactive lane, 10,000 tracked speakers, and an
80 KiB proactive burst. A capacity decrease blocks only future admission.

Originals and repair copies from the overlay's tree repair use the primary
lane. Proactive copies use the lower-priority lane and are shed before primary
traffic when capacity is exhausted. An original mints one conserved repair byte
for every four encoded original bytes only after the aggregate primary
transport accepts the send. A failed primary send mints no credit and queues no
proactive copy. Proactive copies pay their encoded byte size from that mint,
which remains capped by the dynamic burst. Configure
`repair_max_extra_copies_per_frame` only in the supported `0..2` range.

Reactive (NACK-driven) voice repair and terminal-tail retransmission were
removed: a request/response round trip cannot arrive before the listener needs
the audio, so FEC and proactive copies carry loss recovery instead.
`repair_request_ttl_ms`, `repair_reactive_reserve_pct`, and
`repair_reactive_hard_reserve_pct` are accepted as ignored no-ops for one
release and should be removed from deployment configuration. Nodes still
accept and discard repair requests and tail acknowledgements from older peers
during a rolling upgrade; an older sender's tail retries stop after their
bounded attempt limit because newer receivers never acknowledge them.

`strict_bootstrap_retry_interval_ms` gates strict startup and partition-heal
history-election retries. `strict_steady_state_catchup_interval_ms` is the
base cadence for directed, evidence-driven V4 durable-head retries. It is not
a periodic history-catchup poll: a retry is scheduled only for a live peer
incarnation that has not acknowledged the exact current repository and
terminal head. Those retries continue even when the strict repository log has
no mutations, and stop after the exact acknowledgement or route/incarnation
loss. Observed gaps and stalls are additional repair signals.
`owner_anti_entropy_interval_ms` remains accepted for configuration
compatibility; owner replication frames are retained on an end-to-end
acknowledged overlay lane between repair events.

`transport_ttl_ms` and `repair_transport_ttl_ms` are the remote S2S voice
delivery budget. They are not a local listener playout delay. Set both
explicitly when the deployment includes long-haul links; the tracked long-haul
profile uses `1500` ms. `repair_cache_ms` bounds the route-aware wait the
reorder gives a gap; it is `3000` ms in the deployment configuration. Receiver
waiting is capped separately by
`adaptive_jitter_max_delay_ms` (120 ms by default), including route-quality
extensions and `chunk_hold_budget_ms`. This cap applies even with adaptation
disabled and is raised to `adaptive_jitter_min_delay_ms` if configured lower.
The optional extra hold defaults to zero. Older configurations with a 600 ms
extra hold are also subject to the total cap. Increasing transport TTLs or
`repair_cache_ms` does not extend receiver waiting.

When `adaptive_jitter_enabled` is set, the per-speaker wait is derived from a
NetEQ-style histogram of relative arrival delay rather than fixed grow/decay
steps. Each arriving frame contributes a sample — its observed inter-arrival
gap minus the gap its sequence delta implies — and every sample decays the
whole histogram by `adaptive_jitter_histogram_forgetting_factor` before
landing in its own `adaptive_jitter_histogram_bucket_ms` wide bucket. The
target wait is the `adaptive_jitter_target_percentile`th percentile of that
histogram, clamped to the min/max range above. A fatter jitter tail raises the
target immediately; the target only steps back down by
`adaptive_jitter_decay_step_ms` after 16 consecutive samples showing the tail
has shrunk, which keeps the estimate from oscillating. The estimator stays on
its bootstrap value (`reorder_max_delay_ms` within the min/max range) until
`adaptive_jitter_min_samples` samples have arrived. Deadline-triggered gap
flushes record a maximal-lateness sample so a loss is reflected in the very
next estimate. Reactive repair arrivals are excluded from sampling — they are
late by construction and would otherwise ratchet the delay up on a healthy
link. `adaptive_jitter_growth_step_ms` is retired and ignored if present.

Once a speaker starts delivering, the next buffer drain is due within 90% of
the last emitted Opus packet's duration (18 ms for a 20 ms packet), leaving
headroom for client processing. This deadline survives an empty buffer and
caps route hints, adaptive delay, and extra repair hold. If audio arrives past
the deadline, the receiver immediately releases it past missing sequences.
Proactive and FEC copies also receive this deadline without needing a later
original. The speaker state resets after `reorder_idle_reset_ms` of inactivity
(2000 ms by default) or a newer sender epoch. In-order audio emits immediately.

FEC protects voice on unreliable (datagram) links with a systematic
Reed-Solomon code over GF(2^8). The sender deals consecutive frames of a
speaker stream across `voice_fec_interleave_depth` blocks (2 by default). Each
block of `voice_fec_block_size` frames (3) gets `voice_fec_parity_blocks`
parity frames (3), and any `voice_fec_block_size` frames of a block recover
all of its frames, whatever their lengths. An utterance terminator flushes
partial blocks. With the defaults the parity overhead is 100% of voice
frames.

A block member can only be rebuilt once its block completes, up to
`(voice_fec_block_size - 1) × voice_fec_interleave_depth` frames (80 ms with
the defaults) after it was due. The receiver releases past a missing frame
about one packet duration after it was due, so most block recoveries arrive
as late fills. Sliding-window parity removes that wait. Each protectable data
frame is followed at once by one parity equation over the last
`voice_fec_sliding_window` frames (4 by default), and the receiver solves
overlapping equations jointly. A single loss is rebuilt as soon as the parity
sent with the lost frame arrives, before the release. A burst is rebuilt
whatever its length while the parity sent with each lost frame survives,
which is the usual case when parity rides an independent path. If a burst
takes its parity as well, up to `voice_fec_sliding_window - 1` frames are
rebuilt from the equations that follow. After a terminator,
`voice_fec_sliding_window - 1` more equations over the final window follow at
20 ms intervals. The overhead is one parity frame per data frame, like the
default block shape. Sliding parity uses wire indices 64 and up, which
receivers without it ignore.

A sender codes a stream with sliding-window parity only when every recipient
of that stream advertises it. Each node publishes that in its LSA, under the
voice entry of the upper-layer capability envelope. It does so whenever FEC is
enabled and `voice_fec_sliding_window` is at least 2. Streams to any other
recipient set keep the block code, so mixed-version fleets keep working.
Setting `voice_fec_sliding_window = 0` withdraws the advertisement, so peers
stop sending sliding parity to this node, and makes this node send only block
parity. Voice merges its entry into an envelope that replication has already
published and never creates the envelope itself. A node whose envelope is
absent therefore advertises no sliding support.

Parity follows the data's own route, so listeners receive data and parity at
the same latency. With `tree_delivery_enabled`, parity is sent into the same
distribution tree, group, and recipients as the voice, and every tree edge
carries it along that edge's current binding (direct, a relay, or a split
between them). Each row is also sent a second time, to every recipient on an
unreliable route that a route can reach through a first hop other than the
one(s) its data currently leaves on (the source edge's bound route, and the old
route during a split). A burst on the data path then cannot take all the
parity too. Recipients without such an independent first hop get only the tree
copy. This roughly doubles parity bytes for recipients that have a detour.
Routed voice (tree delivery off, or unicast) sends parity via the data's
routed first hop.

Two kinds of diversity protect against bursty loss. A block's parity rows are
paced one per following data frame instead of leaving back-to-back, so a
congestion drop that takes everything sent in one instant cannot take every
row. Rows still owed when an utterance ends follow at 20 ms intervals. For
routed voice, parity also rides the route's loop-free alternate first hop when
that path's measured
metrics can carry it: live transport metrics, a datagram lane that is not
shedding, loss no more than 1.5 times the primary's plus 2%, and no more than
100 ms of extra latency. A burst on the data path then cannot take the parity
too. In a model with 20% loss in bursts that average four frame slots, the
share of frames still lost falls from about 11% with parity on the data path to
about 4% with an equally lossy alternate, and to about 0.5% with a clean one.
A block's first frame can wait up to `(block_size - 1) × depth + parity - 1`
frames (six with the defaults) before its last parity row arrives. The
receiver matches data and parity per speaker regardless of which peer
delivered them. It mirrors at least `voice_fec_receiver_window` recent frames
per speaker (1 through 512), raised to two interleave spans or two sliding
windows when that is larger. Recovery runs on the voice dispatch path, so the
receiver bounds its cost: a parity frame longer than the largest encoded voice
packet (1024 bytes plus its 2-byte length prefix) is ignored, and a block or
sliding-window system that recovered nothing is not solved again until a
member frame or parity for it arrives.
`shitspeak_s2s_voice_fec_sends_total{path}` separates `tree`, `primary`, and
`alternate` parity, and `shitspeak_s2s_voice_reorder_gaps_opened_total{missing_frames}`
shows the loss-run lengths receivers see.

Parity is not charged to any byte budget, either the per-first-hop voice
overlap headroom on send or the proactive ingress queue on receive. The only
thing that skips parity is a first hop whose datagram lane is shedding frames
at the send path; parity bound for the alternate is unaffected by the
primary's shedding. The cadence deadline above still applies to recovery. If a
frame is reconstructed after the receiver has already released past its
sequence, the earliest surviving copy of that sequence — whichever kind it is —
is delivered once, out of order, within `voice_late_fill_window_ms` (default
40 ms). Listener jitter buffers re-sequence it by the Mumble packet sequence or
discard it. A default Mumble client plays a 10 ms margin on top of a delay it
adapts to the arrival jitter it sees, so on a clean edge only the `le_10` band
after the release is audible; on a jittery edge the client's deeper buffer
also admits some of `le_20` and `le_40`. A late fill is
reported as `result="late_fill"` with a `copy` label naming the copy kind that
won the race; later copies of the same sequence become
`reason="delivered_<winner>"`.
`shitspeak_s2s_voice_fec_recovered_frames_total{outcome}` counts
reconstructions that arrived `in_time`, `late`, or were `discarded` — a
reconstruction that lost the race to a late-filling copy is `discarded`, since
that hole was already filled.
`shitspeak_s2s_voice_late_arrival_after_release_bucket_total{origin_node,copy,bucket}`
counts every copy (`original`, `proactive`, `fec`, `repair`) that arrived for a
sequence the receiver had already released past, bucketed by milliseconds
after the release (`le_10` … `gt_640`). It shows how much of the loss a longer
receiver wait or a deeper client jitter buffer could still have recovered. The
receiver remembers the last 64 released sequences per speaker.

Per released hole rather than per copy:
`shitspeak_s2s_voice_released_holes_total{origin_node}` counts every sequence a
deadline flush released past, exactly once, and
`shitspeak_s2s_voice_released_gap_runs_total{origin_node,missing_frames}`
buckets those releases by run length. Released holes minus
`receive_events{result="late_fill"}` is the audio no copy recovered.
`shitspeak_s2s_voice_released_hole_first_copy_bucket_total{origin_node,copy,bucket}`
records only the first copy of any kind to reach each hole, so released holes
minus its total is the number of holes no copy reached at all, and its buckets
are the earliest any listener could have had the frame.
`shitspeak_s2s_voice_fec_recovered_frames_total` also carries `origin_node`. Parity
wire indices start at 2. Peers built before this scheme use indices 0 and 1
and ignore these frames, and this build ignores theirs, so mixed versions
fall back to no FEC between them and never mis-decode each other's parity.

Remote voice is released immediately after S2S sequence ordering. The server
buffers only an observed sequence gap for its short per-speaker repair window;
clients own media pacing and jitter buffering. Legacy
`remote_playout_min_ms`, `remote_playout_max_ms`,
`remote_playout_p99_margin_ms`, and `remote_playout_idle_reset_ms` keys are
accepted as ignored no-ops for one release and should be removed from deployment
configuration. `adaptive_jitter_growth_step_ms` is likewise accepted and
ignored: the AIMD growth step was replaced by the percentile estimator
described above.

The tracked `config.toml` enables the documented long-haul profile explicitly.
The S2S dashboard reports deadline translation, expiry, and clock-offset
fallbacks through `shitspeak_s2s_distribution_events_total`, labeled by local
node, original tree source, profile, service tag, bounded group kind, edge
direction, event, and bounded result. Direct peer clock health is available as
`shitspeak_s2s_distribution_peer_clock_{offset,uncertainty}_us` and
`shitspeak_s2s_distribution_peer_clock_estimate_age_seconds`, labeled by local
`source` and direct `peer`. The tree-edge gauge is a sum of local tree
snapshots; it is not a count of unique cluster edges. The dashboard's separate
active-edge stat deduplicates sent tree-voice traffic by directed
`source`/`destination` within its selected traffic window.

Per-edge tree traffic comes from
`shitspeak_s2s_debug_packet_io_{packets,bytes}_total`, filtered to
`application.voice.tree.original` and `application.voice.tree.repair` with
`direction="sent"`. It exposes original and repair frames/bytes separately by
directed edge without adding group or tree-version label cardinality.

Adaptive voice protection observability uses bounded labels.
`shitspeak_s2s_voice_ingress_admission_drops_total` retains the bounded `class`
label, while `shitspeak_s2s_voice_proactive_events_total` uses bounded `kind`
and `result` labels to distinguish credit exhaustion from queue pressure. Grafana shows proactive queue and credit
utilization per node because those limits are enforced locally.
`shitspeak_s2s_voice_receive_events_total{result="speaker_state_drop"}` reports
a dynamic speaker-cap admission refusal.

Frames the receiver rejects without delivering keep
`result="duplicate_or_late"` and add a `reason` and a `copy` label. `copy` is
the kind of copy that arrived: `original`, `proactive`, `fec`, or `repair`.
`reason` is one of the following:

- `delivered_original`, `delivered_proactive`, `delivered_fec`,
  `delivered_repair`: the sequence was already delivered, by that kind of copy.
  For example, an original with `reason="delivered_fec"` lost the race to a FEC
  reconstruction — or to a FEC copy that late-filled a released hole first.
- `late_after_release`: the frame arrived after a deadline flush released past
  its sequence, and outside `voice_late_fill_window_ms` (or as a terminator),
  so it was not emitted. A default client keeps only a 10 ms margin plus its
  learned jitter delay, so a copy this late is past its playout point.
- `already_buffered`: an equal or better copy was already waiting.
- `repair_without_gap`, `repair_without_stream`: a repair copy (overlay tree
  repair, or an older peer's reactive repair) arrived with no open gap, or for
  a speaker with no stream.
- `stale_epoch`: the frame is from an older sender epoch, or is a non-original
  copy of a newer one.
- `untracked`: the sequence is below the cursor and older than the last 128
  deliveries.

A copy that is accepted into a released hole instead reports
`result="late_fill"` with its `copy` label, not `duplicate_or_late`.

Of the rejection reasons, `late_after_release` is the audio a listener missed
at default settings. Late fills are audible only while they land within the
client's 10 ms margin plus its learned jitter delay — on a clean edge, the
`le_10` band of `shitspeak_s2s_voice_late_arrival_after_release_bucket_total`. The other reasons are redundancy or
protocol noise.

The allocator exports conserved credit lifecycle bytes through
`shitspeak_s2s_voice_repair_credit_bytes_total{stage}`, and proactive
allocation through
`shitspeak_s2s_voice_repair_allocator_class_bytes_total{class="proactive",stage}`.
Fair allocation is visible through
`shitspeak_s2s_voice_repair_allocator_destination_bytes_total{peer,stage}`.
`peer` is the bounded `u16` cluster node identity; session, user, address, and
channel identifiers are never labels. The available balance
(`shitspeak_s2s_voice_repair_allocator_state_bytes{state="proactive_balance"}`)
and active destination count are exported as allocator gauges. Lifecycle
counters preserve the ledger's quarter-byte precision, so their
Prometheus values may have `.25`, `.5`, or `.75` fractional byte components.

The exact ledger invariant, evaluated in quarter-byte units, is
`minted = available + tentatively_reserved + committed + cap_discarded`.
`reserved` and `refunded` are transition counters used to derive outstanding
tentative credit; they are not additional credit sources.

Proactive allocation has two deterministic phases. The existing UDP-only
primary loss/jitter thresholds and deterministic sampling generate copy demand;
utility ranking does not create new demand or generate QUIC-DATAGRAM copies.
One first-copy candidate per destination receives the
private/fair-share phase. Remaining candidates compete for shared overflow by
marginal utility per encoded byte. A candidate needs a measured alternate with
a distinct first hop and enough remaining deadline. Its estimated repair
probability multiplies `1 - alternate_loss` by an on-time estimate that rises
from zero at the alternate latency to one at latency plus three times jitter.
The remaining factors are a 1.25 terminator value, a 0.75 same-transport or 1.0
different-transport diversity proxy, deadline urgency from 1.0 through 1.5,
strong diminishing returns for the second copy, and bounded fairness aging;
later copies have zero utility. Zero-utility candidates are discarded before
body encoding or credit reservation.

One route-quality batch and deadline origin are captured before the primary
send. Continuously waiting overflow receives 3.125% aging per allocator round,
capped at 1.5 times after 16 rounds; service resets the age, and an inactive
destination returns unaged. Deterministic frame-sequence/destination/copy
tie-breaking makes input iteration order irrelevant. These values rank a
conserved budget; they never mint additional credit and instantaneous credit
balance is not a path-quality input.

The proactive utility is deliberately a proxy. First-hop and transport
differences cannot prove that two routes are independent farther downstream,
and the route-quality snapshot cannot observe the receiver's actual arrival
time. The alternate's measured latency, loss, and jitter estimate on-time
benefit; they are not delivery acknowledgements. A second copy can therefore
still traverse correlated underlay even though its marginal utility is lower.

See [Clustering](clustering.md) for certificate generation, local demos, and S2S operational notes.

## Web Gateway

The browser gateway is disabled by default and requires the relevant Cargo feature at build time.

```toml
[web]
enabled = true
listen = "0.0.0.0:64739"
public_base_url = "https://voice.example.com:64739"
allowed_origins = ["https://voice.example.com"]

[web.auth]
modes = ["password", "sso"]
password_enabled = true

[web.auth.sso]
issuer = "https://idp.example.com"
jwks_url = "https://idp.example.com/.well-known/jwks.json"
audience = "shitspeak-web"
subject_claim = "sub"
username_claim = "preferred_username"
groups_claim = "groups"

[web.webrtc]
max_speaker_ssrcs = 64
audio_bitrate = 64000
ice_servers = [
  { urls = ["stun:stun.l.google.com:19302"] },
  { urls = ["turn:turn.example.com:3478"], username = "turn-user", credential = "turn-secret" },
]
```

MoQ/WebTransport uses a separate QUIC listener:

```toml
[web.moq]
enabled = true
listen = "0.0.0.0:64740"
public_url = "https://voice.example.com:64740/web/moq"
cert_path = "/etc/shitspeak-rs/webtransport/server-cert.pem"
key_path = "/etc/shitspeak-rs/webtransport/server-key.pem"
max_speaker_tracks = 64
audio_bitrate = 64000
```

See [Web gateway](web-gateway.md).

## Loki Logging

```toml
[logging.loki]
enabled = true
url = "http://localhost:3100"
filter = "shitspeak_rs=debug"
labels = { environment = "prod" }

batch_size = 128
flush_interval_ms = 1000
queue_capacity = 4096
request_timeout_ms = 5000
retry_cache_capacity = 4096
retry_initial_interval_ms = 1000
retry_max_interval_ms = 30000
```

`url` can be a Loki base URL or the full `/loki/api/v1/push` endpoint. If `filter` is omitted, Loki shipping defaults to this crate's logs instead of all dependency logs. Loki streams automatically include `node_id`, the resolved S2S node id.

Loki also accepts `tenant_id`, `username`, `password`, and `bearer_token` in
the same table. A bearer token takes precedence over basic authentication.

## Metrics And Remote Write

```toml
[observability.metrics]
enabled = true
listen = "0.0.0.0:64751"
path = "/metrics"

[observability.metrics.remote_write]
enabled = true
url = "http://localhost:9009/api/v1/push"
labels = { environment = "prod" }
interval_ms = 15000
batch_size = 4096
retry_cache_capacity = 16384
request_timeout_ms = 5000
retry_initial_interval_ms = 1000
retry_max_interval_ms = 30000
```

Authentication options:

```toml
[observability.metrics.remote_write]
tenant_id = "tenant"
username = "grafana-cloud-user-or-org-id"
password = "grafana-cloud-token"
# bearer_token = "token"
```

If `bearer_token` is set, it takes precedence over basic auth. See [Observability](observability.md).

## Hot Reload

The server watches `config.toml`, configured authenticator module paths, and the client TLS certificate/key parent directories. Reloads are debounced briefly so atomic replacement workflows work cleanly.

Reloaded successfully at runtime:

- `welcome_text`
- `root_channel_name`
- `max_bandwidth`
- `max_users`
- `recording_allowed`
- `authenticator`, `authenticator.delegate`, and `authenticator.delegate_tag`
  (outbound delegation applies to subsequent attempts; S2S accept/tag changes
  require restart)
- `cert_path` and `key_path` for new client TLS handshakes
- `s2s.overlay.route_transit_messages`
- `udp_voice_enabled`
- `udp_ping_enabled`
- `udp_ping_user_count_scope`
- `client_idle_timeout_secs`
- `required_groups`
- `geoip`
- `send_permission_info`
- `hide_users_without_traverse`
- `hide_channels_without_traverse`
- `show_node_id_for_superusers`
- `[acl]` behavior toggles
- `[privacy]` certificate hash protection and secret
- `default_language` and `force_language`, for clients that authenticate or
  reauthenticate after the reload; already-connected clients keep the language
  resolved at their last authentication
- `[translation_sync]` and `[channel_name_translation]`, from the next poll
  (within 30 seconds when a section is newly enabled)
- additions to `server_entrypoints`

Restart-sensitive settings include base listener changes, most existing listener remaps, S2S identity and most S2S transport/listen settings, storage paths, `client_log_max_entries`, `auth_finalization_concurrency`, feature-gated web startup, metrics server startup, Loki startup, and public registration startup.

If a reload fails to parse or a staged authenticator/TLS identity cannot be loaded, the previous live configuration stays active.

## Troubleshooting Examples

### The Server Cannot Read TLS Files

Use paths relative to the process working directory or absolute paths:

```toml
cert_path = "/etc/shitspeak-rs/tls/server-cert.pem"
key_path = "/etc/shitspeak-rs/tls/server-key.pem"
```

### WASM File Access Returns Unavailable

File imports require at least one access directory:

```toml
[authenticator.wasm]
path = "auth/auth.wasm"
file_access_dir = ["auth/files"]
working_dir = "auth/files"
```

### UDP Ping Shows Cluster Counts On A Single Node

Use local scope:

```toml
udp_ping_user_count_scope = "local"
```

### S2S Advertise Fails With An Unspecified Address

Listen on wildcard addresses, but advertise routable addresses:

```toml
[s2s]
tcp_listen = "0.0.0.0:64739"
tcp_advertise = "node-1.example.com:64739"
```
