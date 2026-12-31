# Content Manager

The Content Manager is the shared library (`libcontent_manager.so`) that downloads the vulnerability
feed from the Wazuh Indexer and hands it, page by page, to the Vulnerability Scanner, which builds its
local CVE database from it. It runs inside `wazuh-manager-modulesd`: the `content_manager` module
(`src/wazuh_modules/src/wm_content_manager.c`), which has no configuration section and is always
loaded on a manager, loads the library at start, and the Vulnerability Scanner, which links the same
library, registers its feed topic, `vulnerability_feed_manager`, with it. With
`<vulnerability-detection>` disabled no topic is registered, so nothing is downloaded. The library is
also a link-time dependency of `wazuh-manager-modulesd` and of the other daemons that link the
vulnerability scanner: when the file is missing or cannot be loaded, those daemons do not load either,
and the start is refused at the configuration test with the loader's message (`error while loading
shared libraries: libcontent_manager.so`). A library that loads but lacks its entry point ends
`wazuh-manager-modulesd` at module start with a `CRITICAL` line (`libcontent_manager.so does not export
content_manager_start; the installation is broken. Not running without content updates.`), and
`wazuh-manager-control status` reports the daemon as not running.

Source: `src/shared_modules/content_manager/`. Implementation details (the pipeline stages, the
callback contract, the internal configuration object) are in the developer README,
`src/shared_modules/content_manager/README.md`.

## How an update runs

The topic is updated once when the Vulnerability Scanner registers it, then `feed-update-interval`
(default `60m`) after the previous scheduled update **finished** — the interval is counted from the
end of one run, not from its start, so a run that takes 10 minutes moves every later run by 10
minutes — and on demand (see [On-demand updates](#on-demand-updates)).
Two updates of the same topic never overlap: a scheduled run that finds one in progress is skipped.

Each update:

1. **Waits for the CTI consumer to be ready.** It reads the document
   `cti:catalog:consumer:vulnerabilities` of `.wazuh-cti-consumers` and proceeds only when its
   `status` is `ready`. Any other state (document missing, empty status, `running`, `failed`, an
   unknown value, or an unreachable indexer) is retried every minute.
2. **Chooses a full or an incremental download** from the cursor it stored last time (the highest
   `offset` it has processed):
   - **Initial load** (no cursor): first waits until the global-map documents `FEED-GLOBAL`,
     `OSCPE-GLOBAL` and `CNA-MAPPING-GLOBAL` are present in `.wazuh-threatintel-vulnerabilities`
     (checked every 30 seconds), then downloads every document of the index. If the download fails
     or the index returns no documents, it retries every 30 seconds from the last cursor it persisted
     (every failed attempt is logged with its reason and that offset). A manager restart during the
     initial load continues it from that cursor as well.
   - **Incremental update** (cursor stored): downloads only the documents whose `offset` is greater
     than the cursor.
3. **Downloads with a point-in-time (PIT) snapshot**, sorted by `offset` and `_id`, `pageSize`
   documents per request. An initial load splits the index into `numSlices` parallel slices when
   `numSlices` is greater than 1; incremental updates are always sequential. A page request that
   fails (for example the indexer answering HTTP 429 under memory pressure) is repeated from the same
   position, up to 5 times over 135 seconds (5, 10, 20, 40 and 60 seconds apart). The indexer
   is asked to refuse a page it cannot answer over every shard (a node stopping during the download),
   so such a page is a failed request too, never a short last page, and a PIT it cannot open over
   every shard fails the attempt: a partial feed never moves the stored cursor (see
   [Searches and points in time](../indexer_connector/README.md#searches-and-points-in-time)). Only the slice
   that failed waits: the pages already downloaded, and the other slices, are kept. A page that still
   fails after that fails the download. A failed initial load (in a sliced load, once the other slices
   have stopped at their next page) starts again after 30 seconds from the last cursor it persisted
   (from the beginning when none was persisted yet); a failed incremental update ends the run, and
   the next run resumes from the stored cursor.
4. **Asks the Vulnerability Scanner to validate the result.** If the scanner reports the local feed
   as not usable, the stored cursor is invalidated and a full reload is retried after 30 seconds.
5. **Stores the new cursor**, so the next update resumes from it.

A stop of the manager during a download aborts it. The cursor persisted so far is kept in both modes
(a sequential download persists it on every flush of the consumer, a parallel one persists the lowest
offset every slice has delivered at each flush), and an initial load left incomplete is marked as
pending, so the next run continues it from that cursor instead of starting again.

## Configuration

The Content Manager has no section of its own in `wazuh-manager.conf`. Its settings come from two
places:

| Setting | Where it is configured |
|---|---|
| Update interval, page size, parallel slices | `feed-update-interval`, `pageSize` and `numSlices` of `<vulnerability-detection>` — see the [Vulnerability Scanner configuration](../vulnerability-scanner/configuration.md) |
| Indexer hosts, TLS files, credentials | The `<indexer>` section and the keystore — see the [Indexer Connector configuration](../indexer_connector/configuration.md) |

## Indexer indices

| Index | Use |
|---|---|
| `.wazuh-threatintel-vulnerabilities` | The vulnerability feed (CVE documents and the global maps), read-only |
| `.wazuh-cti-consumers` | Readiness document `cti:catalog:consumer:vulnerabilities`, read before every update |

## State on disk

| Path | Contents |
|---|---|
| `/var/wazuh-manager/queue/vd/vd_updater/rocksdb/updater_vulnerability_feed_manager_metadata/` | RocksDB database holding the cursor (`current_offset` column) and the marker of an initial load not yet completed (`initial_load_pending` column) |

The Vulnerability Scanner deletes the whole `queue/vd/vd_updater/` directory when it finds its own
feed database (`queue/vd/feed`) incomplete or unreadable at start, which forces the next update to be
an initial load. It keeps the directory when the database is incomplete only because an initial load
was interrupted (the global maps sit near the end of the feed) and the database still holds the CVEs
that load stored; that load then continues from its cursor.

## On-demand updates

The topic can be updated on request through the `POST /ondemand` route of the Vulnerability
Scanner's local socket, `/var/wazuh-manager/queue/sockets/vd-http.sock`, with
`{"topic": "vulnerability_feed_manager"}`. An `offset` of `0` in the body discards the stored cursor
and forces an initial load; `-1` (the default) keeps it. The route, its status codes and its limits
are documented in the [Vulnerability Scanner API reference](../vulnerability-scanner/api-reference.md#post-ondemand).

## Logs

The Content Manager logs to `/var/wazuh-manager/logs/wazuh-manager.log` under the tag
`wazuh-manager-modulesd:content-updater`. Lines to look for:

| Message | Meaning |
|---|---|
| `IndexerDownloader: Consumer '<id>' in index '<index>' is ready. Starting feed download.` | The readiness gate passed (when no failure warning was logged during the wait) |
| `IndexerDownloader: Consumer '<id>' in '<index>' recovered from a failed status. Starting feed download.` | The readiness gate passed after the wait had logged the failed-status warning; it replaces the `is ready` line and closes that warning |
| `IndexerDownloader: Consumer '<id>' not found in '<index>'. Waiting 60s before retrying.` | The CTI consumer has not registered its status document yet (normal on a fresh indexer). `has empty status in` instead of `not found in` when the document exists without a `status` |
| `IndexerDownloader: Consumer '<id>' is still running in '<index>'. Waiting 60s before retrying.` | The CTI consumer is still indexing the feed |
| `IndexerDownloader: Consumer '<id>' in '<index>' reports a failed status. Waiting 60s before retrying.` | The CTI consumer reports `failed` (a warning once per failure episode, on the third failed poll of the episode; earlier and later polls of the episode log at debug level; any other status ends the episode) |
| `IndexerDownloader: Consumer '<id>' in '<index>' returned an unknown status '<status>'. Waiting 60s before retrying.` | The status document holds a value other than `ready`, `running` or`failed` (a warning) |
| `IndexerDownloader: Failed to query consumer '<id>' in '<index>' (<error>). Waiting 60s before retrying.` | The status document cannot be read, for example the indexer is unreachable (a warning from the third consecutive failure on; earlier failures log at debug level) |
| `IndexerDownloader: Global-map documents not yet indexed in '<index>' (<n>/3 found). Waiting 30s before retrying.` | An initial load is waiting for the global maps |
| `IndexerDownloader: Failed to probe global-map documents in '<index>' (<error>). Waiting 30s before retrying.` | The global-map check itself failed (a warning from the third consecutive failure on; earlier failures log at debug level) |
| `IndexerDownloader: Global-map documents present in '<index>'. Starting initial load.` | The global maps are indexed; the initial load proceeds |
| `IndexerDownloader: Starting initial full load (slices=<n>)` | A full download started |
| `IndexerDownloader: Resuming initial full load from offset <m> (slices=<n>)` | An initial load interrupted earlier (stop, restart) continues from the cursor it persisted |
| `IndexerDownloader: Retrying initial full load (attempt <n>) from offset <m> ...` | A previous attempt failed (see the `Initial load attempt <n> failed` or `Slice <i> failed` line before it) or found the index empty, and the download starts again from offset `<m>`, the last cursor persisted (`0`: from the beginning) |
| `IndexerDownloader: <who> page request failed (<error>) — retrying from the same position in <ms>ms (retry <k>/5).` | A page request failed and is repeated from the same position; nothing already downloaded is lost. While an indexer node is stopping, `<error>` may read `Search request failed with status 500: Server error`: the indexer refused a page it could not answer over every shard. A `500` alone does not identify a stopped node, and once the indexer's health check reports the cluster `red` the request fails earlier with `No available server` instead. A PIT the indexer refuses for the same reason is not a page request: it ends the attempt and shows in the `Initial load attempt <n> failed (<error>)` or `Action for 'vulnerability_feed_manager' failed` line as `Failed to create PIT. Error: Server error, Status code: 503`. `<who>` is `Slice <i> (<i+1>/<n>)` for a sliced load, `Download` for a sequential one. A warning: it means the indexer is rejecting or failing requests (HTTP 429 is the indexer's circuit breaker) |
| `IndexerDownloader: Slice <i> (<i+1>/<n>) in progress — <n> documents so far, cursor '<c>', <s>s elapsed` | A sliced full download is advancing (one line per slice at most once a minute) |
| `IndexerDownloader: Slice <i> (<i+1>/<n>) complete — <n> docs in <ms>ms` | One slice of a full download finished (`interrupted` instead of `complete` when the module is stopping; `abandoned after another slice failed` when another slice exhausted its retries) |
| `IndexerDownloader: Download in progress — <n> documents so far, cursor '<c>', <s>s elapsed` | A sequential download (full load with `numSlices` = 1, or an incremental update) is advancing (at most once a minute) |
| `IndexerDownloader: Starting incremental update from offset <n>` | An incremental download started |
| `IndexerDownloader: Initial load download phase complete — <n> documents, cursor: '<n>'` | A full download finished (`interrupted` instead of `complete` when the module stopped during it). `— no documents after offset <m>.` instead when a resumed or retried load found nothing after its cursor: the earlier attempt had delivered everything |
| `IndexerDownloader: Incremental update download phase complete — <n> documents, new cursor: '<n>'` | An incremental download finished (`interrupted` instead of `complete` when the module stopped during it) |
| `IndexerDownloader: Slice <i> failed: <error> — the initial load will be retried` | One slice of a sliced full download still failed after its page retries (a warning); the whole attempt fails with it and is retried from the last cursor persisted |
| `IndexerDownloader: Initial load attempt <n> failed (<error>) — retrying in 30s from offset <m>.` | An initial-load attempt failed, with its reason and the offset the next attempt resumes from (an info line for the first two attempts, a warning from the third on) |
| `IndexerDownloader: Indexer index not ready (0 documents) — retrying in 30s.` | A full download found the feed index empty (a warning from the third attempt on; earlier attempts log at debug level) |
| `IndexerDownloader: downloaded feed is not ready after completion validation. The stored cursor was invalidated and a full reload will be retried in 30s.` | The Vulnerability Scanner reported the downloaded feed as not usable (a warning from the third consecutive rejection on; earlier rejections log at debug level) |
| `IndexerDownloader: The point-in-time context could not be deleted on the indexer (<error>). The indexer releases it on its own within 5m of the last search that used it; no operator action is needed.` | Cleanup of a download's PIT failed; harmless |
| `IndexerDownloader: Stop requested <when> — aborting.` (or `— slice <i> aborting.`, or `… while waiting for …`) | The module is stopping; the wait or download in progress is abandoned |
| `IndexerDownloader: Initial load interrupted by stop request — <n> documents processed this cycle; the next initial load resumes from offset <m>.` | A sliced initial load was stopped; the next run continues it from offset `<m>` |
| `Action for 'vulnerability_feed_manager' failed: Orchestration run failed: <error>.` | The update ended with an error (an error line); the next scheduled run retries it |
| `Rejected <n> on-demand request(s) with 404 <period>: unknown topic (last: '<topic>').` | `POST /ondemand` named a topic that is not registered |
| `Rejected <n> on-demand update(s) with 503 <period>: the on-demand lane is full (4 slot(s)) (last topic: '<topic>').` | 4 on-demand requests were already queued behind the ones running; the extra ones were refused |
| `Answered <n> on-demand request(s) with 409 <period>: an update for that topic was already running (last: '<topic>').` | The on-demand request coincided with a run in progress; nothing was lost |
| `On-demand lane stopped; <n> queued update(s) were answered 503.` | The module stopped with on-demand requests still queued |

The `404`, `503` and `409` lines are throttled: each is written at most once every 90 seconds, `<n>`
counts the requests since the previous line, and `<period>` reads `so far` or `in the last <s> s`.
