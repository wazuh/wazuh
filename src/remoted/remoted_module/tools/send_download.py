#!/usr/bin/env python3
"""
Drives remoted's `POST /download` endpoint the way a real agent does, and checks the
things unit tests cannot reach: the chunked transfer over TLS, and resource resolution
against a real installation.

Authentication is the same wazuh-agent+jwt bearer as /stateless (see wire_jwt.py, which must sit
next to this script), so the helpers are imported rather than duplicated.

What it verifies beyond "did it return 200":

  * `Transfer-Encoding: chunked` is present and `Content-Length` is absent -- the
    endpoint must stream, not buffer.
  * The received bytes are IDENTICAL to the file the manager derives for the agent from its
    groups. The tool is told that selector (--resource-id, --selectors) and computes the
    expected path and hash from it -- it never reads the manager's database.
  * With --watch-rss, remoted's peak RSS, exact CPU time, fd count and throughput during
    the transfer. RSS answers the issue's "memory usage is constant regardless of file
    size"; CPU is read as a /proc counter delta rather than sampled as a percentage, so
    it cannot miss time between samples; the fd count catches a descriptor leak.

With --zstd the request offers `Accept-Encoding: zstd` and a `config` answer must come back
zstd-compressed; the body is decompressed once and the SHA-256 is that of the decompressed bytes.
Under load (--simulate) a plain answer is accepted and counted apart: the manager serves plain
when the in-flight budget cannot spare the compressor's memory.
Without --zstd the request sends `Accept-Encoding: identity` and no content encoding is accepted.

Requires: pip install requests zstandard

A `config` request carries only {"resource_type":"config"}; the manager derives the groups
itself. --send-resource-id adds the `resource_id` member, which agents send (the
config_token) while the manager publishes it and which must equal the derived selector.

Examples:
  python3 send_download.py                            # config download for agent 001
  python3 send_download.py --resource-id web-servers,databases   # expects that selector's file
  python3 send_download.py --resource-id default --send-resource-id   # the agent's form
  python3 send_download.py --zstd                     # the same, offering zstd compression
  python3 send_download.py --all                      # every success/failure scenario
  python3 send_download.py --resource-type wpk --resource-id pkg.wpk
  python3 send_download.py --simulate 20 --repeat 5   # 20 concurrent simulated agents
  python3 send_download.py --simulate 8 --watch-rss   # + RSS/CPU/fd/throughput report
"""
import argparse
import concurrent.futures
import hashlib
import os
import re
import subprocess
import sys
import threading
import time

import requests
import urllib3
import zstandard

from wire_jwt import auth_headers, read_agent_key  # the shared wazuh-agent+jwt signer (same directory)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_MANAGER_HOME = "/var/wazuh-manager"
TARGET = "/download"

# Mirrors MAX_RESOURCE_ID_SIZE in downloadEndpoint.cpp: the longest WPK filename and the
# longest single group name.
MAX_RESOURCE_ID_SIZE = 255

# --- Manager-side layout ---------------------------------------------------

class ManagerPaths:
    def __init__(self, home):
        self.home = home.rstrip("/")
        self.client_keys = "/etc/wazuh-manager/client.keys"
        self.shared_dir = "/etc/wazuh-manager/shared"
        self.multigroups_dir = f"{self.home}/var/multigroups"
        self.wpk_dir = f"{self.home}/var/upgrade"



# --- Global endpoint prefix (remote.https.global_prefix) ---------------------------------
# Applied to every target when building the URL. Authentication does not cover the target (the
# bearer token binds the agent's identity only), so a mismatch with the manager's configured
# prefix surfaces as 404 (route not found), never as 401.
#
# Resolved like run_benchmark.sh resolves --cluster: the value belongs to the manager under
# test, so when --global-prefix is not given it is read from that manager's own configuration
# instead of making every invocation repeat it -- a default installation needs no flag. An
# explicit value always wins; pass '/' to force the unprefixed paths against a prefixed manager.

DEFAULT_MANAGER_CONF = "/etc/wazuh-manager/wazuh-manager.yml"

GLOBAL_PREFIX = ""

# Whether requests offer `Accept-Encoding: zstd` (--zstd); set once by main() like GLOBAL_PREFIX.
OFFER_ZSTD = False


def normalize_global_prefix(raw: str) -> str:
    """'' and '/' mean no prefix; otherwise ensure a leading '/' and strip trailing '/'."""
    stripped = raw.strip("/") if raw else ""
    return "/" + stripped if stripped else ""


def global_prefix_from_conf(conf_path: str = DEFAULT_MANAGER_CONF) -> str:
    """remote.https.global_prefix as the manager resolves it (its default when unset).

    Read by the manager's own wazuh-manager-conf (under WAZUH_MANAGER_HOME, /var/wazuh-manager by default).
    Returns "" when the tool or the file is missing or the file does not validate: the caller then
    sends no prefix.
    """
    tool = os.path.join(os.environ.get("WAZUH_MANAGER_HOME", "/var/wazuh-manager"), "bin", "wazuh-manager-conf")
    try:
        result = subprocess.run([tool, "-f", conf_path, "--skip-file-checks", "get", "remote.https.global_prefix"],
                                capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def resolve_global_prefix(cli_value, conf_path: str = DEFAULT_MANAGER_CONF) -> str:
    """An explicit --global-prefix wins; None (flag not given) reads the manager's config."""
    if cli_value is not None:
        return normalize_global_prefix(cli_value)
    return normalize_global_prefix(global_prefix_from_conf(conf_path))


def prefixed(path: str) -> str:
    """Serves `path` under the configured global prefix."""
    return GLOBAL_PREFIX + path

def multigroup_dir_name(selector: str) -> str:
    """Same formula wazuh-db uses to NAME the directory: OS_SHA256_String_sized(sel, out, 32).
    Replicated, not queried -- the manager derives it the same way."""
    return hashlib.sha256(selector.encode()).hexdigest()[:32]


def expected_config_path(paths: ManagerPaths, selector: str) -> str:
    """The file the manager should serve an agent whose derived selector is `selector`.

    `selector` is the agent's groups, comma-separated in the manager's order; no group lookup
    happens here. One group joins under etc/shared; several are hashed into var/multigroups,
    exactly as wazuh-db names it; none is `default`.
    """
    selector = selector or "default"
    if "," in selector:
        return f"{paths.multigroups_dir}/{multigroup_dir_name(selector)}/merged.mg"
    return f"{paths.shared_dir}/{selector}/merged.mg"


def sha256_file(path: str):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
    except OSError:
        return None
    return digest.hexdigest()


# --- The request itself ----------------------------------------------------

def request_body(resource_type: str, resource_id=None) -> bytes:
    # Built by hand rather than with json.dumps so a scenario can send a deliberately
    # malformed body through the same path as a valid one. A None resource_id omits the member.
    if resource_id is None:
        return ('{"resource_type":"%s"}' % resource_type).encode()
    return ('{"resource_type":"%s","resource_id":"%s"}' % (resource_type, resource_id)).encode()


class DownloadResult:
    def __init__(self):
        self.status = None
        self.chunked = False
        self.content_length = None
        self.content_encoding = ""
        self.wire_bytes = 0       # bytes read off the socket (compressed when content_encoding is zstd)
        self.bytes_received = 0   # bytes after decompression
        self.sha256 = None
        self.error = None
        self.text = ""


def post_download(base_url, agent_id, agent_key, body: bytes, timeout=120, accept_zstd=False) -> DownloadResult:
    """Sends one bearer-authenticated /download request, consuming the body as a stream so the
    client never holds the whole file either. A zstd answer is decompressed once; `sha256` and
    `bytes_received` describe the decompressed bytes and `wire_bytes` what crossed the socket."""
    result = DownloadResult()
    url = base_url.rstrip("/") + prefixed(TARGET)
    headers = auth_headers(agent_id, agent_key)
    headers["Accept-Encoding"] = "zstd" if accept_zstd else "identity"

    try:
        response = requests.post(url, headers=headers, data=body, verify=False, stream=True, timeout=timeout)
    except requests.exceptions.RequestException as error:
        result.error = f"{type(error).__name__}: {error}"
        return result

    result.status = response.status_code
    result.chunked = response.headers.get("Transfer-Encoding", "").lower() == "chunked"
    result.content_length = response.headers.get("Content-Length")
    result.content_encoding = response.headers.get("Content-Encoding", "").strip().lower()

    if result.content_encoding not in ("", "identity", "zstd"):
        result.error = f"unsupported content-encoding '{result.content_encoding}'"
        response.close()
        return result
    if result.content_encoding == "zstd" and not accept_zstd:
        result.error = "content-encoding zstd without having offered it"
        response.close()
        return result
    decoder = zstandard.ZstdDecompressor().decompressobj() if result.content_encoding == "zstd" else None

    digest = hashlib.sha256()
    # Keep the first few KiB only when the status says this is an error body: those are the
    # small JSON payloads worth printing, and a 2 GiB WPK must never be buffered. It has to be
    # captured HERE, while streaming -- once the response has been drained, `response.content`
    # is gone, so reading it afterwards yields nothing.
    error_body = bytearray() if response.status_code != 200 else None

    try:
        # Raw bytes: requests' own decoding would hide how much crossed the wire.
        for chunk in response.raw.stream(64 * 1024, decode_content=False):
            if not chunk:
                continue
            result.wire_bytes += len(chunk)
            data = decoder.decompress(chunk) if decoder else chunk
            digest.update(data)
            result.bytes_received += len(data)
            if error_body is not None and len(error_body) < 4096:
                error_body.extend(data)
    except (requests.exceptions.RequestException, urllib3.exceptions.HTTPError, zstandard.ZstdError) as error:
        # An interrupted chunked transfer (urllib3 raises ProtocolError, which is not a
        # RequestException) or a corrupt frame must surface as a failure, never as a short
        # but successful download.
        result.error = f"transfer interrupted: {type(error).__name__}: {error}"
        return result
    finally:
        response.close()

    if decoder is not None and not decoder.eof:
        result.error = "transfer interrupted: truncated zstd frame"
        return result
    if decoder is not None and decoder.unused_data:
        result.error = f"{len(decoder.unused_data)} bytes after the end of the zstd frame"
        return result

    result.sha256 = digest.hexdigest()
    if error_body is not None:
        result.text = bytes(error_body).decode(errors="replace")[:200]
    return result


def encoding_problem(result, offered_zstd, resource_type, allow_plain=False):
    """What is wrong with the Content-Encoding of an answer, or None.

    A 200 `config` answer to a zstd offer must be zstd (or plain when `allow_plain`, the budget
    case); every other answer (a `wpk`, a `config` nobody offered compression for, any non-200)
    must carry no encoding at all."""
    encoding = "" if result.content_encoding == "identity" else result.content_encoding
    if result.status == 200 and resource_type == "config" and offered_zstd:
        if encoding == "zstd" or (allow_plain and not encoding):
            return None
        return f"expected content-encoding zstd, got '{encoding or 'none'}'"
    return f"unexpected content-encoding '{encoding}'" if encoding else None


def resource_type_of(body: bytes) -> str:
    match = re.search(rb'"resource_type"\s*:\s*"([^"]*)"', body)
    return match.group(1).decode() if match else ""


# --- RSS sampling ----------------------------------------------------------

def remoted_pid():
    try:
        out = subprocess.run(["pgrep", "-f", "wazuh-manager-remoted"],
                             capture_output=True, text=True, check=False)
        pids = [line for line in out.stdout.split() if line.isdigit()]
        return int(pids[0]) if pids else None
    except OSError:
        return None


def read_rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def read_cpu_seconds(pid):
    """utime+stime from /proc/<pid>/stat, in seconds.

    Read as a counter delta rather than sampled as a percentage: that is exact, and it
    cannot miss CPU spent between two samples the way an instantaneous percentage can.
    """
    try:
        with open(f"/proc/{pid}/stat") as handle:
            # The comm field may contain spaces/parens, so index from the closing paren.
            fields = handle.read().rsplit(") ", 1)[1].split()
        ticks = os.sysconf("SC_CLK_TCK")
        return (int(fields[11]) + int(fields[12])) / ticks   # utime, stime
    except (OSError, IndexError, ValueError):
        return None


def read_fd_count(pid):
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


class ProcWatcher:
    """Samples remoted's RSS and fd count, and brackets its CPU time.

    RSS and fds are sampled (a peak is what matters); CPU is taken as an exact counter
    delta from /proc/<pid>/stat, so nothing is missed between samples. Together these are
    the three axes the /download work is judged on: memory flat in file size, CPU per
    byte, and no descriptor leak.
    """

    def __init__(self, pid, interval=0.05):
        self.pid = pid
        self.interval = interval
        self.rss = []
        self.fds = []
        self.cpu_start = None
        self.cpu_end = None
        self.wall = 0.0
        self._t0 = None
        self._stop = threading.Event()
        self._thread = None

    def __enter__(self):
        if self.pid:
            self.cpu_start = read_cpu_seconds(self.pid)
            self._t0 = time.time()
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        return self

    def _run(self):
        while not self._stop.is_set():
            r = read_rss_kb(self.pid)
            f = read_fd_count(self.pid)
            if r is not None:
                self.rss.append(r)
            if f is not None:
                self.fds.append(f)
            self._stop.wait(self.interval)

    def __exit__(self, *_):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self.pid:
            self.cpu_end = read_cpu_seconds(self.pid)
            self.wall = time.time() - self._t0
        return False

    def cpu_seconds(self):
        if self.cpu_start is None or self.cpu_end is None:
            return None
        return self.cpu_end - self.cpu_start

    def report(self, bytes_transferred=0):
        if not self.rss:
            return "no samples (is wazuh-manager-remoted running locally?)"
        lo, hi = min(self.rss), max(self.rss)
        parts = [f"remoted RSS {lo / 1024:.1f} -> peak {hi / 1024:.1f} MiB "
                 f"(delta {(hi - lo) / 1024:.1f} MiB, {len(self.rss)} samples)"]
        cpu = self.cpu_seconds()
        if cpu is not None:
            line = f"CPU {cpu:.2f}s"
            if bytes_transferred:
                gib = bytes_transferred / (1024 ** 3)
                if gib > 0:
                    line += f" ({cpu / gib:.2f} CPU-s/GiB)"
            parts.append(line)
        if self.fds:
            parts.append(f"fds {min(self.fds)} -> {max(self.fds)}")
        if bytes_transferred and self.wall > 0:
            parts.append(f"{bytes_transferred / (1024 ** 2) / self.wall:.0f} MiB/s")
        return "\n    ".join(parts)


# --- Scenarios -------------------------------------------------------------
# (name, expected_status, body). A malformed body, an unknown type and a bad id are all
# 400 but with distinct messages; anything that does not resolve to a readable regular
# file is 404.
#
# Authorization: the manager derives the selector from the agent's own groups, and a
# `resource_id`, when sent, must equal it. Any other value is 403, decided before the path is
# resolved -- so a group the agent is not in answers the same whether or not it exists on the
# manager, which is the property the two denial scenarios below pin together. 404 therefore
# means "the derived selector has no merged.mg on disk", not "no such group".
#
# One case this script cannot stage by itself: an agent whose groups the manager cannot read.
# With no registry entry (it never sent /control/startup, or its entry was evicted) the manager
# asks wazuh-db: a row is served with 200, no row answers 503 until it reaches this node.
# Reproduce it by restarting remoted and running send_download.py BEFORE send_control.py.
# `wpk` requests are authorized by the agent's open upgrade task in the task manager. The agents
# --all uses have none, so a staged WPK (wpk_without_task) answers 404 with the same body as a
# name that is not in var/upgrade (wpk_absent). Only a WPK that really is staged proves the denial:
# an absent one answers 404 for the wrong reason, so main() passes None and the scenario is skipped.

def build_scenarios(group, unknown_group, other_group, wpk_name):
    scenarios = [
        ("valid_config", 200, request_body("config", group)),
        ("valid_config_without_resource_id", 200, request_body("config")),
        ("malformed_not_json", 400, b"not json at all"),
        ("malformed_empty", 400, b""),
        ("malformed_array", 400, b"[]"),
        ("malformed_extra_field", 400, b'{"resource_type":"config","resource_id":"a","x":1}'),
        ("malformed_wrong_type", 400, b'{"resource_type":"config","resource_id":123}'),
        ("config_with_unknown_second_member", 400, b'{"resource_type":"config","x":"a"}'),
        ("unknown_resource_type", 400, request_body("secrets", "a")),
        ("resource_type_case_sensitive", 400, request_body("CONFIG", group)),
        ("invalid_id_traversal", 400, request_body("config", "../../etc/shadow")),
        ("invalid_id_slash", 400, request_body("config", "a/b")),
        ("invalid_id_dotdot", 400, request_body("config", "..")),
        ("invalid_id_empty", 400, request_body("config", "")),
        ("invalid_id_outside_group_grammar", 400, request_body("config", "web:servers")),
        ("invalid_id_too_long", 400, request_body("config", "g" * (MAX_RESOURCE_ID_SIZE + 1))),
        ("multigroup_selector_trailing_comma", 400, request_body("config", "web-servers,")),
        ("multigroup_selector_doubled_comma", 400, request_body("config", "web,,servers")),
        ("multigroup_selector_traversal_entry", 400, request_body("config", "web-servers,..")),
        ("wpk_without_resource_id", 400, request_body("wpk")),
        ("wpk_without_extension", 400, request_body("wpk", "package")),
        ("wpk_traversal", 400, request_body("wpk", "../../etc/shadow.wpk")),
        ("group_that_does_not_exist_is_denied", 403, request_body("config", unknown_group)),
    ]

    # Only pinned when the group REALLY exists on the manager. Denial is decided before the path is
    # resolved, so a non-existent --other-group answers 403 for the wrong reason and becomes a
    # silent duplicate of the scenario above -- a green sheet that never tested "exists, but not
    # mine", which is the actual defect from #38683. main() passes None (after an explicit WARNING)
    # rather than let that pad the count.
    if other_group:
        scenarios.append(
            ("group_the_agent_is_not_in_is_denied", 403, request_body("config", other_group)))

    scenarios += [
        ("wpk_absent", 404, request_body("wpk", "no-such-package.wpk")),
    ]
    if wpk_name:
        scenarios.append(("wpk_without_task", 404, request_body("wpk", wpk_name)))
    return scenarios


def run_scenarios(base_url, agent_id, agent_key, scenarios):
    print(f"Running {len(scenarios)} scenarios against {base_url} (agent {agent_id})\n")
    passed = 0
    for name, expected, body in scenarios:
        result = post_download(base_url, agent_id, agent_key, body, accept_zstd=OFFER_ZSTD)
        if result.error:
            print(f"[FAIL] {name}: expected {expected}, request failed: {result.error}")
            continue
        ok = result.status == expected
        passed += ok
        extra = ""
        if result.status == 200:
            extra = (f", {result.wire_bytes} wire bytes, {result.bytes_received} bytes, "
                     f"chunked={result.chunked}, content-encoding={result.content_encoding or 'none'}")
            if not result.chunked:
                ok = False
                extra += " <-- NOT CHUNKED"
                passed -= 1
        problem = encoding_problem(result, OFFER_ZSTD, resource_type_of(body))
        if problem:
            if ok:
                passed -= 1
            ok = False
            extra += f" <-- {problem}"
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: expected {expected}, got {result.status}"
              f"{extra}{(' -- ' + result.text) if result.text else ''}")
    print(f"\n{passed}/{len(scenarios)} scenarios passed.")
    return passed == len(scenarios)


# --- Simulated agents ------------------------------------------------------

def enrolled_agents(paths: ManagerPaths, limit=None):
    """Every usable agent in client.keys, as (id, key) pairs."""
    agents = []
    with open(paths.client_keys) as handle:
        for line in handle:
            if not line or line[0] in ("#", " "):
                continue
            parts = line.split()
            if len(parts) < 4 or parts[1].startswith(("#", "!")):
                continue
            agents.append((parts[0], bytes.fromhex(parts[3])))
            if limit and len(agents) >= limit:
                break
    return agents


def simulate(base_url, agents, repeat, expected, send_resource_id=False):
    """Fires `repeat` config downloads per agent, all concurrently, and checks every one
    byte-for-byte. Concurrency is where a per-connection streaming bug shows up: a shared
    buffer or a mis-scoped descriptor produces interleaved or truncated bodies here and
    nowhere else."""
    jobs = [(agent_id, key, round_index)
            for agent_id, key in agents
            for round_index in range(repeat)]

    print(f"Simulating {len(agents)} agent(s) x {repeat} download(s) = {len(jobs)} concurrent requests")

    def one(job):
        agent_id, key, _ = job
        want = expected.get(agent_id)
        body = request_body("config", want["selector"] if send_resource_id else None)
        result = post_download(base_url, agent_id, key, body, accept_zstd=OFFER_ZSTD)
        return agent_id, result, want

    started = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(jobs))) as pool:
        results = list(pool.map(one, jobs))
    elapsed = time.time() - started

    failures = []
    total_bytes = 0
    wire_total = 0
    plain_count = 0
    compressed_count = 0
    for agent_id, result, want in results:
        total_bytes += result.bytes_received
        wire_total += result.wire_bytes
        problem = None if result.error else encoding_problem(result, OFFER_ZSTD, "config", allow_plain=True)
        if result.error:
            failures.append(f"agent {agent_id}: {result.error}")
        elif result.status != 200:
            failures.append(f"agent {agent_id}: status {result.status} ({result.text})")
        elif not result.chunked:
            failures.append(f"agent {agent_id}: response was not chunked")
        elif problem:
            failures.append(f"agent {agent_id}: {problem}")
        elif want["sha256"] and result.sha256 != want["sha256"]:
            failures.append(f"agent {agent_id}: body mismatch -- got {result.sha256[:16]}, "
                            f"expected {want['sha256'][:16]} ({want['path']})")
        elif result.content_encoding in ("", "identity"):
            plain_count += 1
        else:
            compressed_count += 1

    rate = (total_bytes / (1024 * 1024) / elapsed) if elapsed > 0 else 0
    print(f"  {len(results) - len(failures)}/{len(results)} succeeded in {elapsed:.2f}s "
          f"({total_bytes / (1024 * 1024):.1f} MiB, {wire_total / (1024 * 1024):.1f} MiB on the wire, "
          f"{rate:.1f} MiB/s)")
    if OFFER_ZSTD:
        print(f"  {compressed_count} compressed, {plain_count} plain (budget)")
    for failure in failures[:20]:
        print(f"  [FAIL] {failure}")
    return not failures


# --- main ------------------------------------------------------------------

def resolve_expectations(paths, agents, selectors):
    """Works out which file the manager should serve each simulated agent.

    Each selector is the one the manager must derive for that agent (its groups), assigned
    round-robin so concurrent agents pull DIFFERENT files -- that is what catches a
    per-connection streaming bug, since shared or mis-scoped state shows up as one agent
    receiving another's body.

    No database is consulted: the selectors are given, and the manager derives the real ones
    from its own data, so a selector that does not match the agent's groups shows up as a
    403 or a body mismatch rather than being corrected here.
    """
    expected = {}
    for index, (agent_id, _) in enumerate(agents):
        selector = selectors[index % len(selectors)]
        path = expected_config_path(paths, selector)
        expected[agent_id] = {
            "selector": selector,
            "path": path,
            "sha256": sha256_file(path),
        }
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", default="https://127.0.0.1:1517", help="Base URL of the HTTPS server.")
    parser.add_argument("--global-prefix", default=None,
                        help="URL path prefix the manager serves every endpoint under "
                             "(remote.https.global_prefix). Used only when "
                             "building the URL (authentication does not cover the target). Read from "
                             + DEFAULT_MANAGER_CONF + " when not given; pass '/' to force the "
                             "unprefixed paths.")
    parser.add_argument("--agent-id", default="001", help="Agent id, as it appears in client.keys.")
    parser.add_argument("--manager-home", default=DEFAULT_MANAGER_HOME,
                        help="Manager installation root (var/multigroups, var/upgrade). client.keys and "
                             "shared/ are always read from /etc/wazuh-manager.")
    parser.add_argument("--resource-type", default="config", choices=("config", "wpk"))
    parser.add_argument("--resource-id", default=None,
                        help="For --resource-type config, the selector the manager must derive for the agent "
                             "(its groups, comma-separated; 'default' when not given): it only computes the "
                             "expected file, and is sent only with --send-resource-id. For wpk, the WPK "
                             "filename (required, always sent).")
    parser.add_argument("--send-resource-id", action="store_true",
                        help="Also send the resource_id member that agents send (single download and "
                             "--simulate). It must equal the selector the manager derives, or the answer is 403.")
    parser.add_argument("--zstd", action="store_true",
                        help="Offer Accept-Encoding: zstd (default: identity). A config answer must then "
                             "be zstd-compressed and is decompressed once before hashing.")
    parser.add_argument("--all", action="store_true", help="Run every success/failure scenario.")
    parser.add_argument("--simulate", type=int, metavar="N",
                        help="Simulate N enrolled agents downloading concurrently.")
    parser.add_argument("--repeat", type=int, default=1,
                        help="Downloads per simulated agent, all in flight at once. Above the manager's "
                             "remoted.max_requests_per_agent (6 by default) the excess is answered 503 by design.")
    parser.add_argument("--selectors", default="default",
                        help="Semicolon-separated selectors the manager must derive for the simulated "
                             "agents, assigned round-robin (';' because ',' already separates a "
                             "multigroup). They only compute the expected files; with "
                             "--send-resource-id they are also sent. Different selectors make "
                             "concurrent agents pull different files, e.g. "
                             "'web-servers;web-servers,databases;default'.")
    parser.add_argument("--watch-rss", action="store_true",
                        help="Sample wazuh-manager-remoted's RSS during the transfers.")
    parser.add_argument("--unknown-group", default="a-group-that-does-not-exist",
                        help="Group that must NOT exist on the manager; sent as a resource_id, it "
                             "must answer 403, not 404.")
    parser.add_argument("--other-group", default="databases",
                        help="Group that DOES exist but this agent is not in; sent as a resource_id, it "
                             "must answer 403 identically to --unknown-group (no enumeration oracle). The default "
                             "is absent from a stock install, in which case that scenario is "
                             "skipped with a warning rather than passing for the wrong reason.")
    parser.add_argument("--wpk", default=None, help="WPK filename staged under var/upgrade; expected to answer 404 because the agent has no upgrade task.")
    args = parser.parse_args()
    global GLOBAL_PREFIX, OFFER_ZSTD
    OFFER_ZSTD = args.zstd
    GLOBAL_PREFIX = resolve_global_prefix(args.global_prefix)
    if args.global_prefix is None and GLOBAL_PREFIX:
        print(f"Global prefix not given; using '{GLOBAL_PREFIX}' from {DEFAULT_MANAGER_CONF}")

    paths = ManagerPaths(args.manager_home)

    if args.simulate:
        agents = enrolled_agents(paths, limit=args.simulate)
        if not agents:
            raise SystemExit(f"no usable agents in {paths.client_keys}")
        selectors = [s for s in args.selectors.split(";") if s] or ["default"]
        expected = resolve_expectations(paths, agents, selectors)
        for agent_id, want in list(expected.items())[:5]:
            print(f"  agent {agent_id}: selector '{want['selector']}' -> {want['path']} "
                  f"{'(unreadable)' if not want['sha256'] else ''}")
        watcher = ProcWatcher(remoted_pid() if args.watch_rss else None)
        with watcher:
            ok = simulate(args.url, agents, args.repeat, expected, args.send_resource_id)
        if args.watch_rss:
            print(f"  {watcher.report()}")
        return 0 if ok else 1

    agent_key = read_agent_key(args.agent_id, paths.client_keys)
    # The selector the manager must derive for this agent; valid_config sends it as resource_id.
    default_group = args.resource_id or "default"

    if args.all:
        wpk = args.wpk or next((f for f in sorted(os.listdir(paths.wpk_dir))
                                if f.endswith(".wpk")), None) \
            if os.path.isdir(paths.wpk_dir) else args.wpk
        if wpk is None or not os.path.isfile(os.path.join(paths.wpk_dir, wpk)):
            print(f"WARNING: no staged WPK{f' {wpk!r}' if wpk else ''} in {paths.wpk_dir}.")
            print("         'wpk_without_task' would answer 404 because the file is missing, not because "
                  "the agent has no task, so it is SKIPPED.")
            print("         Stage a WPK under var/upgrade (or pass --wpk <a staged file>).\n")
            wpk = None
        # --other-group must name a group that EXISTS but is not this agent's. Its default does not
        # exist on a stock install, and a missing one still answers 403 (denial precedes
        # resolution), so the scenario would pass without proving anything. Say so loudly and drop
        # it instead of reporting a green sheet for a case that was never exercised.
        other_group = args.other_group
        other_group_path = expected_config_path(paths, other_group)
        if not os.path.isfile(other_group_path):
            print(f"WARNING: --other-group '{other_group}' has no {other_group_path}.")
            print("         'group_the_agent_is_not_in_is_denied' cannot prove \"exists, but not "
                  "mine\" and is SKIPPED.")
            print("         Create that group on the manager (and let its merged.mg build), or "
                  "pass --other-group <an existing group>.\n")
            other_group = None

        print(f"agent {args.agent_id}: config selector={default_group}, wpk={wpk}\n")
        return 0 if run_scenarios(args.url, args.agent_id, agent_key,
                                  build_scenarios(default_group, args.unknown_group,
                                                  other_group, wpk)) else 1

    resource_id = args.resource_id or ("default" if args.resource_type == "config" else "")
    if not resource_id:
        raise SystemExit("--resource-id is required for a wpk download")

    send_id = args.resource_type == "wpk" or args.send_resource_id
    body = request_body(args.resource_type, resource_id if send_id else None)
    print(f"--> POST {args.url.rstrip('/')}{prefixed(TARGET)}  {body.decode()}")

    watcher = ProcWatcher(remoted_pid() if args.watch_rss else None)
    with watcher:
        result = post_download(args.url, args.agent_id, agent_key, body, accept_zstd=OFFER_ZSTD)

    if result.error:
        print(f"<-- FAILED: {result.error}")
        return 1

    print(f"<-- {result.status}  chunked={result.chunked}  content-length={result.content_length}  "
          f"content-encoding={result.content_encoding or 'none'}")
    print(f"    {result.wire_bytes} wire bytes, {result.bytes_received} bytes, sha256={result.sha256}")
    problem = encoding_problem(result, OFFER_ZSTD, args.resource_type)
    if problem:
        print(f"    [FAIL] {problem}")
        return 1
    if result.text:
        print(f"    {result.text}")
    if args.watch_rss:
        print(f"    {watcher.report(result.bytes_received)}")

    if result.status == 200 and args.resource_type == "config":
        want_path = expected_config_path(paths, resource_id)
        want_digest = sha256_file(want_path)
        print(f"    expected file: {want_path}")
        if want_digest is None:
            print("    (expected file unreadable from here; skipping byte comparison)")
        elif want_digest == result.sha256:
            print("    [PASS] body matches the file the manager should have served")
        else:
            print(f"    [FAIL] body MISMATCH -- expected sha256={want_digest}")
            return 1
        if not result.chunked:
            print("    [FAIL] response was not chunked")
            return 1

    return 0 if result.status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
