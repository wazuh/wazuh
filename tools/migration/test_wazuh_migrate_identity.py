#!/usr/bin/env python3
# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

"""Tests for wazuh-migrate-identity.py.

`export` is exercised against a 4.x installation tree built in a temporary directory. `import` and
`check` are exercised against a stub of the manager's API that implements the endpoints the tool
uses and records what it was asked to do, so the assertions are about the calls the tool makes
rather than about files it no longer writes.

    python3 tools/migration/test_wazuh_migrate_identity.py
"""

import grp
import http.server
import importlib.util
import io
import json
import os
import pwd
import re
import shutil
import signal
import sqlite3
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
import unittest.mock
import urllib.parse
import xml.dom.minidom
from contextlib import redirect_stderr
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

_spec = importlib.util.spec_from_file_location(
    "wazuh_migrate_identity", os.path.join(HERE, "wazuh-migrate-identity.py"))
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)


# The 4.x agent table as 4.14 defines it, reduced to what the exporter reads.
SOURCE_SCHEMA = """
CREATE TABLE agent (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, register_ip TEXT,
                    internal_key TEXT, os_platform TEXT, date_add INTEGER NOT NULL,
                    'group' TEXT, connection_status TEXT NOT NULL DEFAULT 'never_connected');
CREATE TABLE 'group' (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE belongs (id_agent INTEGER, id_group INTEGER, priority INTEGER NOT NULL DEFAULT 0,
                      PRIMARY KEY (id_agent, id_group));
CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);
INSERT INTO metadata (key, value) VALUES ('db_version', '7');
"""

AGENTS = [
    # id, name, groups in priority order
    (1, "web-ubuntu24", ["linux-servers", "pci-scope"]),
    (2, "win11-lab", ["default", "pci-scope"]),
    (3, "db-al2023", ["db-servers", "pci-scope"]),
]
GROUPS = ["default", "linux-servers", "db-servers", "pci-scope"]
CUSTOM_GROUPS = [g for g in GROUPS if g != "default"]


def service_account():
    """(uid, gid) the tool writes the target's files as: only as root, and only where the account
    exists. None otherwise, when it writes as whoever runs it."""
    if os.geteuid() != 0:
        return None
    try:
        return pwd.getpwnam("wazuh-manager").pw_uid, grp.getgrnam("wazuh-manager").gr_gid
    except KeyError:
        return None


ACCOUNT = service_account()
IDENTITY = (os.geteuid(), os.getegid(), sorted(os.getgroups()))


def give_to_the_account(path):
    """As the 5.0 installation does, so that the account can write where the tool writes as it."""
    if ACCOUNT:
        os.chown(path, *ACCOUNT)


def build_source(root):
    """A 4.x installation holding three agents in four groups."""
    for relative in ["queue/db", "api/configuration/security", "var/run"] + \
                    ["etc/shared/" + g for g in GROUPS]:
        os.makedirs(os.path.join(root, relative), exist_ok=True)

    with open(os.path.join(root, "VERSION.json"), "w") as handle:
        json.dump({"version": "4.14.7"}, handle)
    with open(os.path.join(root, "etc", "client.keys"), "w") as handle:
        for agent_id, name, _ in AGENTS:
            handle.write("%03d %s any %064x\n" % (agent_id, name, agent_id))
        handle.write("004 !removed-agent any %064x\n" % 4)  # 4.x marks a removed entry with !
    with open(os.path.join(root, "etc", "authd.pass"), "w") as handle:
        handle.write("MigrationLab2026\n")

    for group in GROUPS:
        with open(os.path.join(root, "etc", "shared", group, "agent.conf"), "w") as handle:
            handle.write("<agent_config><!-- %s --></agent_config>\n" % group)
    # Compiled by the manager; must never be carried.
    with open(os.path.join(root, "etc", "shared", "linux-servers", "merged.mg"), "w") as handle:
        handle.write("stale\n")
    # Operator content the API cannot upload; has to be reported, not silently dropped.
    with open(os.path.join(root, "etc", "shared", "pci-scope", "custom-list.txt"), "w") as handle:
        handle.write("a:b\n")

    database = os.path.join(root, "queue", "db", "global.db")
    with sqlite3.connect(database) as connection:
        connection.executescript(SOURCE_SCHEMA)
        connection.execute("INSERT INTO agent (id, name, ip, register_ip, date_add) VALUES"
                           " (0, 'mgr4', '127.0.0.1', '127.0.0.1', 1)")
        for group in GROUPS:
            connection.execute("INSERT INTO `group` (name) VALUES (?)", (group,))
        ids = {row[1]: row[0] for row in connection.execute("SELECT id, name FROM `group`")}
        for agent_id, name, groups in AGENTS:
            connection.execute(
                "INSERT INTO agent (id, name, ip, register_ip, date_add, `group`) VALUES"
                " (?, ?, ?, 'any', ?, ?)",
                (agent_id, name, "10.0.0.%d" % agent_id, 1700000000 + agent_id, ",".join(groups)))
            for priority, group in enumerate(groups):
                connection.execute("INSERT INTO belongs VALUES (?, ?, ?)",
                                   (agent_id, ids[group], priority))
    with sqlite3.connect(os.path.join(root, "api/configuration/security/rbac.db")) as connection:
        connection.executescript(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT);"
            "INSERT INTO users VALUES (1, 'wazuh'), (100, 'soc-analyst');"
            "PRAGMA user_version = 1;")
    return root


def add_agent_above_cap(source, name, groups, agent_id=10000000):
    """Adds an agent, by default with id 10000000 (above the insert cap), to a 4.x installation."""
    with open(os.path.join(source, "etc", "client.keys"), "a") as handle:
        handle.write("%d %s any %064x\n" % (agent_id, name, agent_id))
    with sqlite3.connect(os.path.join(source, "queue", "db", "global.db")) as connection:
        ids = {row[1]: row[0] for row in connection.execute("SELECT id, name FROM `group`")}
        for priority, group in enumerate(groups):
            connection.execute("INSERT INTO belongs VALUES (?, ?, ?)",
                               (agent_id, ids[group], priority))


def build_target(root):
    """Enough of a 5.0 installation for the version check and the rbac.db placement."""
    os.makedirs(os.path.join(root, "api/configuration/security"), exist_ok=True)
    with open(os.path.join(root, "VERSION.json"), "w") as handle:
        json.dump({"version": "5.0.0"}, handle)
    return root


def build_target_conf(root):
    """The 5.0 configuration directory, which lives outside the installation home."""
    os.makedirs(root, exist_ok=True)
    return root


def stored_by_the_manager(file_content):
    """What PUT /groups/{group}/configuration saves: the steps of upload_group_configuration() in
    framework/wazuh/core/configuration.py, kept apart from the tool's own copy of them."""
    custom_entities = {"_custom_open_tag_": "\\<", "_custom_close_tag_": "\\>",
                       "_custom_amp_lt_": "&lt;", "_custom_amp_gt_": "&gt;"}
    for character, replacement in custom_entities.items():
        file_content = file_content.replace(replacement, character)
    file_content = re.sub(r"\A\ufeff?\s*<\?xml(?:\s[^<>]*)?\?>", "", file_content, count=1)
    document = xml.dom.minidom.parseString("<root>\n%s\n</root>" % file_content)
    pretty_xml = "\n".join(filter(lambda x: x.strip(), document.toprettyxml(indent="  ").split("\n")[2:-2])) + "\n"
    pretty_xml = re.sub(r"(?:(?<=\\) +)", "", pretty_xml.replace("&amp;", "&").replace("&lt;", "<")
                        .replace("&quot;", "\"").replace("&gt;", ">").replace("\\\n", "\\"))
    for character, replacement in custom_entities.items():
        pretty_xml = pretty_xml.replace(character, replacement)
    return pretty_xml


class FakeManager(http.server.BaseHTTPRequestHandler):
    """The endpoints the tool uses, plus a record of every call."""

    calls = []
    agents = {}      # id -> {name, ip, key, groups}
    groups = set()
    configurations = {}
    reject_agents = set()
    reject_configurations = set()
    shared_dir = None   # where POST /groups creates the group folder, as the manager does

    # What a fresh 5.0 manager holds in default/agent.conf: comments and an empty element.
    STOCK_DEFAULT = "<!-- Shared agent configuration of this group. -->\n\n<agent_config>\n\n</agent_config>\n"

    @classmethod
    def reset(cls):
        cls.calls, cls.agents, cls.groups = [], {}, {"default"}
        cls.configurations = {"default": cls.STOCK_DEFAULT}
        cls.reject_agents, cls.reject_configurations, cls.shared_dir = set(), set(), None

    def log_message(self, *args):
        pass

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode() if length else ""
        try:
            return json.loads(raw) if raw else None
        except ValueError:
            return raw

    def do_POST(self):
        body = self._body()
        FakeManager.calls.append(("POST", self.path, body))
        if self.path.startswith("/security/user/authenticate"):
            if not self.headers.get("Authorization", "").startswith("Basic "):
                return self._send(401, {"title": "Unauthorized"})
            return self._send(200, {"data": {"token": "stub-token"}, "error": 0})
        if self.path == "/groups":
            FakeManager.groups.add(body["group_id"])
            if FakeManager.shared_dir:
                os.makedirs(os.path.join(FakeManager.shared_dir, body["group_id"]), exist_ok=True)
                give_to_the_account(os.path.join(FakeManager.shared_dir, body["group_id"]))
            return self._send(200, {"data": {}, "error": 0})
        if self.path == "/agents/insert":
            agent_id = int(body["id"])
            if agent_id in FakeManager.reject_agents:
                return self._send(400, {"data": {"failed_items": [
                    {"error": {"message": "Agent ID already in use"}, "id": [body["id"]]}]},
                    "error": 1})
            # The manager puts every inserted agent in default.
            FakeManager.agents[agent_id] = {"name": body["name"], "ip": body.get("ip"),
                                            "key": body["key"], "groups": ["default"]}
            return self._send(200, {"data": {"id": body["id"]}, "error": 0})
        return self._send(404, {"title": "Not Found"})

    def do_PUT(self):
        body = self._body()
        FakeManager.calls.append(("PUT", self.path, body))
        if self.path.startswith("/groups/") and self.path.endswith("/configuration"):
            # The real endpoint refuses anything but XML; a stub that accepts JSON would have
            # let that through to an operator.
            if self.headers.get("Content-Type") != "application/xml":
                return self._send(415, {"title": "Unsupported Media Type",
                                        "detail": "Invalid Content-type (%s), expected"
                                                  " ['application/xml']"
                                                  % self.headers.get("Content-Type")})
            name = self.path.split("/")[2]
            if name in FakeManager.reject_configurations:
                return self._send(400, {"title": "Bad Request", "detail": "Wrong XML syntax"})
            try:
                FakeManager.configurations[name] = stored_by_the_manager(body)
            except Exception as error:  # the endpoint's error 1113
                return self._send(400, {"title": "Bad Request", "detail": "XML syntax error: %s" % error,
                                        "error": 1113})
            return self._send(200, {"data": {}, "error": 0})
        if "/group/" in self.path:
            parts = urllib.parse.urlsplit(self.path)
            _, _, agent_id, _, group = parts.path.split("/", 4)
            if int(agent_id) not in FakeManager.agents:
                return self._send(404, {"data": {"failed_items": [
                    {"error": {"message": "Agent does not exist"}, "id": [agent_id]}]},
                    "error": 1})
            groups = FakeManager.agents[int(agent_id)]["groups"]
            if "force_single_group=true" in parts.query:
                groups[:] = [group]
            elif group in groups:
                return self._send(400, {"data": {"failed_items": [
                    {"error": {"message": "The group is already assigned to the agent"},
                     "id": [agent_id]}]}, "error": 1})
            else:
                groups.append(group)
            return self._send(200, {"data": {}, "error": 0})
        return self._send(404, {"title": "Not Found"})

    def do_GET(self):
        FakeManager.calls.append(("GET", self.path, None))
        if self.path.startswith("/groups/") and "/files/agent.conf" in self.path:
            body = FakeManager.configurations.get(self.path.split("/")[2], "").encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return None
        if self.path.startswith("/agents"):
            items = [{"id": "%03d" % i, "name": a["name"], "group": a["groups"]}
                     for i, a in sorted(FakeManager.agents.items())]
            return self._send(200, {"data": {"affected_items": items,
                                             "total_affected_items": len(items)}, "error": 0})
        if self.path.startswith("/groups"):
            items = [{"name": n} for n in sorted(FakeManager.groups)]
            return self._send(200, {"data": {"affected_items": items,
                                             "total_affected_items": len(items)}, "error": 0})
        return self._send(404, {"title": "Not Found"})


class MigrationToolTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        FakeManager.reset()
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), FakeManager)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.api_url = "http://127.0.0.1:%d" % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeManager.reset()
        self.workspace = tempfile.TemporaryDirectory()
        base = self.workspace.name
        self.source = build_source(os.path.join(base, "source"))
        self.target = build_target(os.path.join(base, "target"))
        self.target_conf = build_target_conf(os.path.join(base, "target-conf"))
        FakeManager.shared_dir = os.path.join(self.target_conf, "shared")
        os.makedirs(os.path.join(FakeManager.shared_dir, "default"))
        if ACCOUNT:
            os.chmod(base, 0o755)  # TemporaryDirectory is 0700, which the account cannot cross
            for path in (self.target_conf, FakeManager.shared_dir,
                         os.path.join(FakeManager.shared_dir, "default"),
                         os.path.join(self.target, "api/configuration/security")):
                give_to_the_account(path)
        self.bundle = os.path.join(base, "bundle")
        self.password = os.path.join(base, "pw")
        with open(self.password, "w") as handle:
            handle.write("secret\n")

    def tearDown(self):
        self.workspace.cleanup()

    # -- helpers

    def export(self, *extra):
        return tool.main(["export", self.bundle, "--source-dir", self.source] + list(extra))

    def do_import(self, *extra):
        return tool.main(["import", self.bundle, "--target-dir", self.target,
                          "--target-conf-dir", self.target_conf, "--api-url", self.api_url, "--api-password-file", self.password]
                         + list(extra))

    def check(self, *extra):
        return tool.main(["check", self.bundle, "--target-dir", self.target,
                          "--target-conf-dir", self.target_conf, "--api-url", self.api_url, "--api-password-file", self.password]
                         + list(extra))

    def manifest(self):
        with open(os.path.join(self.bundle, "manifest.json")) as handle:
            return json.load(handle)

    def output_of(self, step, *extra):
        """(exit code, standard output, standard error) of export, do_import or check."""
        import io, contextlib as cl
        out, err = io.StringIO(), io.StringIO()
        with cl.redirect_stdout(out), cl.redirect_stderr(err):
            code = step(*extra)
        return code, out.getvalue(), err.getvalue()

    def review_of(self, out):
        """The items of the review in an output, as printed."""
        block = out.split("Review before going on")[1].split("\n\n")[0]
        return [line for line in block.split("\n") if line.startswith("  - ")]

    def write_group_file(self, group, name, content):
        with open(os.path.join(self.source, "etc", "shared", group, name), "w") as handle:
            handle.write(content)

    def customize_default(self):
        self.write_group_file("default", "agent.conf",
                              "<!-- 4.x -->\n<agent_config>\n  <syscheck>\n"
                              "    <directories>/root/fim-test</directories>\n"
                              "  </syscheck>\n</agent_config>\n")

    # -- export

    def test_export_reads_identity_out_of_the_4x_files(self):
        self.assertEqual(0, self.export())
        manifest = self.manifest()
        self.assertEqual(len(AGENTS), len(manifest["agents"]),
                         "a removed client.keys entry is not an agent")
        by_id = {a["id"]: a for a in manifest["agents"]}
        for agent_id, name, groups in AGENTS:
            self.assertEqual(name, by_id[agent_id]["name"])
            self.assertEqual("%064x" % agent_id, by_id[agent_id]["key"])
            self.assertEqual(groups, by_id[agent_id]["groups"], "priority order is preserved")
        self.assertEqual(sorted(CUSTOM_GROUPS), sorted(g["name"] for g in manifest["groups"]),
                         "default is the target's own group and is never recreated")

    def test_export_carries_agent_conf_and_records_what_it_cannot(self):
        self.assertEqual(0, self.export())
        groups = {g["name"]: g for g in self.manifest()["groups"]}
        self.assertIn("linux-servers", groups["linux-servers"]["agent_conf"])
        self.assertEqual([], groups["linux-servers"]["extra_files"],
                         "merged.mg is compiled by the manager and is not operator content")
        self.assertEqual(["custom-list.txt"], groups["pci-scope"]["extra_files"],
                         "a file the API cannot upload is recorded rather than dropped silently")

    def test_neither_secret_is_collected_by_default(self):
        self.assertEqual(0, self.export())
        self.assertFalse(os.path.exists(os.path.join(self.bundle, "authd.pass")))
        self.assertFalse(os.path.exists(os.path.join(self.bundle, "rbac.db")))
        self.assertEqual([], self.manifest()["secrets"])

    def test_export_refuses_a_5x_source(self):
        self.assertEqual(2, tool.main(["export", self.bundle, "--source-dir", self.target]))
        self.assertFalse(os.path.exists(self.bundle))

    def test_export_refuses_an_unknown_source_schema(self):
        with sqlite3.connect(os.path.join(self.source, "queue/db/global.db")) as connection:
            connection.execute("UPDATE metadata SET value = '99' WHERE key = 'db_version'")
        self.assertEqual(2, self.export())
        self.assertFalse(os.path.exists(self.bundle), "no partial bundle is left behind")

    def test_export_refuses_a_running_manager(self):
        with open(os.path.join(self.source, "var/run/wazuh-remoted.pid"), "w"):
            pass
        self.assertEqual(2, self.export())

    def test_export_dry_run_writes_nothing(self):
        self.assertEqual(0, self.export("--dry-run"))
        self.assertFalse(os.path.exists(self.bundle))

    # -- import

    def test_import_recreates_everything_through_the_api(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())

        self.assertEqual(set(GROUPS), FakeManager.groups,
                         "default was already there; the rest were created")
        for group in CUSTOM_GROUPS:
            self.assertIn(group, FakeManager.configurations)

        self.assertEqual({a[0] for a in AGENTS}, set(FakeManager.agents))
        for agent_id, name, groups in AGENTS:
            recorded = FakeManager.agents[agent_id]
            self.assertEqual(name, recorded["name"])
            self.assertEqual("%064x" % agent_id, recorded["key"], "the 4.x key is reused as is")
            self.assertEqual(groups, recorded["groups"],
                             "exactly the 4.x groups, in the 4.x order: an agent that was not in"
                             " default does not stay there")

    def test_import_writes_no_manager_files(self):
        self.assertEqual(0, self.export())
        before = sorted(os.listdir(self.target_conf))
        self.assertEqual(0, self.do_import())
        self.assertEqual(before, sorted(os.listdir(self.target_conf)),
                         "the API owns client.keys and the registry, not this tool")

    def test_import_dry_run_calls_nothing_that_writes(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import("--dry-run"))
        writes = [c for c in FakeManager.calls if c[0] in ("POST", "PUT")
                  and "authenticate" not in c[1]]
        self.assertEqual([], writes)

    def test_import_refuses_a_populated_target(self):
        self.assertEqual(0, self.export())
        FakeManager.agents[42] = {"name": "someone-else", "ip": None, "key": "x", "groups": []}
        self.assertEqual(2, self.do_import())
        writes = [c for c in FakeManager.calls if c[0] == "POST" and c[1] == "/agents/insert"]
        self.assertEqual([], writes, "a refused import inserts nothing")

    def test_import_reports_an_agent_the_manager_refuses(self):
        self.assertEqual(0, self.export())
        FakeManager.reject_agents = {2}
        self.assertEqual(1, self.do_import(), "a partial import is not a success")
        self.assertEqual({1, 3}, set(FakeManager.agents), "the others still went in")

    def test_import_refuses_a_bundle_from_another_version(self):
        self.assertEqual(0, self.export())
        path = os.path.join(self.bundle, "manifest.json")
        with open(path) as handle:
            manifest = json.load(handle)
        manifest["bundle_version"] = 99
        with open(path, "w") as handle:
            json.dump(manifest, handle)
        self.assertEqual(2, self.do_import())

    def test_import_refuses_a_truncated_manifest(self):
        self.assertEqual(0, self.export())
        with open(os.path.join(self.bundle, "manifest.json"), "w") as handle:
            handle.write('{"bundle_version": 2, "agents"')
        self.assertEqual(2, self.do_import(), "a truncated manifest is a refusal, not a traceback")

    def test_secrets_are_opt_in_at_both_ends(self):
        self.assertEqual(0, self.export("--with-rbac"))
        self.assertTrue(os.path.exists(os.path.join(self.bundle, "rbac.db")))
        self.assertEqual(0, self.do_import())
        self.assertFalse(os.path.exists(
            os.path.join(self.target, "api/configuration/security/rbac.db")),
            "exported is not imported: the import flag gates it too")

    def test_the_password_lands_in_the_configuration_directory(self):
        import io, contextlib as cl
        err = io.StringIO()
        with cl.redirect_stderr(err):
            self.assertEqual(0, self.export("--with-password"))
        self.assertNotIn("shorter than", err.getvalue(),
                         "a password of exactly the 5.0 minimum (16 bytes) is not warned about")
        self.assertEqual(0, self.do_import("--with-password"))
        with open(os.path.join(self.target_conf, "authd.pass")) as handle:
            self.assertEqual("MigrationLab2026\n", handle.read())
        self.assertFalse(os.path.exists(os.path.join(self.target, "etc", "authd.pass")),
                         "a 5.0 manager reads authd.pass from its configuration directory only")

    def test_a_password_under_the_5x_minimum_is_refused_at_import(self):
        with open(os.path.join(self.source, "etc", "authd.pass"), "w") as handle:
            handle.write("Lab2026Short15c\r\n")   # 15 bytes once CR/LF are trimmed
        import io, contextlib as cl
        err = io.StringIO()
        with cl.redirect_stderr(err):
            self.assertEqual(0, self.export("--with-password"), "export only warns: the 4.x side is still fine")
        self.assertIn("shorter than 16 bytes", err.getvalue(),
                      "the export warns now, before the bundle reaches the 5.0 manager")
        self.assertEqual(2, self.do_import("--with-password"),
                         "the 5.0 authd would refuse to start with it, so the import refuses it first")
        self.assertFalse(os.path.exists(os.path.join(self.target_conf, "authd.pass")))

    def test_a_missing_configuration_directory_is_refused(self):
        self.assertEqual(0, self.export("--with-password"))
        shutil.rmtree(self.target_conf)
        FakeManager.shared_dir = None  # the stub would create it again with the group folders
        self.assertEqual(2, self.do_import("--with-password"))

    def test_rbac_import_stages_the_api_upgrade(self):
        self.assertEqual(0, self.export("--with-rbac"))
        self.assertEqual(0, self.do_import("--with-rbac"))
        path = os.path.join(self.target, "api/configuration/security/rbac.db")
        with tool.open_ro(path) as connection:
            self.assertEqual(0, connection.execute("PRAGMA user_version").fetchone()[0],
                             "version 0 is what makes the API rebuild its 5.0 defaults")

    def test_a_second_import_keeps_the_first_backup(self):
        path = os.path.join(self.target, "api/configuration/security/rbac.db")
        with open(path, "w") as handle:
            handle.write("the manager's own")  # something worth backing up on the first import
        self.assertEqual(0, self.export("--with-rbac"))
        self.assertEqual(0, self.do_import("--with-rbac"))
        with open(path + ".pre-migration") as handle:
            self.assertEqual("the manager's own", handle.read())
        self.assertEqual(0, self.do_import("--with-rbac", "--force"))
        with open(path + ".pre-migration") as handle:
            self.assertEqual("the manager's own", handle.read(),
                             "the first backup must not be overwritten")
        extra = [n for n in os.listdir(os.path.dirname(path))
                 if n.startswith("rbac.db.pre-migration.")]
        self.assertEqual(1, len(extra), "the second import takes its own timestamped backup")

    def test_the_password_never_comes_from_the_command_line(self):
        completed = subprocess.run(
            ["python3", os.path.join(HERE, "wazuh-migrate-identity.py"), "import", "--help"],
            capture_output=True, text=True)
        self.assertNotIn("--api-password ", completed.stdout,
                         "ps is world-readable; only a file, the environment or a tty")

    # -- the manager's published API password

    def test_credentials_env_is_parsed_not_sourced(self):
        path = os.path.join(self.workspace.name, "credentials.env")
        with open(path, "w") as handle:
            handle.write("# operator line\n"
                         "WAZUH_INDEXER_MANAGER_PASSWORD='Str0ng.Pass+01'\n"
                         "# >>> wazuh generated <<<\n"
                         "WAZUH_MANAGER_API_PASSWORD=\"first\"\n"
                         "WAZUH_MANAGER_API_PASSWORD=\"zL9dH.second$(echo never-run)\"\n"
                         "WAZUH_MANAGER_WUI_PASSWORD='cF4nP'\n")
        self.assertEqual("zL9dH.second$(echo never-run)", tool.read_credentials_env(path),
                         "last assignment wins and nothing inside is ever executed")
        self.assertIsNone(tool.read_credentials_env(path + ".missing"))
        self.assertIsNone(tool.read_credentials_env(path, key="NOT_THERE"))

    def test_credentials_env_default_path(self):
        self.assertEqual("/etc/wazuh-manager/export/credentials.env", tool.CREDENTIALS_ENV,
                         "where the manager's credential resolver publishes the API password")

    def test_api_password_falls_back_to_credentials_env(self):
        path = os.path.join(self.workspace.name, "credentials.env")
        with open(path, "w") as handle:
            handle.write("WAZUH_MANAGER_API_PASSWORD=fromfile1234\n")
        original = tool.CREDENTIALS_ENV
        tool.CREDENTIALS_ENV = path
        try:
            args = type("A", (), {"api_password_file": None, "api_user": "wazuh"})()
            saved = {k: os.environ.pop(k, None)
                     for k in ("WAZUH_API_PASSWORD", "WAZUH_MANAGER_API_PASSWORD")}
            try:
                self.assertEqual("fromfile1234", tool.read_api_password(args))
                os.environ["WAZUH_MANAGER_API_PASSWORD"] = "fromenv12345"
                self.assertEqual("fromenv12345", tool.read_api_password(args),
                                 "the manager's own key name must be honoured in the environment")
            finally:
                os.environ.pop("WAZUH_MANAGER_API_PASSWORD", None)
                for k, v in saved.items():
                    if v is not None:
                        os.environ[k] = v
        finally:
            tool.CREDENTIALS_ENV = original

    def test_rbac_import_warns_that_the_published_password_is_stale(self):
        path = os.path.join(self.workspace.name, "credentials.env")
        with open(path, "w") as handle:
            handle.write("WAZUH_MANAGER_API_PASSWORD=generated12345\n")
        original = tool.CREDENTIALS_ENV
        tool.CREDENTIALS_ENV = path
        try:
            self.assertEqual(0, self.export("--with-rbac"))
            import io, contextlib as cl
            err = io.StringIO()
            with cl.redirect_stderr(err):
                self.assertEqual(0, self.do_import("--with-rbac"))
            self.assertIn("no longer match", err.getvalue(),
                          "carrying rbac.db silently changes the API password; say so")
        finally:
            tool.CREDENTIALS_ENV = original

    # -- check

    def test_check_passes_after_an_import(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        self.assertEqual(0, self.check())

    def test_check_reports_a_missing_agent(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        del FakeManager.agents[2]
        self.assertEqual(1, self.check())

    def test_check_reports_an_agent_the_bundle_never_carried(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        FakeManager.agents[9] = {"name": "some-host", "ip": None, "key": "x", "groups": []}
        self.assertEqual(1, self.check(),
                         "an id the bundle never carried is the signature of an agent that"
                         " re-enrolled against an empty registry")

    def test_check_reports_a_missing_group(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        FakeManager.groups.discard("pci-scope")
        self.assertEqual(1, self.check())

    def test_check_reports_a_membership_that_did_not_land(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        FakeManager.agents[1]["groups"] = []
        self.assertEqual(1, self.check())

    def test_check_reports_a_membership_the_bundle_did_not_carry(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        FakeManager.agents[1]["groups"].insert(0, "default")
        code, out, _ = self.output_of(self.check)
        self.assertEqual(1, code, "web-ubuntu24 was not in default on 4.x")
        self.assertIn("also in default", out)

    def test_check_reports_groups_in_another_order(self):
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        FakeManager.agents[1]["groups"].reverse()
        code, out, _ = self.output_of(self.check)
        self.assertEqual(1, code, "the order decides which group's setting wins")
        self.assertIn("in the order pci-scope, linux-servers", out)

    # -- the default group

    def test_a_stock_default_group_is_not_carried(self):
        self.write_group_file("default", "rootkit_files.txt", "stock\n")
        code, out, _ = self.output_of(self.export)
        self.assertEqual(0, code)
        self.assertFalse(self.manifest()["default_group"]["customized"])
        self.assertNotIn("rootkit_files.txt not migrated", out, "4.x ships it in every default group")
        self.assertEqual(0, self.do_import())
        self.assertEqual(FakeManager.STOCK_DEFAULT, FakeManager.configurations["default"],
                         "nothing to merge into the 5.0 default")

    # What `ls /var/ossec/etc/shared/default/` shows on an untouched 4.14 installation.
    STOCK_4_14_DEFAULT = (
        "cis_apache2224_rcl.txt", "cis_debian_linux_rcl.txt", "cis_mysql5-6_community_rcl.txt",
        "cis_mysql5-6_enterprise_rcl.txt", "cis_rhel5_linux_rcl.txt", "cis_rhel6_linux_rcl.txt",
        "cis_rhel7_linux_rcl.txt", "cis_rhel_linux_rcl.txt", "cis_sles11_linux_rcl.txt",
        "cis_sles12_linux_rcl.txt", "cis_win2012r2_domainL1_rcl.txt", "cis_win2012r2_domainL2_rcl.txt",
        "cis_win2012r2_memberL1_rcl.txt", "cis_win2012r2_memberL2_rcl.txt", "merged.mg",
        "rootkit_files.txt", "rootkit_trojans.txt", "system_audit_rcl.txt", "system_audit_ssh.txt",
        "win_applications_rcl.txt", "win_audit_rcl.txt", "win_malware_rcl.txt")

    def test_the_files_a_4x_installation_ships_in_default_are_not_reported(self):
        for name in self.STOCK_4_14_DEFAULT:
            self.write_group_file("default", name, "stock\n")
        code, out, _ = self.output_of(self.export, "--dry-run")
        self.assertEqual(0, code)
        self.assertNotIn("group 'default': cis_", out, "hyphenated stock names included")
        self.assertEqual(0, self.export())
        default = self.manifest()["default_group"]
        self.assertEqual([], default["extra_files"])
        self.assertEqual(len(self.STOCK_4_14_DEFAULT) - 1, len(default["stock_files"]),
                         "merged.mg aside, every file is stock")

    def test_4x_agents_are_told_to_keep_the_rootkit_lists(self):
        for name in self.STOCK_4_14_DEFAULT:
            self.write_group_file("default", name, "stock\n")
        dry = self.output_of(self.export, "--dry-run")
        self.assertEqual(0, self.export())
        imported = self.output_of(self.do_import)
        source = os.path.join(self.source, "etc", "shared", "default") + "/"
        for code, out, _ in (dry, imported):
            self.assertEqual(0, code)
            self.assertEqual(1, out.count("4.x agents read rootkit_files.txt, rootkit_trojans.txt"
                                          " and 19 stock audit policy file(s) from it"),
                             "named once at every step")
            self.assertIn("copy these files from %s" % source, out)
            self.assertIn("to /etc/wazuh-manager/shared/default/", out)
            self.assertIn("remove them once every agent runs 5.0", out)

    def test_no_rootkit_advice_without_the_lists(self):
        self.write_group_file("default", "system_audit_rcl.txt", "stock\n")
        code, out, _ = self.output_of(self.export, "--dry-run")
        self.assertEqual(0, code)
        self.assertNotIn("rootkit", out, "a 4.x default group without them loses no rootkit check")

    def test_a_customized_default_group_is_merged_after_the_5x_one(self):
        self.customize_default()
        code, out, _ = self.output_of(self.export, "--dry-run")
        self.assertEqual(0, code)
        self.assertIn("customized agent.conf, merged at import", out,
                      "the dry run says the default group is carried")
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        merged = FakeManager.configurations["default"]
        self.assertTrue(merged.lstrip().startswith("<!-- Shared agent configuration of this group. -->"),
                        "the 5.0 default is kept")
        self.assertIn("<directories>/root/fim-test</directories>", merged,
                      "the 4.x settings applied to every agent")
        self.assertEqual(0, self.check())

        FakeManager.reject_agents = {1, 2, 3}  # already there: only the merge is of interest here
        self.assertEqual(1, self.do_import("--force"))
        self.assertEqual(merged, FakeManager.configurations["default"],
                         "a second import does not append the 4.x settings again")

    def test_the_default_group_is_compared_by_what_it_sets(self):
        first = ("<agent_config os='Linux'>\n  <syscheck>\n"
                 "    <directories>/root/fim test</directories>\n"
                 "    <nodiff></nodiff>\n  </syscheck>\n</agent_config>\n")
        second = ("<agent_config>\n  <localfile>\n    <log_format>command</log_format>\n"
                  "    <command>echo \\< 3 &amp;&amp; grep '&gt;' x</command>\n  </localfile>\n</agent_config>\n")
        self.write_group_file("default", "agent.conf", "\ufeff<?xml version='1.0'?>\n" + first + second)
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        stored = FakeManager.configurations["default"]
        self.assertIn('os="Linux"', stored, "the manager rewrote the attribute quotes")
        self.assertIn("echo \\< 3 && grep '&gt;' x", stored,
                      "the escaped bracket and &gt; are kept, the ampersands decoded")
        self.assertEqual(0, self.check(), "the same settings in another layout are the same settings")

        FakeManager.configurations["default"] = stored.replace("/root/fim test", "/root/fimtest")
        self.assertEqual(1, self.check(), "a value that differs by a space is another value")
        FakeManager.configurations["default"] = stored.replace("/root/fim test<", "/root/fim test <")
        self.assertEqual(1, self.check(), "so is one with a trailing space")
        FakeManager.configurations["default"] = stored.replace("grep '&gt;' x", "grep '>' x")
        self.assertEqual(1, self.check(), "and a literal > where the 4.x file had &gt;")

        head, mark, carried = stored.partition("<!-- Carried from the 4.x default group")
        blocks = carried.split("<agent_config", 2)
        swapped = "%s<agent_config%s<agent_config%s" % (blocks[0], blocks[2], blocks[1])
        FakeManager.configurations["default"] = head + mark + swapped
        self.assertEqual(1, self.check(), "the same blocks in another order are another configuration")

    def test_check_reports_a_default_group_without_the_4x_settings(self):
        self.customize_default()
        self.assertEqual(0, self.export())
        self.assertEqual(0, self.do_import())
        FakeManager.configurations["default"] = FakeManager.STOCK_DEFAULT
        code, out, _ = self.output_of(self.check)
        self.assertEqual(1, code)
        self.assertIn("default group's agent.conf does not hold the 4.x settings", out)

    def test_a_default_group_the_manager_refuses_does_not_stop_the_import(self):
        self.customize_default()
        self.assertEqual(0, self.export())
        FakeManager.reject_configurations = {"default"}
        code, _, err = self.output_of(self.do_import)
        self.assertEqual(1, code, "a partial import is not a success")
        self.assertIn("default group were not merged", err)
        self.assertEqual({a[0] for a in AGENTS}, set(FakeManager.agents),
                         "the agents still went in")

    # -- SCA policies in a group folder

    def add_sca_policy(self):
        self.write_group_file("linux-servers", "acme_web_baseline.yml", "policy:\n  id: acme\n")
        self.write_group_file("linux-servers", "agent.conf",
                              "<agent_config os=\"Linux\">\n  <sca>\n    <policies>\n"
                              "      <policy>etc/shared/acme_web_baseline.yml</policy>\n"
                              "    </policies>\n  </sca>\n</agent_config>\n")

    def test_an_sca_policy_the_group_loads_is_carried(self):
        self.add_sca_policy()
        code, out, _ = self.output_of(self.export)
        self.assertEqual(0, code)
        group = {g["name"]: g for g in self.manifest()["groups"]}["linux-servers"]
        self.assertEqual(["acme_web_baseline.yml"], group["sca_policies"])
        self.assertEqual([], group["extra_files"], "it is not reported as left behind")
        self.assertNotIn("acme_web_baseline.yml not migrated", out)
        self.assertEqual(0, self.do_import())
        installed = os.path.join(self.target_conf, "shared", "linux-servers", "acme_web_baseline.yml")
        with open(installed) as handle:
            self.assertEqual("policy:\n  id: acme\n", handle.read())
        self.assertEqual(0o660, os.stat(installed).st_mode & 0o777)
        self.assertEqual(0, self.check())
        os.remove(installed)
        self.assertEqual(1, self.check(), "check looks for the policy too")

    def test_a_windows_policy_path_is_recognised(self):
        self.write_group_file("pci-scope", "win_baseline.yml", "policy: {}\n")
        self.write_group_file("pci-scope", "agent.conf",
                              "<agent_config os=\"Windows\"><sca><policies>"
                              "<policy>shared\\win_baseline.yml</policy>"
                              "</policies></sca></agent_config>")
        self.assertEqual(0, self.export())
        group = {g["name"]: g for g in self.manifest()["groups"]}["pci-scope"]
        self.assertEqual(["win_baseline.yml"], group["sca_policies"])
        self.assertEqual(["custom-list.txt"], group["extra_files"])

    # -- links the service account can plant

    def canary(self, mode=0o600):
        """A file the links point at, which must come out of every run untouched."""
        path = os.path.join(self.workspace.name, "canary")
        with open(path, "w") as handle:
            handle.write("CANARY\n")
        os.chmod(path, mode)
        return path

    def assert_untouched(self, canary, mode=0o600):
        status = os.stat(canary)
        with open(canary) as handle:
            self.assertEqual("CANARY\n", handle.read())
        self.assertEqual(mode, stat.S_IMODE(status.st_mode))
        self.assertEqual(IDENTITY[:2], (status.st_uid, status.st_gid))

    def assert_written_as_the_account(self, path, mode):
        status = os.lstat(path)
        self.assertTrue(stat.S_ISREG(status.st_mode), "the link is replaced, not written through")
        self.assertEqual(mode, stat.S_IMODE(status.st_mode))
        self.assertEqual(ACCOUNT or IDENTITY[:2], (status.st_uid, status.st_gid),
                         "as the account when root, and as whoever runs it otherwise")
        self.assertEqual(IDENTITY, (os.geteuid(), os.getegid(), sorted(os.getgroups())),
                         "the process is back to its own ids")

    def assert_not_in_bundle(self, text):
        for directory, _, names in os.walk(self.bundle):
            for name in names:
                with open(os.path.join(directory, name), "rb") as handle:
                    self.assertNotIn(text.encode(), handle.read(), os.path.join(directory, name))

    def test_import_does_not_follow_a_linked_sca_policy(self):
        self.add_sca_policy()
        self.assertEqual(0, self.export())
        canary = self.canary()
        folder = os.path.join(self.target_conf, "shared", "linux-servers")
        os.makedirs(folder)
        give_to_the_account(folder)
        installed = os.path.join(folder, "acme_web_baseline.yml")
        os.symlink(canary, installed)
        self.assertEqual(0, self.do_import())
        self.assert_untouched(canary)
        self.assert_written_as_the_account(installed, 0o660)
        with open(installed) as handle:
            self.assertEqual("policy:\n  id: acme\n", handle.read())

    def test_import_does_not_follow_a_linked_secret(self):
        self.assertEqual(0, self.export("--with-password"))
        canary = self.canary(0o644)  # readable by the account, which takes the backup
        installed = os.path.join(self.target_conf, "authd.pass")
        os.symlink(canary, installed)
        code, _, err = self.output_of(self.do_import, "--with-password")
        self.assertEqual(2, code)
        self.assertIn("'%s' is not a regular file" % installed, err)
        self.assert_untouched(canary, 0o644)
        self.assertTrue(os.path.islink(installed))
        self.assertFalse(os.path.lexists(installed + ".pre-migration"))
        self.assertEqual(IDENTITY, (os.geteuid(), os.getegid(), sorted(os.getgroups())))

    def test_import_refuses_a_secret_that_is_not_a_regular_file(self):
        self.assertEqual(0, self.export("--with-password"))
        installed = os.path.join(self.target_conf, "authd.pass")
        os.mkfifo(installed)

        def blocked(signum, frame):
            raise TimeoutError("the backup blocked on the FIFO")

        previous = signal.signal(signal.SIGALRM, blocked)
        signal.alarm(10)
        try:
            code = self.do_import("--with-password")
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
        self.assertEqual(2, code)
        self.assertTrue(stat.S_ISFIFO(os.lstat(installed).st_mode))
        self.assertFalse(os.path.lexists(installed + ".pre-migration"))
        self.assertEqual(IDENTITY, (os.geteuid(), os.getegid(), sorted(os.getgroups())))

    @unittest.skipUnless(ACCOUNT, "needs root and the wazuh-manager account")
    def test_the_backup_reads_nothing_the_account_cannot(self):
        self.assertEqual(0, self.export("--with-password"))
        canary = self.canary()
        installed = os.path.join(self.target_conf, "authd.pass")
        os.symlink(canary, installed)
        self.assertEqual(2, self.do_import("--with-password"))
        self.assert_untouched(canary)
        self.assertTrue(os.path.islink(installed))
        self.assertFalse(os.path.exists(installed + ".pre-migration"))
        self.assertEqual(IDENTITY, (os.geteuid(), os.getegid(), sorted(os.getgroups())))

    @unittest.skipUnless(ACCOUNT, "needs root and the wazuh-manager account; unprivileged, the file mode alone "
                                  "refuses the write")
    def test_staging_rbac_does_not_follow_a_link(self):
        canary = os.path.join(self.workspace.name, "canary.db")
        with sqlite3.connect(canary) as connection:
            connection.execute("PRAGMA user_version = 7")
        os.chmod(canary, 0o400)  # root writes it anyway; the account cannot open it
        with open(canary, "rb") as handle:
            before = handle.read()
        os.symlink(canary, os.path.join(self.target, "api/configuration/security/rbac.db"))
        with self.assertRaises(sqlite3.Error):
            tool.stage_rbac(self.target, False)
        with open(canary, "rb") as handle:
            self.assertEqual(before, handle.read())
        self.assertEqual(IDENTITY, (os.geteuid(), os.getegid(), sorted(os.getgroups())),
                         "the process is back to its own ids")

    def test_acting_as_switches_and_restores_ids(self):
        calls = unittest.mock.MagicMock()
        with unittest.mock.patch.object(tool.os, "geteuid", return_value=0), \
                unittest.mock.patch.object(tool.os, "getegid", return_value=4), \
                unittest.mock.patch.object(tool.os, "getgroups", return_value=[0, 4]), \
                unittest.mock.patch.object(tool.os, "setgroups", calls.setgroups), \
                unittest.mock.patch.object(tool.os, "setegid", calls.setegid), \
                unittest.mock.patch.object(tool.os, "seteuid", calls.seteuid), \
                unittest.mock.patch.object(tool.pwd, "getpwnam", return_value=unittest.mock.Mock(pw_uid=997)), \
                unittest.mock.patch.object(tool.grp, "getgrnam", return_value=unittest.mock.Mock(gr_gid=998)):
            with self.assertRaises(OSError):
                with tool.acting_as("wazuh-manager", "wazuh-manager", "/x"):
                    calls.body()
                    raise OSError("in the block")
        call = unittest.mock.call
        self.assertEqual([call.setgroups([]), call.setegid(998), call.seteuid(997), call.body(),
                          call.seteuid(0), call.setegid(4), call.setgroups([0, 4])], calls.mock_calls)

    def test_acting_as_reports_what_the_account_cannot_reach(self):
        calls = unittest.mock.MagicMock()
        with unittest.mock.patch.object(tool.os, "geteuid", return_value=0), \
                unittest.mock.patch.object(tool.os, "getegid", return_value=4), \
                unittest.mock.patch.object(tool.os, "getgroups", return_value=[0, 4]), \
                unittest.mock.patch.object(tool.os, "setgroups", calls.setgroups), \
                unittest.mock.patch.object(tool.os, "setegid", calls.setegid), \
                unittest.mock.patch.object(tool.os, "seteuid", calls.seteuid), \
                unittest.mock.patch.object(tool.pwd, "getpwnam", return_value=unittest.mock.Mock(pw_uid=997)), \
                unittest.mock.patch.object(tool.grp, "getgrnam", return_value=unittest.mock.Mock(gr_gid=998)):
            with self.assertRaises(tool.MigrationError) as raised:
                with tool.acting_as("wazuh-manager", "wazuh-manager", "/x/authd.pass"):
                    raise PermissionError(13, "Permission denied")
        self.assertIn("wazuh-manager:wazuh-manager cannot reach '/x/authd.pass' (Permission denied)",
                      str(raised.exception))
        self.assertNotIn("Run as root", str(raised.exception))
        call = unittest.mock.call
        self.assertEqual([call.seteuid(0), call.setegid(4), call.setgroups([0, 4])], calls.mock_calls[-3:])

    def test_export_skips_linked_group_files(self):
        self.add_sca_policy()
        canary = self.canary()
        path = os.path.join(self.source, "etc/shared/linux-servers/acme_web_baseline.yml")
        os.remove(path)
        os.symlink(canary, path)
        code, _, err = self.output_of(self.export)
        self.assertEqual(0, code)
        self.assertIn("'%s' is a symbolic link" % path, err)
        groups = {g["name"]: g for g in self.manifest()["groups"]}
        self.assertEqual([], groups["linux-servers"]["sca_policies"])
        self.assertEqual([], groups["linux-servers"]["extra_files"])
        self.assertFalse(os.path.exists(os.path.join(self.bundle, "groups")))
        self.assert_not_in_bundle("CANARY")
        self.assert_untouched(canary)

    def test_export_stops_at_a_linked_agent_conf(self):
        canary = self.canary()
        path = os.path.join(self.source, "etc/shared/db-servers/agent.conf")
        os.remove(path)
        os.symlink(canary, path)
        code, _, err = self.output_of(self.export)
        self.assertEqual(2, code)
        self.assertIn("'%s' is a symbolic link or lies under one" % path, err)
        self.assert_not_in_bundle("CANARY")
        self.assert_untouched(canary)

    def test_export_stops_when_the_shared_folder_is_a_link(self):
        shared = os.path.join(self.source, "etc/shared")
        elsewhere = os.path.join(self.workspace.name, "shared-elsewhere")
        shutil.move(shared, elsewhere)
        os.symlink(elsewhere, shared)
        code, _, err = self.output_of(self.export)
        self.assertEqual(2, code)
        self.assertIn("is a symbolic link or lies under one", err)

    def test_export_refuses_linked_secret_and_reference(self):
        canary = self.canary()
        rbac = os.path.join(self.source, "api/configuration/security/rbac.db")
        shutil.move(rbac, os.path.join(self.workspace.name, "rbac.db"))
        os.symlink(os.path.join(self.workspace.name, "rbac.db"), rbac)
        for relative in ("etc/authd.pass", "etc/local_internal_options.conf"):
            path = os.path.join(self.source, relative)
            if os.path.exists(path):
                os.remove(path)
            os.symlink(canary, path)
        code, _, err = self.output_of(self.export, "--with-password", "--with-rbac")
        self.assertEqual(0, code)
        for relative in ("etc/authd.pass", "api/configuration/security/rbac.db",
                         "etc/local_internal_options.conf"):
            self.assertIn("'%s' is a symbolic link" % os.path.join(self.source, relative), err)
        self.assertEqual([], self.manifest()["secrets"])
        for name in ("authd.pass", "rbac.db", "reference/local_internal_options.conf"):
            self.assertFalse(os.path.exists(os.path.join(self.bundle, name)), name)
        self.assert_not_in_bundle("CANARY")
        self.assert_not_in_bundle("soc-analyst")
        self.assert_untouched(canary)

    def export_after_swapping(self, relative, refusal):
        """Exports with the folder relative to the source replaced, once the group folders have been
        scanned, by a link to a copy whose SCA policy reads CANARY; the export stops with refusal."""
        self.add_sca_policy()
        folder = os.path.join(self.source, relative)
        elsewhere = os.path.join(self.workspace.name, "elsewhere")
        shutil.copytree(folder, elsewhere)
        for directory, _, names in os.walk(elsewhere):
            if "acme_web_baseline.yml" in names:
                with open(os.path.join(directory, "acme_web_baseline.yml"), "w") as handle:
                    handle.write("CANARY\n")
        scan = tool.read_groups

        def scan_then_swap(*args):
            groups = scan(*args)
            os.rename(folder, folder + ".moved")
            os.symlink(elsewhere, folder)
            return groups

        with unittest.mock.patch.object(tool, "read_groups", side_effect=scan_then_swap):
            code, _, err = self.output_of(self.export)
        self.assertEqual(2, code)
        self.assertIn(refusal, err)
        self.assert_not_in_bundle("CANARY")

    def test_export_does_not_follow_a_group_folder_swapped_for_a_link(self):
        # The default group is read after the swap but lies outside it: the SCA policy copy refuses.
        self.export_after_swapping("etc/shared/linux-servers", "is not a regular file")

    def test_export_does_not_follow_the_shared_folder_swapped_for_a_link(self):
        # The default group's agent.conf, read after the swap, is the first file under the link.
        self.export_after_swapping("etc/shared", "default/agent.conf' is a symbolic link or lies under one")

    def test_a_group_folder_swapped_for_a_link_is_not_read(self):
        elsewhere = os.path.join(self.workspace.name, "elsewhere")
        os.makedirs(elsewhere)
        with open(os.path.join(elsewhere, "agent.conf"), "w") as handle:
            handle.write("<agent_config><!-- CANARY --></agent_config>\n")
        folder = os.path.join(self.source, "etc/shared/db-servers")
        shutil.rmtree(folder)
        os.symlink(elsewhere, folder)
        with self.assertRaises(tool.MigrationError):
            tool.read_group_folder(folder, self.source)

    def test_export_refuses_a_secret_behind_a_linked_folder(self):
        folder = os.path.join(self.source, "api/configuration")
        elsewhere = os.path.join(self.workspace.name, "elsewhere")
        shutil.move(folder, elsewhere)
        os.symlink(elsewhere, folder)
        code, _, err = self.output_of(self.export, "--with-rbac")
        self.assertEqual(2, code)
        self.assertIn("is not a regular file", err)
        self.assert_not_in_bundle("soc-analyst")

    def test_export_carries_what_only_the_rbac_wal_holds(self):
        writer = sqlite3.connect(os.path.join(self.source, "api/configuration/security/rbac.db"))
        try:
            writer.execute("PRAGMA journal_mode = WAL")
            writer.execute("PRAGMA wal_autocheckpoint = 0")
            writer.execute("INSERT INTO users VALUES (101, 'in-the-wal')")
            writer.commit()
            self.assertEqual(0, self.export("--with-rbac"))
        finally:
            writer.close()
        exported = sqlite3.connect(os.path.join(self.bundle, "rbac.db"))
        try:
            names = [row[0] for row in exported.execute("SELECT username FROM users")]
        finally:
            exported.close()
        self.assertIn("in-the-wal", names)

    # -- what will not work the same on 5.0

    def test_removed_settings_are_named_in_the_dry_run_export_and_import(self):
        self.write_group_file("db-servers", "agent.conf",
                              "<agent_config>\n  <labels>\n    <label key=\"role\">database</label>\n"
                              "  </labels>\n  <!-- <client_buffer/> is commented out -->\n"
                              "</agent_config>\n")
        dry = self.output_of(self.export, "--dry-run")
        real = self.output_of(self.export)
        imported = self.output_of(self.do_import)
        for code, out, _ in (dry, real, imported):
            self.assertEqual(0, code)
            self.assertEqual(1, out.count("group 'db-servers': <labels> is ignored by 5.0 agents"),
                             "named once, on standard output, at every step")
            self.assertIn("wazuh.agent.groups", out, "and what to use instead")
            self.assertNotIn("client_buffer", out, "a commented-out element is not a setting")
            self.assertEqual(1, out.count("custom-list.txt not migrated"))
        reviewed = [out.split("Review before going on")[1].split("\n\n")[0] for _, out, _ in (dry, real)]
        self.assertEqual(reviewed[0], reviewed[1], "the dry run reviews exactly what the export reviews")

    def test_manager_features_that_stop_at_cutover_are_listed(self):
        with open(os.path.join(self.source, "etc", "ossec.conf"), "w") as handle:
            handle.write("<ossec_config>\n"
                         "  <integration><name>slack</name><hook_url>x</hook_url></integration>\n"
                         "  <active-response><disabled>no</disabled></active-response>\n"
                         "  <active-response><command>firewall-drop</command><location>local</location>"
                         "</active-response>\n"
                         "  <wodle name=\"open-scap\"><disabled>yes</disabled></wodle>\n"
                         "  <remote><connection>syslog</connection><port>514</port></remote>\n"
                         "</ossec_config>\n"
                         "<ossec_config>\n"
                         "  <localfile><log_format>syslog</log_format><location>/var/log/auth.log</location>"
                         "</localfile>\n"
                         "</ossec_config>\n")
        code, out, _ = self.output_of(self.export, "--dry-run")
        self.assertEqual(0, code)
        self.assertIn("integrations (Slack", out)
        self.assertIn("active responses stop", out, "a block with a <command> configures a response")
        self.assertIn("(1 block(s))", out.split("active responses stop")[1].split("\n")[0],
                      "the 4.x global <active-response> block configures none")
        self.assertNotIn("OpenSCAP", out, "a disabled block did nothing on 4.x either")
        self.assertIn("stops receiving syslog", out)
        self.assertIn("monitored its own host (localfile)", out)
        self.assertEqual(0, self.export())
        code, out, _ = self.output_of(self.do_import)
        self.assertIn("integrations (Slack", out, "the import repeats it from the bundle")

    def test_an_agent_conf_that_does_not_parse_is_reported(self):
        self.write_group_file("db-servers", "agent.conf", "<agent_config><syscheck></agent_config>")
        code, out, _ = self.output_of(self.export)
        self.assertEqual(0, code)
        self.assertIn("group 'db-servers': agent.conf is not well-formed XML", out)

    # -- custom rules, decoders and CDB lists: a reminder, never an inventory

    REMINDER = "  - " + tool.CUSTOM_RULESET_REVIEW

    def test_the_custom_ruleset_reminder_closes_the_review_at_every_step(self):
        dry = self.output_of(self.export, "--dry-run")
        real = self.output_of(self.export)
        import_dry = self.output_of(self.do_import, "--dry-run")
        imported = self.output_of(self.do_import)
        reviews = []
        for code, out, _ in (dry, real, import_dry, imported):
            self.assertEqual(0, code)
            self.assertEqual(1, out.count(tool.CUSTOM_RULESET_REVIEW), "once, on standard output")
            self.assertIn("Review before going on (2 item(s)):", out, "it counts as an item")
            reviews.append(self.review_of(out))
            self.assertEqual(self.REMINDER, reviews[-1][-1],
                             "after what was found on this installation")
        self.assertEqual([reviews[0]] * 4, reviews, "every step reviews the same")

    def test_a_manager_with_nothing_else_to_review_still_gets_the_reminder(self):
        os.remove(os.path.join(self.source, "etc", "shared", "pci-scope", "custom-list.txt"))
        code, out, _ = self.output_of(self.export, "--dry-run")
        self.assertEqual(0, code)
        self.assertIn("Review before going on (1 item(s)):", out)
        self.assertEqual([self.REMINDER], self.review_of(out))

    def test_the_reminder_does_not_depend_on_the_ruleset_directories(self):
        _, without, _ = self.output_of(self.export, "--dry-run")
        etc = os.path.join(self.source, "etc")
        for relative, content in (
                ("rules/local_rules.xml", "<group name=\"local\"><rule id=\"100001\" level=\"5\">"
                                          "<description>custom</description></rule></group>\n"),
                ("decoders/local_decoder.xml", "<decoder name=\"custom\"><prematch>x</prematch>"
                                               "</decoder>\n"),
                ("lists/acme/blocklist", "10.0.0.1:bad\n")):
            os.makedirs(os.path.dirname(os.path.join(etc, relative)), exist_ok=True)
            with open(os.path.join(etc, relative), "w") as handle:
                handle.write(content)
        code, with_files, _ = self.output_of(self.export, "--dry-run")
        self.assertEqual(0, code)
        self.assertEqual(self.review_of(without), self.review_of(with_files),
                         "the tool does not read them: the review is the same either way")
        self.assertEqual(0, self.export())
        carried = [name for _, _, names in os.walk(self.bundle) for name in names]
        for name in ("local_rules.xml", "local_decoder.xml", "blocklist"):
            self.assertNotIn(name, carried, "and it does not carry them")

    def test_the_bundle_carries_the_reminder_without_a_format_change(self):
        self.assertEqual(0, self.export())
        manifest = self.manifest()
        self.assertEqual(3, manifest["bundle_version"], "a stored review line needs no new format")
        self.assertEqual(tool.CUSTOM_RULESET_REVIEW, manifest["manager_review"][-1])

    def test_a_bundle_without_the_reminder_is_imported_without_it(self):
        self.assertEqual(0, self.export())
        path = os.path.join(self.bundle, "manifest.json")
        manifest = self.manifest()
        # As exported before the reminder existed.
        manifest["manager_review"].remove(tool.CUSTOM_RULESET_REVIEW)
        with open(path, "w") as handle:
            json.dump(manifest, handle)
        code, out, _ = self.output_of(self.do_import, "--dry-run")
        self.assertEqual(0, code)
        self.assertNotIn(tool.CUSTOM_RULESET_REVIEW, out,
                         "the import replays the bundle and adds nothing")
        self.assertIn("Review before going on (1 item(s)):", out)
        self.assertEqual(1, out.count("custom-list.txt not migrated"))

        del manifest["manager_review"]  # a bundle that never had the list
        with open(path, "w") as handle:
            json.dump(manifest, handle)
        code, out, _ = self.output_of(self.do_import)
        self.assertEqual(0, code)
        self.assertNotIn(tool.CUSTOM_RULESET_REVIEW, out)
        self.assertIn("Review before going on (1 item(s)):", out)
        self.assertEqual(0, self.check())

    def test_the_reminder_follows_the_ossec_conf_items(self):
        for content, item in (
                ("<ossec_config><integration><name>slack</name></integration></ossec_config>\n",
                 "4.x ossec.conf: integrations (Slack"),
                ("<ossec_config><integration></ossec_config>\n",
                 "4.x ossec.conf: not well-formed XML")):
            with open(os.path.join(self.source, "etc", "ossec.conf"), "w") as handle:
                handle.write(content)
            code, out, _ = self.output_of(self.export, "--dry-run")
            self.assertEqual(0, code)
            review = self.review_of(out)
            self.assertIn(item, review[-2], "what ossec.conf configures comes first")
            self.assertEqual(self.REMINDER, review[-1])

    def test_the_reminder_names_the_guides_as_the_guide_index_does(self):
        index_path = os.path.join(HERE, "..", "..", "docs", "guide", "migration", "README.md")
        with open(index_path, encoding="utf-8") as handle:
            index = handle.read()
        for name, page in (("Rules 4.x to 5.x", "rules-4x-to-5x.md"),
                           ("XML decoders to YAML decoders", "xml-decoders-migration.md"),
                           ("CDB to KVDB migration", "cdb-to-kvdb-migration.md")):
            self.assertIn('"%s"' % name, tool.CUSTOM_RULESET_REVIEW)
            self.assertIn("[%s](%s)" % (name, page), index,
                          "the name a reader finds the guide under")
        for directory in ("etc/rules/", "etc/decoders/", "etc/lists/"):
            self.assertIn(directory, tool.CUSTOM_RULESET_REVIEW)
        self.assertIn("anywhere else the <ruleset> block of its ossec.conf points",
                      tool.CUSTOM_RULESET_REVIEW,
                      "a 4.x manager can load its ruleset from other paths too")

    def test_the_reminder_asks_for_a_backup_and_a_manual_migration(self):
        code, out, _ = self.output_of(self.export, "--dry-run")
        self.assertEqual(0, code)
        reminder = self.review_of(out)[-1]
        self.assertIn("Back them up before removing the 4.x installation", reminder,
                      "nothing else keeps them once 4.x is gone")
        self.assertIn("migrate them manually to 5.x", reminder, "no tool converts them")

    def test_a_version_2_bundle_is_imported_with_a_notice(self):
        self.assertEqual(0, self.export())
        path = os.path.join(self.bundle, "manifest.json")
        manifest = self.manifest()
        manifest["bundle_version"], manifest["tool_version"] = 2, "2.0.0"
        del manifest["default_group"]
        for group in manifest["groups"]:
            del group["sca_policies"]
        with open(path, "w") as handle:
            json.dump(manifest, handle)
        code, _, err = self.output_of(self.do_import)
        self.assertEqual(0, code)
        self.assertIn("carried neither the default group's agent.conf", err)
        self.assertEqual(0, self.check())

    # -- agents above the insert cap

    def stderr_of(self, command, *extra):
        err = io.StringIO()
        with redirect_stderr(err):
            code = command(*extra)
        return code, err.getvalue()

    def assert_cap_warning(self, text):
        self.assertIn("above the insert cap", text)
        self.assertIn("10000000", text)
        self.assertIn("capped-host", text)
        self.assertRegex(text, r"\b9999999\b")
        self.assertIn("5.0.1 or later", text)

    def test_export_warns_about_ids_above_the_insert_cap(self):
        add_agent_above_cap(self.source, "capped-host", ["linux-servers"])
        code, text = self.stderr_of(self.export, "--dry-run")
        self.assertEqual(0, code)
        self.assert_cap_warning(text)
        self.assertFalse(os.path.exists(self.bundle))

    def test_import_dry_run_warns_about_ids_above_the_insert_cap(self):
        add_agent_above_cap(self.source, "capped-host", ["linux-servers"])
        self.assertEqual(0, self.export())
        code, text = self.stderr_of(self.do_import, "--dry-run")
        self.assertEqual(0, code)
        self.assert_cap_warning(text)
        writes = [c for c in FakeManager.calls if c[0] in ("POST", "PUT")
                  and "authenticate" not in c[1]]
        self.assertEqual([], writes)

    def test_no_warning_without_ids_above_the_insert_cap(self):
        add_agent_above_cap(self.source, "at-the-cap", ["linux-servers"], agent_id=9999999)
        self.assertEqual(0, self.export())
        code, text = self.stderr_of(self.do_import, "--dry-run")
        self.assertEqual(0, code)
        self.assertNotIn("above the insert cap", text)

    def import_with_capped_agent(self, groups):
        """Imports a bundle holding an agent above the cap, which import skips."""
        add_agent_above_cap(self.source, "capped-host", groups)
        self.assertEqual(0, self.export())
        writes_at_warning = []
        real_warn = tool.warn

        def noting_warn(message):
            if "above the insert cap" in message:
                writes_at_warning.append(len([c for c in FakeManager.calls
                                              if c[0] in ("POST", "PUT")
                                              and "authenticate" not in c[1]]))
            real_warn(message)

        with mock.patch.object(tool, "warn", noting_warn), redirect_stderr(io.StringIO()):
            self.assertEqual(0, self.do_import())
        self.assertEqual([0], writes_at_warning, "the warning comes before any write")
        self.assertEqual([], [c for c in FakeManager.calls
                              if (c[0] == "POST" and c[1] == "/agents/insert" and c[2]["id"] == "10000000")
                              or (c[0] == "PUT" and c[1].startswith("/agents/10000000/"))],
                         "the agent and its memberships are skipped")

    def test_check_reports_an_agent_above_the_insert_cap_until_it_re_enrolls(self):
        self.import_with_capped_agent(["linux-servers"])
        self.assertEqual(1, self.check(), "the agent is neither inserted nor re-enrolled")
        FakeManager.agents[9] = {"name": "capped-host", "ip": None, "key": "x", "groups": ["linux-servers"]}
        self.assertEqual(0, self.check())

    def test_check_accepts_a_re_enrolled_agent_above_the_insert_cap(self):
        self.import_with_capped_agent(["linux-servers", "pci-scope"])
        FakeManager.agents[9] = {"name": "capped-host", "ip": None, "key": "x", "groups": []}
        self.assertEqual(1, self.check(), "the groups of the original agent are missing")
        FakeManager.agents[9]["groups"] = ["linux-servers", "pci-scope"]
        self.assertEqual(0, self.check())
        FakeManager.agents[9]["name"] = "another-host"
        self.assertEqual(1, self.check(), "an unrelated name is still an unknown agent")

    def test_check_matches_re_enrolled_agents_by_name_when_their_new_id_was_another_ones(self):
        add_agent_above_cap(self.source, "cap-a", ["linux-servers"], agent_id=10000000)
        add_agent_above_cap(self.source, "cap-b", ["pci-scope"], agent_id=10000001)
        self.assertEqual(0, self.export())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(0, self.do_import())
        # cap-b re-enrolls first and gets 10000000, the 4.x id of cap-a.
        FakeManager.agents[10000000] = {"name": "cap-b", "ip": None, "key": "x", "groups": ["pci-scope"]}
        self.assertEqual(1, self.check(), "cap-a has not re-enrolled yet")
        FakeManager.agents[10000001] = {"name": "cap-a", "ip": None, "key": "x", "groups": ["linux-servers"]}
        self.assertEqual(0, self.check())
        FakeManager.agents[10000000]["groups"] = []
        self.assertEqual(1, self.check(), "cap-b lost its group")

    def test_check_reports_a_bundled_agent_whose_id_a_skipped_agent_took(self):
        add_agent_above_cap(self.source, "cap-b", ["pci-scope"], agent_id=10000001)
        self.assertEqual(0, self.export())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(0, self.do_import())
        # The import stopped before the highest bundled id, which cap-b then took when it re-enrolled.
        highest = max(FakeManager.agents)
        FakeManager.agents[highest] = {"name": "cap-b", "ip": None, "key": "x", "groups": ["pci-scope"]}
        self.assertEqual(1, self.check(), "the bundled agent of that id is not there")

    # -- verifying the API it sends the password and the agent keys to

    def call_api(self, command, url, *extra):
        return tool.main([command, self.bundle, "--target-dir", self.target,
                          "--target-conf-dir", self.target_conf, "--api-url", url, "--api-password-file", self.password] + list(extra))

    def test_loopback_detection(self):
        for host in ("localhost", "LOCALHOST", "127.0.0.1", "127.8.9.10", "::1"):
            self.assertTrue(tool.is_loopback(host), host)
        for host in (None, "", "10.0.0.5", "manager.example.com", "localhost.example.com",
                     "::ffff:10.0.0.5", "0.0.0.0"):
            self.assertFalse(tool.is_loopback(host), host)

    def test_a_remote_api_without_a_ca_is_refused_before_any_call(self):
        self.assertEqual(0, self.export())
        for command in ("import", "check"):
            for url in ("https://10.0.0.5:55000", "https://manager.example.com:55000"):
                self.assertEqual(2, self.call_api(command, url), "%s %s" % (command, url))
        self.assertEqual([], FakeManager.calls, "the password must not leave before verification")

    def test_a_remote_api_over_plain_http_is_refused_even_with_a_ca(self):
        self.assertEqual(0, self.export())
        ca = os.path.join(self.workspace.name, "ca.pem")
        open(ca, "w").close()
        self.assertEqual(2, self.call_api("import", "http://10.0.0.5:55000", "--api-ca", ca))
        self.assertEqual([], FakeManager.calls)

    def test_ca_resolution(self):
        def resolve(url, ca=None):
            return tool.resolve_api_ca(tool.build_parser().parse_args(
                ["check", self.bundle, "--target-dir", self.target,
                 "--target-conf-dir", self.target_conf, "--api-url", url]
                + (["--api-ca", ca] if ca else [])))

        root_ca = os.path.join(self.target_conf, "certs", "root-ca.pem")
        with self.assertRaises(tool.MigrationError, msg="loopback with no root-ca.pem to trust"):
            resolve("https://localhost:55000")
        os.makedirs(os.path.dirname(root_ca))
        open(root_ca, "w").close()
        self.assertEqual(root_ca, resolve("https://localhost:55000"))
        self.assertEqual(root_ca, resolve("https://[::1]:55000"))
        self.assertIsNone(resolve("http://127.0.0.1:55000"), "plain loopback carries no TLS")
        with self.assertRaises(tool.MigrationError, msg="the local CA never vouches for a remote"):
            resolve("https://10.0.0.5:55000")
        self.assertEqual(root_ca, resolve("https://10.0.0.5:55000", ca=root_ca))
        with self.assertRaises(tool.MigrationError):
            resolve("https://10.0.0.5:55000", ca=root_ca + ".missing")
        with self.assertRaises(tool.MigrationError):
            resolve("ftp://localhost:55000")

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl to mint a test certificate")
    def test_the_api_certificate_is_verified_against_the_target_root_ca(self):
        def mint(name):
            cert, key = (os.path.join(self.workspace.name, name + s) for s in (".pem", "-key.pem"))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN=localhost", "-keyout", key, "-out", cert,
                            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                           check=True, capture_output=True)
            return cert, key

        served_cert, served_key = mint("apid")
        other_ca, _ = mint("other")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(served_cert, served_key)
        server = http.server.HTTPServer(("127.0.0.1", 0), FakeManager)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = "https://localhost:%d" % server.server_port

        self.assertEqual(0, self.export())
        root_ca = os.path.join(self.target_conf, "certs", "root-ca.pem")
        os.makedirs(os.path.dirname(root_ca))
        shutil.copy(other_ca, root_ca)
        self.assertEqual(2, self.call_api("import", url),
                         "a certificate the target's CA did not issue is refused")
        self.assertEqual([], FakeManager.calls, "nothing, the password included, was sent")

        shutil.copy(served_cert, root_ca)
        self.assertEqual(0, self.call_api("import", url))
        self.assertEqual(0, self.call_api("check", url))


if __name__ == "__main__":
    unittest.main(verbosity=2)
