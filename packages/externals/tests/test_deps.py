# Run: python3 -m pytest packages/externals/tests -q

import copy
import fnmatch
import gzip
import hashlib
import importlib.util
import io
import json
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "deps.py"
INVENTORY = HERE.parent / "dependencies.json"
SRC = HERE.parents[2] / "src"

spec = importlib.util.spec_from_file_location("deps", SCRIPT)
deps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deps)

SHA = "a" * 64


def entry(name, **overrides):
    base = {
        "name": name, "version": "1.0.0", "revision": f"v1.0.0-{name}", "source": "upstream",
        "url": f"https://example.com/{name}-{{version}}.tar.gz", "upstream_sha256": SHA,
        "format": "tar.gz", "strip": 1, "patches": [], "targets": ["agent", "manager"],
        "platforms": ["linux"], "cpe": f"cpe:2.3:a:{name}:{name}:*:*:*:*:*:*:*:*",
        "purl": f"pkg:generic/{name}@1.0.0", "license": "MIT", "author": "upstream",
        "homepage": f"https://example.com/{name}",
    }
    base.update(overrides)
    return base


CMAKE_GRAPH, WAZUHEXT = deps.cmake_links((SRC / "external" / "CMakeLists.txt").read_text(encoding="utf-8"))
CMAKE_GRAPH = dict(CMAKE_GRAPH, cpython=WAZUHEXT - deps.WAZUHEXT_NOT_MANAGER)


def doc(*entries):
    """Entries without `links` get the ones src/external/CMakeLists.txt gives among the entries present."""
    names = {e["name"] for e in entries}
    for e in entries:
        if "links" not in e and CMAKE_GRAPH.get(e["name"], set()) & names:
            e["links"] = sorted(CMAKE_GRAPH[e["name"]] & names)
    return {"schema": 1, "entries": list(entries)}


def minimal():
    return doc(entry("curl"), entry("openssl"), entry("zlib"))


def errors(document, external=None, patches_dir=None, repo_root=None, overlays_dir=None):
    return deps.validate(document, external, patches_dir or HERE, repo_root or deps.REPO, overlays_dir or HERE)


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


def without(item, field):
    del item[field]
    return item


SNAPSHOT_URL = f"{deps.MIRROR}/geo_db/{{revision}}/geo_db.tar.gz"
PROCPS_CPES = ["cpe:2.3:a:procps_project:procps:*:*:*:*:*:*:*:*", "cpe:2.3:a:procps-ng_project:procps-ng:*:*:*:*:*:*:*:*"]
ALL = {"curl", "openssl", "zlib"}


@pytest.mark.parametrize("make_doc,external,expected", [
    pytest.param(minimal, None, [], id="valid"),
    pytest.param(minimal, {("agent", "linux"): ALL, ("manager", "linux"): ALL}, [], id="external-res-match"),
    pytest.param(minimal, {("agent", "linux"): {"curl", "openssl"}},
                 ["zlib: declared for agent/linux but not in EXTERNAL_RES"], id="external-res-extra"),
    pytest.param(minimal, {("manager", "linux"): ALL | {"sqlite"}},
                 ["sqlite: in EXTERNAL_RES for manager/linux but missing from inventory"], id="external-res-missing"),
    pytest.param(lambda: doc(entry("zlib"), entry("zlib")), None, ["zlib: duplicate name"], id="duplicate"),
    pytest.param(lambda: doc(entry("zlib"), entry("curl")), None,
                 ["<inventory>: entries must be sorted by `name`"], id="unsorted"),
    pytest.param(lambda: doc(without(entry("zlib"), "upstream_sha256")), None,
                 ["zlib: upstream entry needs `upstream_sha256`"], id="upstream-sha"),
    pytest.param(lambda: doc(without(entry("geo_db", source="snapshot", url=SNAPSHOT_URL), "upstream_sha256")), None,
                 ["geo_db: snapshot entry needs `snapshot_sha256`"], id="snapshot-sha"),
    pytest.param(lambda: doc(entry("zlib", upstream_sha256="a" * 63)), None,
                 ["zlib: `upstream_sha256` is not a lowercase sha256"], id="bad-sha"),
    pytest.param(lambda: doc(entry("geo_db", source="snapshot", snapshot_sha256=SHA, url=SNAPSHOT_URL)), None, [],
                 id="snapshot-on-mirror"),
    pytest.param(lambda: doc(entry("rpm", source="snapshot", snapshot_sha256=SHA,
                                   url="https://github.com/rpm-software-management/rpm/archive/rpm-{version}-release.tar.gz")),
                 None, [f"rpm: snapshot entry must point under {deps.MIRROR}/, where its published tree lives"],
                 id="snapshot-off-mirror"),
    pytest.param(lambda: doc(entry("jemalloc", cpe=None, scan=False)), None,
                 ["jemalloc: `scan: false` requires `reason`"], id="scan-false-reason"),
    pytest.param(lambda: doc(entry("jemalloc", cpe=None)), None,
                 ["jemalloc: `cpe: null` requires `scan: false`"], id="null-cpe"),
    pytest.param(lambda: doc(entry("curl", cpe="cpe:2.3:a:haxx:curl:8.12.1:*:*:*:*:*:*:*")), None,
                 ["curl: CPE 'cpe:2.3:a:haxx:curl:8.12.1:*:*:*:*:*:*:*' carries version '8.12.1'; versions belong in `version`"],
                 id="cpe-version"),
    pytest.param(lambda: doc(entry("procps", cpe=PROCPS_CPES)), None, [], id="cpe-list"),
    pytest.param(lambda: doc(entry("procps", cpe="cpe:2.3:a:procps_project:procps:*:*:*:*:*:*:*")), None,
                 ["procps: malformed CPE 'cpe:2.3:a:procps_project:procps:*:*:*:*:*:*:*'"
                  " (expected 13 components starting with cpe:2.3:a:)"], id="cpe-malformed"),
    pytest.param(lambda: doc(entry("zlib", strip="1", colour="blue")), None,
                 ["zlib: `strip` must be int", "zlib: unknown field `colour`"], id="types-unknown-field"),
    pytest.param(lambda: doc(entry("zlib", build=1, subpins={})), None,
                 ["zlib: unknown field `build`", "zlib: unknown field `subpins`"], id="removed-fields"),
    pytest.param(lambda: doc(entry("zlib", targets=["server"], platforms=["beos"])), None,
                 ["zlib: unknown target 'server'", "zlib: unknown platform 'beos'"], id="target-platform"),
    pytest.param(lambda: doc(entry("zlib", format="rar", strip=-1)), None,
                 ["zlib: `format` must be one of ['file', 'tar.bz2', 'tar.gz', 'tar.xz', 'zip']", "zlib: `strip` must be >= 0"],
                 id="format-strip"),
    pytest.param(lambda: doc(entry("pcre2", url="gh:PCRE2Project/pcre2:pcre2-{version}")), None,
                 ["pcre2: `url` must be an http(s) URL, got 'gh:PCRE2Project/pcre2:pcre2-{version}'"], id="url-scheme"),
    pytest.param(lambda: doc(entry("zlib", url="https://x/{foo}.tar.gz")), None,
                 ["zlib: `url` uses unknown placeholder(s) foo"], id="url-placeholder"),
    pytest.param(lambda: doc(entry("date", url="https://x/{revision}.tar.gz")), None, [], id="url-revision"),
    pytest.param(lambda: doc(entry("llhttp", purl="pkg:github/nodejs/llhttp@release%2Fv9.4.2")), None, [], id="purl"),
    pytest.param(lambda: doc(entry("llhttp", purl="pkg:github/nodejs/llhttp@release/v9.4.2")), None,
                 ["llhttp: `purl` 'pkg:github/nodejs/llhttp@release/v9.4.2'"
                  " is not pkg:<type>/<name>@<version> with an encoded version"],
                 id="purl-unencoded"),
])
def test_validate(make_doc, external, expected):
    assert errors(make_doc(), external) == expected


def test_patch_missing(tmp_path):
    result = errors(doc(entry("date", patches=["date/0001-fix.patch"])), patches_dir=tmp_path)
    assert result == [f"date: patch 'date/0001-fix.patch' not found under {tmp_path}"]


def test_patch_present(tmp_path):
    (tmp_path / "date").mkdir()
    (tmp_path / "date" / "0001-fix.patch").write_text("")
    assert errors(doc(entry("date", patches=["date/0001-fix.patch"])), patches_dir=tmp_path) == []


def pin_root(tmp_path, libbpf_tag="v1.7.0", python="3.12.14"):
    (tmp_path / "packages/externals/ebpf").mkdir(parents=True)
    (tmp_path / "packages/externals/ebpf/build_ebpf.sh").write_text(f'#!/bin/sh\nLIBBPF_TAG="{libbpf_tag}"\n')
    (tmp_path / "framework").mkdir()
    (tmp_path / "framework/.python-version").write_text(f"{python}\n")
    return tmp_path


def test_libbpf_tag_mismatch(tmp_path):
    root = pin_root(tmp_path, libbpf_tag="v1.6.0")
    result = errors(doc(entry("libbpf-bootstrap", version="1.7.0", revision="v1.7.0")), repo_root=root)
    assert result == ["libbpf-bootstrap: `revision` is 'v1.7.0' but packages/externals/ebpf/build_ebpf.sh pins 'v1.6.0'"]
    assert errors(doc(entry("libbpf-bootstrap", revision="v1.6.0")), repo_root=root) == []


def test_python_version_mismatch(tmp_path):
    root = pin_root(tmp_path, python="3.12.13")
    result = errors(doc(entry("cpython", version="3.12.14")), repo_root=root)
    assert result == ["cpython: `version` is '3.12.14' but framework/.python-version pins '3.12.13'"]


def test_pin_file_missing(tmp_path):
    result = errors(doc(entry("cpython", version="3.12.14")), repo_root=tmp_path)
    assert result == ["cpython: cannot read framework/.python-version to check `version`"]


def components(tmp_path, pointed, ignored=()):
    path = tmp_path / "components.json"
    path.write_text(json.dumps({"components": [{"name": n, "dependency": n} for n in pointed],
                                "external_ignore": [{"dir": d, "reason": "test"} for d in ignored]}))
    return path


def test_cli_exit_codes(tmp_path):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(minimal()))
    bad = tmp_path / "bad.json"
    broken = minimal()
    broken["entries"][0]["cpe"] = "cpe:2.3:a:haxx:curl:8.12.1:*:*:*:*:*:*:*"
    bad.write_text(json.dumps(broken))
    manifest = str(components(tmp_path, ["curl", "openssl", "zlib"]))
    assert run("check", "--no-make", "--inventory", str(good), "--components", manifest).returncode == 0
    result = run("check", "--no-make", "--inventory", str(bad), "--components", manifest)
    assert result.returncode == 1 and "ERROR: curl: CPE" in result.stderr
    assert run().returncode == 2


def test_check_components_real_tree():
    assert deps.check_components(deps.load(deps.DEFAULT_INVENTORY)["entries"]) == []


def test_check_components_ignored_dir(tmp_path):
    assert deps.check_components(minimal()["entries"], components(tmp_path, ["curl", "zlib"], ["openssl"])) == []


@pytest.mark.parametrize("pointed,message", [
    (["curl", "zlib"], "openssl: no component in components.json"),
    (["curl", "openssl", "zlib", "lua"], "lua: a component of components.json points at it, but it is not in the inventory"),
], ids=["missing", "dangling"])
def test_check_components_errors(pointed, message, tmp_path):
    manifest = str(components(tmp_path, pointed))
    good = tmp_path / "good.json"
    good.write_text(json.dumps(minimal()))
    result = run("check", "--no-make", "--inventory", str(good), "--components", manifest)
    assert result.returncode == 1 and f"ERROR: {message}" in result.stderr


def overlay_tree(root, name, files):
    for rel, content in files.items():
        (root / name / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / name / rel).write_text(content)
    return root


@pytest.mark.parametrize("field,value,message", [
    ("overlay", "", "`overlay` must not be empty"),
    ("overlay", "../patches", "`overlay` '../patches' is not a directory name"),
    ("overlay", ".", "`overlay` '.' is not a directory name"),
    ("overlay", "..", "`overlay` '..' is not a directory name"),
    ("overlay", "absent", "overlay 'absent' not found or empty under {root}"),
    ("overlay", "empty", "overlay 'empty' not found or empty under {root}"),
    ("subdir", "", "`subdir` must not be empty"),
    ("subdir", "../x", "`subdir` '../x' must be a relative path without empty, . or .. segments"),
    ("subdir", "/x", "`subdir` '/x' must be a relative path without empty, . or .. segments"),
    ("subdir", ".", "`subdir` '.' must be a relative path without empty, . or .. segments"),
    ("subdir", "proc/.", "`subdir` 'proc/.' must be a relative path without empty, . or .. segments"),
])
def test_overlay_schema(field, value, message, tmp_path):
    root = overlay_tree(tmp_path, "rpm", {"sub/.keep": ""})
    (root / "empty" / "sub").mkdir(parents=True)
    assert errors(doc(entry("rpm", overlay="rpm", subdir="proc")), overlays_dir=root) == []
    result = errors(doc(entry("rpm", **{"overlay": "rpm", "subdir": "proc", field: value})), overlays_dir=root)
    assert result == ["rpm: " + message.format(root=root)]


def test_repo_inventory():
    assert run("check", "--no-make", "--inventory", str(INVENTORY)).returncode == 0
    entries = deps.load(INVENTORY)["entries"]
    assert [e["name"] for e in entries if e["source"] == "snapshot"] == []
    assert [e["name"] for e in entries if e["source"] == "upstream" and "snapshot_sha256" in e] == []
    for e in entries:
        assert all((deps.PATCHES_DIR / p).is_file() for p in e["patches"]), e["name"]
        assert not e.get("overlay") or any(p.is_file() for p in (deps.OVERLAYS_DIR / e["overlay"]).rglob("*")), e["name"]


def test_patch_headers():
    patches = sorted(deps.PATCHES_DIR.rglob("*.patch"))
    assert patches and any(p.parent.name == "rpm" for p in patches)
    for patch in patches:
        text = patch.read_text()
        header = re.split(r"^(?:diff |--- )", text, maxsplit=1, flags=re.M)[0]
        for label in ("Why", "Upstream", "Remove when"):
            assert re.search(rf"^{label}:[ \t]*\S", header, re.M), f"{patch}: no {label}: before the first diff"
        if patch.parent.name == "rpm":
            assert "f85845c26cc8" in text and "CVE-" not in text, patch


@pytest.mark.skipif(shutil.which("make") is None or not (SRC / "Makefile").is_file(), reason="needs make and src/Makefile")
def test_repo_external_res(tmp_path):
    result = run("check", "--inventory", str(INVENTORY), "--src", str(SRC))
    assert result.returncode == 0, result.stderr
    trimmed = deps.load(INVENTORY)
    trimmed["entries"] = [e for e in trimmed["entries"] if e["name"] != "zlib"]
    path = tmp_path / "trimmed.json"
    path.write_text(json.dumps(trimmed))
    result = run("check", "--inventory", str(path), "--src", str(SRC))
    assert result.returncode == 1 and "zlib: in EXTERNAL_RES" in result.stderr


def bash_lookup(env_text, *expressions, tmp_path):
    env = tmp_path / "deps.env"
    env.write_text(env_text)
    script = f"source {env}; " + "; ".join(f"printf '%s\\n' \"{x}\"" for x in expressions)
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout.splitlines()


def test_flatten_expands_urls():
    document = doc(entry("asio", version="1.38.2", url="https://x/asio-{version_dash}.tar.gz"),
                   entry("date", revision="8a93211", url="https://x/{revision}.tar.gz"),
                   entry("sqlite", version="3.51.1", url="https://x/sqlite-{version_concat}-{version_us}.tar.gz"))
    text = deps.flatten(document)
    assert "[asio]=https://x/asio-1-38-2.tar.gz" in text
    assert "[date]=https://x/8a93211.tar.gz" in text
    assert "[sqlite]=https://x/sqlite-3510100-3_51_1.tar.gz" in text


def test_flatten_snapshot_sha256():
    text = deps.flatten(doc(entry("zlib", source="snapshot", snapshot_sha256="b" * 64, url=SNAPSHOT_URL)))
    assert f"[zlib]={'b' * 64}" in text and f"[zlib]={SHA}" not in text


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_flatten_sources_in_bash(tmp_path):
    result = run("flatten", "--inventory", str(INVENTORY))
    assert result.returncode == 0, result.stderr
    values = bash_lookup(result.stdout, "${EXT_TARGET[nlohmann]}", "${EXT_FORMAT[nlohmann]}", "${EXT_SHA256[zlib]}",
                         "${#EXT_URL[@]}", tmp_path=tmp_path)
    entries = {e["name"]: e for e in deps.load(INVENTORY)["entries"]}
    assert values == ["nlohmann", "file", entries["zlib"]["upstream_sha256"], str(len(entries))]


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_flatten_quotes(tmp_path):
    odd = "https://x/it's $HOME `id` {version}.tar.gz"
    text = deps.flatten(doc(entry("zlib", url=odd)))
    assert bash_lookup(text, "${EXT_URL[zlib]}", "${EXT_TARGET[zlib]}", tmp_path=tmp_path) == [
        "https://x/it's $HOME `id` 1.0.0.tar.gz", "zlib"]


def test_flatten_rejects_invalid(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc(entry("zlib", format="rar"))))
    result = run("flatten", "--inventory", str(bad))
    assert result.returncode == 1 and result.stdout == "" and "ERROR: zlib:" in result.stderr


NOTICES = deps.REPO / "packages" / "externals" / "third-party-notices" / "generate.py"


def notices_module(monkeypatch, manifest=None, inventory=None):
    spec = importlib.util.spec_from_file_location("third_party_notices", NOTICES)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if manifest is not None:
        monkeypatch.setattr(module, "MANIFEST", str(manifest))
    if inventory is not None:
        monkeypatch.setattr(module, "INVENTORY", str(inventory))
    return module


def test_third_party_readme_matches_inventory():
    # The README table and THIRD-PARTY-NOTICES take version, author, homepage and license from the inventory.
    result = subprocess.run([sys.executable, str(NOTICES), "readme", "--check", str(deps.REPO / "README.md")],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_third_party_fields_from_inventory(tmp_path, monkeypatch):
    manifest = tmp_path / "components.json"
    manifest.write_text(json.dumps({"components": [
        {"name": "zlib", "dependency": "zlib", "artefacts": ["manager"], "readme_license": "zlib License"}]}))
    inventory = tmp_path / "deps.json"
    inventory.write_text(json.dumps(minimal()))
    module = notices_module(monkeypatch, manifest, inventory)
    component = module.load_manifest()["components"][0]
    assert (component["version"], component["author"], component["homepage"], component["spdx"]) == \
        ("1.0.0", "upstream", "https://example.com/zlib", "MIT")


@pytest.mark.parametrize("component,message", [
    ({"name": "zlib", "dependency": "zlib", "version": "9.9", "artefacts": ["manager"]}, "version come from the inventory"),
    ({"name": "zlib", "dependency": "nosuch", "artefacts": ["manager"]}, "dependency nosuch is not in"),
], ids=["field-twice", "unknown-dependency"])
def test_third_party_component_errors(component, message, tmp_path, monkeypatch):
    manifest = tmp_path / "components.json"
    manifest.write_text(json.dumps({"components": [component]}))
    inventory = tmp_path / "deps.json"
    inventory.write_text(json.dumps(minimal()))
    module = notices_module(monkeypatch, manifest, inventory)
    with pytest.raises(module.GenError, match=message):
        module.load_manifest()


def test_third_party_python_overrides_without_inventory(tmp_path, monkeypatch):
    # The internal tools packages build from src/engine alone, without the inventory.
    module = notices_module(monkeypatch, inventory=tmp_path / "missing.json")
    assert module.python_overrides()
    with pytest.raises(module.GenError, match="cannot load inventory"):
        module.load_manifest()


def test_sbom_real_tree(tmp_path):
    out1, out2 = tmp_path / "a.json", tmp_path / "b.json"
    assert run("sbom", "--output", str(out1)).returncode == 0
    assert run("sbom", "--output", str(out2)).returncode == 0
    assert out1.read_bytes() == out2.read_bytes()
    bom = json.loads(out1.read_text())
    assert (bom["bomFormat"], bom["specVersion"]) == ("CycloneDX", "1.5")
    refs = [c["bom-ref"] for c in bom["components"]]
    assert refs == sorted(refs) and len(set(refs)) == len(refs)
    pypi = [c for c in bom["components"] if c["purl"].startswith("pkg:pypi/")]
    requirements = deps.read_requirements(deps.REQUIREMENTS)
    assert len(pypi) == len(requirements) and len(bom["components"]) == len(requirements) + len(deps.load(INVENTORY)["entries"])
    cpython = next(c for c in bom["components"] if c["bom-ref"] == "cpython")
    assert cpython["cpe"].startswith("cpe:2.3:a:python:python:*")
    # Grype names the rule ids after the component: <CVE>-python, as the scan of the cpython tarball did.
    assert cpython["name"] == "python" and cpython["purl"].startswith("pkg:github/python/cpython@")
    assert all(c["name"] == c["bom-ref"] for c in bom["components"]
               if not c["purl"].startswith("pkg:pypi/") and c["bom-ref"] != "cpython")
    assert all("version" in c and c["properties"][0]["name"] == "syft:location:0:path" for c in bom["components"])


def test_sbom_from_manifest(tmp_path):
    published = tmp_path / "manifest.json"
    published.write_text(json.dumps({"entries": [entry("zlib", cpe=None, scan=False, reason="none")]}))
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("# comment\nPyYAML==6.0.1\n")
    result = run("sbom", "--manifest", str(published), "--requirements", str(requirements))
    bom = json.loads(result.stdout)
    assert [c["bom-ref"] for c in bom["components"]] == ["pypi:pyyaml", "zlib"]
    assert "cpe" not in bom["components"][1]


def test_sbom_target(tmp_path):
    inventory = tmp_path / "deps.json"
    inventory.write_text(json.dumps(doc(entry("rpm", targets=["agent"]), entry("zlib"), entry("rocksdb", targets=["manager"]))))
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("PyYAML==6.0.1\n")
    result = run("sbom", "--inventory", str(inventory), "--requirements", str(requirements), "--target", "manager")
    assert [c["bom-ref"] for c in json.loads(result.stdout)["components"]] == ["pypi:pyyaml", "rocksdb", "zlib"]
    published = tmp_path / "manifest.json"
    published.write_text(json.dumps({"entries": [{k: v for k, v in entry("zlib").items() if k != "targets"}]}))
    result = run("sbom", "--manifest", str(published), "--requirements", str(requirements), "--target", "manager")
    assert result.returncode == 1 and "--target needs `targets` in every entry" in result.stderr


def test_sbom_skips_unpinned_requirements(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("PyYAML==6.0.1\nchardet>=3.0.4\n")
    inventory = tmp_path / "deps.json"
    inventory.write_text(json.dumps(doc(entry("zlib"))))
    result = run("sbom", "--inventory", str(inventory), "--requirements", str(requirements))
    assert result.returncode == 0 and "WARNING:" in result.stderr and "chardet>=3.0.4" in result.stderr
    assert [c["bom-ref"] for c in json.loads(result.stdout)["components"]] == ["pypi:pyyaml", "zlib"]


def vendoring_wheel(path, *members):
    """A wheel with a METADATA file per (dist-info directory, Name, Version)."""
    with zipfile.ZipFile(path, "w") as wheel:
        for directory, name, version in members:
            wheel.writestr(f"{directory}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\nName: not a header\n")
    return path


def test_sbom_vendored(tmp_path):
    wheel = vendoring_wheel(tmp_path / "setuptools-84.1.0-py3-none-any.whl",
                            ("setuptools/_vendor/Foo.Bar-1.0.dist-info", "Foo.Bar", "1.0"),
                            ("setuptools/_vendor/zipp-3.23.0.dist-info", "zipp", "3.23.0"),
                            ("setuptools-84.1.0.dist-info", "setuptools", "84.1.0"),
                            ("setuptools/_vendor/inner/_vendor/deep-1.0.dist-info", "deep", "1.0"))
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("zipp==3.20.0\n")
    inventory = tmp_path / "deps.json"
    inventory.write_text(json.dumps(doc(entry("zlib"))))
    published = tmp_path / "manifest.json"
    published.write_text(json.dumps({"entries": [entry("zlib")]}))
    for source in (["--inventory", str(inventory)], ["--manifest", str(published)]):
        result = run("sbom", *source, "--requirements", str(requirements), "--vendored", str(wheel))
        assert result.returncode == 0 and result.stderr == ""
        components = {c["bom-ref"]: c for c in json.loads(result.stdout)["components"]}
        # The pinned zipp and the vendored one are two components.
        assert sorted(components) == ["pypi-vendored:foo-bar", "pypi-vendored:zipp", "pypi:zipp", "zlib"]
        foo = components["pypi-vendored:foo-bar"]
        assert (foo["version"], foo["purl"]) == ("1.0", "pkg:pypi/foo-bar@1.0")
        assert foo["properties"] == [{"name": "syft:location:0:path", "value": "setuptools/_vendor"}]
        assert components["pypi-vendored:zipp"]["version"] == "3.23.0" and components["pypi:zipp"]["version"] == "3.20.0"


def test_sbom_vendored_wheel_without_vendored(tmp_path):
    wheel = vendoring_wheel(tmp_path / "plain.whl", ("plain-1.0.dist-info", "plain", "1.0"),
                            ("plain/_vendor/broken-1.0.dist-info", "broken", ""))
    inventory = tmp_path / "deps.json"
    inventory.write_text(json.dumps(doc(entry("zlib"))))
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("")
    result = run("sbom", "--inventory", str(inventory), "--requirements", str(requirements), "--vendored", str(wheel))
    assert result.returncode == 0 and "WARNING:" in result.stderr and "vendors no distribution" in result.stderr
    assert "plain/_vendor/broken-1.0.dist-info/METADATA has no Name or Version" in result.stderr
    assert [c["bom-ref"] for c in json.loads(result.stdout)["components"]] == ["zlib"]


def test_sbom_skips_validation(tmp_path):
    inventory = tmp_path / "deps.json"
    inventory.write_text(json.dumps(doc(entry("cpython", version="3.0.0"))))
    assert run("check", "--no-make", "--inventory", str(inventory)).returncode == 1
    result = run("sbom", "--inventory", str(inventory))
    assert result.returncode == 0 and json.loads(result.stdout)["components"][0]["version"] == "3.0.0"


def test_flatten_checksum_follows_source():
    item = entry("procps", source="snapshot", snapshot_sha256="b" * 64)
    assert "[procps]=" + "b" * 64 in deps.flatten(doc(item))


def test_sbom_extra_cpes():
    item = entry("procps", cpe=["cpe:2.3:a:procps_project:procps:*:*:*:*:*:*:*:*",
                                "cpe:2.3:a:procps-ng_project:procps-ng:*:*:*:*:*:*:*:*"])
    component = deps.sbom([item], [])["components"][0]
    assert component["cpe"].startswith("cpe:2.3:a:procps_project")
    assert {"name": "syft:cpe23", "value": "cpe:2.3:a:procps-ng_project:procps-ng:*:*:*:*:*:*:*:*"} in component["properties"]


def test_linux_combos_force_uname():
    assert all("uname_S=Linux" in args for (target, platform), args in deps.MAKE_COMBOS.items() if platform == "linux")


# Literal copies: a field dropped from deps.py must fail here, not just lose its case.
CONTENT = ("version", "revision", "source", "url", "upstream_sha256", "snapshot_sha256", "patches", "overlay", "subdir",
           "targets", "platforms")
KEY = ("version", "revision", "source", "upstream_sha256", "snapshot_sha256", "patches", "overlay", "subdir", "targets",
       "platforms", "format", "strip")


def test_field_lists():
    assert (deps.CONTENT_FIELDS, deps.KEY_FIELDS) == (CONTENT, KEY)


BUILD_EXTERNAL = HERE.parent / "build_external.sh"


def shell_functions(*names):
    """The bodies of build_external.sh functions, to test them without running the leg."""
    text = BUILD_EXTERNAL.read_text()
    bodies = []
    for name in names:
        match = re.search(rf"^{name}\(\) \{{(?: [^\n]*\}}\n|\n.*?^\}}\n)", text, re.M | re.S)
        assert match, f"{name}() not found in {BUILD_EXTERNAL}"
        bodies.append(match.group(0))
    return "".join(bodies)


def tarball(path, members, compress="gz"):
    with tarfile.open(path, f"w:{compress}") as archive:
        for member, content in members.items():
            info = tarfile.TarInfo(member)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return path


def fetch(tmp_path, dep):
    env = tmp_path / "deps.env"
    env.write_text(deps.flatten(doc(dep)))
    script = shell_functions("log", "err", "download", "extract", "sha256_of", "fetch_dep")
    script += f"source {shlex.quote(str(env))}\nfetch_dep {dep['name']}\n"
    external = tmp_path / "external"
    external.mkdir(exist_ok=True)
    # Own process group: a regression that copies the wrong tree is killed whole on timeout.
    proc = subprocess.Popen(["bash", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True,
                            env={"PATH": os.environ["PATH"], "WAZUH_SRC": str(tmp_path),
                                 "EXTERNAL_DIR": str(external), "DOWNLOAD_DIR": str(tmp_path / "dl")})
    try:
        stdout, stderr = proc.communicate(timeout=20)
    except BaseException:
        # Also on Ctrl-C: the new session does not get the terminal's SIGINT.
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise
    return subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr), external / dep["name"]


def sha_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


needs_shell = pytest.mark.skipif(not (shutil.which("bash") and shutil.which("curl")), reason="needs bash and curl")


@needs_shell
def test_fetch_dep_checks_sha256(tmp_path):
    archive = tarball(tmp_path / "zlib-1.0.0.tar.gz", {"zlib-1.0.0/zlib.h": b"zlib\n"})
    result, tree = fetch(tmp_path, entry("zlib", url=archive.as_uri(), upstream_sha256=sha_of(archive)))
    assert result.returncode == 0, result.stderr
    assert (tree / "zlib.h").read_text() == "zlib\n"
    result, tree = fetch(tmp_path, entry("zlib", url=archive.as_uri(), upstream_sha256="b" * 64))
    assert result.returncode != 0 and "sha256 mismatch for zlib" in result.stderr


@pytest.mark.skipif(shutil.which("unzip") is None, reason="needs unzip")
def test_fetch_dep_broken_zip(tmp_path):
    archive = tmp_path / "zlib.zip"
    archive.write_bytes(b"not a zip")
    result, tree = fetch(tmp_path, entry("zlib", url=archive.as_uri(), upstream_sha256=sha_of(archive), format="zip",
                                         strip=0))
    assert result.returncode != 0 and not tree.exists()


@needs_shell
@pytest.mark.skipif(shutil.which("zip") is None, reason="needs zip")
def test_fetch_dep_zip_without_top_directory(tmp_path):
    (tmp_path / "flat").mkdir()
    (tmp_path / "flat" / "zlib.h").write_text("flat\n")
    archive = tmp_path / "zlib.zip"
    subprocess.run(["zip", "-qj", str(archive), str(tmp_path / "flat" / "zlib.h")], check=True)
    result, tree = fetch(tmp_path, entry("zlib", url=archive.as_uri(), upstream_sha256=sha_of(archive), format="zip"))
    assert result.returncode != 0 and "no directory to strip" in result.stderr and not tree.exists()


def fetch_procps(tmp_path, **overrides):
    """procps from pkg-1/{proc/a.c,x}, cut to proc/, overlaid and patched."""
    archive = tarball(tmp_path / "procps-1.tar.gz", {"pkg-1/proc/a.c": b"upstream\n", "pkg-1/x": b"x\n"})
    externals = tmp_path / "packages" / "externals"
    overlay_tree(externals / "overlay", "procps", {"a.c": "overlay\n", "sub/b.h": "b\n", ".keep": ""})
    overlay_tree(externals / "patches", "procps", {"0001.patch": "Why: test\n\ndiff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n"
                                                                  "@@ -1 +1 @@\n-overlay\n+patched\n"})
    item = entry("procps", url=archive.as_uri(), upstream_sha256=sha_of(archive), subdir="proc", overlay="procps",
                 patches=["procps/0001.patch"])
    return fetch(tmp_path, dict(item, **overrides))


@needs_shell
@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_fetch_dep_subdir_overlay_patch(tmp_path):
    result, tree = fetch_procps(tmp_path)
    assert result.returncode == 0, result.stderr
    assert sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*")) == [".keep", "a.c", "sub", "sub/b.h"]
    assert (tree / "a.c").read_text() == "patched\n"
    assert "keeping proc/ of procps" in result.stdout and "copying overlay/procps/ over procps" in result.stdout


@needs_shell
@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_fetch_dep_patch_does_not_apply(tmp_path):
    externals = tmp_path / "packages" / "externals"
    overlay_tree(externals / "patches", "procps", {"0002.patch": "Why: test\n\ndiff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n"
                                                                  "@@ -1 +1 @@\n-nothing like this\n+patched\n"})
    result, tree = fetch_procps(tmp_path, patches=["procps/0002.patch"])
    assert result.returncode != 0 and "patch procps/0002.patch does not apply to procps" in result.stderr
    assert not tree.exists()


@needs_shell
def test_fetch_dep_missing_subdir(tmp_path):
    result, tree = fetch_procps(tmp_path, subdir="nope")
    assert result.returncode != 0 and "nope/ not found" in result.stderr and not tree.exists()


@needs_shell
def test_fetch_dep_missing_overlay(tmp_path):
    result, tree = fetch_procps(tmp_path, overlay="absent")
    assert result.returncode != 0 and "cannot copy overlay/absent/" in result.stderr and not tree.exists()


PUBLISH = HERE.parent / "publish_pool.sh"
# A stand-in for the AWS CLI: objects live under $FAKE_S3/store, every call is logged. With FAKE_RACE set,
# the first put-object of a manifest.json finds that content already there, as if another run wrote it.
FAKE_AWS = r'''#!/bin/bash
key="" body="" out="" cond=no prefix=""
op="$2"; shift 2
while [ $# -gt 0 ]; do
    case "$1" in
        --key) key="$2"; shift 2 ;; --body) body="$2"; shift 2 ;; --bucket) shift 2 ;;
        --prefix) prefix="$2"; key="$2"; shift 2 ;; --query|--output) shift 2 ;;
        --if-none-match)
            if [ -n "${FAKE_OLD_CLI:-}" ]; then echo "Unknown options: --if-none-match, *" >&2; exit 252; fi
            cond=yes; shift 2 ;;
        *) out="$1"; shift ;;
    esac
done
echo "${op} ${key} cond=${cond}" >> "${FAKE_S3}/calls.log"
obj="${FAKE_S3}/store/${key}"
case "${op}" in
    put-object)
        if [ -n "${FAKE_RACE:-}" ] && [[ "${key}" == */manifest.json ]] && [ ! -e "${FAKE_S3}/raced" ]; then
            touch "${FAKE_S3}/raced"; mkdir -p "$(dirname "${obj}")"; printf '%s' "${FAKE_RACE}" > "${obj}"
        fi
        if [ -n "${FAKE_PUT_FAILS:-}" ] && [[ "${key}" == *"${FAKE_PUT_FAILS}"* ]]; then
            echo "An error occurred (AccessDenied) when calling the PutObject operation" >&2; exit 254
        fi
        if [ -f "${obj}" ]; then echo "An error occurred (PreconditionFailed)" >&2; exit 254; fi
        mkdir -p "$(dirname "${obj}")" && cp "${body}" "${obj}" ;;
    get-object)
        if [ -n "${FAKE_GET_FAILS:-}" ] && [[ "${key}" == *"${FAKE_GET_FAILS}"* ]]; then
            # A download cut halfway leaves part of the object behind.
            head -c 3 "${obj}" > "${out}"; echo "An error occurred (connection reset)" >&2; exit 254
        fi
        cp "${obj}" "${out}" 2>/dev/null || { echo "An error occurred (NoSuchKey)" >&2; exit 254; } ;;
    list-objects-v2)
        keys="$(cd "${FAKE_S3}/store" 2>/dev/null && find . -type f | sed 's|^\./||' | grep "^${prefix}" | sort | paste -sd '\t' -)"
        echo "${keys:-None}" ;;
esac
'''

needs_publish = pytest.mark.skipif(not all(shutil.which(tool) for tool in ("bash", "sha256sum", "python3")),
                                   reason="needs bash, sha256sum and python3")

CURL_FILES = {"sources/curl.tar.gz": b"curl src\n", "linux/amd64/curl.tar.gz": b"curl bin\n"}
ZLIB_FILES = {"sources/zlib.tar.gz": b"zlib src\n"}


def pool_tree(root, refs_files, document=None, inputs_hash=None):
    """root/<ref>/<rel> for every file plus the manifest.json consolidate.sh writes. Returns {name: ref}."""
    document = document or deps.load(deps.DEFAULT_INVENTORY)
    computed, refs = deps.keys(document), keyed_refs(document)
    for name, files in refs_files.items():
        pool_files(root / refs[name], files)
        manifest = {"schema": 2, "ref": refs[name], "inputs_hash": (inputs_hash or {}).get(name, computed[name][1]),
                    "files": {rel: hashlib.sha256(content).hexdigest() for rel, content in files.items()}}
        (root / refs[name] / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return refs


def run_publish(tmp_path, pool_dir, store=None, race=None, get_fails=None, put_fails=None, run=None, old_cli=False):
    fake = tmp_path / "fake"
    (fake / "bin").mkdir(parents=True, exist_ok=True)
    (fake / "bin" / "aws").write_text(FAKE_AWS)
    (fake / "bin" / "aws").chmod(0o755)
    for key, content in (store or {}).items():
        (fake / "store" / key).parent.mkdir(parents=True, exist_ok=True)
        (fake / "store" / key).write_bytes(content)
    env = {"PATH": f"{fake / 'bin'}:{os.environ['PATH']}", "FAKE_S3": str(fake)}
    if race is not None:
        env["FAKE_RACE"] = race
    if get_fails:
        env["FAKE_GET_FAILS"] = get_fails
    if put_fails:
        env["FAKE_PUT_FAILS"] = put_fails
    if old_cli:
        env["FAKE_OLD_CLI"] = "1"
    env.update(run or {})
    result = subprocess.run(["bash", str(PUBLISH), str(pool_dir), "bucket"], capture_output=True, text=True,
                            env=env, timeout=60)
    log = (fake / "calls.log").read_text().splitlines() if (fake / "calls.log").exists() else []
    return result, [line.split() for line in log], fake / "store"


def puts(calls, prefix=""):
    return [c[1] for c in calls if c[0] == "put-object" and c[1].startswith(prefix)]


@needs_publish
def test_publish_pool_uploads(tmp_path):
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES, "zlib": ZLIB_FILES})
    result, calls, store = run_publish(tmp_path, tmp_path / "pool")
    assert result.returncode == 0, result.stderr
    assert all(c[2] == "cond=yes" for c in calls if c[0] == "put-object")
    for name in ("curl", "zlib"):
        uploaded = puts(calls, f"deps/pool/{refs[name]}/")
        assert uploaded[-1] == f"deps/pool/{refs[name]}/manifest.json" and len(uploaded) == len(set(uploaded))
    local = sorted(p.relative_to(tmp_path / "pool") for p in (tmp_path / "pool").rglob("*") if p.is_file())
    remote = sorted(p.relative_to(store / "deps/pool") for p in (store / "deps/pool").rglob("*") if p.is_file())
    assert local == remote and len(local) == 5
    assert all((tmp_path / "pool" / p).read_bytes() == (store / "deps/pool" / p).read_bytes() for p in local)
    assert "published 2 refs, 0 already in the pool" in result.stdout


RUN_ENV = {"GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_REPOSITORY": "wazuh/wazuh",
           "GITHUB_EVENT_NAME": "pull_request", "PUBLISH_PULL_REQUEST": "39853", "PUBLISH_COMMIT": "abc123"}


@needs_publish
@pytest.mark.parametrize("already", [False, True], ids=["new", "one-already-published"])
def test_publish_pool_record(tmp_path, already):
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES, "zlib": ZLIB_FILES})
    store = {}
    if already:
        store = {f"deps/pool/{refs['zlib']}/{rel}": (tmp_path / "pool" / refs["zlib"] / rel).read_bytes()
                 for rel in ("manifest.json", "sources/zlib.tar.gz")}
    result, calls, store_dir = run_publish(tmp_path, tmp_path / "pool", store=store, run=RUN_ENV)
    assert result.returncode == 0, result.stderr
    assert [c for c in calls if c[0] == "put-object"][-1] == ["put-object", "deps/pool/_published/7-2.json", "cond=yes"]
    record = json.loads((store_dir / "deps/pool/_published/7-2.json").read_text())
    assert record["refs"] == sorted([refs["curl"], refs["zlib"]]) and record["pull_request"] == 39853 and record["commit"] == "abc123"
    assert (record["run_id"], record["run_attempt"], record["event"]) == (7, 2, "pull_request")
    assert record["workflow_run"] == "https://github.com/wazuh/wazuh/actions/runs/7"
    assert abs(record["published_at"] - time.time()) < 60


@needs_publish
def test_publish_pool_record_exists(tmp_path):
    pool_tree(tmp_path / "pool", {"zlib": ZLIB_FILES})
    result, _, _ = run_publish(tmp_path, tmp_path / "pool", store={"deps/pool/_published/7-2.json": b"{}"}, run=RUN_ENV)
    assert result.returncode == 1 and "deps/pool/_published/7-2.json already exists" in result.stderr


@needs_publish
def test_publish_pool_record_upload_fails(tmp_path):
    pool_tree(tmp_path / "pool", {"zlib": ZLIB_FILES})
    result, _, _ = run_publish(tmp_path, tmp_path / "pool", put_fails="_published/", run=RUN_ENV)
    assert result.returncode != 0 and "upload of deps/pool/_published/7-2.json failed" in result.stderr
    assert "recorded the refs" not in result.stdout


@needs_publish
def test_publish_pool_no_record_without_a_run(tmp_path):
    pool_tree(tmp_path / "pool", {"zlib": ZLIB_FILES})
    result, calls, _ = run_publish(tmp_path, tmp_path / "pool")
    assert result.returncode == 0, result.stderr
    assert not puts(calls, "deps/pool/_published/") and "no GITHUB_RUN_ID" in result.stdout


@needs_publish
def test_publish_pool_record_not_written_on_failure(tmp_path):
    pool_tree(tmp_path / "pool", {"curl": CURL_FILES, "zlib": ZLIB_FILES})
    result, calls, _ = run_publish(tmp_path, tmp_path / "pool", put_fails="zlib", run=RUN_ENV)
    assert result.returncode != 0 and not puts(calls, "deps/pool/_published/")


def published_manifest(tmp_path, name, **overrides):
    refs = pool_tree(tmp_path / "pool", {name: CURL_FILES})
    manifest = json.loads((tmp_path / "pool" / refs[name] / "manifest.json").read_text())
    return refs[name], json.dumps(dict(manifest, **overrides)).encode()


@needs_publish
def test_publish_pool_already_published(tmp_path):
    ref, manifest = published_manifest(tmp_path, "curl", files={})
    result, calls, _ = run_publish(tmp_path, tmp_path / "pool", store={f"deps/pool/{ref}/manifest.json": manifest})
    assert result.returncode == 0, result.stderr
    assert puts(calls) == [] and f"{ref} is already published" in result.stdout


@needs_publish
def test_publish_pool_other_inputs(tmp_path):
    ref, manifest = published_manifest(tmp_path, "curl", inputs_hash="0" * 64)
    result, calls, _ = run_publish(tmp_path, tmp_path / "pool", store={f"deps/pool/{ref}/manifest.json": manifest})
    assert result.returncode != 0 and f"{ref} is published with other inputs" in result.stderr
    assert puts(calls) == []


@needs_publish
def test_publish_pool_resume_same(tmp_path):
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    key = f"deps/pool/{refs['curl']}/sources/curl.tar.gz"
    result, calls, store = run_publish(tmp_path, tmp_path / "pool", store={key: CURL_FILES["sources/curl.tar.gz"]})
    assert result.returncode == 0, result.stderr
    assert ["get-object", key, "cond=no"] in calls
    published = store / f"deps/pool/{refs['curl']}/manifest.json"
    assert published.read_bytes() == (tmp_path / "pool" / refs["curl"] / "manifest.json").read_bytes()


@needs_publish
def test_publish_pool_refuses_other_bytes(tmp_path):
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    key = f"deps/pool/{refs['curl']}/sources/curl.tar.gz"
    result, _, store = run_publish(tmp_path, tmp_path / "pool", store={key: b"earlier build\n"})
    assert result.returncode == 1
    assert f"{refs['curl']}/sources/curl.tar.gz is already in the pool with other bytes" in result.stderr
    assert f"aws s3 rm s3://bucket/deps/pool/{refs['curl']}/ --recursive" in result.stderr
    assert not (store / f"deps/pool/{refs['curl']}/manifest.json").exists()
    assert (store / key).read_bytes() == b"earlier build\n"


@needs_publish
def test_publish_pool_upload_error_is_not_an_existing_key(tmp_path):
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    result, calls, store = run_publish(tmp_path, tmp_path / "pool", put_fails="/sources/")
    assert result.returncode != 0 and "upload of" in result.stderr and "AccessDenied" in result.stderr
    assert not any(call[0] == "get-object" and "/sources/" in call[1] for call in calls)
    assert not (store / f"deps/pool/{refs['curl']}/manifest.json").exists()


@needs_publish
def test_publish_pool_unreadable_manifest_is_not_unpublished(tmp_path):
    # A transient error reading the published manifest.json must not start uploading over the ref.
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    result, calls, store = run_publish(tmp_path, tmp_path / "pool", get_fails=f"{refs['curl']}/manifest.json")
    assert result.returncode != 0 and "cannot read" in result.stderr and "connection reset" in result.stderr
    assert puts(calls) == []


@needs_publish
def test_publish_pool_cli_without_if_none_match(tmp_path):
    # An AWS CLI without the option fails on the first upload and writes nothing.
    pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    result, calls, store = run_publish(tmp_path, tmp_path / "pool", old_cli=True)
    assert result.returncode != 0 and "upload of" in result.stderr and "Unknown options: --if-none-match" in result.stderr
    assert not [p for p in store.rglob("*") if p.is_file()]


@needs_publish
def test_publish_pool_manifest_race(tmp_path):
    ref, manifest = published_manifest(tmp_path, "curl")
    result, _, store = run_publish(tmp_path, tmp_path / "pool", race=manifest.decode())
    assert result.returncode == 0, result.stderr
    assert f"{ref} was published meanwhile by another run" in result.stdout
    assert (store / f"deps/pool/{ref}/manifest.json").read_bytes() == manifest


@needs_publish
def test_publish_pool_tampered(tmp_path):
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    (tmp_path / "pool" / refs["curl"] / "sources/curl.tar.gz").write_bytes(b"tampered\n")
    result, _, store = run_publish(tmp_path, tmp_path / "pool")
    assert result.returncode != 0 and f"{refs['curl']}/sources/curl.tar.gz does not match its manifest" in result.stderr
    assert not (store / f"deps/pool/{refs['curl']}/manifest.json").exists()


def verify_pools(tmp_path, **inputs_hash):
    """A local pool tree and a file:// pool that serves a copy of it, with `inputs_hash` overrides."""
    refs = pool_tree(tmp_path / "local", {"curl": CURL_FILES, "zlib": ZLIB_FILES})
    pool_tree(tmp_path / "pool", {"curl": CURL_FILES, "zlib": ZLIB_FILES}, inputs_hash=inputs_hash)
    return refs, tmp_path / "local", (tmp_path / "pool").as_uri()


def test_verify_pool_ok(tmp_path):
    _, local, pool = verify_pools(tmp_path)
    assert deps.verify(local, pool) == []
    result = run("verify", "--local", str(local), "--pool", pool)
    assert result.returncode == 0, result.stderr


def test_verify_pool_hash(tmp_path):
    refs, local, pool = verify_pools(tmp_path, zlib="0" * 64)
    assert deps.verify(local, pool) == [f"{refs['zlib']}: published with other inputs (inputs_hash differs)"]
    result = run("verify", "--local", str(local), "--pool", pool)
    assert result.returncode == 1 and "other inputs" in result.stderr


def test_verify_pool_file(tmp_path):
    refs, local, pool = verify_pools(tmp_path)
    (tmp_path / "pool" / refs["curl"] / "linux/amd64/curl.tar.gz").write_bytes(b"tampered\n")
    assert deps.verify(local, pool) == [f"{refs['curl']}/linux/amd64/curl.tar.gz: sha256 differs from the manifest"]


def test_verify_lock_ok(tmp_path):
    pool_tree(tmp_path / "local", {"curl": CURL_FILES, "zlib": ZLIB_FILES})
    assert deps.lock_mismatches(deps.load(deps.DEFAULT_INVENTORY), tmp_path / "local") == []
    result = run("verify", "--lock", "--local", str(tmp_path / "local"), "--pool", (tmp_path / "local").as_uri())
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("case", ["not-in-lock", "other-version", "inputs-hash", "no-manifest"])
def test_verify_lock_rejects(tmp_path, case):
    refs = pool_tree(tmp_path / "local", {"curl": CURL_FILES, "zlib": ZLIB_FILES},
                     inputs_hash={"zlib": "attacker"} if case == "inputs-hash" else None)
    local = tmp_path / "local"
    if case == "not-in-lock":
        bogus = local / "openssl" / "9.9.9-000000000000"
        bogus.mkdir(parents=True)
        (bogus / "manifest.json").write_text('{"inputs_hash": "attacker", "files": {}}')
        expected = "openssl/9.9.9-000000000000: not the ref deps.lock.mk and the inventory give for openssl"
    elif case == "other-version":
        (local / refs["zlib"]).rename(local / "zlib" / f"9.9.9-{refs['zlib'].rsplit('-', 1)[1]}")
        expected = f"zlib/9.9.9-{refs['zlib'].rsplit('-', 1)[1]}: not the ref"
    elif case == "inputs-hash":
        expected = f"{refs['zlib']}: its manifest.json was not built from the inputs deps.py key gives"
    else:
        (local / refs["zlib"] / "manifest.json").unlink()
        expected = f"{refs['zlib']}: cannot read its manifest.json"
    errors = deps.lock_mismatches(deps.load(deps.DEFAULT_INVENTORY), local)
    assert len(errors) == 1 and errors[0].startswith(expected), errors
    result = run("verify", "--lock", "--local", str(local), "--pool", local.as_uri())
    assert result.returncode == 1 and expected in result.stderr


def test_verify_lock_needs_both_the_lock_and_the_inventory(tmp_path):
    refs = pool_tree(tmp_path / "local", {"zlib": ZLIB_FILES})
    document = deps.load(deps.DEFAULT_INVENTORY)
    lock = tmp_path / "deps.lock.mk"
    lock.write_text(deps.LOCK.read_text(encoding="utf-8").replace(refs["zlib"], "zlib/1.3.1-000000000000"), encoding="utf-8")
    assert deps.lock_mismatches(document, tmp_path / "local", lock=lock) == \
        [f"{refs['zlib']}: not the ref deps.lock.mk and the inventory give for zlib"]
    errors = deps.lock_mismatches(edited(document, "zlib", version="9.9.9"), tmp_path / "local")
    assert errors == [f"{refs['zlib']}: not the ref deps.lock.mk and the inventory give for zlib"]


def subset(*names):
    """The real entries named plus the ones they link (curl links brotli and zstd), so their keys match src/deps.lock.mk."""
    document = copy.deepcopy(deps.load(deps.DEFAULT_INVENTORY))
    entries = {e["name"]: e for e in document["entries"]}
    wanted, pending = set(names), list(names)
    while pending:
        for link in entries[pending.pop()].get("links", []):
            if link not in wanted:
                wanted.add(link)
                pending.append(link)
    document["entries"] = [e for e in document["entries"] if e["name"] in wanted]
    return document


def platform_files(name):
    return {f"{where}/{name}.tar.gz": f"{name} {where}\n".encode() for where in ("sources", "linux/amd64", "windows")}


def tree(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def test_mirror_local_and_pool(tmp_path):
    document = subset("curl", "openssl", "zlib")
    refs = pool_tree(tmp_path / "local", {"curl": platform_files("curl")}, document)
    pool_tree(tmp_path / "pool", {n: platform_files(n) for n in ("brotli", "openssl", "zlib", "zstd")}, document)
    dest = tmp_path / "dest"
    missing = deps.mirror(document, dest, tmp_path / "local", (tmp_path / "pool").as_uri(), "agent", "linux/amd64")
    assert missing == []
    assert tree(dest / refs["curl"]) == tree(tmp_path / "local" / refs["curl"])
    for name in ("brotli", "openssl", "zlib", "zstd"):
        assert tree(dest / refs[name]) == [f"linux/amd64/{name}.tar.gz", "manifest.json", f"sources/{name}.tar.gz"]
        assert (dest / refs[name] / f"sources/{name}.tar.gz").read_bytes() == f"{name} sources\n".encode()
        manifest = json.loads((dest / refs[name] / "manifest.json").read_text())
        assert manifest == json.loads((tmp_path / "pool" / refs[name] / "manifest.json").read_text())


def test_mirror_missing(tmp_path):
    document = subset("curl", "openssl", "zlib")
    refs = pool_tree(tmp_path / "local", {"curl": platform_files("curl")}, document)
    pool_tree(tmp_path / "pool", {n: platform_files(n) for n in ("brotli", "zlib", "zstd")}, document)
    missing = deps.mirror(document, tmp_path / "dest", tmp_path / "local", (tmp_path / "pool").as_uri(), "agent",
                          "linux/amd64")
    assert missing == [refs["openssl"]]


def test_mirror_bad_sha(tmp_path):
    document = subset("curl", "openssl", "zlib")
    refs = pool_tree(tmp_path / "pool", {name: platform_files(name) for name in ("brotli", "curl", "openssl", "zlib")},
                     document)
    (tmp_path / "pool" / refs["zlib"] / "sources/zlib.tar.gz").write_bytes(b"tampered\n")
    with pytest.raises(ValueError, match="sha256 differs from its manifest"):
        deps.mirror(document, tmp_path / "dest", None, (tmp_path / "pool").as_uri(), "agent", "linux/amd64")


def test_mirror_target_filter(tmp_path):
    document, pool = deps.load(deps.DEFAULT_INVENTORY), tmp_path.as_uri()
    entries = {e["name"]: e for e in document["entries"]}

    def names(target, platform):
        return {rel.split("/")[0] for rel in deps.mirror(document, tmp_path / "dest", None, pool, target, platform)}

    agent = names("agent", "linux/amd64")
    assert agent == {n for n, e in entries.items() if "agent" in e["targets"] and "linux" in e["platforms"]}
    assert "curl" in agent and not {"rocksdb", "cpython"} & agent
    assert "cpython" in names("manager", "linux/amd64")
    windows = names("winagent", "windows")
    assert windows and all("windows" in entries[n]["platforms"] and "agent" in entries[n]["targets"] for n in windows)


def test_smoke_build_uses_pool():
    text = (HERE.parent / "smoke_build.sh").read_text(encoding="utf-8")
    assert 'DEPS_POOL_URL="file://${DEPS_DIR}/pool"' in text
    assert "exit 1" not in text[:text.index('make -C "${SRC_DIR}" deps')]


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("env,deps_args,build_args", [
    ({}, [], []),
    ({"SOURCES_ONLY": "yes"}, ["EXTERNAL_SRC_ONLY=yes"], []),
    ({"DEBUG": "yes"}, ["DEBUG=yes"], ["DEBUG=yes"]),
    ({"SOURCES_ONLY": "yes", "DEBUG": "yes"}, ["EXTERNAL_SRC_ONLY=yes", "DEBUG=yes"], ["DEBUG=yes"]),
], ids=["default", "sources", "debug", "both"])
def test_smoke_build_args(env, deps_args, build_args, tmp_path):
    bin_dir, calls = tmp_path / "bin", tmp_path / "calls"
    bin_dir.mkdir()
    (bin_dir / "make").write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> {calls}\n')
    (bin_dir / "make").chmod(0o755)
    (tmp_path / "deps/pool").mkdir(parents=True)
    environ = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "BUILD_TARGET": "agent", "DEPS_DIR": str(tmp_path / "deps"),
               "WAZUH_SRC": str(tmp_path / "src"), "JOBS": "2", **env}
    result = subprocess.run(["bash", str(HERE.parent / "smoke_build.sh")], env=environ, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    src = tmp_path / "src/src"
    external = [" ".join([f"-j2 -C {src} build-external TARGET=agent", *build_args])] if "SOURCES_ONLY" in env else []
    assert calls.read_text().splitlines() == [
        " ".join([f"-C {src} deps TARGET=agent DEPS_POOL_URL=file://{tmp_path / 'deps'}/pool", *deps_args]),
        *external,
        " ".join([f"-j2 -C {src} TARGET=agent", *build_args])]


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("lines,rc", [
    (["[smoke] building the dependencies of 'agent' from sources", "-- built zlib",
      "[smoke] building 'agent' from source", "-- Using precompiled zlib library"], 0),
    (["[smoke] building the dependencies of 'agent' from sources", "-- Using precompiled zlib library",
      "[smoke] building 'agent' from source"], 1),
    (["[smoke] building 'agent' from source"], 1),
], ids=["product-phase-only", "dependency-phase", "no-phase"])
def test_smoke_sources_check(lines, rc, tmp_path):
    job = jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))["smoke-sources"]
    run = next(step["run"] for step in job_steps(job) if step["run"] and "Using precompiled" in step["run"])
    run = run.replace("${{ matrix.target }}", "agent").replace("${{ matrix.architecture }}", "amd64")
    (tmp_path / "smoke-logs").mkdir()
    (tmp_path / "smoke-logs/smoke-sources-agent-amd64.log").write_text("\n".join(lines) + "\n")
    assert subprocess.run(["bash", "-e", "-c", run], cwd=tmp_path, capture_output=True).returncode == rc


TOOL_LISTS = re.compile(r"^[ \t]*((?:APT|YUM|BREW)_TOOLS=.*\n)", re.M)


def tool_lists(text):
    """{APT_TOOLS|YUM_TOOLS|BREW_TOOLS: [package, ...]} as bash leaves them after every assignment of a script."""
    script = "".join(TOOL_LISTS.findall(text)) + 'printf "%s=%s\\n" APT_TOOLS "$APT_TOOLS" YUM_TOOLS "$YUM_TOOLS" BREW_TOOLS "$BREW_TOOLS"\n'
    result = subprocess.run([shutil.which("bash"), "-c", script], capture_output=True, text=True, check=True, env={})
    return {k: v.split() for k, _, v in (line.partition("=") for line in result.stdout.splitlines()) if v}


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_smoke_build_prepares_like_the_legs():
    """smoke-sources builds the dependencies in the same builder images as the legs, so it needs their tooling."""
    smoke = (HERE.parent / "smoke_build.sh").read_text(encoding="utf-8")
    legs = (HERE.parent / "build_external.sh").read_text(encoding="utf-8")
    assert sorted(tool_lists(smoke)["YUM_TOOLS"]) == sorted(tool_lists(legs)["YUM_TOOLS"])
    for line in ('export EXPAT_CFLAGS="-I/usr/include"', 'export EXPAT_LIBS="-lexpat"',
                 'export CC_FOR_BUILD="${CC:-gcc}"', 'export CXX_FOR_BUILD="${CXX:-g++}"',
                 "if [ -f /usr/include/expat.h ] && ! pkg-config --exists expat 2>/dev/null; then"):
        assert line in legs and line in smoke, line
    prepare = smoke.index('if [ "${SOURCES_ONLY}" = "yes" ]; then\n    # The builder images')
    assert prepare < smoke.index('make -C "${SRC_DIR}" deps')


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_smoke_build_stops_when_the_dependencies_fail(tmp_path):
    bin_dir, calls = tmp_path / "bin", tmp_path / "calls"
    bin_dir.mkdir()
    (bin_dir / "make").write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> {calls}\ncase "$*" in *build-external*) exit 3 ;; esac\n')
    (bin_dir / "make").chmod(0o755)
    (tmp_path / "deps/pool").mkdir(parents=True)
    environ = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "BUILD_TARGET": "manager", "DEPS_DIR": str(tmp_path / "deps"),
               "WAZUH_SRC": str(tmp_path / "src"), "JOBS": "2", "SOURCES_ONLY": "yes"}
    result = subprocess.run(["bash", str(HERE.parent / "smoke_build.sh")], env=environ, capture_output=True, text=True)
    assert result.returncode == 3 and "build of the dependencies of 'server' failed" in result.stderr
    assert [c.split()[-2:] for c in calls.read_text().splitlines()][1:] == [["build-external", "TARGET=server"]]


def spec_path(spec):
    return spec.partition("#")[0]


def copy_key_paths(dest):
    """A tree with only the files deps.key_paths() names: keys() must not need anything else."""
    for rel in deps.key_paths():
        src, dst = deps.REPO / rel, Path(dest) / rel
        if rel.endswith("/**"):
            shutil.copytree(src.parent, dst.parent)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)


@pytest.fixture
def key_repo(tmp_path):
    copy_key_paths(tmp_path)
    return tmp_path, copy.deepcopy(deps.load(deps.DEFAULT_INVENTORY))


def changed(before, after):
    return {name for name in before if before[name][0] != after[name][0]}


def with_dependents(document, names):
    """`names` plus every entry that links one of them, transitively."""
    result = set(names)
    while True:
        more = {e["name"] for e in document["entries"] if set(e.get("links", [])) & result} - result
        if not more:
            return result
        result |= more


def edited(document, name, **fields):
    result = copy.deepcopy(document)
    for e in result["entries"]:
        if e["name"] == name:
            e.update(fields)
    return result


def append_byte(path):
    with open(path, "ab") as handle:
        handle.write(b"x")


def recipe_files(repo):
    specs = set(deps.SOURCE_RECIPE) | set(deps.BUILD_RECIPE) | {s for own in deps.OWN_RECIPE.values() for s in own}
    for rel in sorted({spec_path(s) for s in specs}):
        path = Path(repo) / rel
        yield from sorted(p for p in path.parent.rglob("*") if p.is_file()) if rel.endswith("/**") else [path]


def test_key_deterministic(key_repo):
    repo, document = key_repo
    reference = deps.keys(document, deps.REPO)
    entries = {e["name"]: e for e in document["entries"]}
    expected = sorted(f"{deps.ref(entries[n], k)} {h}" for n, (k, h) in reference.items())
    assert len(expected) == 50
    for seed in ("1", "2"):
        result = subprocess.run([sys.executable, str(SCRIPT), "key"], capture_output=True, text=True, cwd=repo,
                                env=dict(os.environ, PYTHONHASHSEED=seed))
        assert result.returncode == 0, result.stderr
        assert sorted(result.stdout.splitlines()) == expected
    for path in recipe_files(repo):
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert deps.keys(document, repo) == reference


@pytest.mark.parametrize("field", ["version", "upstream_sha256", "targets", "platforms"])
def test_key_own_inputs(field, key_repo):
    repo, document = key_repo
    zlib = next(e for e in document["entries"] if e["name"] == "zlib")
    value = {"version": "9.9.9", "upstream_sha256": "b" * 64,
             "targets": [t for t in zlib["targets"] if t != "agent"],
             "platforms": [p for p in zlib["platforms"] if p != "windows"]}[field]
    assert value != zlib[field]
    before = deps.keys(document, repo)
    after = deps.keys(edited(document, "zlib", **{field: value}), repo)
    assert changed(before, after) == {"zlib", "curl", "date", "rpm", "cpython"}


def test_key_patch_and_overlay(key_repo):
    repo, document = key_repo
    rxcpp = next(e for e in document["entries"] if e["name"] == "RxCpp")
    before = deps.keys(document, repo)
    append_byte(repo / "packages/externals/patches" / rxcpp["patches"][0])
    after = deps.keys(document, repo)
    assert changed(before, after) == {"RxCpp"}
    append_byte(next(p for p in (repo / "packages/externals/overlay/popt").rglob("*") if p.is_file()))
    expected = with_dependents(document, {"popt"})
    assert "rpm" in expected
    assert changed(after, deps.keys(document, repo)) == expected


@pytest.mark.parametrize("edit", ["chmod", "crlf"])
def test_key_overlay_bytes_and_mode(edit, key_repo):
    repo, document = key_repo
    path = next(p for p in (repo / "packages/externals/overlay/popt").rglob("*") if p.is_file())
    before = deps.keys(document, repo)
    if edit == "chmod":
        path.chmod(path.stat().st_mode | 0o755)
    else:
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    assert changed(before, deps.keys(document, repo)) == with_dependents(document, {"popt"})


def test_key_patch_crlf_ignored(key_repo):
    repo, document = key_repo
    patch = repo / "packages/externals/patches" / next(e for e in document["entries"] if e["name"] == "RxCpp")["patches"][0]
    before = deps.keys(document, repo)
    patch.write_bytes(patch.read_bytes().replace(b"\n", b"\r\n"))
    assert changed(before, deps.keys(document, repo)) == set()


def test_key_flattened_values(key_repo, monkeypatch):
    repo, document = key_repo
    before = deps.keys(document, repo)
    strip = deps.FLAT_COLUMNS["EXT_STRIP"]
    monkeypatch.setitem(deps.FLAT_COLUMNS, "EXT_STRIP", lambda e: str(int(strip(e)) + 1) if e["name"] == "zlib" else strip(e))
    assert changed(before, deps.keys(document, repo)) == with_dependents(document, {"zlib"})
    monkeypatch.setitem(deps.FLAT_COLUMNS, "EXT_STRIP", strip)
    monkeypatch.setitem(deps.FLAT_COLUMNS, "EXT_URL", lambda e: "https://mirror.example.com/x")
    assert changed(before, deps.keys(document, repo)) == set()


def edit_spec(repo, spec):
    """Edit a file, or the n-th block (`file#marker:n`, first by default) of a marked file."""
    if "#" in spec:
        rel, _, marker = spec.partition("#")
        marker, _, nth = marker.partition(":")
        path = repo / rel
        parts = path.read_text(encoding="utf-8").split(f"# {marker}: end")
        index = int(nth or 0)
        assert len(parts) > index + 1, spec
        parts[index] += "set(EDITED 1)\n"
        path.write_text(f"# {marker}: end".join(parts), encoding="utf-8")
    else:
        append_byte(repo / spec)


def edit_external_block(repo, name, line="set(EDITED 1)"):
    """Add a line, or a comment line, inside the `# deps-entry <name>` block of the copied src/external/CMakeLists.txt."""
    path = repo / deps.EXTERNAL_CMAKE
    text = path.read_text(encoding="utf-8")
    end = f"# deps-entry {name}: end\n"
    assert text.count(end) == 1, name
    path.write_text(text.replace(end, f"{line}\n{end}"), encoding="utf-8")


@pytest.mark.parametrize("block,expected", [
    ("openssl", {"openssl", "curl", "date", "rpm", "cpython"}),
    ("curl", {"curl", "date", "cpython"}),
    ("libwazuhext", {"cpython"}),
    ("googletest", set()),
], ids=["openssl", "curl", "libwazuhext", "not-built"])
def test_key_external_block(block, expected, key_repo):
    """A change inside a library's block changes that library and the ones its `links` reach it from."""
    repo, document = key_repo
    before = deps.keys(document, repo)
    edit_external_block(repo, block)
    assert changed(before, deps.keys(document, repo)) == expected


def test_key_external_outside_the_blocks(key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    path = repo / deps.EXTERNAL_CMAKE
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("include(ExternalProject)\n", "include(ExternalProject)\nset(EDITED 1)\n", 1),
                    encoding="utf-8")
    built = {e["name"] for e in document["entries"] if e.get("built", True)} - deps.NO_BUILD_BLOCK
    assert changed(before, deps.keys(document, repo)) == built


def test_key_external_misnamed_block_stays_outside(key_repo):
    """A block whose name is no inventory entry cannot take its lines out of every key."""
    repo, document = key_repo
    path = repo / deps.EXTERNAL_CMAKE
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("include(ExternalProject)\n",
                                 "include(ExternalProject)\n# deps-entry nosuchlib: begin\n"
                                 "set(X 1)\n# deps-entry nosuchlib: end\n", 1), encoding="utf-8")
    before = deps.keys(document, repo)
    edit_external_block(repo, "nosuchlib")
    built = {e["name"] for e in document["entries"] if e.get("built", True)} - deps.NO_BUILD_BLOCK
    assert changed(before, deps.keys(document, repo)) == built


@pytest.mark.parametrize("text,message", [
    ("# deps-entry zlib: begin\nx\n", "block zlib is not closed"),
    ("# deps-entry zlib: begin\n# deps-entry curl: begin\n", "block curl begins inside block zlib"),
    ("# deps-entry zlib: begin\n# deps-entry zlib: end\n# deps-entry zlib: begin\n# deps-entry zlib: end\n",
     "block zlib appears twice"),
    ("# deps-entry zlib: end\n", "end of block zlib without its begin"),
], ids=["unclosed", "nested", "repeated", "end-without-begin"])
def test_external_blocks_errors(text, message):
    with pytest.raises(ValueError, match=re.escape(message)):
        deps.external_blocks(text)


def test_key_needs_the_block_of_every_built_library(key_repo):
    repo, document = key_repo
    path = repo / deps.EXTERNAL_CMAKE
    path.write_text(re.sub(r"^# deps-entry zstd: (begin|end)\n", "", path.read_text(encoding="utf-8"), flags=re.M),
                    encoding="utf-8")
    with pytest.raises(ValueError, match=re.escape("zstd: no `# deps-entry zstd: begin/end` block")):
        deps.keys(document, repo)


def test_external_blocks_cover_the_file():
    text = (deps.REPO / deps.EXTERNAL_CMAKE).read_text(encoding="utf-8")
    blocks, outside = deps.external_blocks(text)
    unmarked = re.sub(r"^# deps-entry \S+: (begin|end)\n", "", text, flags=re.M)
    assert sorted(unmarked) == sorted(outside + "".join(blocks.values()))
    assert all(block in unmarked for block in blocks.values())
    inventory = deps.load(deps.DEFAULT_INVENTORY)["entries"]
    built = {e["name"] for e in inventory if e.get("built", True)} - deps.NO_BUILD_BLOCK - {"cpython"}
    assert built <= set(blocks) and deps.WAZUHEXT_BLOCK in blocks
    assert set(blocks) - {deps.WAZUHEXT_BLOCK} <= {e["name"] for e in inventory}


@pytest.mark.parametrize("use,links,errors", [
    ("${EXTERNAL_DIR}/openssl/include", ["openssl"], []),
    ("${EXTERNAL_DIR}/openssl/include", [], ["uses openssl, which its `links` do not reach"]),
    ("openssl_ssl", [], ["uses openssl, which its `links` do not reach"])],
    ids=["link-declared", "not-linked", "alias-not-linked"])
def test_external_block_references(tmp_path, use, links, errors):
    cmake = tmp_path / deps.EXTERNAL_CMAKE
    cmake.parent.mkdir(parents=True)
    cmake.write_text(f"# deps-entry curl: begin\nset(X {use})\n# deps-entry curl: end\n"
                     "# deps-entry openssl: begin\n# deps-entry openssl: end\n", encoding="utf-8")
    entries = [{"name": "curl", "links": links}, {"name": "openssl"}]
    assert [e.split(": ", 1)[1] for e in deps._check_external_blocks(entries, tmp_path)] == \
        [f"its block in {deps.EXTERNAL_CMAKE} {m}" for m in errors]


def test_external_block_references_real_file():
    assert deps._check_external_blocks(deps.load(deps.DEFAULT_INVENTORY)["entries"], deps.REPO) == []


@pytest.mark.parametrize("spec", ["packages/externals/build_external.sh#deps-recipe:0",
                                  "packages/externals/build_external.sh#deps-recipe:7",
                                  "packages/externals/generate_external.sh#deps-recipe:1",
                                  "packages/externals/consolidate.sh#deps-recipe"])
def test_key_source_recipe(spec, key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    edit_spec(repo, spec)
    own = set(deps.OWN_RECIPE)
    expected = with_dependents(document, {e["name"] for e in document["entries"]} - own)
    assert "nlohmann" in expected and "libbpf-bootstrap" not in expected
    assert changed(before, deps.keys(document, repo)) == expected


def edit_script_entry_block(repo, rel, name, nth=0, line="EDITED=1"):
    """Add a line inside the n-th `# deps-entry <name>` block of a copied pipeline script."""
    path = repo / rel
    end = f"# deps-entry {name}: end\n"
    parts = path.read_text(encoding="utf-8").split(end)
    assert len(parts) > nth + 1, (rel, name)
    parts[nth] += f"{line}\n"
    path.write_text(end.join(parts), encoding="utf-8")


@pytest.mark.parametrize("name,nth", [("dbus", 0), ("dbus", 1), ("openssl", 0), ("libplist", 1), ("sqlite", 1),
                                      ("cJSON", 0), ("procps", 0)])
def test_key_source_entry_block(name, nth, key_repo):
    # What one library needs from the pipeline scripts changes only its ref and those of the libraries that link it.
    repo, document = key_repo
    before = deps.keys(document, repo)
    edit_script_entry_block(repo, "packages/externals/build_external.sh", name, nth)
    assert changed(before, deps.keys(document, repo)) == with_dependents(document, {name})


def test_key_source_entry_block_inside_recipe_block(key_repo):
    # A library's block nested in a common block still goes into that library's key only.
    repo, document = key_repo
    before = deps.keys(document, repo)
    path = repo / "packages/externals/build_external.sh"
    text = path.read_text(encoding="utf-8")
    end = "# deps-recipe: end\n"
    path.write_text(text.replace(end, "# deps-entry dbus: begin\nEDITED=1\n# deps-entry dbus: end\n" + end, 1),
                    encoding="utf-8")
    assert changed(before, deps.keys(document, repo)) == with_dependents(document, {"dbus"})


def test_key_source_entry_block_comment(key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    edit_script_entry_block(repo, "packages/externals/build_external.sh", "dbus", line="# edited")
    assert changed(before, deps.keys(document, repo)) == set()


@pytest.mark.parametrize("text,match", [
    ("# deps-entry nosuchlib: begin\nX=1\n# deps-entry nosuchlib: end\n", "names no inventory entry"),
    ("# deps-entry dbus: begin\nX=1\n", "is not closed"),
    ("X=1\n# deps-entry dbus: end\n", "without its begin"),
    ("# deps-entry cpython: begin\nX=1\n# deps-entry cpython: end\n", "built by its own script"),
], ids=["unknown", "unclosed", "unopened", "own-recipe"])
def test_key_source_entry_block_errors(text, match, key_repo):
    repo, document = key_repo
    path = repo / "packages/externals/consolidate.sh"
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")
    with pytest.raises(ValueError, match=match):
        deps.keys(document, repo)


@pytest.mark.parametrize("spec", ["src/external/CMakeLists.txt", "src/CMakeLists.txt#deps-recipe",
                                  "src/Makefile#deps-recipe:0", "src/Makefile#deps-recipe:1",
                                  "src/cmake/WazuhExternalFlags.cmake#deps-recipe:0",
                                  "src/cmake/WazuhExternalFlags.cmake#deps-recipe:1",
                                  "KEY_EPOCH"])
def test_key_common_recipe(spec, key_repo, monkeypatch):
    repo, document = key_repo
    before = deps.keys(document, repo)
    if spec == "KEY_EPOCH":
        monkeypatch.setattr(deps, "KEY_EPOCH", deps.KEY_EPOCH + 1)
    else:
        edit_spec(repo, spec)
    built = {e["name"] for e in document["entries"] if e.get("built", True)}
    if spec == "KEY_EPOCH":
        # Raising KEY_EPOCH rebuilds every entry, including the ones without a recipe.
        expected = {e["name"] for e in document["entries"]}
    else:
        expected = built - deps.NO_BUILD_BLOCK
    assert changed(before, deps.keys(document, repo)) == expected


def test_key_platform_recipe(key_repo):
    repo, document = key_repo
    images_path = repo / "packages/externals/builder-images.json"
    before = deps.keys(document, repo)
    images = json.loads(images_path.read_text(encoding="utf-8"))
    images["windows"]["agent"] = "ghcr.io/wazuh/compile_windows_agent_new"
    images["linux"]["manager"]["amd64"] = "ghcr.io/wazuh/pkg_rpm_manager_builder_amd64_new"
    images_path.write_text(json.dumps(images), encoding="utf-8")
    assert changed(before, deps.keys(document, repo)) == set()
    images["darwin"]["xcode"] = "16.2"
    images_path.write_text(json.dumps(images), encoding="utf-8")
    darwin = {e["name"] for e in document["entries"] if e.get("built", True) and "darwin" in e["platforms"]}
    assert darwin and "rocksdb" not in darwin
    assert changed(before, deps.keys(document, repo)) == with_dependents(document, darwin)


@pytest.mark.parametrize("field,value", [("license", "Other"), ("cpe", None), ("notes", "edited"),
                                         ("homepage", "https://example.com/curl"),
                                         ("url", "https://example.com/curl-{version}.tar.gz")])
def test_key_ignores_metadata(field, value, key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    assert changed(before, deps.keys(edited(document, "curl", **{field: value}), repo)) == set()


@pytest.mark.parametrize("name,expected", [
    ("openssl", {"openssl", "curl", "date", "rpm", "cpython"}),
    ("curl", {"curl", "date", "cpython"}),
    ("bzip2", {"bzip2", "rocksdb", "cpython"}),
    ("abseil-cpp", {"abseil-cpp", "re2"}),
])
def test_key_propagation(name, expected, key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    assert changed(before, deps.keys(edited(document, name, version="9.9.9"), repo)) == expected


@pytest.mark.parametrize("rel,old,new", [
    ("src/external/CMakeLists.txt", "include(ExternalProject)\n", "# Copyright (C) Wazuh Inc.\ninclude(ExternalProject)\n  # indented\n"),
    ("src/Makefile", "# deps-recipe: end\n", "\t# a recipe comment\n# deps-recipe: end\n"),
    ("framework/cpython/compile.sh", "\n", "\n# edited\n"),
    ("framework/requirements.txt", "\n", "\n# edited\n"),
    ("packages/externals/build_external.sh", "# deps-recipe: end\n", "    # edited\n# deps-recipe: end\n"),
    ("src/cmake/WazuhExternalFlags.cmake", "\n", "\n# edited\n"),
], ids=["external-cmake", "makefile-block", "compile-sh", "requirements", "source-recipe", "flags-module"])
def test_key_ignores_comment_lines(rel, old, new, key_repo):
    """A whole-line comment, such as a copyright header, gives no new ref."""
    repo, document = key_repo
    before = deps.keys(document, repo)
    path = repo / rel
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    assert changed(before, deps.keys(document, repo)) == set()


def test_key_ignores_comment_in_external_block(key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    edit_external_block(repo, "openssl", line="# edited")
    assert changed(before, deps.keys(document, repo)) == set()


@pytest.mark.parametrize("rel,old,new,expected", [
    ("framework/cpython/compile.sh", "#!/bin/bash\n", "#!/bin/sh\n", {"cpython"}),
    ("src/syscheckd/src/ebpf/src/modern.bpf.c", "\n", "\n#define EDITED 1\n", {"libbpf-bootstrap"}),
    ("src/syscheckd/src/ebpf/src/modern.bpf.c", "\n", "\n// edited\n", {"libbpf-bootstrap"}),
    ("src/Makefile", "# deps-recipe: end\n", "X := 1 # trailing comment\n# deps-recipe: end\n", None),
    ("src/CMakeLists.txt", '  set(CMAKE_CXX_FLAGS_RELEASE "-O3 -s")\n', '  set(CMAKE_CXX_FLAGS_RELEASE "-O2 -s")\n', None),
    ("src/cmake/WazuhExternalFlags.cmake", "set(DEPS_BUILD_TYPE Release)\n", "set(DEPS_BUILD_TYPE MinSizeRel)\n", None),
], ids=["shebang", "c-directive", "c-comment", "trailing-comment", "release-flags", "deps-build-type"])
def test_key_keeps_lines_that_are_not_comments(rel, old, new, expected, key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    path = repo / rel
    text = path.read_text(encoding="utf-8")
    assert text.startswith(old) if old.startswith("#!") else old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    built = {e["name"] for e in document["entries"] if e.get("built", True)} - deps.NO_BUILD_BLOCK
    assert changed(before, deps.keys(document, repo)) == (built if expected is None else expected)


def test_key_patch_comment_line_kept(key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    entry = next(e for e in document["entries"] if e["patches"])
    path = repo / "packages" / "externals" / "patches" / entry["patches"][0]
    path.write_text("# edited\n" + path.read_text(encoding="utf-8"), encoding="utf-8")
    assert entry["name"] in changed(before, deps.keys(document, repo))


@pytest.mark.parametrize("rel,old,new", [
    ("src/CMakeLists.txt", "include_directories(${SRC_FOLDER}/shared_modules/utils)\n",
     "include_directories(${SRC_FOLDER}/shared_modules/utils)\ninclude_directories(${SRC_FOLDER}/shared_modules/new/include)\n"),
    ("src/CMakeLists.txt", "include(WazuhJemalloc)\n", ""),
    ("src/Makefile", "override USE_SELINUX := no\n", "override USE_SELINUX := yes\n"),
    ("src/Makefile", "CMAKE_OPTS+=-DDISABLE_JEMALLOC=ON\n", "CMAKE_OPTS+=-DDISABLE_JEMALLOC=OFF\n"),
    ("packages/externals/build_external.sh", "for var in SHARED_TAR INDEXER_TEMPLATE_FILES WCS_FLAT_FILES; do\n",
     "for var in SHARED_TAR INDEXER_TEMPLATE_FILES WCS_FLAT_FILES MORE_FILES; do\n"),
    ("packages/externals/generate_external.sh", "OUTDIR=\"${WAZUH_PATH}/packages/output_externals\"\n",
     "OUTDIR=\"${WAZUH_PATH}/packages/output\"\n"),
    ("packages/externals/consolidate.sh", "echo \"pool refs:\"\n", "echo \"refs:\"\n"),
    ("src/Makefile", "WAZUH_TEST=-DUNIT_TEST=ON\n", "WAZUH_TEST=-DUNIT_TEST=ON -DEDITED=1\n"),
    ("src/Makefile", "CMAKE_OPTS+=-DTSANITIZE=ON\n", "CMAKE_OPTS+=-DTSANITIZE=ON -DEDITED=1\n"),
    ("src/Makefile", "WAZUH_RELEASE_TYPE=-DCMAKE_BUILD_TYPE=Debug\n", "WAZUH_RELEASE_TYPE=-DCMAKE_BUILD_TYPE=Debug -DEDITED=1\n"),
    ("src/CMakeLists.txt", '  set(CMAKE_CXX_FLAGS_DEBUG "-g -fsanitize=thread")\n',
     '  set(CMAKE_CXX_FLAGS_DEBUG "-g -O1 -fsanitize=thread")\n'),
    ("src/cmake/WazuhExternalFlags.cmake", "  set(DEPS_CFLAGS_LIST -g -O0)\n", "  set(DEPS_CFLAGS_LIST -g -O1)\n"),
    ("src/external/CMakeLists.txt", "  target_compile_definitions(ext_jwt_cpp INTERFACE JWT_DISABLE_PICOJSON)\n",
     "  target_compile_definitions(ext_jwt_cpp INTERFACE JWT_DISABLE_PICOJSON EDITED)\n"),
], ids=["wazuh-include-dir", "jemalloc-module", "selinux", "jemalloc-option", "make-goals", "output-dir",
        "consolidate-listing", "unit-test-option", "sanitizer-option", "debug-build-type", "debug-flags",
        "deps-debug-flags", "header-only-block"])
def test_key_ignores_product_lines_of_the_recipes(rel, old, new, key_repo):
    # Only the `# deps-recipe` blocks reach the external build; the product settings, the pipeline's plumbing, the
    # options of test, Debug and sanitizer builds (never used for the pool) and header-only targets do not.
    repo, document = key_repo
    before = deps.keys(document, repo)
    path = repo / rel
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1
    path.write_text(text.replace(old, new), encoding="utf-8")
    assert changed(before, deps.keys(document, repo)) == set()


def test_key_ignores_unused_cmake_modules(key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    (repo / "src" / "cmake" / "WazuhRpath.cmake").write_text("set(EDITED 1)\n", encoding="utf-8")
    assert changed(before, deps.keys(document, repo)) == set()


@pytest.mark.parametrize("spec,expected", [
    ("framework/cpython/compile.sh", {"cpython"}),
    ("framework/requirements.txt", {"cpython"}),
    ("src/Makefile#cpython-recipe", {"cpython"}),
    ("packages/externals/ebpf/build_ebpf.sh", {"libbpf-bootstrap"}),
    ("src/syscheckd/src/ebpf/src/modern.bpf.c", {"libbpf-bootstrap"}),
    ("packages/externals/runtime/build_gcc_runtime.sh", {"gcc-runtime"}),
    ("framework/cpython/custom/Setup.local", {"cpython"}),
    ("framework/.python-version", {"cpython"}),
])
def test_key_own_recipe(spec, expected, key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    rel, _, marker = spec.partition("#")
    if marker:
        path = repo / rel
        text = path.read_text(encoding="utf-8")
        assert f"# {marker}: end" in text
        path.write_text(text.replace(f"# {marker}: end", f"EDITED := 1\n# {marker}: end"), encoding="utf-8")
    else:
        append_byte(repo / rel)
    assert changed(before, deps.keys(document, repo)) == expected


def test_key_paths_cover(tmp_path):
    document = deps.load(deps.DEFAULT_INVENTORY)
    copy_key_paths(tmp_path)
    assert deps.keys(document, tmp_path) == deps.keys(document, deps.REPO)
    for rel in deps.key_paths():
        if rel.endswith("/**"):
            assert (deps.REPO / rel).parent.is_dir(), rel
        else:
            assert (deps.REPO / rel).is_file(), rel


def test_ref_format():
    document = deps.load(deps.DEFAULT_INVENTORY)
    computed = deps.keys(document)
    for e in document["entries"]:
        pattern = rf"^{re.escape(e['name'])}/{re.escape(e['version'])}-[0-9a-f]{{12}}$"
        assert re.match(pattern, deps.ref(e, computed[e["name"]][0])), e["name"]


@pytest.mark.parametrize("entries,message", [
    ([entry("aaa", links=["nope"])], "aaa: `links` names unknown entry 'nope'"),
    ([entry("aaa", links=["aaa"])], "aaa: `links` names the entry itself"),
    ([entry("aaa", built=False, links=["bbb"]), entry("bbb")], "aaa: an entry with `built: false` has no binary to link"),
    ([entry("aaa", links=["bbb", "bbb"]), entry("bbb")], "aaa: `links` repeats 'bbb'"),
], ids=["unknown", "self", "built-false", "repeated"])
def test_links_errors(entries, message):
    assert message in errors(doc(*entries))


def test_links_cycle():
    document = doc(entry("aaa", links=["bbb"]), entry("bbb", links=["aaa"]))
    assert "aaa: `links` cycle aaa -> bbb -> aaa" in errors(document)
    with pytest.raises(ValueError, match="`links` cycle"):
        deps.keys(document)


def test_links_match_cmake():
    document = copy.deepcopy(deps.load(deps.DEFAULT_INVENTORY))
    assert [e for e in deps.validate(document) if "`links`" in e] == []
    rocksdb = next(e for e in document["entries"] if e["name"] == "rocksdb")
    rocksdb["links"].remove("bzip2")
    assert any(e.startswith("rocksdb:") and "DEPENDS" in e for e in deps.validate(document))


@pytest.mark.parametrize("change", [lambda links: links + ["jemalloc"], lambda links: [l for l in links if l != "openssl"]],
                         ids=["extra", "missing"])
def test_links_cpython_wazuhext(change):
    document = copy.deepcopy(deps.load(deps.DEFAULT_INVENTORY))
    cpython = next(e for e in document["entries"] if e["name"] == "cpython")
    cpython["links"] = sorted(change(cpython["links"]))
    assert any("cpython: `links`" in e and "WAZUHEXT_WHOLE_LIBS" in e for e in deps.validate(document))


def test_lock_roundtrip(tmp_path):
    lock = tmp_path / "deps.lock.mk"
    assert run("lock", "--output", str(lock)).returncode == 0
    first = lock.read_text(encoding="utf-8")
    assert run("lock", "--output", str(lock)).returncode == 0
    assert lock.read_text(encoding="utf-8") == first
    lines = first.splitlines()
    assert len(lines) == 51 and lines[0].startswith("#")
    names = [line.split()[0].removeprefix("DEP_REF_") for line in lines[1:]]
    assert names == sorted(names)


def test_lock_check_stale(tmp_path):
    lock = tmp_path / "deps.lock.mk"
    assert run("lock", "--output", str(lock)).returncode == 0
    assert run("lock", "--check", "--output", str(lock)).returncode == 0
    lines = lock.read_text(encoding="utf-8").splitlines(True)
    lines[1] = lines[1].rstrip("\n") + "0\n"
    lock.write_text("".join(lines), encoding="utf-8")
    result = run("lock", "--check", "--output", str(lock))
    assert result.returncode == 1
    assert lines[1].rstrip("\n") in result.stderr


def test_committed_lock_is_current():
    result = run("lock", "--check")
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(shutil.which("make") is None, reason="needs make")
def test_lock_make_parses(tmp_path):
    lock = tmp_path / "deps.lock.mk"
    assert run("lock", "--output", str(lock)).returncode == 0
    result = subprocess.run(["make", "-f", str(lock), "-p"], capture_output=True, text=True, cwd=tmp_path)
    assert result.returncode in (0, 2), result.stderr
    assert re.search(r"^DEP_REF_libbpf-bootstrap := libbpf-bootstrap/", result.stdout, re.M)
    assert re.search(r"^DEP_REF_curl := curl/", result.stdout, re.M)


def test_builder_images_macos_runners():
    workflow = (deps.REPO / ".github/workflows/5_builderpackage_externals.yml").read_text(encoding="utf-8")
    runners = set(re.findall(r"system: macos,.*runner: ([\w.-]+)", workflow))
    assert runners and runners == set(deps.load(deps.BUILDER_IMAGES)["darwin"]["runners"])


@pytest.mark.parametrize("path,value", [(("linux", "agent", "amd64"), "ghcr.io/wazuh/x:5.0.0"),
                                        (("windows", "agent"), "ghcr.io/wazuh/x@sha256:" + "a" * 64),
                                        (("windows", "agent"), None), (("darwin", "runners"), [])])
def test_builder_images_format(path, value):
    images = copy.deepcopy(deps.load(deps.BUILDER_IMAGES))
    node = images
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    assert deps.check_builder_images(images)
    assert deps.check_builder_images(deps.load(deps.BUILDER_IMAGES)) == []


@pytest.mark.parametrize("text,expected", [
    ("ExternalProject_Add(a_external\n  DEPENDS b_external)\n", {"a": {"b"}}),
    ("ExternalProject_Add(a_external\n  DEPENDS\n  b_external # why\n  ext_c\n  BUILD_COMMAND x)\n", {"a": {"b", "c"}}),
    ("add_custom_target(z_external)\nExternalProject_Add(a_external DEPENDS b_external)\n", {"a": {"b"}}),
])
def test_cmake_links_parser(text, expected):
    assert deps.cmake_links(text)[0] == expected


def test_cmake_links_variable():
    with pytest.raises(ValueError, match="cannot be resolved"):
        deps.cmake_links("ExternalProject_Add(a_external DEPENDS ${DEPS})\n")


def test_validate_builder_images(tmp_path):
    images = tmp_path / "packages/externals/builder-images.json"
    images.parent.mkdir(parents=True)
    images.write_text(json.dumps({"linux": {}}), encoding="utf-8")
    assert any(e.startswith("<builder-images>:") for e in errors(minimal(), repo_root=tmp_path))


@pytest.mark.parametrize("field,value", [("format", "zip"), ("strip", 2)])
def test_key_format_strip(field, value, key_repo):
    repo, document = key_repo
    before = deps.keys(document, repo)
    assert changed(before, deps.keys(edited(document, "nlohmann", **{field: value}), repo)) == {"nlohmann"}


def test_key_binary_crlf_kept(key_repo):
    repo, document = key_repo
    blob = repo / "framework/cpython/custom/blob.bin"
    blob.write_bytes(b"\0\r\n")
    before = deps.keys(document, repo)
    blob.write_bytes(b"\0\n")
    assert changed(before, deps.keys(document, repo)) == {"cpython"}


def test_key_paths_literal():
    assert deps.key_paths() == sorted([
        "framework/.python-version", "framework/cpython/compile.sh", "framework/cpython/custom/**",
        "framework/requirements.txt", "packages/externals/build_external.sh", "packages/externals/builder-images.json",
        "packages/externals/consolidate.sh", "packages/externals/dependencies.json", "packages/externals/ebpf/build_ebpf.sh",
        "packages/externals/generate_external.sh", "packages/externals/overlay/**", "packages/externals/patches/**",
        "packages/externals/runtime/build_gcc_runtime.sh", "src/CMakeLists.txt", "src/Makefile", "src/cmake/WazuhExternalFlags.cmake", "src/external/CMakeLists.txt",
        "src/syscheckd/src/ebpf/src/modern.bpf.c"])


def test_recipe_unpaired_marker(key_repo):
    repo, document = key_repo
    path = repo / "src/Makefile"
    path.write_text(path.read_text(encoding="utf-8").replace("# deps-recipe: begin\n", "", 1), encoding="utf-8")
    with pytest.raises(ValueError, match="matching"):
        deps.keys(document, repo)


@pytest.mark.parametrize("text", ["ExternalProject_Add(a_external DEPENDS sqlite3)\n",
                                  'ExternalProject_Add(a_external DEPENDS "b_external")\n',
                                  "set(WAZUHEXT_WHOLE_LIBS ext_zlib ${MORE})\n"])
def test_cmake_links_unresolved(text):
    with pytest.raises(ValueError, match="cannot be resolved"):
        deps.cmake_links(text)


LOCK_REFS = dict(re.findall(r"^DEP_REF_(\S+) := (\S+)$", (SRC / "deps.lock.mk").read_text(encoding="utf-8"), re.M))
needs_make_pool = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("make", "curl", "gunzip"))
    or (platform.system(), platform.machine()) != ("Linux", "x86_64"), reason="needs make, curl and gunzip on Linux x86_64")


def make_src(tmp_path, pool, *goal_and_extra, dry_run=False, url=None):
    """Run src/Makefile and the real lock from a scratch src/ against a file:// pool, or `url`."""
    src = tmp_path / "src"
    (src / "external").mkdir(parents=True, exist_ok=True)
    for name in ("Makefile", "deps.lock.mk"):
        shutil.copy(SRC / name, src / name)
    args = ["make", "-s"] + (["-n"] if dry_run else []) + ["-C", str(src), *goal_and_extra, f"DEPS_POOL_URL={url or pool.as_uri()}"]
    return subprocess.run(args, capture_output=True, text=True, timeout=60), src / "external"


def pool_entry(pool, name, sources=False, precompiled=False):
    """Publish <name>/FROM, saying which tarball it came from, under the lock's ref of <name>."""
    for wanted, where in ((sources, "sources"), (precompiled, "linux/amd64")):
        if wanted:
            (pool / LOCK_REFS[name] / where).mkdir(parents=True)
            tarball(pool / LOCK_REFS[name] / where / f"{name}.tar.gz", {f"{name}/FROM": where.encode()})


@needs_make_pool
def test_make_pool_precompiled(tmp_path):
    pool_entry(tmp_path / "pool", "cJSON", sources=True, precompiled=True)
    result, external = make_src(tmp_path, tmp_path / "pool", "external/cJSON.tar.gz")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (external / "cJSON" / "FROM").read_text() == "linux/amd64"


@needs_make_pool
def test_make_pool_fallback_sources(tmp_path):
    pool_entry(tmp_path / "pool", "cJSON", sources=True)
    result, external = make_src(tmp_path, tmp_path / "pool", "external/cJSON.tar.gz")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (external / "cJSON" / "FROM").read_text() == "sources"
    assert [p.name for p in external.iterdir()] == ["cJSON"]
    assert "[!]" not in result.stdout + result.stderr


@needs_make_pool
@pytest.mark.parametrize("answer,warning", [(404, None), (403, None), (503, "could not be downloaded (curl exit 22, HTTP 503)"),
                                            ("html", "is not a valid archive")])
def test_make_pool_reports_a_precompiled_it_cannot_use(tmp_path, answer, warning):
    """A missing precompiled tarball falls back to sources quietly; a server error or a broken archive says so."""
    import http.server
    pool = tmp_path / "pool"
    pool_entry(pool, "cJSON", sources=True)
    precompiled = f"/{LOCK_REFS['cJSON']}/linux/amd64/cJSON.tar.gz"

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(pool), **kwargs)

        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path != precompiled:
                return super().do_GET()
            body = b"<html>error</html>" if answer == "html" else b""
            self.send_response(200 if answer == "html" else answer)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, url = serve(Handler)
    try:
        result, external = make_src(tmp_path, pool, "external/cJSON.tar.gz", url=url)
    finally:
        server.shutdown()
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert (external / "cJSON" / "FROM").read_text() == "sources"
    assert sorted(p.name for p in external.iterdir()) == ["cJSON"]
    if warning:
        assert f"[!] Precompiled cJSON {warning}" in output
    else:
        assert "[!]" not in output


@needs_make_pool
def test_make_pool_broken_precompiled_keeps_an_existing_tree(tmp_path):
    pool = tmp_path / "pool"
    pool_entry(pool, "cJSON", sources=True)
    (pool / LOCK_REFS["cJSON"] / "linux/amd64").mkdir(parents=True)
    (pool / LOCK_REFS["cJSON"] / "linux/amd64/cJSON.tar.gz").write_bytes(b"not a tarball")
    (tmp_path / "src/external/cJSON").mkdir(parents=True)
    (tmp_path / "src/external/cJSON/local").write_text("kept")
    result, external = make_src(tmp_path, pool, "external/cJSON.tar.gz")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "[!] Precompiled cJSON is not a valid archive" in result.stdout + result.stderr
    assert (external / "cJSON/local").read_text() == "kept"


@needs_make_pool
def test_make_pool_precompiled_failing_partway_removes_the_tree(tmp_path):
    # A gzip whose tar breaks after writing a file: the tree is half overwritten, so it goes and the sources come back.
    pool = tmp_path / "pool"
    pool_entry(pool, "cJSON", sources=True)
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        data = b"x" * 4096
        info = tarfile.TarInfo("cJSON/PARTIAL")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    (pool / LOCK_REFS["cJSON"] / "linux/amd64").mkdir(parents=True)
    (pool / LOCK_REFS["cJSON"] / "linux/amd64/cJSON.tar.gz").write_bytes(gzip.compress(payload.getvalue()[:1024]))
    (tmp_path / "src/external/cJSON").mkdir(parents=True)
    (tmp_path / "src/external/cJSON/local").write_text("stale")
    result, external = make_src(tmp_path, pool, "external/cJSON.tar.gz")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "[!] Precompiled cJSON is not a valid archive" in result.stdout + result.stderr
    assert (external / "cJSON" / "FROM").read_text() == "sources"
    assert not (external / "cJSON/local").exists()


@needs_make_pool
@pytest.mark.parametrize("extra", [(), ("EXTERNAL_SRC_ONLY=yes",)])
def test_make_pool_missing(extra, tmp_path):
    (tmp_path / "pool").mkdir()
    result, external = make_src(tmp_path, tmp_path / "pool", "external/cJSON.tar.gz", *extra)
    assert result.returncode != 0 and "Dependency cJSON failed installation" in result.stdout + result.stderr
    assert not list(external.glob("cJSON*"))


@needs_make_pool
def test_make_pool_no_ref(tmp_path):
    pool_entry(tmp_path / "pool", "cJSON", sources=True)
    result, _ = make_src(tmp_path, tmp_path / "pool", "external/cJSON.tar.gz", "DEP_REF_cJSON=")
    assert result.returncode != 0 and "cJSON: no DEP_REF_cJSON in deps.lock.mk" in result.stderr


@needs_make_pool
def test_make_pool_cpython_tzdata_urls(tmp_path):
    pool = tmp_path / "pool"
    result, _ = make_src(tmp_path, pool, "external/cpython.tar.gz", "external/tzdata.tar.gz", dry_run=True)
    assert result.returncode == 0, result.stderr
    for url in (f"{LOCK_REFS['cpython']}/sources/cpython_x86_64.tar.gz", f"{LOCK_REFS['cpython']}/linux/amd64/cpython.tar.gz",
                f"{LOCK_REFS['tzdata']}/sources/tzdata.tar.gz"):
        assert f"{pool.as_uri()}/{url}" in result.stdout


@needs_make_pool
def test_make_src_only_skips_libbpf(tmp_path):
    (tmp_path / "pool").mkdir()
    result, external = make_src(tmp_path, tmp_path / "pool", "external/libbpf-bootstrap.tar.gz", "TARGET=agent",
                                "EXTERNAL_SRC_ONLY=yes")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Dependency libbpf-bootstrap skipped: it has no sources" in result.stdout
    assert not list(external.iterdir())
    dry, _ = make_src(tmp_path, tmp_path / "pool", "external/libbpf-bootstrap.tar.gz", "TARGET=agent",
                      "EXTERNAL_SRC_ONLY=yes", dry_run=True)
    assert LOCK_REFS["libbpf-bootstrap"] not in dry.stdout


@needs_make_pool
def test_make_libbpf_precompiled_unchanged(tmp_path):
    pool = tmp_path / "pool"
    result, _ = make_src(tmp_path, pool, "external/libbpf-bootstrap.tar.gz", "TARGET=agent", dry_run=True)
    assert result.returncode == 0, result.stderr
    assert f"{pool.as_uri()}/{LOCK_REFS['libbpf-bootstrap']}/linux/amd64/libbpf-bootstrap.tar.gz" in result.stdout


def gcc_runtime_ref(pool, glibcxx="GLIBCXX_3.4.33"):
    """Publish a gcc-runtime whose libstdc++.so.6 names `glibcxx` as its newest version."""
    where = pool / LOCK_REFS["gcc-runtime"] / "linux/amd64"
    where.mkdir(parents=True)
    tarball(where / "gcc-runtime.tar.gz", {"gcc-runtime/libstdc++.so.6": f"\0GLIBCXX_3.4\0GLIBCXX_3.4.9\0{glibcxx}\0".encode(),
                                           "gcc-runtime/libgcc_s.so.1": b"gcc_s"})


@needs_make_pool
def test_make_gcc_runtime(tmp_path):
    pool = tmp_path / "pool"
    gcc_runtime_ref(pool)
    result, external = make_src(tmp_path, pool, "external/gcc-runtime.tar.gz", "TARGET=manager")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Dependency gcc-runtime installed successfully" in result.stdout
    assert [p.name for p in external.iterdir()] == ["gcc-runtime"]
    assert sorted(p.name for p in (external / "gcc-runtime").iterdir()) == ["libgcc_s.so.1", "libstdc++.so.6"]
    again, _ = make_src(tmp_path, tmp_path / "nowhere", "external/gcc-runtime.tar.gz", "TARGET=manager")
    assert again.returncode == 0 and again.stdout == "", again.stdout + again.stderr
    assert "gcc-runtime" in run_make_print(tmp_path, "EXTERNAL_RES", "TARGET=manager").split()
    assert "gcc-runtime" not in run_make_print(tmp_path, "EXTERNAL_RES", "TARGET=agent").split()


@needs_make_pool
def test_make_gcc_runtime_not_published(tmp_path):
    """Like every precompiled tarball, it never fails `make deps`: the build goes on with the runtime of the host."""
    (tmp_path / "pool").mkdir()
    result, external = make_src(tmp_path, tmp_path / "pool", "external/gcc-runtime.tar.gz", "TARGET=manager")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "[!] Dependency gcc-runtime is not available for linux/amd64" in result.stdout
    assert not list(external.iterdir())


@needs_make_pool
def test_make_src_only_skips_gcc_runtime(tmp_path):
    pool = tmp_path / "pool"
    gcc_runtime_ref(pool)
    result, external = make_src(tmp_path, pool, "external/gcc-runtime.tar.gz", "TARGET=manager", "EXTERNAL_SRC_ONLY=yes")
    assert result.returncode == 0 and result.stdout == "", result.stdout + result.stderr
    assert not list(external.iterdir())


def run_make_print(tmp_path, variable, *extra, path=None):
    env = dict(os.environ, PATH=f"{path}:{os.environ['PATH']}") if path else None
    result = subprocess.run(["make", "-s", "-C", str(tmp_path / "src"), f"print-{variable}", *extra],
                            capture_output=True, text=True, timeout=60, env=env)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@needs_make_pool
@pytest.mark.parametrize("host,target,used", [
    ("GLIBCXX_3.4.29", "manager", True), ("GLIBCXX_3.4.9", "manager", True), ("GLIBCXX_3.4.33", "manager", False),
    ("GLIBCXX_3.4.34", "manager", False), ("GLIBCXX_3.4.29", "agent", False), ("GLIBCXX_3.4.29", "server", True)])
def test_make_gcc_runtime_only_over_an_older_host(host, target, used, tmp_path):
    """The delivered runtime is linked and installed only where the libstdc++ of the host compiler is older."""
    pool = tmp_path / "pool"
    gcc_runtime_ref(pool)
    result, external = make_src(tmp_path, pool, "external/gcc-runtime.tar.gz", "TARGET=manager")
    assert result.returncode == 0, result.stdout + result.stderr
    host_dir = tmp_path / "host"
    host_dir.mkdir()
    (host_dir / "libstdc++.so.6").write_bytes(f"\0GLIBCXX_3.4\0{host}\0GLIBCXX_3.4.10\0".encode())
    (host_dir / "libgcc_s.so.1").write_bytes(b"host gcc_s")
    bin_dir = fake_tools(tmp_path / "bin", {"g++": f'echo {shlex.quote(str(host_dir))}/"${{1#--print-file-name=}}"'})
    values = {name: run_make_print(tmp_path, name, f"TARGET={target}", "LDFLAGS=-g", path=bin_dir)
              for name in ("USE_GCC_RUNTIME", "libstdc++_path", "libgcc_s_path", "LDFLAGS")}
    where = external / "gcc-runtime" if used else host_dir
    assert values == {"USE_GCC_RUNTIME": "yes" if used else "", "libstdc++_path": str(where / "libstdc++.so.6"),
                      "libgcc_s_path": str(where / "libgcc_s.so.1"),
                      "LDFLAGS": f"-L{external / 'gcc-runtime'} -g" if used else "-g"}
    # A sub-make reads the Makefile again with the exported value: the directory is not added twice.
    nested = run_make_print(tmp_path, "LDFLAGS", f"TARGET={target}", f"LDFLAGS={values['LDFLAGS']}", path=bin_dir)
    assert nested == values["LDFLAGS"]


def test_gcc_runtime_version_pin(tmp_path):
    script = tmp_path / "packages/externals/runtime/build_gcc_runtime.sh"
    script.parent.mkdir(parents=True)
    script.write_text('#!/bin/sh\nGCC_VERSION="14.2.0"\n')
    result = errors(doc(entry("gcc-runtime", version="14.3.0")), repo_root=tmp_path)
    assert result == ["gcc-runtime: `version` is '14.3.0' but packages/externals/runtime/build_gcc_runtime.sh pins '14.2.0'"]
    assert errors(doc(entry("gcc-runtime", version="14.2.0")), repo_root=tmp_path) == []
    real = next(e for e in deps.load(deps.DEFAULT_INVENTORY)["entries"] if e["name"] == "gcc-runtime")
    assert f'GCC_VERSION="{real["version"]}"' in (deps.REPO / "packages/externals/runtime/build_gcc_runtime.sh").read_text()


def geo_export(tmp_path, indent=2):
    """A file:// Cloud manifest and the two gzipped databases it lists; indent 2 is the layout the Cloud serves."""
    cloud = tmp_path / "cloud"
    cloud.mkdir()
    listed = {"generated_at": 1796125343}
    for key, name in (("asn", "ASN"), ("city", "City")):
        gz = cloud / f"GeoLite2-{name}_1.mmdb.gz"
        gz.write_bytes(gzip.compress(name.encode()))
        listed[key] = {"md5": hashlib.md5(gz.read_bytes()).hexdigest(), "url": gz.as_uri()}
    (cloud / "manifest.json").write_text(json.dumps(listed, indent=indent, sort_keys=True))
    return cloud / "manifest.json"


def make_geo_db(tmp_path, manifest):
    """Run the geo_db rule without the retries of FETCH_CURL, which wait ten seconds on a missing manifest."""
    return make_src(tmp_path, tmp_path / "pool", "external/geo_db/manifest.json",
                    f"GEO_DB_MANIFEST_URL={manifest.as_uri()}", "FETCH_CURL=curl -fsS -o")


LAYOUTS = pytest.mark.parametrize("indent", [2, None], ids=["indented", "one-line"])


@needs_make_pool
@LAYOUTS
def test_make_geo_db(indent, tmp_path):
    manifest = geo_export(tmp_path, indent)
    result, external = make_geo_db(tmp_path, manifest)
    assert result.returncode == 0, result.stdout + result.stderr
    written = json.dumps(json.loads(manifest.read_text()), indent=2, sort_keys=True) + "\n"
    assert {p.name: p.read_bytes() for p in (external / "geo_db").iterdir()} == {
        "GeoLite2-ASN.mmdb": b"ASN", "GeoLite2-City.mmdb": b"City", "manifest.json": written.encode()}


@needs_make_pool
@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("script,variable", [("src/init/inst-functions.sh", "MANIFEST_FILE"),
                                             ("src/engine/standalone/generate_package.sh", "manifest_file")])
@LAYOUTS
def test_installers_read_the_manifest_make_writes(indent, script, variable, tmp_path):
    manifest = geo_export(tmp_path, indent)
    result, external = make_geo_db(tmp_path, manifest)
    assert result.returncode == 0, result.stdout + result.stderr
    reads = re.findall(r"^\s*((?:asn_md5|city_md5|generated_at)=\$\(grep .*\))\s*$",
                       (deps.REPO / script).read_text(encoding="utf-8"), re.M | re.I)
    assert len(reads) == 3, reads
    names = " ".join("${%s}" % read.split("=")[0] for read in reads)
    read = subprocess.run(["bash", "-c", f'{variable}="$1"; {"; ".join(reads)}; echo "{names}"', "_",
                           str(external / "geo_db" / "manifest.json")], capture_output=True, text=True, check=True)
    listed = json.loads(manifest.read_text())
    assert read.stdout.split() == [listed["asn"]["md5"], listed["city"]["md5"], "1796125343"]


@needs_make_pool
def test_make_geo_db_takes_generated_at_from_the_top_level(tmp_path):
    manifest = geo_export(tmp_path)
    listed = json.loads(manifest.read_text())
    manifest.write_text(json.dumps({"generated_at": listed["generated_at"], "city": listed["city"],
                                    "asn": dict(listed["asn"], inner={"deeper": {}}, generated_at=7)}))
    result, external = make_geo_db(tmp_path, manifest)
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads((external / "geo_db" / "manifest.json").read_text()) == listed


@needs_make_pool
def test_make_geo_db_removes_the_databases_when_the_manifest_cannot_be_written(tmp_path):
    manifest = geo_export(tmp_path)
    (tmp_path / "src" / "external" / "geo_db" / "manifest.json.new").mkdir(parents=True)
    result, external = make_geo_db(tmp_path, manifest)
    assert result.returncode != 0 and "Failed to download geo_db" in result.stderr
    assert [p.name for p in (external / "geo_db").iterdir()] == ["manifest.json.new"]


@needs_make_pool
@pytest.mark.parametrize("broken", ["manifest", "database", "md5", "md5-escape", "field", "generated_at", "generated_at-decimal"])
def test_make_geo_db_fails_and_leaves_no_directory(broken, tmp_path):
    manifest = geo_export(tmp_path)
    if broken == "manifest":
        manifest.unlink()
    elif broken == "database":
        (manifest.parent / "GeoLite2-City_1.mmdb.gz").unlink()
    elif broken == "md5":
        (manifest.parent / "GeoLite2-City_1.mmdb.gz").write_bytes(gzip.compress(b"other"))
    elif broken == "md5-escape":
        # An `echo` that reads escapes turns this md5 into two lines, and md5sum accepts the second.
        manifest.write_text(manifest.read_text().replace('"md5": "', '"md5": "zz\\n'))
    elif broken == "field":
        manifest.write_text(manifest.read_text().replace('"url"', '"link"'))
    elif broken == "generated_at":
        manifest.write_text(manifest.read_text().replace('"generated_at"', '"generated"'))
    else:
        manifest.write_text(manifest.read_text().replace("1796125343", "1796125343.9"))
    result, external = make_geo_db(tmp_path, manifest)
    assert result.returncode != 0 and "Failed to download geo_db" in result.stderr
    assert not (external / "geo_db").exists()


@needs_make_pool
@pytest.mark.parametrize("target,first", [("manager", True), ("agent", False)])
def test_make_deps_downloads_geo_db_first_and_for_the_manager_only(target, first, tmp_path):
    result, _ = make_src(tmp_path, tmp_path / "pool", "deps", f"TARGET={target}", dry_run=True)
    assert result.returncode == 0, result.stderr
    downloads = re.findall(r"Downloading dependency (\S+)", result.stdout)
    assert ("geo_db" in downloads) is first and (downloads[0] == "geo_db") is first


def pool_mirror(root, **inputs_hash):
    """A file:// pool with the manifest.json of every ref the inventory keys; `name=None` leaves one out."""
    document = deps.load(deps.DEFAULT_INVENTORY)
    computed = deps.keys(document)
    entries = {e["name"]: e for e in document["entries"]}
    for name, (key, digest) in computed.items():
        digest = inputs_hash.get(name, digest)
        if digest is not None:
            where = root / deps.ref(entries[name], key)
            where.mkdir(parents=True)
            (where / "manifest.json").write_text(json.dumps({"inputs_hash": digest}))
    return document, root.as_uri()


@pytest.mark.parametrize("override,expected", [({}, None), ({"curl": None}, "is not published"),
                                               ({"curl": "0" * 64}, "inputs_hash differs")], ids=["ok", "missing", "hash"])
def test_pool_check(override, expected, tmp_path):
    document, pool = pool_mirror(tmp_path, **override)
    assert len(document["entries"]) == 50
    result = deps.pool_check(document, pool)
    if expected is None:
        assert result == []
    else:
        assert len(result) == 1 and result[0].startswith("curl: ") and expected in result[0]


def test_pool_check_cli(tmp_path):
    _, pool = pool_mirror(tmp_path, zlib=None)
    result = run("pool-check", "--pool", pool)
    assert result.returncode == 1 and "zlib:" in result.stderr


WORKFLOWS = deps.REPO / ".github/workflows"
EXTERNALS_WORKFLOW = WORKFLOWS / "5_builderpackage_externals.yml"
LOCK_WORKFLOW = WORKFLOWS / "5_codequality_externals.yml"


def covered(rel, patterns):
    return any(rel.startswith(p[:-2]) if p.endswith("/**") else fnmatch.fnmatch(rel, p) for p in patterns)


def paths_blocks(text):
    """The items of every `paths:` list of a workflow, unquoted."""
    blocks, lines = [], text.splitlines()
    for i, line in enumerate(lines):
        key = re.match(r"^( *)paths:\s*$", line)
        if not key:
            continue
        items = []
        for nxt in lines[i + 1:]:
            if not nxt.strip() or nxt.lstrip().startswith("#"):
                continue
            item = re.match(r"""^( *)- *(['"]?)(.*?)\2\s*(?:#.*)?$""", nxt)
            if not item or len(item.group(1)) < len(key.group(1)):
                break
            items.append(item.group(3))
        blocks.append(items)
    return blocks


def jobs(text):
    body = text[re.search(r"^jobs:\n", text, re.M).end():]
    return dict(re.findall(r"^  ([\w-]+):\n((?:(?:    .*|)\n)*)", body, re.M))


def job_steps(job):
    """Each step of a job as {"name", "if", "uses", "run", "text"}."""
    steps_block = job[re.search(r"^    steps:\n", job, re.M).end():]
    steps = []
    for text in re.split(r"^(?=      - )", steps_block, flags=re.M)[1:]:
        text = "        " + text[8:]
        fields = {key: (m.group(1).strip() if (m := re.search(rf"^        {key}: (.*)$", text, re.M)) else None)
                  for key in ("name", "if", "uses", "run")}
        if fields["run"] == "|":
            body = re.search(r"^        run: \|\n((?:(?: {10}.*|)\n)*)", text, re.M).group(1)
            fields["run"] = "\n".join(line[10:] for line in body.splitlines()) + "\n"
        fields["text"] = text
        steps.append(fields)
    return steps


def job_needs(job):
    needs = re.search(r"^    needs: \[?([^\]\n]*)\]?$", job, re.M)
    return [n.strip() for n in needs.group(1).split(",")] if needs else []


def test_scan_covers_every_target():
    """The daily scan takes the agent and the manager dependencies of each branch in one SBOM."""
    text = (WORKFLOWS / "5_codeanalysis_externals-vulns.yml").read_text(encoding="utf-8")
    calls = re.findall(r"^\s*\$deps sbom (.*)$", text, re.M)
    assert len(calls) == 2 and all("--target" not in call for call in calls)
    assert any("--inventory branch/packages/externals/dependencies.json" in call for call in calls)
    assert any("--manifest branch/src/external_dependencies.json" in call for call in calls)
    assert "elif [ -f branch/src/external_dependencies.json ]; then" in text
    # Both read the packages the pinned setuptools vendors.
    assert all("$vendored" in call for call in calls)
    assert 'vendored="--vendored $(ls vendored/setuptools-*.whl)"' in text


COMPILE_CPYTHON = deps.REPO / "framework" / "cpython" / "compile.sh"


def run_download_cpython(tmp_path, sha256):
    """Run download_cpython() of compile.sh with a curl that serves a local release tarball."""
    root = tmp_path / "root"
    (root / "packages" / "externals").mkdir(parents=True)
    entry = {"name": "cpython", "version": "3.12.14", "revision": "v3.12.14", "upstream_sha256": sha256,
             "url": "https://github.com/python/cpython/archive/refs/tags/v{version}.tar.gz"}
    (root / "packages" / "externals" / "dependencies.json").write_text(json.dumps({"entries": [entry]}))
    tarball = tmp_path / "release.tar.gz"
    # mtime=0: two calls must build the same bytes, or a call that crosses a second gets another sha256.
    with gzip.GzipFile(tarball, "wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as archive:
        info = tarfile.TarInfo("cpython-3.12.14/README.rst")
        archive.addfile(info, io.BytesIO(b""))
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "curl").write_text(f'#!/bin/sh\nwhile [ "$1" != "-o" ]; do shift; done\ncp {shlex.quote(str(tarball))} "$2"\n')
    (fake / "curl").chmod(0o755)
    body = subprocess.run(["sed", "-n", "/^download_cpython() {/,/^}/p", str(COMPILE_CPYTHON)],
                          capture_output=True, text=True, check=True).stdout
    assert body
    script = f"set -e\nWAZUH_ROOT_DIR={shlex.quote(str(root))}\nCPYTHON_DIR=$WAZUH_ROOT_DIR/src/external/cpython\n{body}\ndownload_cpython\n"
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                            env={**os.environ, "PATH": f"{fake}:{os.environ['PATH']}"}, timeout=60)
    return result, root / "src" / "external" / "cpython", hashlib.sha256(tarball.read_bytes()).hexdigest()


@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="needs sha256sum")
def test_compile_cpython_checks_the_release_sha256(tmp_path):
    # A tag can move: the sources must be the release tarball the inventory pins.
    result, _, digest = run_download_cpython(tmp_path / "bad", "0" * 64)
    assert result.returncode != 0 and "sha256 mismatch" in result.stderr
    result, cpython, _ = run_download_cpython(tmp_path / "good", digest)
    assert result.returncode == 0, result.stderr
    assert (cpython / "README.rst").is_file()


def test_sources_of_own_recipes_are_not_cloned_from_tags():
    # cpython and libbpf come from the inventory URL, checked against upstream_sha256.
    compile_sh = COMPILE_CPYTHON.read_text(encoding="utf-8")
    ebpf = (HERE.parent / "ebpf" / "build_ebpf.sh").read_text(encoding="utf-8")
    assert "github.com/python/cpython.git" not in compile_sh and "upstream_sha256" in compile_sh
    assert "github.com/libbpf/libbpf.git" not in ebpf and "upstream_sha256" in ebpf
    assert 'sha256sum "${TMP}/libbpf.tar.gz"' in ebpf


def test_build_workflow_paths():
    blocks = paths_blocks(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))
    assert len(blocks) == 1, "the workflow needs one pull_request paths list"
    required = deps.key_paths() + ["src/deps.lock.mk", EXTERNALS_WORKFLOW.relative_to(deps.REPO).as_posix()]
    assert [rel for rel in required if not covered(rel, blocks[0])] == []
    # The scripts and actions the jobs run trigger it too, not only the key paths.
    text = EXTERNALS_WORKFLOW.read_text(encoding="utf-8")
    scripts = sorted(set(re.findall(r"packages/externals/[\w/.-]+\.(?:sh|py)", text)))
    actions = sorted(set(re.findall(r"uses: \./(\.github/actions/[\w-]+)", text)))
    assert scripts and actions
    assert [rel for rel in scripts + [f"{a}/action.yml" for a in actions] if not covered(rel, blocks[0])] == []
    assert "!packages/externals/tests/**" in blocks[0]


def test_lock_workflow_paths():
    text = LOCK_WORKFLOW.read_text(encoding="utf-8")
    trigger = re.search(r"^on:\n  pull_request:\n    types: \[([^\]]*)\]\n", text, re.M)
    assert trigger and "ready_for_review" in [t.strip() for t in trigger.group(1).split(",")]
    blocks = paths_blocks(text)
    assert len(blocks) == 1, "the workflow needs one pull_request paths list"
    # The workflows the tool tests check run them too.
    checked = [w.relative_to(deps.REPO).as_posix() for w in (LOCK_WORKFLOW, EXTERNALS_WORKFLOW, WORKFLOWS / "5_codeanalysis_externals-vulns.yml")]
    required = deps.key_paths() + ["src/deps.lock.mk"] + checked
    assert [rel for rel in required if not covered(rel, blocks[0])] == []
    assert not covered("src/foo.c", blocks[0])
    steps = [step for job in jobs(text).values() for step in job_steps(job)]
    for command in ("deps.py lock --check", "deps.py pool-check", "deps.py check"):
        assert [step for step in steps if step["run"] and command in step["run"]], command
    assert not (WORKFLOWS / "5_codequality_externals-drift.yml").exists()


def test_lock_workflow_checks_notices_after_the_pool():
    # The notices read the license files of the published refs, so they are checked only once pool-check passes,
    # and on the precompiled tree, whose cpython.tar.gz is the installed interpreter they list.
    text = LOCK_WORKFLOW.read_text(encoding="utf-8")
    assert all(covered(rel, paths_blocks(text)[0]) for rel in
               ("THIRD-PARTY-NOTICES", "packages/externals/third-party-notices/generate.py",
                "packages/externals/third-party-notices/components.json"))
    runs = [step["run"] or "" for job in jobs(text).values() for step in job_steps(job)]
    pool = next(i for i, run in enumerate(runs) if "deps.py pool-check" in run)
    make = next(i for i, run in enumerate(runs) if re.search(r"\bmake -C src deps TARGET=manager\b", run))
    notices = next(i for i, run in enumerate(runs) if "generate.py check --external src/external" in run)
    assert pool < make < notices
    assert "EXTERNAL_SRC_ONLY" not in runs[make]


def test_workflows_run_on_drafts():
    # A draft PR builds and publishes its refs, so the rest of the CI finds them once it is ready for review.
    for workflow in (EXTERNALS_WORKFLOW, LOCK_WORKFLOW):
        assert "pull_request.draft" not in workflow.read_text(encoding="utf-8"), workflow.name


def test_workflows_filter_lock():
    missing = [path.name for path in sorted(WORKFLOWS.glob("*.yml"))
               for block in paths_blocks(path.read_text(encoding="utf-8"))
               if "src/Makefile" in block and "src/deps.lock.mk" not in block]
    assert missing == []


def docker_commands(run_body):
    return re.findall(r"docker run(?:[^\n]*\\\n)*[^\n]*", run_body)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_workflow_images_by_version_tag(tmp_path):
    text = EXTERNALS_WORKFLOW.read_text(encoding="utf-8")
    assert [s for s in ("pull_image_from_ghcr.sh", "docker_image_tag", "deps_version") if s in text.lower()] == []
    docker_jobs = 0
    for name, job in jobs(text).items():
        steps = job_steps(job)
        runs_docker = [i for i, step in enumerate(steps)
                       if step["run"] and ("docker " in step["run"] or "generate_external.sh" in step["run"])]
        for step in steps:
            for command in docker_commands(step["run"] or ""):
                assert re.search(r'"[^"]+:\$\{BUILDER_TAG\}"', command) and "ghcr.io" not in command, (name, command)
        if not runs_docker:
            continue
        docker_jobs += 1
        pulls = [i for i, step in enumerate(steps) if step["run"] and "pull_builder_image.sh" in step["run"]]
        assert pulls and pulls[0] < runs_docker[0], name
    assert docker_jobs == 5
    for name in ("cpython", "gcc-runtime"):
        assert f'echo "image: ${{BUILDER_IMAGE}}" >> "${{out}}/toolchain/{name}-${{{{ matrix.architecture }}}}.txt"' in jobs(text)[name]

    repository = run("builder-image", "linux", "manager", "amd64").stdout.strip()
    image = f"{repository}:{json.loads((deps.REPO / 'VERSION.json').read_text())['version']}"
    digest = f"{repository}@sha256:" + "e" * 64
    other = "ghcr.io/wazuh/pkg_rpm_agent_builder_amd64@sha256:" + "f" * 64
    for inspected, ok in ((f"{other}\n{digest}", True), (other, False), ("", False)):
        log = tmp_path / "docker.log"
        log.unlink(missing_ok=True)
        bin_dir = fake_tools(tmp_path / "bin", {"docker": f'echo "$*" >> {shlex.quote(str(log))}; cat > /dev/null; '
                                                          f'[ "$1" != image ] || printf "%s\\n" {shlex.quote(inspected)}'})
        github_env = tmp_path / "github_env"
        github_env.write_text("EARLIER=1\n")
        result = subprocess.run(["bash", str(HERE.parent / "pull_builder_image.sh"), "pkg_rpm_manager_builder_amd64",
                                 "linux", "manager", "amd64"], capture_output=True, text=True, timeout=60,
                                env=dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", GHCR_TOKEN="token",
                                         GITHUB_ACTOR="actor", GITHUB_ENV=str(github_env)))
        pulled = ["login ghcr.io -u actor --password-stdin", f"pull {image}",
                  f"image inspect --format {{{{range .RepoDigests}}}}{{{{println .}}}}{{{{end}}}} {image}"]
        if not ok:
            assert result.returncode != 0 and "has no registry digest" in result.stderr
            assert log.read_text().splitlines() == pulled and github_env.read_text() == "EARLIER=1\n"
            continue
        assert result.returncode == 0, result.stdout + result.stderr
        assert log.read_text().splitlines() == pulled + [f"tag {image} pkg_rpm_manager_builder_amd64:{'e' * 12}"]
        assert github_env.read_text() == f"EARLIER=1\nBUILDER_TAG={'e' * 12}\nBUILDER_IMAGE={digest}\n"


def test_job_conditions_honour_cancel():
    # always() in a job condition survives a cancel: a publish waiting for approval then holds the queue.
    text = EXTERNALS_WORKFLOW.read_text(encoding="utf-8")
    conditions = re.findall(r"^    if: (>-\n(?:      .*\n)+|.*\n)", text, re.M)
    assert len(conditions) >= 7
    assert not [c for c in conditions if "always()" in c]


def test_publish_gated():
    workflow = jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))
    publish = workflow["publish"]
    # A skipped build-ebpf or cpython (their refs already exist) must not skip publish: the condition
    # starts with !cancelled() and names the result of every job it waits for.
    condition = " ".join(re.search(r"^    if: >-\n((?:      .*\n)+)", publish, re.M).group(1).split())
    assert condition.startswith("${{ !cancelled() && vars.DEPS_POOL_PUBLISH == 'true'")
    for need in ("pool", "smoke-build", "smoke-sources"):
        assert f"needs.{need}.result == 'success'" in condition
    assert re.search(r"^    environment: deps-publish$", publish, re.M)
    assert re.search(r"^    concurrency:\n(?:      .*\n)*?      cancel-in-progress: false$", publish, re.M)
    assert re.search(r"^    concurrency:\n(?:      .*\n)*?      queue: max$", publish, re.M)
    assert {"smoke-build", "smoke-sources"} <= set(job_needs(publish))
    steps = job_steps(publish)
    role = [i for i, step in enumerate(steps) if (step["uses"] or "").startswith("aws-actions/configure-aws-credentials")]
    downloads = [i for i, step in enumerate(steps) if re.search(r"/download_(s3_artifact|package)$", step["uses"] or "")]
    assert len(role) == 1 and downloads and max(downloads) < role[0]
    checks = [i for i, step in enumerate(steps) if step["run"] and "deps.py verify --lock" in step["run"]]
    assert len(checks) == 1 and checks[0] < role[0]
    assert job_needs(workflow["verify"]) == ["pool", "publish"]
    assert re.search(r"^    if: \$\{\{ !cancelled\(\) && needs\.publish\.result == 'success' \}\}$", workflow["verify"], re.M)


def smoke_build_matrix():
    job = jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))["smoke-build"]
    return job, [dict(re.findall(r"(\w+): ([^,}]+?)\s*(?=,|\})", line))
                 for line in re.findall(r"^          - (\{.*\})$", job, re.M)]


def test_smoke_build_macos_entries():
    _, matrix = smoke_build_matrix()
    macos = [e for e in matrix if e.get("system") == "macos"]
    assert [(e["architecture"], e["runner"], e["target"], e["platform"]) for e in macos] == [
        ("macos-intel64", "macos-15-large", "agent", "darwin/amd64"), ("macos-arm64", "macos-15", "agent", "darwin/aarch64")]
    legs = jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))["build-externals"]
    leg_runners = {leg: runner for runner, leg in re.findall(r"system: macos, .*runner: ([\w-]+), +leg: ([\w-]+),", legs)}
    assert {e["architecture"]: e["runner"] for e in macos} == leg_runners
    images = json.loads((HERE.parent / "builder-images.json").read_text(encoding="utf-8"))
    assert sorted(leg_runners.values()) == sorted(images["darwin"]["runners"])


def test_smoke_build_entries_have_unique_names():
    """The job name and the log artifact are <target>-<architecture>: two entries must not share them."""
    _, matrix = smoke_build_matrix()
    names = [f'{e["target"]}-{e["architecture"]}' for e in matrix]
    assert len(names) == 7 and len(set(names)) == len(names)


def test_smoke_build_macos_step():
    job, _ = smoke_build_matrix()
    steps = job_steps(job)
    docker = [s for s in steps if s["run"] and ("docker run" in s["run"] or "pull_builder_image.sh" in s["run"])]
    assert len(docker) == 2 and all(s["if"] == "matrix.system != 'macos'" for s in docker)
    macos = [s for s in steps if s["if"] == "matrix.system == 'macos'"]
    assert len(macos) == 1
    run = macos[0]["run"]
    assert "bash packages/macos/generate_wazuh_packages.sh -i" in run and "xcode-select" not in run
    assert '--target agent --platform "${{ matrix.platform }}"' in run
    assert 'JOBS="$(sysctl -n hw.ncpu)"' in run and "bash packages/externals/smoke_build.sh" in run
    assert "env:" not in macos[0]["text"] and re.search(r"^DYLD_FORCE_FLAT_NAMESPACE=1 BUILD_TARGET=agent ", run, re.M)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("line,recompiled", [
    ("[  7%] Building C object external/CMakeFiles/ext_cjson.dir/cJSON/cJSON.c.o", True),
    ("[ 50%] Building C object external/CMakeFiles/wazuhext.dir/wazuhext.c.o", False),
    ("[ 12%] Performing build step for 'zlib_external'", True),
], ids=["pattern-b", "wazuhext", "external-project"])
def test_smoke_build_analysis(line, recompiled, tmp_path):
    # A pool whose precompiled archives the build does not pick up must not reach publish.
    job, _ = smoke_build_matrix()
    run = next(s["run"] for s in job_steps(job) if s["name"] == "Analyze dependency usage")
    run = run.replace("${{ matrix.target }}", "agent").replace("${{ matrix.architecture }}", "arm64")
    (tmp_path / "smoke-logs").mkdir()
    (tmp_path / "smoke-logs/smoke-build-agent-arm64.log").write_text(f"-- Using precompiled zlib library\n{line}\n")
    result = subprocess.run(["bash", "-e", "-c", run], cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == int(recompiled)
    assert ("::error::one or more external dependencies" in result.stdout) == recompiled


def test_smoke_sources_job():
    job = jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))["smoke-sources"]
    matrix = re.findall(r"^          - \{ architecture: (\w+), runner: \S+, target: (\w+), +image: (\S+) \}$", job, re.M)
    assert matrix == [("amd64", "agent", "pkg_rpm_agent_builder_amd64"), ("amd64", "manager", "pkg_rpm_manager_builder_amd64")]
    assert job_needs(job) == ["check", "pool"]
    build = next(step["run"] for step in job_steps(job) if step["run"] and "smoke_build.sh" in step["run"])
    mirror = re.search(r"deps\.py mirror (?:.*\\\n)*.*\n", build).group(0)
    assert "--local consolidated-deps/pool" in mirror and "--platform" not in mirror
    prune = "find smoke-deps/pool -mindepth 3 -maxdepth 3 ! -name sources ! -name manifest.json -exec rm -rf {} +"
    assert build.index(mirror) < build.index(prune) < build.index("docker run")
    assert '-e SOURCES_ONLY="yes"' in build and '-e DEBUG="yes"' in build
    assert not re.search(r"SANITIZE", job)
    check = next(step for step in job_steps(job) if step["run"] and "Using precompiled" in step["run"])
    assert check["if"] is None
    assert re.search(r"if grep -nE 'Using precompiled' <<<\"\$\{phase\}\"; then\n(?:.*\n)*?\s+exit 1\n", check["run"])
    assert re.search(r'if \[ -z "\$\{phase\}" \]; then\n(?:.*\n)*?\s+exit 1\n', check["run"])


def test_publish_job_passes_the_pull_request():
    step = next(s for s in job_steps(jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))["publish"])
                if s["run"] and "publish_pool.sh" in s["run"])
    assert re.search(r"^          PUBLISH_PULL_REQUEST: \$\{\{ github\.event\.pull_request\.number \}\}$", step["text"], re.M)
    assert re.search(r"^          PUBLISH_COMMIT: \$\{\{ github\.event\.pull_request\.head\.sha \|\| github\.sha \}\}$",
                     step["text"], re.M)


def test_pool_new_sealed_between_jobs():
    workflow = jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))
    assert re.search(r"^    outputs:\n      sha256: \$\{\{ steps\.merge\.outputs\.sha256 \}\}$", workflow["pool"], re.M)
    for name in ("smoke-build", "smoke-sources", "publish", "verify"):
        assert "pool" in job_needs(workflow[name]), name
        runs = [step["run"] for step in job_steps(workflow[name]) if step["run"] and "tar -xzf" in step["run"]]
        assert runs and all(re.search(r'echo "\$\{\{ needs\.pool\.outputs\.sha256 \}\}  (\S+)" \| (?:sha256sum|shasum -a 256) -c -\n(?:.*\n)*?.*tar -xzf \1 ', run)
                            for run in runs), name


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_build_workflow_plan_outputs(tmp_path):
    check = jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))["check"]
    outputs = re.search(r"^    outputs:\n((?:      .*\n)+)", check, re.M).group(1)
    assert dict(re.findall(r"^      (\w+): \$\{\{ steps\.plan\.outputs\.(\w+) \}\}$", outputs, re.M)) == \
        {name: name for name in ("missing", "legs", "ebpf", "cpython", "runtime")}
    body = next(step["run"] for step in job_steps(check) if step["name"] == "Plan the refs to build")
    bin_dir = fake_tools(tmp_path / "bin", {"python3": 'echo "${PLAN}"'})
    for plan, legs, ebpf, cpython, runtime in (("", "false", "false", "false", "false"),
                                               ("curl date cpython", "true", "false", "true", "false"),
                                               ("cpython libbpf-bootstrap", "false", "true", "true", "false"),
                                               ("gcc-runtime", "false", "false", "false", "true"),
                                               ("gcc-runtime zlib", "true", "false", "false", "true")):
        output = tmp_path / "github_output"
        output.write_text("")
        result = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=20,
                                env=dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", PLAN=plan,
                                         GITHUB_OUTPUT=str(output)))
        assert result.returncode == 0, result.stderr
        assert output.read_text().splitlines() == [f"missing={plan}", f"legs={legs}", f"ebpf={ebpf}",
                                                   f"cpython={cpython}", f"runtime={runtime}"], plan


@needs_make_pool
def test_make_pool_http_404(tmp_path):
    """Over HTTP a missing tarball is a 404 page, which must not be saved as the tarball."""
    import functools
    import http.server
    import threading
    pool = tmp_path / "pool"
    pool.mkdir()

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(pool)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        result, external = make_src(tmp_path, pool, "external/cJSON.tar.gz", url=url)
        assert result.returncode != 0 and "Dependency cJSON failed installation" in result.stdout + result.stderr
        assert not list(external.glob("cJSON*"))
        pool_entry(pool, "cJSON", sources=True)
        result, external = make_src(tmp_path, pool, "external/cJSON.tar.gz", url=url)
        assert result.returncode == 0, result.stdout + result.stderr
        assert (external / "cJSON" / "FROM").read_text() == "sources"
        assert [p.name for p in external.iterdir()] == ["cJSON"]
    finally:
        server.shutdown()


@needs_make_pool
@pytest.mark.parametrize("extra", [(), ("PYTHON_SOURCE=yes",), ("EXTERNAL_SRC_ONLY=yes",)])
def test_make_pool_cpython_branches(extra, tmp_path):
    """Each cpython rule fetches its sources from the cpython ref and fails loudly without them."""
    (tmp_path / "pool").mkdir()
    result, _ = make_src(tmp_path, tmp_path / "pool", "external/cpython.tar.gz", *extra, dry_run=True)
    assert f"{(tmp_path / 'pool').as_uri()}/{LOCK_REFS['cpython']}/sources/cpython_x86_64.tar.gz" in result.stdout
    result, external = make_src(tmp_path, tmp_path / "pool", "external/cpython.tar.gz", *extra)
    assert result.returncode != 0 and "Dependency cpython failed installation" in result.stdout + result.stderr
    assert not list(external.glob("cpython*"))


def serve(handler_cls):
    import http.server
    import threading
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_pool_check_http(tmp_path, monkeypatch):
    """403 (how CloudFront answers a missing key) is `not published`; 5xx is retried, then an error."""
    import http.server
    document = deps.load(deps.DEFAULT_INVENTORY)
    computed = deps.keys(document)
    entries = {e["name"]: e for e in document["entries"]}
    paths = {f"/{deps.ref(entries[n], k)}/manifest.json": n for n, (k, _) in computed.items()}
    hits = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            name = paths.get(self.path)
            hits[name] = hits.get(name, 0) + 1
            if name == "curl":
                self.send_response(403)
                self.end_headers()
            elif name == "zlib":
                self.send_response(503)
                self.end_headers()
            else:
                body = json.dumps({"inputs_hash": computed[name][1]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    monkeypatch.setattr(deps.time, "sleep", lambda seconds: None)
    server, url = serve(Handler)
    try:
        errors = deps.pool_check(document, url)
    finally:
        server.shutdown()
    assert [e.split(":")[0] for e in errors] == ["curl", "zlib"]
    assert "is not published" in errors[0] and "cannot read" in errors[1]
    assert hits["curl"] == 1 and hits["zlib"] == 4


def keyed_refs(document=None):
    """{name: ref} as deps.keys() computes them for this tree, which is what src/deps.lock.mk holds when fresh."""
    document = document or deps.load(deps.DEFAULT_INVENTORY)
    entries = {e["name"]: e for e in document["entries"]}
    return {name: deps.ref(entries[name], key) for name, (key, _) in deps.keys(document).items()}


def pool_files(pool, files):
    for rel, content in files.items():
        (pool / rel).parent.mkdir(parents=True, exist_ok=True)
        (pool / rel).write_bytes(content)


def test_manifest_pool(tmp_path):
    document, refs = deps.load(deps.DEFAULT_INVENTORY), keyed_refs()
    pool_files(tmp_path, {f"{refs['curl']}/sources/curl.tar.gz": b"s", f"{refs['curl']}/linux/amd64/curl.tar.gz": b"b",
                          f"{refs['nlohmann']}/sources/nlohmann.tar.gz": b"n"})
    assert deps.manifest_pool(document, tmp_path, "c" * 40, "123", run_platforms=["linux/amd64"]) == []
    result = json.loads((tmp_path / refs["curl"] / "manifest.json").read_text())
    assert (result["schema"], result["ref"], result["inputs_hash"]) == (2, refs["curl"], deps.keys(document)["curl"][1])
    assert result["links"] == {"brotli": refs["brotli"], "openssl": refs["openssl"], "zlib": refs["zlib"],
                              "zstd": refs["zstd"]}
    assert result["files"] == {"linux/amd64/curl.tar.gz": hashlib.sha256(b"b").hexdigest(),
                               "sources/curl.tar.gz": hashlib.sha256(b"s").hexdigest()}
    assert (result["wazuh_commit"], result["workflow_run"], result["entry"]["name"]) == ("c" * 40, "123", "curl")
    assert (tmp_path / refs["nlohmann"] / "manifest.json").is_file()
    # A second run must not list the manifests it wrote.
    assert deps.manifest_pool(document, tmp_path, run_platforms=["linux/amd64"]) == []
    assert "manifest.json" not in json.loads((tmp_path / refs["curl"] / "manifest.json").read_text())["files"]


@pytest.mark.parametrize("name,files,platforms,expected", [
    ("curl", ["sources"], ["linux/amd64"], ["curl: no linux/amd64 tarball"]),
    ("curl", ["sources", "linux/amd64"], ["linux/amd64", "windows"], ["curl: no windows tarball"]),
    ("curl", ["linux/amd64"], ["linux/amd64"], ["curl: no sources/"]),
    ("nlohmann", ["sources", "linux/amd64"], deps.ALL_POOL_PLATFORMS, ["nlohmann: `built: false`, but it has linux/amd64"]),
    # bzip2 is not compiled for Windows (`binaries`), so a run that built windows does not require it.
    ("bzip2", ["sources", "linux/amd64"], ["linux/amd64", "windows"], []),
], ids=["no-platform-tarball", "every-run-platform", "no-sources", "unbuilt-with-platform", "binaries-exception"])
def test_manifest_pool_contents(name, files, platforms, expected, tmp_path):
    ref = keyed_refs()[name]
    pool_files(tmp_path, {f"{ref}/{where}/{name}.tar.gz": b"x" for where in files})
    assert deps.manifest_pool(deps.load(deps.DEFAULT_INVENTORY), tmp_path, run_platforms=platforms) == expected
    assert (tmp_path / ref / "manifest.json").exists() == (not expected)


def test_manifest_pool_unknown_ref(tmp_path):
    pool_files(tmp_path, {"curl/0.0.0-deadbeef/sources/curl.tar.gz": b"s"})
    result = deps.manifest_pool(deps.load(deps.DEFAULT_INVENTORY), tmp_path)
    assert len(result) == 1 and "curl/0.0.0-deadbeef" in result[0]
    assert not (tmp_path / "curl/0.0.0-deadbeef/manifest.json").exists()


def test_plan_cli(tmp_path):
    _, pool = pool_mirror(tmp_path / "a", curl=None, date=None)
    result = run("plan", "--pool", pool)
    assert (result.returncode, result.stdout) == (0, "curl date\n"), result.stderr
    _, pool = pool_mirror(tmp_path / "b", curl=None, zlib="0" * 64)
    result = run("plan", "--pool", pool)
    assert result.returncode == 1 and "zlib" in result.stderr and result.stdout == ""


GENERATE_EXTERNAL = HERE.parent / "generate_external.sh"
needs_zip = pytest.mark.skipif(not all(shutil.which(tool) for tool in ("bash", "zip", "unzip")),
                               reason="needs bash, zip and unzip")


def zip_file(path, members):
    with zipfile.ZipFile(path, "w") as archive:
        for member, content in members.items():
            archive.writestr(member, content)


def generate_pack(tmp_path, zips, toolchain=None, env=None):
    """Run only the pack step of generate_external.sh over external_artifacts/<zip> on an rpm-amd64 manager leg."""
    artifacts = tmp_path / "out" / "external_artifacts"
    artifacts.mkdir(parents=True)
    for name, members in zips.items():
        zip_file(artifacts / name, members)
    if toolchain is not None:
        (artifacts / "toolchain.txt").write_text(toolchain)
    body = subprocess.run(["sed", "-n", "/# Re-pack the per-dep zips/,$p", str(GENERATE_EXTERNAL)],
                          capture_output=True, text=True, check=True).stdout
    assert body, f"no pack step in {GENERATE_EXTERNAL}"
    script = tmp_path / "pack.sh"
    script.write_text(f"set -e\nSYSTEM=rpm ARCHITECTURE=amd64 TARGET=manager OUTDIR={shlex.quote(str(tmp_path / 'out'))} "
                      f"WAZUH_PATH={shlex.quote(str(deps.REPO))}\n" + body)
    return subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=60,
                          env=None if env is None else {**os.environ, **env}), tmp_path / "out"


@needs_zip
def test_generate_pack_pool_layout(tmp_path):
    image = "ghcr.io/wazuh/pkg_rpm_manager_builder_amd64@sha256:" + "e" * 64
    result, out = generate_pack(tmp_path, {"curl_src.zip": {"curl/a.c": "c"},
                                           "curl_rpm_amd64.zip": {"curl/lib/.libs/libcurl.a": "a"},
                                           "rocksdb_rpm_amd64.zip": {"rocksdb/a.c": "c"}},
                                toolchain="leg: rpm-amd64-manager\ncmake: cmake version 3.31.6\n",
                                env={"BUILDER_IMAGE": image})
    assert result.returncode == 0, result.stdout + result.stderr
    curl = out / "pool" / LOCK_REFS["curl"]
    with tarfile.open(curl / "sources" / "curl.tar.gz") as archive:
        assert archive.getnames() == ["curl", "curl/a.c"]
    with tarfile.open(curl / "linux" / "amd64" / "curl.tar.gz") as archive:
        assert "curl/lib/.libs/libcurl.a" in archive.getnames()
    assert not list((out / "pool").rglob("linux/amd64/rocksdb.tar.gz"))
    with tarfile.open(out / "externals-rpm-amd64-manager.tar.gz") as archive:
        names = archive.getnames()
        toolchain = archive.extractfile("toolchain/rpm-amd64-manager.txt").read()
    assert f"pool/{LOCK_REFS['curl']}/linux/amd64/curl.tar.gz" in names
    assert all(n.startswith(("pool", "toolchain")) for n in names)
    assert toolchain == f"leg: rpm-amd64-manager\ncmake: cmake version 3.31.6\nimage: {image}\n".encode()


@needs_zip
@pytest.mark.skipif(shutil.which("gtar") is not None, reason="needs a host without gtar")
def test_generate_pack_needs_gtar_on_macos(tmp_path):
    # BSD tar adds AppleDouble ._* entries that would reach the pool.
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "uname").write_text("#!/bin/sh\necho Darwin\n")
    (fake / "uname").chmod(0o755)
    result, out = generate_pack(tmp_path, {"curl_src.zip": {"curl/a.c": "c"}},
                                env={"PATH": f"{fake}:{os.environ['PATH']}"})
    assert result.returncode != 0 and "GNU tar (gtar) is required on macOS" in result.stderr
    assert not (out / "pool").exists()


@needs_zip
def test_generate_pack_unknown_dep(tmp_path):
    result, _ = generate_pack(tmp_path, {"nosuch_src.zip": {"nosuch/a.c": "c"}})
    assert result.returncode != 0 and "no DEP_REF_nosuch" in result.stderr


@needs_zip
def test_generate_pack_nothing_built(tmp_path):
    result, out = generate_pack(tmp_path, {})
    assert result.returncode == 0, result.stderr
    assert tarfile.open(out / "externals-rpm-amd64-manager.tar.gz").getnames() == ["pool", "toolchain"]


@pytest.fixture
def consolidate_repo(tmp_path):
    """A scratch tree with consolidate.sh, deps.py and a lock regenerated from it, so refs and keys agree."""
    repo = tmp_path / "repo"
    copy_key_paths(repo)
    for name in ("deps.py", "consolidate.sh"):
        shutil.copy(HERE.parent / name, repo / "packages" / "externals" / name)
    (repo / "src").mkdir(exist_ok=True)
    result = subprocess.run([sys.executable, str(repo / "packages/externals/deps.py"), "lock"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    refs = dict(re.findall(r"^DEP_REF_(\S+) := (\S+)$", (repo / "src/deps.lock.mk").read_text(encoding="utf-8"), re.M))
    return repo, refs


def leg_tarball(path, files):
    path.parent.mkdir(parents=True, exist_ok=True)
    return tarball(path, {f"pool/{rel}": content for rel, content in files.items()})


def consolidate(repo, tmp_path):
    return subprocess.run(["bash", str(repo / "packages/externals/consolidate.sh"), str(tmp_path / "legs"),
                           str(tmp_path / "ebpf"), str(tmp_path / "out")], capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_consolidate_merge(consolidate_repo, tmp_path):
    repo, refs = consolidate_repo
    curl = refs["curl"]
    for target in ("manager", "agent"):
        platform_tar = tarball(tmp_path / f"{target}-curl.tar.gz", {"curl/lib/libcurl.a": target.encode()}).read_bytes()
        files = {f"{curl}/sources/curl.tar.gz": f"sources-{target}".encode(), f"{curl}/linux/amd64/curl.tar.gz": platform_tar}
        if target == "agent":
            files.update({f"{refs['zlib']}/sources/zlib.tar.gz": b"z", f"{refs['zlib']}/linux/amd64/zlib.tar.gz": b"za"})
        leg_tarball(tmp_path / "legs" / target / f"externals-rpm-amd64-{target}.tar.gz", files)
    for arch in ("amd64", "aarch64"):
        (tmp_path / "ebpf" / arch).mkdir(parents=True)
        tarball(tmp_path / "ebpf" / arch / "libbpf-bootstrap.tar.gz", {"libbpf-bootstrap/x.o": arch.encode()})
    result = consolidate(repo, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    pool = tmp_path / "out" / "pool"
    assert (pool / curl / "sources/curl.tar.gz").read_bytes() == b"sources-manager"
    with tarfile.open(pool / curl / "linux/amd64/curl.tar.gz") as archive:
        assert archive.extractfile("curl/lib/libcurl.a").read() == b"agent"
    for arch in ("amd64", "aarch64"):
        assert (pool / refs["libbpf-bootstrap"] / f"linux/{arch}/libbpf-bootstrap.tar.gz").is_file()
    assert sorted(p.parent.relative_to(pool).as_posix() for p in pool.rglob("manifest.json")) == \
        sorted([curl, refs["libbpf-bootstrap"], refs["zlib"]])


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_consolidate_fails_on_manifest_error(consolidate_repo, tmp_path):
    repo, refs = consolidate_repo
    leg_tarball(tmp_path / "legs" / "externals-rpm-amd64-agent.tar.gz",
                {f"{refs['nlohmann']}/sources/nlohmann.tar.gz": b"s",
                 f"{refs['nlohmann']}/linux/amd64/nlohmann.tar.gz": b"b"})
    result = consolidate(repo, tmp_path)
    assert result.returncode != 0 and "nlohmann" in result.stderr


def build_selection(deps_build):
    """Run build_external.sh's in_build/built_here and its build-or-pool loop with every dep on the leg."""
    body = subprocess.run(["sed", "-n", '/^in_build() /p; /^built_here() /p; /^pool_goals=""/,/^done/p',
                           str(BUILD_EXTERNAL)], capture_output=True, text=True, check=True).stdout
    assert body.count("()") == 2 and "pool_goals=" in body
    script = ("on_leg() { return 0; }\nfetch_dep() { echo \"fetch:$1\"; }\nerr() { echo \"$*\" >&2; }\n"
              'DEPS_FOR_LEG="cpython libbpf-bootstrap curl zlib"\n' f"DEPS_BUILD={shlex.quote(deps_build)}\n" + body +
              'echo "goals:[${pool_goals}]"\nfor n in ${DEPS_FOR_LEG}; do built_here "$n" && echo "built:$n"; done; true\n')
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    return result.stdout.splitlines()


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_build_external_selection():
    assert build_selection("curl") == ["fetch:curl", "goals:[ external/zlib.tar.gz]", "built:curl"]
    assert build_selection("") == ["fetch:curl", "fetch:zlib", "goals:[]", "built:curl", "built:zlib"]


def test_binaries_must_be_platforms():
    document = copy.deepcopy(deps.load(deps.DEFAULT_INVENTORY))
    bzip2 = next(e for e in document["entries"] if e["name"] == "bzip2")
    bzip2["binaries"] = ["linux", "aix"]
    assert "bzip2: `binaries` names 'aix', which is not in `platforms`" in deps.validate(document)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_consolidate_expected_legs(consolidate_repo, tmp_path, monkeypatch):
    repo, refs = consolidate_repo
    files = {f"{refs['curl']}/sources/curl.tar.gz": b"s", f"{refs['curl']}/linux/amd64/curl.tar.gz": b"b"}
    leg_tarball(tmp_path / "legs" / "a" / "externals-rpm-amd64-agent.tar.gz", files)
    monkeypatch.setenv("EXPECTED_LEGS", "rpm-amd64-agent rpm-amd64-manager")
    result = consolidate(repo, tmp_path)
    assert result.returncode == 1 and "no externals-rpm-amd64-manager.tar.gz" in result.stderr
    leg_tarball(tmp_path / "legs" / "m" / "externals-rpm-amd64-manager.tar.gz", files)
    result = consolidate(repo, tmp_path)
    assert result.returncode == 0, result.stderr
    monkeypatch.setenv("EXPECTED_LEGS", "rpm-amd64")
    result = consolidate(repo, tmp_path)
    assert result.returncode == 1 and "no externals-rpm-amd64.tar.gz" in result.stderr


def test_consolidate_expected_legs_match_the_matrix():
    workflow = jobs(EXTERNALS_WORKFLOW.read_text(encoding="utf-8"))
    matrix = re.findall(r"leg: (\S+), +target: (\w+) \}", workflow["build-externals"])
    expected = re.search(r"EXPECTED_LEGS: >-\n((?:            .*\n)+)", workflow["consolidate"]).group(1)
    listed = re.search(r"&& '([^']*)' \|\| ''", " ".join(expected.split())).group(1).split()
    assert len(matrix) == 7 and sorted(listed) == sorted(f"{leg}-{target}" for leg, target in matrix)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_consolidate_without_legs(consolidate_repo, tmp_path):
    repo, _ = consolidate_repo
    (tmp_path / "legs").mkdir()
    result = consolidate(repo, tmp_path)
    assert result.returncode != 0 and "no externals-" in result.stderr


def test_mirror_twice_and_unserved_file(tmp_path):
    d = subset("curl", "openssl", "zlib")
    pool_tree(tmp_path / "local", {"curl": platform_files("curl")}, d)
    pool_tree(tmp_path / "pool", {n: platform_files(n) for n in ("brotli", "openssl", "zlib", "zstd")}, d)
    args = (tmp_path / "local", (tmp_path / "pool").as_uri(), "agent", "linux/amd64")
    assert deps.mirror(d, tmp_path / "dest", *args) == []
    assert deps.mirror(d, tmp_path / "dest", *args) == []
    zlib = next((tmp_path / "pool" / "zlib").iterdir())
    (zlib / "sources" / "zlib.tar.gz").unlink()
    with pytest.raises(ValueError, match="listed in its manifest.json but not served"):
        deps.mirror(d, tmp_path / "dest2", None, (tmp_path / "pool").as_uri(), "agent", "linux/amd64")


@needs_publish
def test_publish_pool_get_fails_after_412(tmp_path):
    """Two keys already uploaded with other bytes; reading the second one fails. The publish must stop
    instead of recording the sha256 of the first one (or of a partial download) for the second."""
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    prefix = f"deps/pool/{refs['curl']}"
    store = {f"{prefix}/linux/amd64/curl.tar.gz": b"older bin\n", f"{prefix}/sources/curl.tar.gz": b"older src\n"}
    result, calls, store_dir = run_publish(tmp_path, tmp_path / "pool", store=store, get_fails="/sources/")
    assert ["get-object", f"{prefix}/linux/amd64/curl.tar.gz", "cond=no"] in calls
    assert result.returncode != 0
    assert not (store_dir / f"{prefix}/manifest.json").exists()


@needs_publish
@pytest.mark.parametrize("layout", ["missing", "empty", "one_level_up", "ref_without_manifest"])
def test_publish_pool_nothing_to_publish(layout, tmp_path):
    pool = tmp_path / "pool"
    if layout == "empty":
        pool.mkdir()
    elif layout == "one_level_up":
        pool_tree(pool, {"curl": CURL_FILES})
        pool = pool / "curl"
    elif layout == "ref_without_manifest":
        refs = pool_tree(pool, {"curl": CURL_FILES})
        (pool / refs["curl"] / "manifest.json").unlink()
    result, calls, _ = run_publish(tmp_path, pool)
    assert result.returncode != 0 and puts(calls) == []


@needs_publish
def test_publish_pool_listed_file_missing(tmp_path):
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    (tmp_path / "pool" / refs["curl"] / "linux/amd64/curl.tar.gz").unlink()
    result, calls, _ = run_publish(tmp_path, tmp_path / "pool")
    assert result.returncode != 0 and "do not match its manifest.json" in result.stderr and puts(calls) == []


@needs_publish
def test_publish_pool_orphan_object(tmp_path):
    """An object a former run left under the ref, and this run does not have, would be served as a tarball."""
    refs = pool_tree(tmp_path / "pool", {"curl": CURL_FILES})
    store = {f"deps/pool/{refs['curl']}/windows/curl.tar.gz": b"stray\n"}
    result, calls, _ = run_publish(tmp_path, tmp_path / "pool", store=store)
    assert result.returncode != 0 and "windows/curl.tar.gz is in the pool but not in" in result.stderr
    assert puts(calls) == []


@needs_publish
def test_publish_pool_race_other_inputs(tmp_path):
    ref, manifest = published_manifest(tmp_path, "curl", inputs_hash="0" * 64)
    result, _, _ = run_publish(tmp_path, tmp_path / "pool", race=manifest.decode())
    assert result.returncode != 0 and "published meanwhile with other inputs" in result.stderr


def test_verify_pool_nothing_local(tmp_path):
    assert deps.verify(tmp_path / "nothing", (tmp_path / "pool").as_uri())[0].startswith("<pool>: no ref")


def test_mirror_bad_platform_and_same_dest(tmp_path):
    d = subset("curl", "openssl", "zlib")
    with pytest.raises(ValueError, match="platform must be one of"):
        deps.mirror(d, tmp_path / "dest", None, (tmp_path / "pool").as_uri(), "agent", "linux/x86_64")
    with pytest.raises(ValueError, match="must not be the --local tree"):
        deps.mirror(d, tmp_path / "same", tmp_path / "same", (tmp_path / "pool").as_uri(), "agent", "linux/amd64")


def test_mirror_refs_from_lock(tmp_path):
    lock = tmp_path / "deps.lock.mk"
    text = (SRC / "deps.lock.mk").read_text(encoding="utf-8")
    lock.write_text(re.sub(r"^DEP_REF_zlib := \S+$", "DEP_REF_zlib := zlib/0.0.0-deadbeef", text, flags=re.M),
                    encoding="utf-8")
    with pytest.raises(ValueError, match=r"^zlib: .*zlib/0\.0\.0-deadbeef.*run deps\.py lock"):
        deps.mirror(subset("curl", "openssl", "zlib"), tmp_path / "dest", None, (tmp_path / "pool").as_uri(), "agent",
                    "linux/amd64", lock=lock)


def test_mirror_inputs_hash(tmp_path):
    document = subset("curl", "openssl", "zlib")
    pool_tree(tmp_path / "pool", {n: platform_files(n) for n in ("brotli", "curl", "openssl", "zlib")}, document,
              inputs_hash={"zlib": "0" * 64})
    with pytest.raises(ValueError, match="other inputs"):
        deps.mirror(document, tmp_path / "dest", None, (tmp_path / "pool").as_uri(), "agent", "linux/amd64")
    pool_tree(tmp_path / "good", {n: platform_files(n) for n in ("brotli", "openssl", "zlib")}, document)
    pool_tree(tmp_path / "local", {"curl": platform_files("curl")}, document, inputs_hash={"curl": "0" * 64})
    with pytest.raises(ValueError, match="other inputs"):
        deps.mirror(document, tmp_path / "dest", tmp_path / "local", (tmp_path / "good").as_uri(), "agent",
                    "linux/amd64")


def test_mirror_retries(tmp_path, monkeypatch):
    import http.server
    document = subset("curl", "openssl", "zlib")
    root = tmp_path / "pool"
    refs = pool_tree(root, {n: platform_files(n) for n in ("brotli", "curl", "zlib", "zstd")}, document)
    flaky = {f"/{refs['zlib']}/manifest.json", f"/{refs['zlib']}/sources/zlib.tar.gz"}
    hits = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            hits[self.path] = hits.get(self.path, 0) + 1
            path = root / self.path.lstrip("/")
            if self.path in flaky and hits[self.path] == 1:
                self.send_response(503)
                self.end_headers()
            elif not path.is_file():
                self.send_response(404)
                self.end_headers()
            else:
                body = path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    monkeypatch.setattr(deps.time, "sleep", lambda seconds: None)
    server, url = serve(Handler)
    try:
        missing = deps.mirror(document, tmp_path / "dest", None, url, "agent", "linux/amd64")
    finally:
        server.shutdown()
    assert missing == [refs["openssl"]]
    assert all(hits[path] == 2 for path in flaky)
    assert hits[f"/{refs['openssl']}/manifest.json"] == 1
    assert tree(tmp_path / "dest" / refs["zlib"]) == ["linux/amd64/zlib.tar.gz", "manifest.json", "sources/zlib.tar.gz"]
    assert sha_of(tmp_path / "dest" / refs["zlib"] / "sources/zlib.tar.gz") == sha_of(root / refs["zlib"] / "sources/zlib.tar.gz")


def test_mirror_without(tmp_path):
    document = deps.load(deps.DEFAULT_INVENTORY)
    refs = pool_tree(tmp_path / "pool", {"cpython": {"sources/cpython_x86_64.tar.gz": b"s",
                                                     "linux/amd64/cpython.tar.gz": b"b"}}, document)
    pool = (tmp_path / "pool").as_uri()
    assert refs["cpython"] not in deps.mirror(document, tmp_path / "with", None, pool, "manager", "linux/amd64")
    assert (tmp_path / "with" / refs["cpython"] / "linux/amd64/cpython.tar.gz").is_file()
    missing = deps.mirror(document, tmp_path / "dest", None, pool, "manager", "linux/amd64", without={"cpython"})
    assert missing and not any(rel.startswith("cpython/") for rel in missing)
    assert not (tmp_path / "dest" / "cpython").exists()
    result = run("mirror", "--dest", str(tmp_path / "cli"), "--pool", pool, "--target", "manager", "--platform",
                 "linux/amd64", "--without", "cpython")
    assert result.returncode == 1 and "ERROR: curl/" in result.stderr and "cpython" not in result.stderr
    assert not (tmp_path / "cli" / "cpython").exists()


def test_manifest_only(tmp_path):
    refs = keyed_refs()
    pool_files(tmp_path, {f"{refs[n]}/{rel}": b"x" for n in ("curl", "zlib")
                          for rel in (f"sources/{n}.tar.gz", f"linux/amd64/{n}.tar.gz")})
    (tmp_path / refs["zlib"] / "manifest.json").write_bytes(b'{"earlier": true}\n')
    assert deps.manifest_pool(deps.load(deps.DEFAULT_INVENTORY), tmp_path, run_platforms=["linux/amd64"],
                              only={"curl"}) == []
    assert json.loads((tmp_path / refs["curl"] / "manifest.json").read_text())["entry"]["name"] == "curl"
    assert (tmp_path / refs["zlib"] / "manifest.json").read_bytes() == b'{"earlier": true}\n'
    (tmp_path / refs["curl"] / "manifest.json").unlink()
    result = run("manifest", "--pool", str(tmp_path), "--platforms", "linux/amd64", "--only", "zlib")
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / refs["curl"] / "manifest.json").exists()
    assert json.loads((tmp_path / refs["zlib"] / "manifest.json").read_text())["entry"]["name"] == "zlib"


WHEELS = {"x86_64": ("PyYAML-6.0.1-cp312-cp312-manylinux_2_17_x86_64.whl", "typing_extensions-4.12.2-py3-none-any.whl"),
          "arm64": ("PyYAML-6.0.1-cp312-cp312-manylinux_2_17_aarch64.whl", "typing_extensions-4.12.2-py3-none-any.whl")}


def cpython_pool(repo, pool, wheels):
    """The cpython ref keyed on `repo`, with sources/cpython_<arch>.tar.gz shipping `wheels[arch]`."""
    document = deps.load(deps.DEFAULT_INVENTORY)
    cpython = next(e for e in document["entries"] if e["name"] == "cpython")
    where = pool / deps.ref(cpython, deps.keys(document, repo)["cpython"][0])
    for arch, names in wheels.items():
        (where / "sources").mkdir(parents=True, exist_ok=True)
        tarball(where / "sources" / f"cpython_{arch}.tar.gz",
                {"cpython/Python/ceval.c": b"c", **{f"cpython/Dependencies/{w}": f"{arch} {w}".encode() for w in names}})
    pool_files(where, {"linux/amd64/cpython.tar.gz": b"a", "linux/aarch64/cpython.tar.gz": b"b"})
    return document, where


def test_manifest_cpython_wheels(tmp_path):
    repo = tmp_path / "repo"
    copy_key_paths(repo)
    requirements = repo / "framework/requirements.txt"
    requirements.write_text("PyYAML==6.0.1\ntyping-extensions==4.12.2\n", encoding="utf-8")
    platforms = ["linux/amd64", "linux/aarch64"]

    document, where = cpython_pool(repo, tmp_path / "ok", WHEELS)
    assert deps.manifest_pool(document, tmp_path / "ok", repo=repo, run_platforms=platforms) == []
    result = json.loads((where / "manifest.json").read_text())
    assert result["wheels"] == {f"cpython_{arch}.tar.gz": {w: hashlib.sha256(f"{arch} {w}".encode()).hexdigest()
                                                           for w in names} for arch, names in WHEELS.items()}
    assert result["requirements_sha256"] == deps._text_sha256(requirements)

    document, where = cpython_pool(repo, tmp_path / "short", dict(WHEELS, arm64=WHEELS["arm64"][:1]))
    errors = deps.manifest_pool(document, tmp_path / "short", repo=repo, run_platforms=platforms)
    assert len(errors) == 1 and "cpython_arm64.tar.gz" in errors[0] and "typing-extensions==4.12.2" in errors[0]
    assert not (where / "manifest.json").exists()

    document, where = cpython_pool(repo, tmp_path / "extra",
                                   dict(WHEELS, x86_64=WHEELS["x86_64"] + ("six-1.16.0-py2.py3-none-any.whl",)))
    errors = deps.manifest_pool(document, tmp_path / "extra", repo=repo, run_platforms=platforms)
    assert len(errors) == 1 and "cpython_x86_64.tar.gz" in errors[0] and "extra ['six==1.16.0']" in errors[0]
    assert not (where / "manifest.json").exists()

    document, where = cpython_pool(repo, tmp_path / "none", {})
    errors = deps.manifest_pool(document, tmp_path / "none", repo=repo, run_platforms=platforms)
    assert errors == ["cpython: no sources/cpython_x86_64.tar.gz for linux/amd64",
                      "cpython: no sources/cpython_arm64.tar.gz for linux/aarch64"]
    assert not (where / "manifest.json").exists()

    bumped = {arch: (names[0].replace("6.0.1", "6.0.2"), names[1]) for arch, names in WHEELS.items()}
    document, where = cpython_pool(repo, tmp_path / "version", bumped)
    errors = deps.manifest_pool(document, tmp_path / "version", repo=repo, run_platforms=platforms)
    assert len(errors) == 2 and all("pyyaml==6.0.1" in e and "pyyaml==6.0.2" in e for e in errors), errors
    assert not (where / "manifest.json").exists()

    nested = "simple/six/six-1.16.0-py2.py3-none-any.whl"
    document, where = cpython_pool(repo, tmp_path / "nested", dict(WHEELS, x86_64=WHEELS["x86_64"] + (nested,)))
    assert deps.manifest_pool(document, tmp_path / "nested", repo=repo, run_platforms=platforms) == []
    assert sorted(json.loads((where / "manifest.json").read_text())["wheels"]["cpython_x86_64.tar.gz"]) == \
        sorted(WHEELS["x86_64"])


def test_manifest_cpython_archive_names(tmp_path):
    repo = tmp_path / "repo"
    copy_key_paths(repo)
    (repo / "framework/requirements.txt").write_text("PyYAML==6.0.1\ntyping-extensions==4.12.2\n", encoding="utf-8")
    both = ["linux/amd64", "linux/aarch64"]
    for case, arches in (("aarch64", ("x86_64", "aarch64")), ("amd64", ("amd64", "arm64"))):
        wheels = {arch: WHEELS["arm64" if arch in ("aarch64", "arm64") else "x86_64"] for arch in arches}
        document, where = cpython_pool(repo, tmp_path / case, wheels)
        errors = deps.manifest_pool(document, tmp_path / case, repo=repo, run_platforms=both)
        assert f"cpython: sources/cpython_{case}.tar.gz: not a cpython archive `make deps` downloads" in errors, errors
        assert not (where / "manifest.json").exists()

    document, where = cpython_pool(repo, tmp_path / "x86_64", {"x86_64": WHEELS["x86_64"]})
    assert deps.manifest_pool(document, tmp_path / "x86_64", repo=repo, run_platforms=both) == [
        "cpython: no sources/cpython_arm64.tar.gz for linux/aarch64"]
    assert not (where / "manifest.json").exists()
    assert deps.manifest_pool(document, tmp_path / "x86_64", repo=repo, run_platforms=["linux/amd64"]) == []
    assert list(json.loads((where / "manifest.json").read_text())["wheels"]) == ["cpython_x86_64.tar.gz"]


def test_manifest_toolchain(tmp_path):
    refs = keyed_refs()
    pool_files(tmp_path / "pool", {f"{refs['curl']}/sources/curl.tar.gz": b"s",
                                   f"{refs['curl']}/linux/amd64/curl.tar.gz": b"b"})
    (tmp_path / "toolchain").mkdir()
    (tmp_path / "toolchain" / "rpm-amd64-agent.txt").write_text("leg: rpm-amd64-agent\ncc: cc (GCC) 4.8.5\n")
    (tmp_path / "toolchain" / "README").write_text("not a leg\n")
    document, manifest = deps.load(deps.DEFAULT_INVENTORY), tmp_path / "pool" / refs["curl"] / "manifest.json"
    assert deps.manifest_pool(document, tmp_path / "pool", run_platforms=["linux/amd64"], toolchain=tmp_path / "toolchain") == []
    assert json.loads(manifest.read_text())["toolchain"] == {"rpm-amd64-agent": ["leg: rpm-amd64-agent",
                                                                                 "cc: cc (GCC) 4.8.5"]}
    assert deps.manifest_pool(document, tmp_path / "pool", run_platforms=["linux/amd64"]) == []
    assert json.loads(manifest.read_text())["toolchain"] == {}


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_consolidate_toolchain(consolidate_repo, tmp_path):
    repo, refs = consolidate_repo
    legs = {"manager": {f"{refs['curl']}/sources/curl.tar.gz": b"s", f"{refs['curl']}/linux/amd64/curl.tar.gz": b"b"},
            "agent": {f"{refs['zlib']}/sources/zlib.tar.gz": b"z", f"{refs['zlib']}/linux/amd64/zlib.tar.gz": b"zb"}}
    for target, files in legs.items():
        (tmp_path / "legs").mkdir(exist_ok=True)
        tarball(tmp_path / "legs" / f"externals-rpm-amd64-{target}.tar.gz",
                {**{f"pool/{rel}": content for rel, content in files.items()},
                 f"toolchain/rpm-amd64-{target}.txt": f"leg: rpm-amd64-{target}\n".encode()})
    result = consolidate(repo, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    manifests = sorted((tmp_path / "out" / "pool").rglob("manifest.json"))
    assert [p.parent.relative_to(tmp_path / "out" / "pool").as_posix() for p in manifests] == [refs["curl"], refs["zlib"]]
    for path in manifests:
        assert json.loads(path.read_text())["toolchain"] == {f"rpm-amd64-{t}": [f"leg: rpm-amd64-{t}"]
                                                             for t in ("agent", "manager")}


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_consolidate_ebpf_only(consolidate_repo, tmp_path):
    repo, refs = consolidate_repo
    for arch in ("amd64", "aarch64"):
        (tmp_path / "ebpf" / arch).mkdir(parents=True)
        tarball(tmp_path / "ebpf" / arch / "libbpf-bootstrap.tar.gz", {"libbpf-bootstrap/x.o": arch.encode()})
    result = consolidate(repo, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    manifest = json.loads((tmp_path / "out" / "pool" / refs["libbpf-bootstrap"] / "manifest.json").read_text())
    assert sorted(manifest["files"]) == ["linux/aarch64/libbpf-bootstrap.tar.gz", "linux/amd64/libbpf-bootstrap.tar.gz"]
    assert manifest["toolchain"] == {}

    amd64 = tmp_path / "amd64"
    (amd64 / "ebpf" / "amd64").mkdir(parents=True)
    tarball(amd64 / "ebpf" / "amd64" / "libbpf-bootstrap.tar.gz", {"libbpf-bootstrap/x.o": b"amd64"})
    result = consolidate(repo, amd64)
    assert result.returncode != 0 and "no linux/aarch64 tarball" in result.stderr, result.stdout + result.stderr
    assert not (amd64 / "out" / "pool" / refs["libbpf-bootstrap"] / "manifest.json").exists()


def test_manifest_libbpf_all_architectures(tmp_path):
    document, ebpf = deps.load(deps.DEFAULT_INVENTORY), keyed_refs()["libbpf-bootstrap"]
    pool_files(tmp_path, {f"{ebpf}/linux/amd64/libbpf-bootstrap.tar.gz": b"a"})
    for run_platforms in ([], ["linux/amd64"]):
        assert deps.manifest_pool(document, tmp_path, run_platforms=run_platforms) == [
            "libbpf-bootstrap: no linux/aarch64 tarball"], run_platforms
        assert not (tmp_path / ebpf / "manifest.json").exists()
    pool_files(tmp_path, {f"{ebpf}/linux/aarch64/libbpf-bootstrap.tar.gz": b"b"})
    assert deps.manifest_pool(document, tmp_path, run_platforms=[]) == []
    assert (tmp_path / ebpf / "manifest.json").is_file()


def test_manifest_only_and_toolchain_args(tmp_path):
    refs = keyed_refs()
    pool_files(tmp_path / "pool", {f"{refs['zlib']}/sources/zlib.tar.gz": b"z", f"{refs['zlib']}/linux/amd64/zlib.tar.gz": b"b"})
    for extra, message in ((["--only", "nosuch"], "--only needs entries of the inventory"), (["--only"], "got none"),
                           (["--toolchain", str(tmp_path / "missing")], "is not a directory")):
        result = run("manifest", "--pool", str(tmp_path / "pool"), "--platforms", "linux/amd64", *extra)
        assert result.returncode == 1 and message in result.stderr, (extra, result.stderr)
        assert not list((tmp_path / "pool").rglob("manifest.json")), extra
    document = deps.load(deps.DEFAULT_INVENTORY)
    for only in (set(), {"zlib", "nosuch"}):
        with pytest.raises(ValueError, match="--only"):
            deps.manifest_pool(document, tmp_path / "pool", run_platforms=["linux/amd64"], only=only)
    assert not list((tmp_path / "pool").rglob("manifest.json"))


def test_builder_image_cli():
    images = deps.load(deps.BUILDER_IMAGES)
    result = run("builder-image", "linux", "manager", "amd64")
    assert (result.returncode, result.stdout) == (0, images["linux"]["manager"]["amd64"] + "\n"), result.stderr
    assert re.fullmatch(r"ghcr\.io/wazuh/[a-z0-9_]+\n", result.stdout)
    result = run("builder-image", "darwin", "xcode")
    assert (result.returncode, result.stdout) == (0, images["darwin"]["xcode"] + "\n"), result.stderr
    for path in (("darwin",), ("darwin", "runners"), ("linux", "nosuch")):
        result = run("builder-image", *path)
        assert result.returncode == 1 and result.stdout == "" and "ERROR:" in result.stderr, path


@pytest.mark.parametrize("xcode,valid", [("unpinned:runner-default", False), ("", False), ("15", False),
                                         ("15.4", True), ("16.2.1", True)])
def test_builder_images_xcode(xcode, valid):
    images = copy.deepcopy(deps.load(deps.BUILDER_IMAGES))
    images["darwin"]["xcode"] = xcode
    assert (deps.check_builder_images(images) == []) == valid


COMPILE_SH = deps.REPO / "framework/cpython/compile.sh"


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_compile_sh_skips_cpython(tmp_path):
    block = re.search(r"^    if \$BUILD_CPYTHON; then\n.*?^    fi\n", COMPILE_SH.read_text(encoding="utf-8"), re.M | re.S)
    assert block and "print-EXTERNAL_RES" in block.group(0), f"no deps download block in {COMPILE_SH}"
    sed = re.search(r"print-EXTERNAL_RES \| (sed -E '[^']*')\)", block.group(0))
    assert sed, block.group(0)
    for given, expected in (("cJSON cpython libffi", ["cJSON", "libffi"]), ("cpython", []),
                            ("cpython cJSON", ["cJSON"]), ("a cpythonx b", ["a", "cpythonx", "b"])):
        result = subprocess.run(["bash", "-c", sed.group(1)], input=given, capture_output=True, text=True, check=True)
        assert result.stdout.split() == expected, given
    log = tmp_path / "make.log"
    for flag, expected in (("true", ["-s -C /wazuh/src print-EXTERNAL_RES",
                                     "-C /wazuh/src PYTHON_SOURCE=y deps -j EXTERNAL_RES=cJSON libffi"]),
                           ("false", ["-C /wazuh/src PYTHON_SOURCE=y deps -j"])):
        script = ("set -euo pipefail\n"
                  f'make() {{ printf "%s\\n" "$*" >> {shlex.quote(str(log))}; '
                  '[ "${*: -1}" != print-EXTERNAL_RES ] || echo "cJSON cpython libffi"; }\n'
                  f"WAZUH_ROOT_DIR=/wazuh\nBUILD_CPYTHON={flag}\ndownload() {{\n{block.group(0)}}}\ndownload\n")
        log.unlink(missing_ok=True)
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)
        assert result.returncode == 0, result.stderr
        assert log.read_text().splitlines() == expected, flag


def fake_tools(bin_dir, tools):
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name, body in tools.items():
        (bin_dir / name).write_text(f"#!{shutil.which('bash')}\n{body}\n")
        (bin_dir / name).chmod(0o755)
    return bin_dir


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_build_external_toolchain_block(tmp_path):
    text = BUILD_EXTERNAL.read_text(encoding="utf-8")
    block = re.search(r'^\{\n(?:(?!^\{\n).)*?^\} > "\$\{ARTIFACTS_DIR\}/toolchain\.txt"\n', text, re.M | re.S)
    assert block, f"no toolchain block in {BUILD_EXTERNAL}"
    lists = TOOL_LISTS.findall(text)
    tools = tool_lists(text)
    assert sorted(tools) == ["APT_TOOLS", "BREW_TOOLS", "YUM_TOOLS"], lists
    yum_tools, brew_tools = tools["YUM_TOOLS"], tools["BREW_TOOLS"]
    script = tmp_path / "toolchain.sh"
    script.write_text("".join(lists) + block.group(0))
    head = {"head": f'exec {shutil.which("head")} "$@"'}
    compiler = fake_tools(tmp_path / "gcc-14.3.0", {"gcc": 'echo "gcc (GCC) 14.3.0"'})
    rpm_bin = fake_tools(tmp_path / "rpm", dict(head, cc='echo "cc (GCC) 4.8.5"', **{"c++": 'echo "c++ (GCC) 4.8.5"'},
                                                cmake='echo "cmake version 3.31.6"', yum="exit 1",
                                                rpm='for p in "${@:2}"; do echo "$p-1.0"; done'))
    brew_bin = fake_tools(tmp_path / "brew", dict(head, brew='echo "brew $*"'))

    def leg(bin_dir, **env):
        result = subprocess.run([shutil.which("bash"), str(script)], capture_output=True, text=True, timeout=20,
                                env={"PATH": str(bin_dir), "ARTIFACTS_DIR": str(tmp_path), "SYSTEM": "rpm",
                                     "ARCHITECTURE_TARGET": "amd64", "BUILD_TARGET": "agent", **env})
        assert result.returncode == 0, result.stderr
        return (tmp_path / "toolchain.txt").read_text().splitlines()

    lines = leg(rpm_bin, CC=str(compiler / "gcc"))
    assert lines == ["leg: rpm-amd64-agent", f"{compiler / 'gcc'}: gcc (GCC) 14.3.0", "c++: c++ (GCC) 4.8.5",
                     "cmake: cmake version 3.31.6", *[f"{tool}-1.0" for tool in yum_tools]]
    lines = leg(rpm_bin, CC=str(compiler / "gcc"), ImageOS="macos14", ImageVersion="20251001.1")
    assert lines[:2] == ["leg: rpm-amd64-agent", "runner image: macos14 20251001.1"]
    lines = leg(brew_bin, SYSTEM="macos", ARCHITECTURE_TARGET="arm64")
    assert lines == ["leg: macos-arm64-agent", f"brew list --versions {' '.join(brew_tools)}"]
    assert {"bash", "gnu-tar"} <= set(lines[1].split())


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_consolidate_ebpf_toolchain(consolidate_repo, tmp_path):
    repo, refs = consolidate_repo
    leg_tarball(tmp_path / "legs" / "externals-rpm-amd64-agent.tar.gz",
                {f"{refs['zlib']}/sources/zlib.tar.gz": b"z", f"{refs['zlib']}/linux/amd64/zlib.tar.gz": b"zb"})
    for arch in ("amd64", "aarch64"):
        (tmp_path / "ebpf" / arch).mkdir(parents=True)
        tarball(tmp_path / "ebpf" / arch / "libbpf-bootstrap.tar.gz", {"libbpf-bootstrap/x.o": arch.encode()})
    (tmp_path / "ebpf" / "toolchain.txt").write_text("leg: build-ebpf\nzig: 0.14.1\n")
    result = consolidate(repo, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    manifests = sorted((tmp_path / "out" / "pool").rglob("manifest.json"))
    assert sorted(p.parent.relative_to(tmp_path / "out" / "pool").as_posix() for p in manifests) == \
        sorted([refs["libbpf-bootstrap"], refs["zlib"]])
    for path in manifests:
        assert json.loads(path.read_text())["toolchain"]["build-ebpf"] == ["leg: build-ebpf", "zig: 0.14.1"], path


@pytest.mark.parametrize("value", ["YES", "yes", "y", "Y", "1"])
@pytest.mark.parametrize("var", ["DEBUG", "FSANITIZE", "TSANITIZE", "EXTERNAL_SANITIZE"])
def test_build_external_refuses_debug_flags_for_the_pool(tmp_path, var, value):
    env = {**os.environ, var: value, "ARTIFACTS_DIR": str(tmp_path / "artifacts"),
           "DOWNLOAD_DIR": str(tmp_path / "download"), "WAZUH_VERBOSE": "no"}
    result = subprocess.run(["bash", str(BUILD_EXTERNAL)], env=env, capture_output=True, text=True)
    assert result.returncode == 1
    assert f"{var}={value} is set" in result.stderr


FAKE_PROJECT_MAKEFILE = """\
ifneq (,$(filter ${DEBUG},YES yes y Y 1))
TYPE=Debug
endif
build-external:
\tmkdir -p build && printf 'CMAKE_BUILD_TYPE:STRING=%s\\nOPTS:STRING=%s\\n%s' '$(TYPE)$(FORCE)' '$(CMAKE_OPTS)' '$(EXTRA)' > build/CMakeCache.txt
"""


def run_build_external_make(tmp_path, env, force="", extra=""):
    """The make call and the configured-cache check of build_external.sh, against a stand-in project Makefile."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Makefile").write_text(FAKE_PROJECT_MAKEFILE + f"FORCE={force}\nEXTRA={extra}\n")
    block = subprocess.run(["sed", "-n", "/^env -u MAKEFLAGS/,/^fi$/p", str(BUILD_EXTERNAL)], capture_output=True,
                           text=True, check=True).stdout
    assert block.count("make ") == 1 and "CMakeCache.txt" in block
    script = f'err() {{ echo "$*" >&2; }}\nSRC_DIR={shlex.quote(str(src))}\nJOBS=1\nMAKE_TARGET=agent\nset +e\n' + block
    result = subprocess.run(["bash", "-c", script], env={**os.environ, **env}, capture_output=True, text=True)
    return result, (src / "build" / "CMakeCache.txt").read_text()


@pytest.mark.skipif(shutil.which("make") is None, reason="needs make")
@pytest.mark.parametrize("env", [{"MAKEFLAGS": "DEBUG=yes"}, {"MFLAGS": "DEBUG=yes"},
                                 {"CMAKE_OPTS": "-DCMAKE_BUILD_TYPE=Debug -DTSANITIZE=ON"}, {"DEBUG": "yes"}])
def test_build_external_make_ignores_the_environment(tmp_path, env):
    result, cache = run_build_external_make(tmp_path, env)
    assert result.returncode == 0, result.stderr
    assert cache == "CMAKE_BUILD_TYPE:STRING=\nOPTS:STRING=\n"


@pytest.mark.skipif(shutil.which("make") is None, reason="needs make")
@pytest.mark.parametrize("force,extra", [("debug", ""), ("", "FSANITIZE:UNINITIALIZED=ON"), ("", "TSANITIZE:BOOL=yes"),
                                         ("", "EXTERNAL_SANITIZE:UNINITIALIZED=1"), ("", "UNIT_TEST:BOOL=ON"),
                                         ("", "WAZUH_ENGINE_TEST:UNINITIALIZED=ON")])
def test_build_external_refuses_a_debug_cache(tmp_path, force, extra):
    result, _ = run_build_external_make(tmp_path, {}, force=force, extra=extra)
    assert result.returncode == 1 and "is Debug, instrumented or has tests" in result.stderr


def external_flags(tmp_path, **variables):
    """DEPS_BUILD_TYPE and DEPS_CMAKE_ARGS that src/cmake/WazuhExternalFlags.cmake computes from `variables`."""
    driver = "".join(f'set({name} "{value}")\n' for name, value in variables.items())
    driver += f'include("{SRC / "cmake" / "WazuhExternalFlags.cmake"}")\nmessage("${{DEPS_BUILD_TYPE}}|${{DEPS_CMAKE_ARGS}}|${{DEPS_CFLAGS_ENV}}")\n'
    (tmp_path / "driver.cmake").write_text(driver)
    result = subprocess.run(["cmake", "-P", str(tmp_path / "driver.cmake")], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stderr.strip().split("|")


ASAN = "-g -O0 -fsanitize=address,leak,undefined"
TSAN = "-g -O0 -fsanitize=thread"


@pytest.mark.skipif(shutil.which("cmake") is None, reason="needs cmake")
@pytest.mark.parametrize("variables,build_type,flags", [
    ({"CMAKE_BUILD_TYPE": "Release"}, "Release", ""),
    ({"CMAKE_BUILD_TYPE": ""}, "Release", ""),
    ({"CMAKE_BUILD_TYPE": "RelWithDebInfo"}, "Release", ""),
    ({"CMAKE_BUILD_TYPE": "Debug"}, "Debug", "-g -O0"),
    ({"CMAKE_BUILD_TYPE": "debug"}, "Debug", "-g -O0"),
    ({"CMAKE_BUILD_TYPE": "Debug", "FSANITIZE": "ON"}, "Debug", "-g -O0"),
    ({"CMAKE_BUILD_TYPE": "Debug", "TSANITIZE": "ON"}, "Debug", "-g -O0"),
    ({"CMAKE_BUILD_TYPE": "Debug", "FSANITIZE": "ON", "EXTERNAL_SANITIZE": "ON"}, "Debug", ASAN),
    ({"CMAKE_BUILD_TYPE": "Debug", "TSANITIZE": "ON", "EXTERNAL_SANITIZE": "ON"}, "Debug", TSAN),
    ({"CMAKE_BUILD_TYPE": "Debug", "EXTERNAL_SANITIZE": "ON"}, "Debug", "-g -O0"),
    ({"CMAKE_BUILD_TYPE": "Release", "FSANITIZE": "ON", "EXTERNAL_SANITIZE": "ON"}, "Release", ""),
    ({"CMAKE_BUILD_TYPE": "Debug", "FSANITIZE": "ON", "EXTERNAL_SANITIZE": "ON", "IS_WINDOWS": "TRUE"}, "Release", ""),
])
def test_external_flags(tmp_path, variables, build_type, flags):
    got_type, args, cflags_env = external_flags(tmp_path, **variables)
    expected = [f"-DCMAKE_BUILD_TYPE={build_type}"] + ([f"-DCMAKE_C_FLAGS={flags}", f"-DCMAKE_CXX_FLAGS={flags}"] if flags else [])
    assert (got_type, args.split(";"), cflags_env) == (build_type, expected, f"CFLAGS={flags}" if flags else "")


@pytest.mark.skipif(shutil.which("make") is None, reason="needs make")
@pytest.mark.parametrize("value,expected", [("yes", True), ("", False), ("no", False)])
def test_makefile_passes_external_sanitize(value, expected):
    result = subprocess.run(["make", "-s", "-C", str(SRC), "print-CMAKE_OPTS", f"EXTERNAL_SANITIZE={value}"],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert ("-DEXTERNAL_SANITIZE=ON" in result.stdout) == expected


DAY = 86400
A, B, C = "curl/8.20.0-aaaaaaaaaaaa", "curl/8.21.0-bbbbbbbbbbbb", "curl/8.22.0-cccccccccccc"


def git(repo, *args, when=None):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    if when is not None:
        env["GIT_COMMITTER_DATE"] = env["GIT_AUTHOR_DATE"] = f"{when} +0000"
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env).stdout


class LockRepo:
    """A git repository whose commits change src/deps.lock.mk at chosen dates; its branches are mirrored as origin/*."""

    def __init__(self, tmp_path, now):
        self.path, self.now = tmp_path / "repo", now
        self.path.mkdir()
        git(self.path, "init", "-q", "-b", "main")
        git(self.path, "remote", "add", "origin", "https://github.com/wazuh/wazuh.git")

    def commit(self, ref, days_ago, branch=None, start=None, lock=True):
        if branch:
            git(self.path, "checkout", "-q", "-B", branch, *([start] if start else []))
        lock_file = self.path / "src" / "deps.lock.mk"
        lock_file.parent.mkdir(exist_ok=True)
        if lock:
            lock_file.write_text(f"# lock\nDEP_REF_curl := {ref}\n", encoding="utf-8")
        else:
            lock_file.unlink(missing_ok=True)
            (self.path / "other").write_text(ref, encoding="utf-8")
        git(self.path, "add", "-A")
        when = self.now - int(days_ago * DAY)
        git(self.path, "commit", "-q", "--allow-empty", "-m", ref, when=when)
        return git(self.path, "rev-parse", "HEAD").strip()

    def publish(self, *branches):
        for name in branches:
            git(self.path, "update-ref", f"refs/remotes/origin/{name}", name)


def pool_with(tmp_path, *refs):
    pool = tmp_path / "pool"
    for value in refs:
        (pool / value).mkdir(parents=True, exist_ok=True)
        (pool / value / "manifest.json").write_text("{}", encoding="utf-8")
    pool.mkdir(exist_ok=True)
    return f"file://{pool}"


def orphan_lines(repo, pool, now, **kwargs):
    return deps.orphans(repo.path, pool, now=now, **kwargs)[0]


NOW = 1_800_000_000


def test_orphans_listed_with_delete_commands(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 40)
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW, bucket="b")
    assert [line for line in lines if line.startswith("- ")] == [f"- {A} (unreferenced since {time.strftime('%Y-%m-%d', time.gmtime(NOW - 40 * DAY))})"]
    assert lines[-2:] == [f"  aws s3 rm s3://b/deps/pool/{A}/manifest.json", f"  aws s3 rm s3://b/deps/pool/{A}/ --recursive"]


def test_orphans_grace_period_boundary(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 6.9)
    repo.publish("main")
    pool = pool_with(tmp_path, A, B)
    lines = orphan_lines(repo, pool, NOW)
    assert "No orphan refs." in lines and "Refs of the pool unreferenced for less than 7 days: 1" in lines
    assert any(line.startswith(f"- {A} (unreferenced since") and ", orphan from " not in line
               for line in orphan_lines(repo, pool, NOW + int(0.1 * DAY)))


def test_orphans_ref_in_grace_is_listed_with_the_day_it_becomes_orphan(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 5)
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW)
    since = NOW - 5 * DAY
    assert lines[1:] == ["Refs in use: 1", "No orphan refs.", "Refs of the pool unreferenced for less than 7 days: 1",
                         f"- {A} (unreferenced since {time.strftime('%Y-%m-%d', time.gmtime(since))}, "
                         f"orphan from {time.strftime('%Y-%m-%d', time.gmtime(since + 7 * DAY))})"]


def test_orphans_ref_in_grace_the_pool_does_not_have_is_left_out(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 5)
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, B), NOW)
    assert lines[1:] == ["Refs in use: 1", "No orphan refs."]


def test_orphans_abandonment_is_counted_from_the_last_use(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 40)
    repo.commit(A, 35)
    repo.commit(B, 5)
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW)
    assert "No orphan refs." in lines and "Refs of the pool unreferenced for less than 7 days: 1" in lines


def test_orphans_ref_that_returns_is_used(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 90)
    repo.commit(A, 80)
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW)
    assert [line for line in lines if line.startswith("- ")] == [f"- {B} (unreferenced since {time.strftime('%Y-%m-%d', time.gmtime(NOW - 80 * DAY))})"]


def test_orphans_ref_of_a_tag_is_kept(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    git(repo.path, "tag", "v5.0.0-rc1")
    repo.commit(B, 60)
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW)
    assert "No orphan refs." in lines and not any(line.startswith("- ") for line in lines)


def test_orphans_ref_of_an_open_pull_request_is_kept(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 60)
    repo.publish("main")
    git(repo.path, "checkout", "-q", "-B", "pr", "main")
    repo.commit(C, 50)
    git(repo.path, "update-ref", "refs/pull/1/head", "pr")
    pool = pool_with(tmp_path, A, B, C)
    assert any(line.startswith(f"- {C} ") for line in orphan_lines(repo, pool, NOW))
    lines = orphan_lines(repo, pool, NOW, pr_refs=["refs/pull/1/head"])
    assert not any(line.startswith(f"- {C} ") for line in lines)
    assert "open pull requests: 1" in lines[0]


def test_orphans_sees_refs_merged_with_a_merge_commit(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 70, branch="feature", start="main")
    repo.commit(C, 60)
    git(repo.path, "checkout", "-q", "main")
    git(repo.path, "merge", "-q", "--no-ff", "-s", "ours", "-m", "merge", "feature", when=NOW - 50 * DAY)
    (repo.path / "src" / "deps.lock.mk").write_text(f"# lock\nDEP_REF_curl := {C}\n", encoding="utf-8")
    git(repo.path, "add", "-A")
    git(repo.path, "commit", "-q", "--amend", "--no-edit", when=NOW - 50 * DAY)
    git(repo.path, "branch", "-q", "-D", "feature")
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B, C), NOW)
    listed = [line.split()[1] for line in lines if line.startswith("- ")]
    assert B in listed and A in listed and C not in listed


def test_orphans_skips_refs_the_pool_does_not_have(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 60)
    repo.publish("main")
    assert "No orphan refs." in orphan_lines(repo, pool_with(tmp_path, B), NOW)


def test_orphans_branch_without_recent_commits_is_not_maintained(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    base = repo.commit(A, 300, branch="main")
    repo.commit(C, 200, branch="5.0.5", start=base)
    repo.commit(B, 10, branch="main", start=base)
    repo.publish("main", "5.0.5")
    lines = orphan_lines(repo, pool_with(tmp_path, A, C, B), NOW)
    assert lines[0].startswith("Maintained branches: main;")
    assert any(line.startswith(f"- {C} ") for line in lines)


@pytest.mark.parametrize("tip_days,maintained", [(120, True), (121, False)])
def test_orphans_maintained_window_boundary(tmp_path, tip_days, maintained):
    repo = LockRepo(tmp_path, NOW)
    base = repo.commit(A, 300, branch="main")
    repo.commit(C, tip_days, branch="5.0.5", start=base)
    repo.commit(B, 10, branch="main", start=base)
    repo.publish("main", "5.0.5")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B, C), NOW)
    assert lines[0].startswith("Maintained branches: 5.0.5, main;" if maintained else "Maintained branches: main;")


def test_orphans_grace_starts_when_a_branch_stops_being_maintained(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    base = repo.commit(A, 300, branch="main")
    repo.commit(C, 125, branch="5.0.5", start=base)
    repo.commit(B, 5, branch="main", start=base)
    repo.publish("main", "5.0.5")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B, C), NOW)
    assert "No orphan refs." in lines and "Refs of the pool unreferenced for less than 7 days: 2" in lines


@pytest.mark.parametrize("setup", ["shallow", "no-branches", "no-lock", "missing-pr-ref", "unreadable-pool"])
def test_orphans_fails_closed(tmp_path, setup):
    repo = LockRepo(tmp_path, int(time.time()))
    repo.commit(A, 100, branch="main")
    repo.commit(B, 60)
    repo.publish("main")
    path, extra = repo.path, []
    if setup == "shallow":
        path = tmp_path / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{repo.path}", str(path)], check=True,
                       capture_output=True, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull})
    elif setup == "no-branches":
        git(repo.path, "tag", "v5.0.0")
        git(repo.path, "update-ref", "-d", "refs/remotes/origin/main")
    elif setup == "no-lock":
        repo.commit("x", 1, lock=False)
        repo.publish("main")
    elif setup == "missing-pr-ref":
        extra = ["--open-pr-refs", "refs/pull/9/head"]
    pool = pool_with(tmp_path, A, B)
    if setup == "unreadable-pool":
        (tmp_path / "pool" / A / "manifest.json").write_text("not json", encoding="utf-8")
    result = run("orphans", "--repo", str(path), "--pool", pool, *extra)
    assert result.returncode == 1 and result.stderr.startswith("ERROR: orphans:")
    assert "aws s3 rm" not in result.stdout


def test_orphans_none(tmp_path):
    repo = LockRepo(tmp_path, int(time.time()))
    repo.commit(A, 100, branch="main")
    repo.publish("main")
    result = run("orphans", "--repo", str(repo.path), "--pool", pool_with(tmp_path, A))
    assert result.returncode == 0 and "No orphan refs." in result.stdout


def pool_with_records(tmp_path, refs, records):
    pool = pool_with(tmp_path, *refs)
    (tmp_path / "pool" / "_published").mkdir()
    for run, content in records.items():
        text = content if isinstance(content, str) else json.dumps(content)
        (tmp_path / "pool" / "_published" / f"{run}.json").write_text(text, encoding="utf-8")
    return pool


@pytest.mark.parametrize("published_days_ago,in_git_days_ago,open_pr,listed,waiting", [
    (40, None, False, True, False), (5, None, False, False, True), (40, None, True, False, False),
    (5, 100, False, False, True)],
    ids=["listed", "in-grace", "used-by-open-pr", "also-in-git"])
def test_orphans_published_record(tmp_path, published_days_ago, in_git_days_ago, open_pr, listed, waiting):
    """A ref a pull request published and no branch kept is a candidate from its publication date."""
    repo = LockRepo(tmp_path, NOW)
    if in_git_days_ago:
        repo.commit(C, in_git_days_ago + 1, branch="main")
        repo.commit(A, in_git_days_ago)
    else:
        repo.commit(A, 100, branch="main")
    repo.publish("main")
    pr_refs = []
    if open_pr:
        git(repo.path, "checkout", "-q", "-B", "pr", "main")
        repo.commit(C, 1)
        git(repo.path, "update-ref", "refs/pull/1/head", "pr")
        pr_refs = ["refs/pull/1/head"]
    stamp = NOW - published_days_ago * DAY
    pool = pool_with_records(tmp_path, [A, C], {"7-1": {"refs": [C], "published_at": stamp}})
    lines = orphan_lines(repo, pool, NOW, pr_refs=pr_refs, published_runs=["7-1"])
    assert "publications: 1" in lines[0]
    expected = f"- {C} (unreferenced since {time.strftime('%Y-%m-%d', time.gmtime(stamp))})"
    assert (expected in lines) == listed
    assert any(line.startswith(f"- {C} (unreferenced since") and ", orphan from " in line for line in lines) == waiting
    if not listed and not waiting:
        assert not any(line.startswith(f"- {C} ") for line in lines)


def test_orphans_published_twice_counts_from_the_latest(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.publish("main")
    pool = pool_with_records(tmp_path, [A, C], {"7-1": {"refs": [C], "published_at": NOW - 5 * DAY},
                                                "8-1": {"refs": [C], "published_at": NOW - 40 * DAY}})
    lines = orphan_lines(repo, pool, NOW, published_runs=["7-1", "8-1"])
    assert "No orphan refs." in lines and "Refs of the pool unreferenced for less than 7 days: 1" in lines


@pytest.mark.parametrize("run,content,message", [
    ("7-1", None, "run 7-1 published, but"),
    ("7-1", {"refs": ["curl/8.20.0-nothex"], "published_at": NOW}, "is not a publication record"),
    ("7-1", {"refs": [C], "published_at": "yesterday"}, "is not a publication record"),
    ("7-1", "[]", "is not a publication record"),
    ("7-1", "{not json", "cannot read"),
    ("7", {"refs": [C], "published_at": NOW}, "is not <run id>-<attempt>"),
], ids=["missing", "bad-ref", "bad-date", "not-an-object", "bad-json", "bad-run"])
def test_orphans_published_record_errors(tmp_path, run, content, message):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.publish("main")
    pool = pool_with_records(tmp_path, [A], {} if content is None else {run: content})
    with pytest.raises(deps.OrphanError, match=re.escape(message)):
        orphan_lines(repo, pool, NOW, published_runs=[run])


def test_orphans_published_runs_cli(tmp_path):
    repo = LockRepo(tmp_path, int(time.time()))
    repo.commit(A, 100, branch="main")
    repo.publish("main")
    pool = pool_with_records(tmp_path, [A, C], {"7-1": {"refs": [C], "published_at": int(time.time()) - 40 * DAY}})
    result = run("orphans", "--repo", str(repo.path), "--pool", pool, "--published-runs", "7-1")
    assert result.returncode == 0 and f"- {C} " in result.stdout, result.stderr


def write_lock(repo, text, days_ago, msg="lock"):
    (repo.path / "src" / "deps.lock.mk").write_text(text, encoding="utf-8")
    git(repo.path, "add", "-A")
    git(repo.path, "commit", "-q", "-m", msg, when=NOW - int(days_ago * DAY))


def in_grace(lines, count=1):
    return "No orphan refs." in lines and f"Refs of the pool unreferenced for less than 7 days: {count}" in lines


def test_orphans_merge_of_an_old_branch_starts_the_grace(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 300, branch="main")
    repo.commit(B, 200, branch="feature", start="main")
    git(repo.path, "checkout", "-q", "main")
    (repo.path / "x").write_text("x")
    git(repo.path, "add", "-A")
    git(repo.path, "commit", "-q", "-m", "x", when=NOW - 5 * DAY)
    git(repo.path, "merge", "-q", "--no-ff", "-m", "merge", "feature", when=NOW - 3600)
    git(repo.path, "branch", "-q", "-D", "feature")
    repo.publish("main")
    assert in_grace(orphan_lines(repo, pool_with(tmp_path, A, B), NOW))


def test_orphans_squash_while_the_branch_is_kept_starts_the_grace(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 300, branch="main")
    repo.commit(B, 200, branch="feature", start="main")
    repo.commit(B, 0.04, branch="main", start="main")
    repo.publish("main", "feature")
    assert in_grace(orphan_lines(repo, pool_with(tmp_path, A, B), NOW))


def test_orphans_removed_dependency_starts_the_grace(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    git(repo.path, "checkout", "-q", "-B", "main")
    (repo.path / "src").mkdir()
    write_lock(repo, f"DEP_REF_curl := {A}\nDEP_REF_zlib := zlib/1.3-dddddddddddd\n", 300)
    write_lock(repo, "DEP_REF_zlib := zlib/1.3-dddddddddddd\n", 0.04)
    repo.publish("main")
    assert in_grace(orphan_lines(repo, pool_with(tmp_path, A, "zlib/1.3-dddddddddddd"), NOW))


def test_orphans_ref_of_a_maintained_release_branch_is_kept(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    base = repo.commit(A, 100, branch="main")
    repo.commit(B, 60)
    repo.commit(A, 10, branch="5.0.0", start=base)
    repo.publish("main", "5.0.0")
    git(repo.path, "checkout", "-q", "main")
    git(repo.path, "branch", "-q", "-D", "5.0.0")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW)
    assert lines[0].startswith("Maintained branches: 5.0.0, main;") and "No orphan refs." in lines


def test_orphans_every_open_pull_request_counts(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.publish("main")
    repo.commit(B, 60, branch="pr1", start="main")
    git(repo.path, "update-ref", "refs/pull/1/head", "pr1")
    repo.commit(C, 50, branch="pr2", start="main")
    git(repo.path, "update-ref", "refs/pull/2/head", "pr2")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B, C), NOW, pr_refs=["refs/pull/1/head", "refs/pull/2/head"])
    assert "No orphan refs." in lines


def test_orphans_history_of_a_remote_only_branch_is_read(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 80, branch="feature", start="main")
    repo.commit(C, 70)
    repo.publish("main", "feature")
    git(repo.path, "checkout", "-q", "main")
    git(repo.path, "branch", "-q", "-D", "feature")
    listed = [line.split()[1] for line in orphan_lines(repo, pool_with(tmp_path, A, B, C), NOW) if line.startswith("- ")]
    assert B in listed


def test_orphans_abandonment_uses_the_committer_date(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    (repo.path / "src" / "deps.lock.mk").write_text(f"DEP_REF_curl := {B}\n", encoding="utf-8")
    git(repo.path, "add", "-A")
    env_date = {"GIT_AUTHOR_DATE": f"{NOW - DAY} +0000"}
    subprocess.run(["git", "-C", str(repo.path), "commit", "-q", "-m", "b"], check=True, capture_output=True,
                   env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
                        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t", "GIT_COMMITTER_DATE": f"{NOW - 40 * DAY} +0000", **env_date})
    repo.publish("main")
    assert any(line.startswith(f"- {A} ") for line in orphan_lines(repo, pool_with(tmp_path, A, B), NOW))


def test_orphans_sees_a_side_branch_that_a_merge_discarded(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 90, branch="feature", start="main")
    git(repo.path, "checkout", "-q", "main")
    git(repo.path, "merge", "-q", "--no-ff", "-s", "ours", "-m", "merge", "feature", when=NOW - 80 * DAY)
    git(repo.path, "branch", "-q", "-D", "feature")
    repo.publish("main")
    assert any(line.startswith(f"- {B} ") for line in orphan_lines(repo, pool_with(tmp_path, A, B), NOW))


def test_orphans_ignores_values_of_the_history_that_are_not_pool_refs(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(f"{A}/manifest.json#;touch${{IFS}}pwned;", 100, branch="main")
    repo.commit(A, 60)
    repo.commit(B, 40)
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW, bucket="b")
    assert [line.split()[1] for line in lines if line.startswith("- ")] == [A]
    assert not any(";" in line or "$" in line or "#" in line for line in lines[1:])


@pytest.mark.parametrize("line", ["DEP_REF_curl := curl/8.20.0-xyz", f" DEP_REF_curl := {A}", f"DEP_REF_curl += {A}",
                                  f"override DEP_REF_curl := {A}", f"DEP_REF_curl := {A}\t",
                                  f"DEP_REF_curl := {A}\nDEP_REF_curl := {B}"])
def test_orphans_fails_on_a_malformed_lock_of_a_maintained_branch(tmp_path, line):
    repo = LockRepo(tmp_path, int(time.time()))
    repo.commit(A, 100, branch="main")
    (repo.path / "src" / "deps.lock.mk").write_text(f"# lock\n{line}\n", encoding="utf-8")
    git(repo.path, "commit", "-q", "-am", "bad")
    repo.publish("main")
    result = run("orphans", "--repo", str(repo.path), "--pool", pool_with(tmp_path, A, B))
    assert result.returncode == 1 and "unexpected line in src/deps.lock.mk" in result.stderr


@pytest.mark.parametrize("field,value", [("name", "cu/rl"), ("name", "curl\n"), ("version", "1.0/.."),
                                         ("version", ".."), ("version", "1.0 x")])
def test_name_and_version_are_single_path_segments(field, value):
    result = errors(doc(entry(value) if field == "name" else entry("curl", version=value)))
    assert any(f"`{field}` {value!r} must be a single path segment" in e for e in result)


@pytest.mark.parametrize("pool_refs,unused_days", [(None, 60), ((A,), 60), (None, 5), ((A,), 5)],
                         ids=["absent-orphan", "other-ref-orphan", "absent-in-grace", "other-ref-in-grace"])
def test_orphans_pending_when_the_pool_serves_no_ref_of_the_branches(tmp_path, pool_refs, unused_days):
    repo = LockRepo(tmp_path, int(time.time()))
    repo.commit(A, 100, branch="main")
    repo.commit(B, unused_days)
    repo.publish("main")
    pool = f"file://{tmp_path}/absent" if pool_refs is None else pool_with(tmp_path, *pool_refs)
    result = run("orphans", "--repo", str(repo.path), "--pool", pool)
    assert result.returncode == 0 and "\nPENDING - the pool serves none of the refs" in result.stdout
    assert "aws s3 rm" not in result.stdout and "No orphan refs." not in result.stdout


def test_orphans_pool_error_on_a_ref_in_grace_fails(tmp_path):
    repo = LockRepo(tmp_path, int(time.time()))
    repo.commit(A, 100, branch="main")
    repo.commit(B, 5)
    repo.publish("main")
    pool = pool_with(tmp_path, A, B)
    (tmp_path / "pool" / A / "manifest.json").write_text("not json", encoding="utf-8")
    result = run("orphans", "--repo", str(repo.path), "--pool", pool)
    assert result.returncode == 1 and f"{A}/manifest.json" in result.stderr


def test_orphans_pool_error_while_probing_fails(tmp_path):
    repo = LockRepo(tmp_path, int(time.time()))
    repo.commit(A, 100, branch="main")
    repo.commit(B, 60)
    repo.publish("main")
    pool = pool_with(tmp_path, A, B)
    (tmp_path / "pool" / B / "manifest.json").write_text("not json", encoding="utf-8")
    result = run("orphans", "--repo", str(repo.path), "--pool", pool)
    assert result.returncode == 1 and f"{B}/manifest.json" in result.stderr


@pytest.mark.parametrize("setup", ["no-origin", "fork", "single-branch", "other-repo"])
def test_orphans_fails_on_an_incomplete_clone(tmp_path, setup):
    repo = LockRepo(tmp_path, int(time.time()))
    repo.commit(A, 100, branch="main")
    repo.commit(B, 60)
    repo.publish("main")
    if setup == "no-origin":
        git(repo.path, "config", "--unset-all", "remote.origin.fetch")
        git(repo.path, "config", "--unset", "remote.origin.url")
    elif setup == "fork":
        git(repo.path, "remote", "set-url", "origin", "https://github.com/someone/wazuh.git")
    elif setup == "other-repo":
        git(repo.path, "remote", "set-url", "origin", "https://github.com/wazuh/wazuh-indexer")
    else:
        git(repo.path, "config", "remote.origin.fetch", "+refs/heads/main:refs/remotes/origin/main")
    result = run("orphans", "--repo", str(repo.path), "--pool", pool_with(tmp_path, A, B))
    assert result.returncode == 1 and result.stderr.startswith("ERROR: orphans:")


def test_orphans_branch_and_tag_named_like_a_remote_branch(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    base = repo.commit(A, 100, branch="main")
    repo.commit(B, 60)
    repo.commit(A, 10, branch="5.0.0", start=base)
    repo.publish("main", "5.0.0")
    git(repo.path, "branch", "-q", "origin/5.0.0", "main")
    git(repo.path, "tag", "origin/5.0.0", "main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW)
    assert lines[0].startswith("Maintained branches: 5.0.0, main;") and "No orphan refs." in lines


def test_orphans_delete_commands_are_quoted_for_the_shell(tmp_path):
    repo = LockRepo(tmp_path, NOW)
    repo.commit(A, 100, branch="main")
    repo.commit(B, 40)
    repo.publish("main")
    lines = orphan_lines(repo, pool_with(tmp_path, A, B), NOW)
    assert lines[-2:] == [f"  aws s3 rm 's3://<bucket>/deps/pool/{A}/manifest.json'",
                          f"  aws s3 rm 's3://<bucket>/deps/pool/{A}/' --recursive"]
