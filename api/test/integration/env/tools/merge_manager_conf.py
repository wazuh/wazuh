"""Merge YAML fragments into the manager configuration file of an integration test node.

Usage: merge_manager_conf.py <wazuh-manager.yml> <fragment.yml>...

Each fragment is applied in order: a mapping is merged into the mapping at the same place, anything else (a scalar,
a list) replaces it. Run it with the manager's own interpreter, which has PyYAML. PyYAML follows YAML 1.1, the
manager YAML 1.2: the files are read with the 1.2 core schema's types and every string is written double-quoted.
"""

import re
import sys

import yaml


class YamlCore(yaml.SafeLoader):
    """Plain scalars typed by the YAML 1.2 core schema, as the manager reads them: PyYAML's own rules are
    YAML 1.1's, where `yes` is a boolean, `017` is octal (15) and `1:30` is 90."""


YamlCore.yaml_implicit_resolvers = {}
for _tag, _pattern, _first in (
        ("null", r"~|null|Null|NULL|", ["~", "n", "N", ""]),
        ("bool", r"true|True|TRUE|false|False|FALSE", list("tTfF")),
        ("int", r"[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+", list("-+0123456789")),
        ("float", r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN)",
         list("-+.0123456789"))):
    YamlCore.add_implicit_resolver("tag:yaml.org,2002:" + _tag, re.compile(f"^(?:{_pattern})$"), _first)


def _core_int(loader, node):
    text = loader.construct_scalar(node)
    return int(text[2:], 8 if text[1] == "o" else 16) if text[:2] in ("0o", "0x") else int(text, 10)


YamlCore.add_constructor("tag:yaml.org,2002:int", _core_int)


class QuotedStrings(yaml.SafeDumper):
    """Every string double-quoted: PyYAML would leave plain a string that YAML 1.2 reads as another type (0o17)."""

    def represent_str(self, data):
        return self.represent_scalar("tag:yaml.org,2002:str", data, style='"')

    def represent_dict(self, data):
        return yaml.MappingNode("tag:yaml.org,2002:map",
                                [(self.represent_scalar("tag:yaml.org,2002:str", key) if isinstance(key, str)
                                  else self.represent_data(key), self.represent_data(value))
                                 for key, value in data.items()])


QuotedStrings.add_representer(str, QuotedStrings.represent_str)
QuotedStrings.add_representer(dict, QuotedStrings.represent_dict)


def merge(target: dict, fragment: dict) -> dict:
    for key, value in fragment.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            merge(target[key], value)
        else:
            target[key] = value
    return target


def main(conf_file: str, fragments: list):
    with open(conf_file) as f:
        document = yaml.load(f, Loader=YamlCore) or {}
    for fragment_file in fragments:
        with open(fragment_file) as f:
            merge(document, yaml.load(f, Loader=YamlCore) or {})
    with open(conf_file, 'w') as f:
        yaml.dump(document, f, Dumper=QuotedStrings, sort_keys=False, default_flow_style=False, width=float('inf'))


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
