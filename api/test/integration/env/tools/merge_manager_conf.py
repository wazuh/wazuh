"""Merge YAML fragments into the manager configuration file of an integration test node.

Usage: merge_manager_conf.py <wazuh-manager.yml> <fragment.yml>...

Each fragment is applied in order: a mapping is merged into the mapping at the same place, anything else (a scalar,
a list) replaces it. Run it with the manager's own interpreter, which has PyYAML.
"""

import sys

import yaml


def merge(target: dict, fragment: dict) -> dict:
    for key, value in fragment.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            merge(target[key], value)
        else:
            target[key] = value
    return target


def main(conf_file: str, fragments: list):
    with open(conf_file) as f:
        document = yaml.safe_load(f) or {}
    for fragment_file in fragments:
        with open(fragment_file) as f:
            merge(document, yaml.safe_load(f) or {})
    with open(conf_file, 'w') as f:
        yaml.safe_dump(document, f, sort_keys=False, default_flow_style=False)


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
