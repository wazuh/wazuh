#!/usr/bin/env python3
"""Check the systemd variant of the manager's installed-file inventory against the installers' sources.

manager_base.csv is captured in a container without systemd, and only under the installation and
configuration directories. On a systemd host the same package differs in two ways that capture cannot
see: bin/wazuh-manager-service-control loses its set-user-ID bit, and the units that run it as root are
installed outside both directories. manager_systemd.csv lists those rows; it replaces the row of the same
path in manager_base.csv and adds the others.

No systemd host is installed here, so the rows are checked against what writes them: the unit templates,
src/init/init.sh, the DEB rules and postinst, and the RPM spec. A unit added to, or dropped from, one of
them without the others, or a helper mode changed in one place only, fails this check.
"""
import argparse
import csv
import os
import re
import sys

HELPER = 'bin/wazuh-manager-service-control'
UNIT_DIRECTORY = '/usr/lib/systemd/system/'
UNIT_PREFIX = 'wazuh-manager-service-control'
TEMPLATES = 'src/init/templates'
INIT_SH = 'src/init/init.sh'
INST_FUNCTIONS = 'src/init/inst-functions.sh'
DEB_RULES = 'packages/debs/SPECS/wazuh-manager/debian/rules'
DEB_POSTINST = 'packages/debs/SPECS/wazuh-manager/debian/postinst'
RPM_SPEC = 'packages/rpms/SPECS/wazuh-manager.spec'


def read_rows(path: str) -> dict:
    """Return the rows of an expected-files CSV, by path."""
    with open(path, newline='') as csv_file:
        return {row['full_filename']: row for row in csv.DictReader(csv_file)}


def chmods(text: str, mode: str) -> bool:
    """Whether a shell text sets the helper to `mode` (a leading zero is optional) with chmod."""
    return re.search(rf'chmod 0?{mode} \S*{re.escape(HELPER)}\b', text) is not None


def check(root: str, base_csv: str, systemd_csv: str) -> list:
    """Return every disagreement between the two inventories and the installers' sources."""
    errors = []
    sources = {}
    for name in (INIT_SH, INST_FUNCTIONS, DEB_RULES, DEB_POSTINST, RPM_SPEC):
        with open(os.path.join(root, name)) as source:
            sources[name] = source.read()

    base = read_rows(base_csv)
    systemd = read_rows(systemd_csv)

    helpers = [path for path in systemd if path.endswith('/' + HELPER)]
    units = {os.path.basename(path): row for path, row in systemd.items() if path.startswith(UNIT_DIRECTORY)}
    for path in systemd:
        if path not in helpers and not path.startswith(UNIT_DIRECTORY):
            errors.append(f'{path}: not the service-control helper nor a unit in {UNIT_DIRECTORY}')
    if len(helpers) != 1:
        return errors + [f'expected one row for {HELPER} in {os.path.basename(systemd_csv)}, found {len(helpers)}']

    # The helper: set-user-ID without systemd (the base inventory), not under it.
    helper = helpers[0]
    base_mode = base.get(helper, {}).get('mode')
    systemd_mode = systemd[helper]['mode']
    if base_mode is None:
        errors.append(f'{helper}: no row in {os.path.basename(base_csv)}')
    elif int(base_mode, 8) != int(systemd_mode, 8) | 0o4000 or int(systemd_mode, 8) & 0o7000:
        errors.append(f'{helper}: mode {base_mode} without systemd and {systemd_mode} with it; expected the same '
                      f'mode with the set-user-ID bit only without systemd')
    else:
        if f'-m {base_mode} ' not in next((line for line in sources[INST_FUNCTIONS].splitlines()
                                           if f'build/{HELPER} ' in line), ''):
            errors.append(f'{INST_FUNCTIONS}: does not install {HELPER} with mode {base_mode}')
        if not chmods(sources[INIT_SH], systemd_mode):
            errors.append(f'{INIT_SH}: does not chmod {HELPER} to {systemd_mode} when it writes the units')
        for mode in (base_mode, systemd_mode):
            if not chmods(sources[DEB_POSTINST], mode):
                errors.append(f'{DEB_POSTINST}: does not chmod {HELPER} to {mode}')
        if not chmods(sources[RPM_SPEC], base_mode):
            errors.append(f'{RPM_SPEC}: does not chmod {HELPER} to {base_mode} without systemd')
        if not re.search(rf'%attr\(0?{systemd_mode}, *root, *wazuh-manager\)[^\n]*/{re.escape(HELPER)}\n',
                         sources[RPM_SPEC]):
            errors.append(f'{RPM_SPEC}: %files does not list {HELPER} with mode {systemd_mode}')

    # The units: the templates and the inventory name the same ones, and every installer installs each.
    templates = {name for name in os.listdir(os.path.join(root, TEMPLATES)) if name.startswith(UNIT_PREFIX)}
    for name in sorted(templates - set(units)):
        errors.append(f'{TEMPLATES}/{name}: no row in {os.path.basename(systemd_csv)}')
    for name in sorted(set(units) - templates):
        errors.append(f'{UNIT_DIRECTORY}{name}: no template in {TEMPLATES}')
    for name, row in sorted(units.items()):
        if (row['owner_name'], row['group_name'], row['mode'], row['type']) != ('root', 'root', '644', 'file'):
            errors.append(f'{UNIT_DIRECTORY}{name}: expected root,root,644,file')
        if UNIT_DIRECTORY + name in base:
            errors.append(f'{UNIT_DIRECTORY}{name}: also in {os.path.basename(base_csv)}')
        if name not in sources[INIT_SH]:
            errors.append(f'{INIT_SH}: does not install {name}')
        if f'{TEMPLATES}/{name}' not in sources[DEB_RULES]:
            errors.append(f'{DEB_RULES}: does not install {name}')
        if f'{TEMPLATES}/{name}' not in sources[RPM_SPEC]:
            errors.append(f'{RPM_SPEC}: %install does not install {name}')
        if f'\n%attr(0{row["mode"]}, {row["owner_name"]}, {row["group_name"]}) {UNIT_DIRECTORY}{name}\n' not in sources[RPM_SPEC]:
            errors.append(f'{RPM_SPEC}: %files does not list {UNIT_DIRECTORY}{name} as '
                          f'{row["owner_name"]}:{row["group_name"]} {row["mode"]} (%defattr would give it the '
                          f'manager group)')

    return errors


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--root', default=os.path.normpath(os.path.join(here, '..', '..', '..')),
                        help='Repository checkout. Default: the one this script is in.')
    parser.add_argument('--base', default=os.path.join(here, 'manager_base.csv'),
                        help='Inventory without systemd.')
    parser.add_argument('--systemd', default=os.path.join(here, 'manager_systemd.csv'),
                        help='Rows that differ on a systemd host.')
    args = parser.parse_args()

    errors = check(args.root, args.base, args.systemd)
    for error in errors:
        print(f'ERROR: {error}', file=sys.stderr)
    if not errors:
        print(f'{os.path.basename(args.systemd)} agrees with the installers.')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
