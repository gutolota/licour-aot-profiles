#!/usr/bin/env python3
"""Validate all profiles/*.licourprofile.json files and rebuild/verify index.json."""
import argparse
import json
from pathlib import Path
import sys

ALLOWED_KEYS = {
    'schema', 'pe_sha256', 'module_name', 'lifter_version',
    'created_at', 'hot_rvas', 'quarantined_rvas',
}


def validate_profile(path: Path) -> dict:
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError(f'{path.name}: top-level JSON must be an object')
    extra = set(data.keys()) - ALLOWED_KEYS
    if extra:
        raise ValueError(f'{path.name}: disallowed keys present (no PII/paths allowed): {sorted(extra)}')
    if int(data.get('schema', 0)) != 1:
        raise ValueError(f'{path.name}: schema must be 1')
    sha = str(data.get('pe_sha256', '')).strip().lower()
    if len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
        raise ValueError(f'{path.name}: invalid pe_sha256')
    expected_name = f'{sha[:16]}.licourprofile.json'
    if path.name != expected_name:
        raise ValueError(f'{path.name}: filename must match {expected_name}')
    mod = str(data.get('module_name', '')).strip()
    if not mod or '/' in mod or '\\' in mod:
        raise ValueError(f'{path.name}: module_name must be a bare filename (no paths)')

    def check_rvas(lst, label):
        if not isinstance(lst, list):
            raise ValueError(f'{path.name}: {label} must be a list')
        seen = set()
        for item in lst:
            if not isinstance(item, str) or not item.startswith('0x'):
                raise ValueError(f'{path.name}: {label} item must be 0x-prefixed hex: {item!r}')
            val = int(item, 16)
            if val <= 0 or val >= 0x80000000:
                raise ValueError(f'{path.name}: {label} RVA out of range: {item}')
            if item in seen:
                raise ValueError(f'{path.name}: duplicate RVA {item} in {label}')
            seen.add(item)
        return seen

    hot = check_rvas(data.get('hot_rvas', []), 'hot_rvas')
    quar = check_rvas(data.get('quarantined_rvas', []), 'quarantined_rvas')
    overlap = hot & quar
    if overlap:
        raise ValueError(f'{path.name}: quarantined RVAs must not appear in hot_rvas: {sorted(overlap)[:5]}')
    return data


def build_index(root: Path) -> dict:
    profiles_dir = root / 'profiles'
    entries = []
    for p in sorted(profiles_dir.glob('*.licourprofile.json')):
        d = validate_profile(p)
        entries.append(dict(
            pe_sha256=d['pe_sha256'],
            pe_sha16=d['pe_sha256'][:16],
            module_name=d['module_name'],
            lifter_version=d['lifter_version'],
            created_at=d['created_at'],
            hot_count=len(d['hot_rvas']),
            quarantined_count=len(d['quarantined_rvas']),
            path=f'profiles/{p.name}',
        ))
    return dict(schema=1, profiles=entries)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write-index', action='store_true')
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    idx = build_index(root)
    idx_path = root / 'index.json'
    rendered = json.dumps(idx, indent=2) + '\n'
    if args.write_index:
        idx_path.write_text(rendered, encoding='utf-8')
        print(f'Validated {len(idx["profiles"])} profile(s) and updated index.json.')
    else:
        if not idx_path.is_file() or idx_path.read_text(encoding='utf-8') != rendered:
            print('index.json is out of date. Run: python3 scripts/validate_profiles.py --write-index', file=sys.stderr)
            raise SystemExit(1)
        print(f'OK: {len(idx["profiles"])} profile(s) validated and index.json matches.')


if __name__ == '__main__':
    main()
