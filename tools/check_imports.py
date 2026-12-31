#!/usr/bin/env python3
"""Local V import DAG and strict allow-list audit for radoxv/wire."""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {'vendor', 'drift_tests', 'dist', 'build', 'profiles', 'governance', 'verifier', 'bridges', 'tools', '__pycache__'}
IMPORT = re.compile(r'^\s*import\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?:\s|$|\{)', re.M)
GROUPED_IMPORT_BLOCK = re.compile(r'^\s*import\s*\((.*?)\)', re.M | re.S)
LINE_COMMENT = re.compile(r'//[^\n]*')
BLOCK_COMMENT = re.compile(r'/\*.*?\*/', re.S)
MODULE = re.compile(r'^\s*module\s+([A-Za-z_]\w*)', re.M)
VMOD_NAME = re.compile(r"^\s*name:\s*'([^']+)'", re.M)


def strip_comments(src: str) -> str:
    return LINE_COMMENT.sub('', BLOCK_COMMENT.sub('', src))


def extract_imports(src: str) -> list[str]:
    clean = strip_comments(src)
    found = list(IMPORT.findall(clean))
    for blk in GROUPED_IMPORT_BLOCK.findall(clean):
        for raw_line in blk.splitlines():
            tok = raw_line.strip().split(' ', 1)[0].strip()
            if tok and re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*', tok):
                found.append(tok)
    return found

# Strict per-module allowed runtime imports (Phase 05 DAG):
# - External runtime dependencies limited strictly to:
#   radoxv/base, radoxv/codec, radoxv/embedded, radoxv/flow, radoxv/security,
#   radoxv/tasks (+ permitted lower transitive layers: radoxv/memory, radoxv/kernels,
#   radoxv/collections, radoxv/storage, radoxv/check, radoxv/bench, radoxv/state,
#   radoxv/inspect, radoxv/observe, and audited vlib modules)
# - Strictly acyclic internal DAG across all 16 modules (root wire + 15 submodules)
# - Zero imports of drift_v, vlib/log, or any upper/lateral ecosystem repo
ALLOWED_RUNTIME_IMPORTS = {
    'wire': {
        'base.clock',
        'base.context',
        'base.errors',
        'codec',
        'kernels.bits',
        'observe',
        'security.capabilities',
        'sync',
        'tasks.resilience',
    },
    'wire.http': {
        'wire',
        'base.context',
        'base.errors',
        'observe',
        'security.capabilities',
        'sync',
        'tasks.resilience',
        'time',
    },
    'wire.rpc': {
        'wire',
        'wire.http',
        'base.context',
        'base.errors',
        'codec.json',
        'codec.schema',
        'flow',
        'observe',
        'security.identity',
        'sync',
    },
    'wire.messaging': {
        'wire',
        'base.context',
        'base.errors',
        'codec',
        'flow',
        'observe',
        'sync',
    },
    'wire.mqtt': {
        'wire',
        'wire.messaging',
        'base.context',
        'base.errors',
        'observe',
        'security.identity',
        'sync',
    },
    'wire.coap': {
        'wire',
        'base.context',
        'base.errors',
        'observe',
        'security.identity',
        'sync',
    },
    'wire.ble': {
        'wire',
        'base.context',
        'base.errors',
        'embedded.hal',
        'observe',
        'sync',
    },
    'wire.threadmesh': {
        'wire',
        'base.context',
        'base.errors',
        'inspect',
        'memory',
        'observe',
        'security.identity',
        'sync',
    },
    'wire.matter': {
        'wire',
        'wire.threadmesh',
        'base.context',
        'base.errors',
        'codec.schema',
        'embedded.hal',
        'inspect',
        'math',
        'observe',
        'security',
        'sync',
    },
    'wire.lorawan': {
        'wire',
        'base.context',
        'base.errors',
        'observe',
        'security.identity',
        'sync',
    },
    'wire.modbus': {
        'wire',
        'base.context',
        'base.errors',
        'codec',
        'embedded.hal',
        'math',
        'observe',
        'sync',
    },
    'wire.opcua': {
        'wire',
        'base.context',
        'base.errors',
        'codec.schema',
        'inspect',
        'observe',
        'security.identity',
        'sync',
    },
    'wire.can': {
        'wire',
        'base.context',
        'base.errors',
        'embedded.hal',
        'observe',
        'sync',
    },
    'wire.dds': {
        'wire',
        'wire.messaging',
        'base.context',
        'base.errors',
        'codec.schema',
        'flow',
        'observe',
        'sync',
    },
    'wire.discovery': {
        'wire',
        'base.context',
        'base.errors',
        'observe',
        'sync',
    },
    'wire.timesync': {
        'wire',
        'base.clock',
        'base.context',
        'base.errors',
        'memory',
        'observe',
        'sync',
    },
}

EXPECTED_MODULES = set(ALLOWED_RUNTIME_IMPORTS.keys())

ALLOWED_ENTRYPOINT_IMPORTS = set(ALLOWED_RUNTIME_IMPORTS.keys()) | {
    'base.clock',
    'base.context',
    'base.errors',
    'codec',
    'codec.json',
    'codec.schema',
    'embedded.hal',
    'flow',
    'inspect',
    'math',
    'memory',
    'observe',
    'security',
    'security.capabilities',
    'security.identity',
    'security.primitives',
    'tasks.byteio',
    'tasks.resilience',
    'time',
}

FORBIDDEN_PREFIXES = (
    'drift_v',
    'iot',
    'ai',
    'app',
    'tensor',
    'compute',
    'query',
    'search',
    'energy',
    'geometry',
    'linalg',
    'observations',
    'quantum',
    'robotics',
    'science',
    'simulation',
    'syncdata',
    'log',
)


def root_module_name(root: Path) -> str:
    vmod = root / 'v.mod'
    if vmod.is_file():
        m = VMOD_NAME.search(vmod.read_text(encoding='utf-8'))
        if m:
            return m[1]
    return root.name


def module_key_for_path(root: Path, root_mod: str, path: Path) -> str:
    rel_parts = path.parent.relative_to(root).parts
    if not rel_parts:
        return root_mod
    if rel_parts[0] == root_mod:
        return '.'.join(rel_parts)
    return '.'.join((root_mod, *rel_parts))


def scan(root: Path, require_complete: bool = True):
    root_mod = root_module_name(root)
    paths = [
        p for p in root.rglob('*.v')
        if not any(x.startswith('.') or x in EXCLUDED for x in p.relative_to(root).parts)
    ]
    modules = {}
    file_mod = {}
    violations = []
    for p in paths:
        if p.name.endswith('_test.v'):
            continue
        rel = str(p.relative_to(root))
        clean_src = strip_comments(p.read_text(encoding='utf-8'))
        m = MODULE.search(clean_src)
        if not m:
            violations.append(f'{rel}: missing module declaration')
            continue
        if m[1] == 'main':
            if not p.relative_to(root).parts or p.relative_to(root).parts[0] != 'examples':
                violations.append(f'{rel}: module main is only allowed under examples/')
            continue
        key = module_key_for_path(root, root_mod, p)
        expected_leaf = key.rsplit('.', 1)[-1]
        if m[1] != expected_leaf:
            violations.append(f'{rel}: declared module {m[1]} does not match directory module {expected_leaf}')
        modules.setdefault(key, set()).add(m[1])
        file_mod[p] = key

    edges, entrypoints, external = set(), set(), set()
    for mod_key in sorted(modules):
        if mod_key not in ALLOWED_RUNTIME_IMPORTS:
            violations.append(f'undeclared production module {mod_key}')
    if require_complete:
        for expected in sorted(EXPECTED_MODULES - set(modules)):
            violations.append(f'missing expected production module {expected}')
    for p in paths:
        if p.name.endswith('_test.v'):
            continue
        src = file_mod.get(p, '')
        rel = str(p.relative_to(root))
        for dst in extract_imports(p.read_text(encoding='utf-8')):
            if any(dst == pref or dst.startswith(pref + '.') for pref in FORBIDDEN_PREFIXES):
                violations.append(f'{rel} imports forbidden dependency {dst} in production')
            if src in modules:
                allowed = ALLOWED_RUNTIME_IMPORTS.get(src)
                if allowed is None:
                    violations.append(f'{rel}: undeclared production module {src}')
                elif dst not in allowed:
                    violations.append(f'{rel}: disallowed runtime import {dst} from {src}')
                if dst in modules:
                    edges.add((src, dst))
                else:
                    external.add((rel, dst))
            elif dst in modules:
                entrypoints.add((rel, dst))
            else:
                if dst not in ALLOWED_ENTRYPOINT_IMPORTS:
                    violations.append(f'{rel}: disallowed entrypoint import {dst}')
                external.add((rel, dst))

    adj = {n: [] for n in modules}
    for a, b in edges:
        adj[a].append(b)
    visiting, done = set(), set()

    def visit(n):
        if n in visiting:
            violations.append(f'local import cycle through {n}')
            return
        if n in done:
            return
        visiting.add(n)
        for x in adj[n]:
            visit(x)
        visiting.remove(n)
        done.add(n)

    for n in sorted(adj):
        visit(n)

    return {
        'scope': 'direct local source imports with strict Phase-05 DAG and audited vlib allow-list enforcement',
        'modules': sorted(modules),
        'runtime_import_candidates': sorted(edges),
        'entrypoint_import_candidates': sorted(entrypoints),
        'allowed_external_and_vlib_imports': sorted(external),
        'violations': sorted(violations),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=ROOT)
    p.add_argument('--allow-incomplete', action='store_true', help='Skip required module completeness check (pre-implementation only)')
    a = p.parse_args()
    report = scan(a.root.resolve(), require_complete=not a.allow_incomplete)
    print(json.dumps(report, indent=2))
    raise SystemExit(1 if report['violations'] else 0)


if __name__ == '__main__':
    main()
