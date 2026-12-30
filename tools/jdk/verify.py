"""Check the class inventory or replay completed JVM reports without trusting cached timings."""
from pathlib import Path
import argparse
from launcher import study


def classes(root):
    seen = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    if 'CompareRegex.class' not in seen or any(
        '/' in name or not name.endswith('.class') or
        (name != 'CompareRegex.class' and not name.startswith('CompareRegex$')) for name in seen
    ):
        raise ValueError('Use a fresh class directory containing only the compiled CompareRegex driver')


def replay(folder):
    plan = study.read(folder / 'plan.json')
    for phase in ('parity', 'raw'):
        statuses = sorted((folder / phase).glob('*/status.json'))
        if not statuses:
            raise ValueError(f'No {phase} evidence')
        for path in statuses:
            item = study.read(path)
            if item['status'] != 'ok':
                raise ValueError(f'Incomplete process at {path}')
            log = path.with_name('stdout.jsonl')
            if study.sha(log) != item['stdout_sha256']:
                raise ValueError(f'Log digest changed at {path}')
            check = {k: item[k] for k in ('mode', 'case', 'jdk', 'engine', 'status')}
            study.inspect_stream(log, check, plan)
            for key in check:
                if check[key] != item[key]:
                    raise ValueError(f'{key} mismatch at {path}')
        print(f'Verified {len(statuses)} {phase} processes')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('folder', nargs='?', type=Path)
    p.add_argument('--classes', type=Path)
    a = p.parse_args()
    if not (a.classes or a.folder):
        p.error('Specify --classes, a completed study folder, or both')
    if a.classes:
        classes(a.classes)
    if a.folder:
        replay(a.folder)
