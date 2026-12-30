"""Precompiled java.util.regex and pure Java rmatch 3.0.0-RC2, isolated per process."""
import argparse
import csv
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import re
from statistics import median
import subprocess
import sys
import tempfile
import time

TARGETS = ('wuthering-1k', 'wuthering-10k', 'gitleaks-sample', 'gitleaks')
CASES = ('sanity-words', 'sanity-rules') + TARGETS
ENGINES = ('jdk', 'rmatch')
HARDWARE = {'apple': ('Darwin', 'arm64', 'aarch64'), 'linux': ('Linux', 'x86_64', 'amd64')}
JDK = {'21': '21.0.13.1+2-LTS', '27': '27.0.1.1+4'}
RC2 = 'eb2e44e70b2719abd9b7aeafa899e1996a81636dc03c7b49298397307c1758ec'
VM = ['-Xms128m', '-Xmx1g', '-Dfile.encoding=UTF-8']
POLICY = ('Validate both hosts before timing. Full Gitleaks parity timeout on either host excludes '
          'full Gitleaks on both hosts. Other parity failures veto all timings. Score dictionary, '
          'hit-enriched sample, then eligible full Gitleaks. One timing timeout finishes the pair '
          'but vetoes further pairs in that cell. Abort on any error or wrong answer.')
ENV = ('CLASSPATH', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS')


def require(value, message):
    if not value:
        raise ValueError(message)


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds')


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def identity(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()


def save(path, value):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(encode(value) + '\n', encoding='utf8')
    tmp.replace(path)


def read(path):
    return json.loads(Path(path).read_text(encoding='utf8'))


def table(path, rows):
    with path.open('w', encoding='utf8', newline='') as f:
        names = list(dict.fromkeys(k for row in rows for k in row))
        writer = csv.DictWriter(f, fieldnames=names)
        writer.writeheader()
        writer.writerows(rows)


def runtime(j, host):
    java = (Path(os.environ['JAVA' + j]) / 'bin/java').resolve(strict=True)
    lines = subprocess.check_output([str(java), '-XshowSettings:properties', '-version'],
                                   stderr=subprocess.STDOUT, text=True, timeout=15).splitlines()
    config = dict(s.lstrip().split(' = ', 1) for s in lines if ' = ' in s)
    require(config['java.runtime.version'] == JDK[j],
            'Unexpected JDK ' + j + ' runtime ' + config['java.runtime.version'])
    require(config['os.arch'] == HARDWARE[host][2], 'unexpected JVM architecture')
    vm = Path(config['java.home']) / 'lib/server' / ('libjvm.dylib' if host == 'apple' else 'libjvm.so')
    return {'java': str(java), 'launcher_sha256': sha(java), 'libjvm_sha256': sha(vm),
            'runtime': config['java.runtime.version'], 'arch': config['os.arch'],
            'vendor': config['java.vendor'], 'vm': config['java.vm.name']}


def setup(a, out):
    require(a.pairs >= 2 and a.pairs % 2 == 0, 'use an even number of pairs')
    require(min(a.warm_ms, a.measure_ms, a.timeout, a.check_timeout, a.budget) > 0, 'nonpositive budget')
    require(3 <= a.max_scans <= 100000, 'scan count out of range')
    host = a.host
    require(platform.system() == HARDWARE[host][0], 'wrong host operating system')
    files = {str(p): sha(p) for p in (
        Path('launcher/study.py'), Path('launcher/run.sh'), Path('runner/CompareRegex.java'),
        *sorted(Path('classes').rglob('*.class')))}
    require('classes/CompareRegex.class' in files, 'compile CompareRegex.java on Apple and copy classes/ to both hosts')
    require(sha(a.jar) == RC2, 'expected the 3.0.0-RC2 core JAR')
    manifest = read('fixtures/manifest.json')
    files['fixtures/manifest.json'] = sha('fixtures/manifest.json')
    require(manifest['sources']['jar']['sha256'] == RC2, 'manifest specifies a different JAR')
    specs = {}
    for case in CASES:
        source = Path('fixtures') / case
        fixture = manifest['cases'][case]
        records = case in ('gitleaks', 'gitleaks-sample', 'sanity-rules')
        names = ['input.txt', 'patterns.txt', 'names.txt', 'gold.sha', 'gold.count']
        if records:
            names.append('patterns-java.txt')
        else:
            require(not (source / 'patterns-java.txt').exists(), 'unexpected dictionary adaptation')
        for name in names:
            p = source / name
            files[str(p)] = sha(p)
            require(files[str(p)] == fixture['files'][name], 'manifest mismatch ' + str(p))
        digest = (source / 'gold.sha').read_text().split()[0]
        hits = int((source / 'gold.count').read_text())
        require(re.fullmatch('[a-f0-9]{64}', digest) and hits >= 0, 'invalid fixture digest or count')
        rules = len((source / 'patterns.txt').read_bytes().splitlines())
        require(rules == len((source / 'names.txt').read_bytes().splitlines()), 'mismatched names')
        expected_rules = {'wuthering-1k': 1000, 'wuthering-10k': 10000, 'gitleaks': 221, 'gitleaks-sample': 221}.get(case)
        require(rules > 0 and (not expected_rules or rules == expected_rules), 'rule count ' + case)
        size = (source / 'input.txt').stat().st_size
        require((hits, rules, size) == (fixture['count'], fixture['patterns'], fixture['bytes']),
                'fixture dimensions ' + case)
        specs[case] = dict(digest=digest, hits=hits, rules=rules, bytes=size, width=8 if records else 12,
                           records=fixture.get('records', 1), chars=fixture.get('bytes_excluding_lf'),
                           translated=len(manifest['java_adaptations']) if records else 0)

    # Within each cell, successive pairs of blocks use opposite orders.
    rng = random.Random(str(a.seed) + '/' + host)
    schedule = []
    for c in TARGETS:
        for b in range(a.pairs):
            if b % 2 == 0:
                flags = {j: rng.randrange(2) for j in JDK}
            jdks = list(JDK)
            rng.shuffle(jdks)
            for j in jdks:
                order = 'AB' if (flags[j] + b) % 2 == 0 else 'BA'
                schedule.append(dict(pair=len(schedule), block=b, jdk=j, case=c, order=order))
    contract = dict(files=files, jar_sha256=RC2, java=JDK, specs=specs, vm=VM, seed=a.seed, pairs=a.pairs,
                    warm_ms=a.warm_ms, measure_ms=a.measure_ms, max_scans=a.max_scans,
                    timeout=a.timeout, check_timeout=a.check_timeout, budget=a.budget, stop_policy=POLICY)
    o = dict(host=host, created=timestamp(), system=platform.system(), os_release=platform.release(),
             launcher_arch=platform.machine(), python=platform.python_version(), jar=str(a.jar),
             runtime={j: runtime(j, host) for j in JDK}, contract=contract, contract_id=identity(contract),
             schedule=schedule, schedule_id=identity(schedule))
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    save(out / 'plan.json', o)
    print('plan', sha(out / 'plan.json'), 'contract', o['contract_id'], 'order', o['schedule_id'], flush=True)


def confirm(out, o):
    require(out.is_dir() and not out.is_symlink() and not (out.stat().st_mode & 0o077), 'output dir must be private')
    require(o['launcher_arch'] == platform.machine() and o['system'] == platform.system(), 'host changed')
    require(identity(o['contract']) == o['contract_id'] and identity(o['schedule']) == o['schedule_id'], 'plan changed')
    require(sha(o['jar']) == RC2 == o['contract']['jar_sha256'], 'JAR changed')
    for path, digest in o['contract']['files'].items():
        require(sha(path) == digest, 'input changed ' + path)
    require({str(p) for p in Path('classes').rglob('*.class')} ==
            {k for k in o['contract']['files'] if k.endswith('.class')}, 'class inventory changed')
    for j in JDK:
        require(runtime(j, o['host']) == o['runtime'][j], 'runtime changed ' + j)


def verify_gold(out, o, case):
    gold = out / 'answers' / (case + '.bin')
    spec = o['contract']['specs'][case]
    require(sha(gold) == spec['digest'], 'wrong reference bytes ' + case)
    require(gold.stat().st_size == spec['hits'] * spec['width'], 'wrong reference length ' + case)


def launch_command(o, out, mode, j, case, engine):
    c = o['contract']
    warm, measure = (c['warm_ms'], c['measure_ms']) if mode == 'time' else (0, 0)
    return [o['runtime'][j]['java'], *c['vm'], '-cp', os.pathsep.join(('classes', o['jar'])),
            'CompareRegex', mode, engine, str(Path('fixtures') / case),
            str(out / 'answers' / (case + '.bin')), str(warm), str(measure), str(c['max_scans'])]


def inspect_stream(path, item, o):
    events, broken = [], 0
    with path.open('rb') as f:
        for line in f:
            try:
                event = json.loads(line)
                if not isinstance(event, dict) or 'kind' not in event:
                    broken += 1
                    continue
                events.append(event)
            except (UnicodeError, ValueError):
                broken += 1
    item.update(events=len(events), bad_lines=broken)
    if events:
        last = events[-1]
        item.update(last_kind=last['kind'], last_phase=last.get('phase', ''), last_index=last.get('index', ''))
    for e in events:
        if e['kind'] == 'setup':
            item['setup_ns'] = e['setup_ns']
        elif e['kind'] == 'metadata':
            for field in ('arch', 'runtime', 'records', 'chars', 'rules', 'translated'):
                if field in e:
                    item[field] = e[field]
    scans = [e for e in events if e['kind'] == 'scan']
    groups = {phase: [e['ns'] for e in scans if e['phase'] == phase]
              for phase in ('first', 'warm', 'measure')}
    first, warm, times = groups.values()
    item.update(warm_count=len(warm), measure_count=len(times))
    if first:
        item['first_ns'] = first[0]
        if 'setup_ns' in item:
            item['one_ns'] = item['setup_ns'] + first[0]
    if warm:
        item['warm_ns'] = median(warm)
    if times:
        item['measure_ns'] = median(times)
    # The incomplete rows above remain diagnostic evidence only.
    if item['status'] != 'ok':
        return
    c = o['contract']
    spec = c['specs'][item['case']]
    require(not broken and len(events) > 1, 'broken JSONL')
    meta, done = events[0], events[-1]
    require(meta['kind'] == 'metadata' and done['kind'] == 'complete', 'incomplete stream')
    require(meta['engine'] == item['engine'] and meta['case'] == item['case'], 'wrong route')
    require(meta['mode'] == item['mode'] and meta['max_scans'] == c['max_scans'], 'wrong mode or cap')
    for key in ('warm_ms', 'measure_ms'):
        require(meta[key] == (c[key] if item['mode'] == 'time' else 0), 'wrong phase budget')
    require(meta['rules'] == spec['rules'] and meta['records'] == spec['records'], 'wrong input count')
    require(spec['chars'] is None or meta['chars'] == spec['chars'], 'wrong record dimensions')
    require(meta['translated'] == (spec['translated'] if item['engine'] == 'jdk' else 0), 'adaptations changed')
    require(meta['sha256'] == ('' if item['mode'] == 'gold' else spec['digest']), 'oracle changed')
    require(meta['arch'] == o['runtime'][item['jdk']]['arch'], 'wrong runtime architecture')
    require(meta['runtime'] == JDK[item['jdk']], 'wrong runtime version')
    require(done['sha256'] == spec['digest'] and done['hits'] == spec['hits'], 'wrong digest or count')
    item.update(hits=done['hits'], answer_sha256=done['sha256'])
    require(all(s['verified'] and s['hits'] == spec['hits'] for s in scans), 'wrong scan answer')
    require(len(first) == 1 and first[0] == done['first_ns'], 'wrong first scan')
    require(done['setup_ns'] == item['setup_ns'] and done['setup_ns'] >= 0, 'wrong setup')
    require(warm == done['warm_ns'] and times == done['times_ns'], 'missing raw scan times')
    require(len(scans) == len(first) + len(warm) + len(times), 'unknown phase')
    require(all(s['ns'] >= 0 for s in scans), 'negative duration')
    if item['mode'] == 'time':
        for phase, values, n, budget in (('warm', warm, 1, c['warm_ms']), ('measure', times, 3, c['measure_ms'])):
            require(n <= len(values) <= c['max_scans'], 'bad scan count ' + phase)
            require(sum(values) >= budget * 1000000 or len(values) == c['max_scans'], 'scan budget ' + phase)
    else:
        require(not warm and not times, 'parity processes must not perform repeat scans')


def one(o, out, folder, deadline, mode, j, case, engine, **ids):
    command = launch_command(o, out, mode, j, case, engine)
    cap = o['contract']['timeout' if mode == 'time' else 'check_timeout']
    folder.mkdir(mode=0o700, exist_ok=False)
    item = dict(host=o['host'], utc=timestamp(), mode=mode, jdk=j, case=case, engine=engine,
                load1=os.getloadavg()[0], **ids)
    stdout = folder / 'stdout.jsonl'
    stderr = folder / 'stderr.log'
    with tempfile.TemporaryDirectory(dir=folder, prefix='tmp-') as tmp:
        command.insert(1, '-Djava.io.tmpdir=' + str(Path(tmp).resolve()))
        save(folder / 'invocation.json', dict(**item, command=command))
        with stdout.open('xb') as log, stderr.open('xb') as errors:
            remaining = deadline - time.monotonic()
            limit = min(cap, remaining)
            if limit <= 0:
                item.update(status='budget', wall_ns=0)
            else:
                item.update(timeout_s=round(limit, 3), status='ok')
                started = time.monotonic_ns()
                with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=errors) as p:
                    item['pid'] = p.pid
                    try:
                        p.wait(timeout=limit)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
                        item['status'] = 'budget' if remaining < cap else 'timeout'
                    except BaseException:
                        p.kill()
                        p.wait()
                        raise
                    item.update(wall_ns=time.monotonic_ns()-started, rc=p.returncode)
                    if p.returncode != 0 and item['status'] == 'ok':
                        item['status'] = 'failed'
    item.update(end=timestamp(), stdout_sha256=sha(stdout), stderr_sha256=sha(stderr))
    try:
        inspect_stream(stdout, item, o)
        if item['status'] == 'ok':
            verify_gold(out, o, case)
    except (ValueError, KeyError, IndexError, TypeError, OSError) as exc:
        item.update(status='invalid', issue=str(exc))
    save(folder / 'status.json', item)
    print(item['utc'], folder.name, mode, case, j, engine, item['status'],
          'wall_s', round(item['wall_ns'] / 1e9, 3), item.get('issue', ''), flush=True)
    return item


def estimates(checks, c):
    """One cold parity scan predicts only order of magnitude. Do not score against it."""
    totals = {case: 0.0 for case in TARGETS}
    for item in checks:
        if item['mode'] != 'check' or item['status'] != 'ok' or item['case'] not in TARGETS:
            continue
        first = item['first_ns'] / 1e9
        extra = max(c['warm_ms'] / 1e3, first) + max(c['measure_ms'] / 1e3, 3 * first)
        totals[item['case']] += c['pairs'] * (item['wall_ns'] / 1e9 + extra)
    return {name: round(seconds, 2) for name, seconds in totals.items()}


def parity(out, o):
    begin = time.monotonic()
    confirm(out, o)
    root = out / 'parity'
    root.mkdir(mode=0o700)
    (out / 'answers').mkdir(mode=0o700)
    deadline = begin + o['contract']['budget']
    checks = []
    passed = []
    failed = None
    for case in CASES:
        gold_engine = 'jdk' if case in ('sanity-rules', 'gitleaks', 'gitleaks-sample') else 'indexof'
        actions = [('gold', '21', gold_engine)] + [('check', j, e) for j in JDK for e in ENGINES]
        for mode, j, engine in actions:
            folder = root / ('%02d-%s-%s-%s-%s' % (len(checks), case, j, engine, mode))
            item = one(o, out, folder, deadline, mode, j, case, engine)
            checks.append(item)
            if item['status'] != 'ok':
                failed = dict(case=case, jdk=j, engine=engine, mode=mode, status=item['status'])
                break
        if failed:
            break
        passed.append(case)
    ok = not failed or (failed['case'] == 'gitleaks' and failed['status'] == 'timeout')
    pattern = estimates(checks, o['contract'])
    receipt = dict(utc=timestamp(), host=o['host'], contract_id=o['contract_id'], plan_sha=sha(out / 'plan.json'),
                   status='passed' if not failed else 'partial' if ok else 'failed', passed=passed, failed=failed,
                   checks=checks, parity_s=round(time.monotonic() - begin, 3), estimated_timing_s=pattern)
    table(out / 'checks.csv', checks)
    save(out / 'parity.json', receipt)
    print('parity', receipt['status'], 'elapsed_s', receipt['parity_s'], 'cold estimate_s', pattern,
          'eligible_estimate_s', round(sum(pattern.get(case, 0) for case in passed), 2), flush=True)
    require(ok, 'parity failed, timings blocked')


def verify_receipt(receipt, o, host):
    require(receipt['host'] == host and receipt['contract_id'] == o['contract_id'], 'wrong host or contract')
    if receipt['status'] == 'passed':
        require(receipt['passed'] == list(CASES) and receipt['failed'] is None, 'incomplete parity receipt')
    else:
        require(receipt['status'] == 'partial' and receipt['passed'] == list(CASES[:-1]) and
                receipt['failed']['case'] == 'gitleaks' and receipt['failed']['status'] == 'timeout',
                'ineligible partial parity receipt')
    for case in receipt['passed']:
        spec = o['contract']['specs'][case]
        checks = [r for r in receipt['checks'] if r['case'] == case]
        require(len(checks) == 5 and checks[0]['mode'] == 'gold', 'missing oracle')
        required = {(j, e) for j in JDK for e in ENGINES}
        require({(r['jdk'], r['engine']) for r in checks if r['mode'] == 'check'} == required, 'missing lane')
        for r in checks:
            require(r['host'] == host and r['status'] == 'ok' and r['runtime'] == JDK[r['jdk']]
                    and r['arch'] == HARDWARE[host][2] and r['hits'] == spec['hits']
                    and r['answer_sha256'] == spec['digest'], 'invalid parity check ' + case)


def time_study(out, o, a):
    begin = time.monotonic()
    confirm(out, o)
    receipt, peer = read(out / 'parity.json'), read(a.peer)
    verify_receipt(receipt, o, o['host'])
    verify_receipt(peer, o, 'linux' if o['host'] == 'apple' else 'apple')
    require(receipt['plan_sha'] == sha(out / 'plan.json'), 'local plan changed')
    eligible = [case for case in TARGETS if case in receipt['passed'] and case in peer['passed']]
    for case in eligible:
        verify_gold(out, o, case)
    budget = o['contract']['budget'] if a.budget is None else a.budget
    require(budget > receipt['parity_s'], 'out of host time')
    deadline = begin + budget - receipt['parity_s']
    root = out / 'raw'
    root.mkdir(mode=0o700)
    save(out / 'peer.json', peer)
    save(out / 'timing.json', dict(utc=timestamp(), host=o['host'], plan_sha=receipt['plan_sha'],
                                    budget_s=budget, peer_sha=sha(out / 'peer.json'),
                                    local_sha=sha(out / 'parity.json'), budget_after_parity_s=budget-receipt['parity_s'],
                                    eligible=eligible, schedule_id=o['schedule_id']))
    affected = set()
    fatal = False
    for group in o['schedule']:
        j, case = group['jdk'], group['case']
        stop = ('failed-earlier' if fatal else 'parity-timeout' if case not in eligible else
                'cell-timeout' if (j, case) in affected else None)
        for slot, code in enumerate(group['order']):
            engine = 'jdk' if code == 'A' else 'rmatch'
            data = dict(pair=group['pair'], block=group['block'], order=group['order'], slot=slot)
            folder = root / ('%03d-%d-%s-%s-%s' % (group['pair'], slot, case, j, engine))
            status = 'failed-earlier' if fatal else stop or ('budget' if time.monotonic() >= deadline else None)
            if status:
                folder.mkdir(mode=0o700)
                save(folder / 'status.json', dict(host=o['host'], utc=timestamp(), mode='time', jdk=j,
                                                    case=case, engine=engine, status=status, **data))
                continue
            item = one(o, out, folder, deadline, 'time', j, case, engine, **data)
            if item['status'] == 'timeout':
                affected.add((j, case))
            elif item['status'] not in ('ok', 'budget'):
                fatal = True
    confirm(out, o)
    report = reduce(out, o)
    save(out / 'complete.json', dict(utc=timestamp(), status='failed' if fatal else report['status'],
                                    total_s=round(receipt['parity_s'] + time.monotonic() - begin, 3),
                                    timing_sha=sha(out / 'timing.json'), **report['counts'],
                                    summary_sha=sha(out / 'summary.csv')))
    require(not fatal, 'invalid timing output, see raw status and stderr')


def interval(values):
    # Conservative two-sided 95% central sign interval for a paired population median.
    # Four pairs do not provide even a finite range at 95%.
    n = len(values)
    count = 0
    for k in range(n // 2 + 1):
        count += math.comb(n, k)
        if count * 40 > 2**n:
            break
    if k == 0:
        return '', ''
    s = sorted(values)
    return s[k - 1], s[n - k]


def reduce(out, o):
    timing = read(out / 'timing.json')
    require(timing['plan_sha'] == sha(out / 'plan.json') and timing['schedule_id'] == identity(o['schedule']),
            'plan changed after parity')
    require(timing['local_sha'] == sha(out / 'parity.json') and timing['peer_sha'] == sha(out / 'peer.json'),
            'parity evidence changed')
    observations = {}
    for p in sorted((out / 'raw').glob('*/status.json')):
        row = read(p)
        if 'stdout_sha256' in row:
            require(sha(p.parent / 'stdout.jsonl') == row['stdout_sha256'] and
                    sha(p.parent / 'stderr.log') == row['stderr_sha256'], 'raw logs changed ' + str(p))
        idx = (row['pair'], row['engine'])
        require(idx not in observations, 'duplicate process')
        observations[idx] = row
    process, pairs, summary = [], [], []
    phases = ('setup_ns', 'first_ns', 'one_ns', 'warm_ns', 'measure_ns')
    for group in o['schedule']:
        case, j = group['case'], group['jdk']
        pair = dict(host=o['host'], **group)
        rows = {}
        for slot, code in enumerate(group['order']):
            engine = 'jdk' if code == 'A' else 'rmatch'
            idx = (group['pair'], engine)
            row = observations.get(idx, dict(host=o['host'], **group, engine=engine, slot=slot, status='unstarted'))
            require(all(row[key] == value for key, value in group.items()) and row['slot'] == slot, 'wrong process order')
            process.append(row)
            pair[engine + '_status'] = row['status']
            rows[engine] = row
        ok = all(r['status'] == 'ok' for r in rows.values())
        pair['status'] = 'ok' if ok else 'incomplete'
        if ok:
            spec = o['contract']['specs'][case]
            for engine, r in rows.items():
                require(r['hits'] == spec['hits'] and r['answer_sha256'] == spec['digest'], 'unverified answer')
                for phase in phases:
                    pair[engine + '_' + phase] = r[phase]
            for phase in phases:
                a, b = rows['jdk'][phase], rows['rmatch'][phase]
                if min(a, b) > 0:
                    pair['ratio_' + phase] = a / b
        pairs.append(pair)
    table(out / 'process.csv', process)
    table(out / 'pairs.csv', pairs)
    for case in TARGETS:
        for j in JDK:
            subset = [p for p in pairs if p['case'] == case and p['jdk'] == j]
            valid = [p for p in subset if p['status'] == 'ok']
            issues = sorted({p[e + '_status'] for p in subset for e in ENGINES if p[e + '_status'] != 'ok'})
            for phase in phases:
                key = 'ratio_' + phase
                stats = dict(host=o['host'], case=case, jdk=j, phase=phase, pairs=len(valid),
                             planned=len(subset), status='incomplete' if issues else 'complete',
                             issues=','.join(issues), hits=o['contract']['specs'][case]['hits'])
                if valid:
                    for e in ENGINES:
                        stats[e + '_ns'] = median(p[e + '_' + phase] for p in valid)
                if valid and not all(key in p for p in valid):
                    stats.update(status='incomplete', issues=','.join(issues + ['timer-resolution']))
                elif valid and not issues:
                    ratios = [p[key] for p in valid]
                    low, high = interval(ratios)
                    stats.update(jdk_over_rmatch=median(ratios), min_ratio=min(ratios), max_ratio=max(ratios),
                                 lo95=low, hi95=high, rmatch_faster=sum(v > 1 for v in ratios),
                                 jdk_faster=sum(v < 1 for v in ratios),
                                 jdk_first=median(p[key] for p in valid if p['order'] == 'AB'),
                                 rmatch_first=median(p[key] for p in valid if p['order'] == 'BA'))
                summary.append(stats)
    table(out / 'summary.csv', summary)
    result = dict(status='complete' if all(r['status'] == 'complete' for r in summary) else 'partial',
                  counts=dict(pairs=sum(p['status'] == 'ok' for p in pairs), planned=len(pairs),
                              timeouts=sum(r['status'] == 'timeout' for r in process)))
    print(encode(result), out / 'summary.csv', flush=True)
    return result


def main():
    os.umask(0o077)
    require(not any(os.environ.get(k) for k in ENV), 'unset Java option variables or invoke via launcher/run.sh')
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('prepare', 'check', 'time', 'reduce'):
        p = sub.add_parser(name)
        p.add_argument('out', type=Path)
        if name == 'prepare':
            p.add_argument('--host', required=True, choices=list(HARDWARE))
            p.add_argument('--jar', type=Path, default=Path('core.jar'))
            for flag, value in [('seed', 4601), ('pairs', 4), ('warm-ms', 200), ('measure-ms', 400),
                                ('max-scans', 100000), ('check-timeout', 45), ('timeout', 45), ('budget', 570)]:
                p.add_argument('--' + flag, type=int, default=value)
        if name == 'time':
            p.add_argument('--peer', type=Path, required=True)
            p.add_argument('--budget', type=int, help='predeclared total host budget in seconds, including parity')
    a = parser.parse_args()
    out = a.out
    if a.command == 'prepare':
        setup(a, out)
        return
    o = read(out / 'plan.json')
    if a.command == 'check':
        parity(out, o)
    elif a.command == 'time':
        time_study(out, o, a)
    else:
        reduce(out, o)


if __name__ == '__main__':
    main()
