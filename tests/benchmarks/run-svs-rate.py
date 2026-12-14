#!/usr/bin/env python3
"""Run authenticated SVS publications across two isolated Linux NFD nodes."""

import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import csv
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def percentile(values, q):
    if not values:
        return 0
    return sorted(values)[max(0, math.ceil(q * len(values)) - 1)]


@contextmanager
def cpu_performance_profile(out):
    """Own the opt-in governor change, including rollback after partial setup."""
    lock_fd = os.open('/run/ndn-svs-benchmark-cpu.lock',
                      os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    original, active, final = {}, {}, {}
    errors = []
    first_error = None

    def interrupted(signum, frame):
        raise InterruptedError('received signal ' + str(signum))

    previous_handler = signal.signal(signal.SIGTERM, interrupted)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        paths = sorted(Path('/sys/devices/system/cpu/cpufreq').glob(
            'policy*/scaling_governor'))
        original = {str(path): path.read_text().strip() for path in paths}
        if not original:
            raise RuntimeError('no cpufreq policies available')
        for path in original:
            Path(path).write_text('performance\n')
        active = {path: Path(path).read_text().strip() for path in original}
        if set(active.values()) != {'performance'}:
            raise RuntimeError('performance governor was not applied')
        yield
    except BaseException as error:
        first_error = error
        raise
    finally:
        try:
            for path, governor in original.items():
                try:
                    Path(path).write_text(governor + '\n')
                    final[path] = Path(path).read_text().strip()
                    if final[path] != governor:
                        errors.append(path + ': governor was not restored')
                except OSError as error:
                    errors.append(path + ': ' + str(error))
            receipt = {'original': original, 'active': active, 'final': final,
                       'restored': not errors and final == original,
                       'failure': str(first_error) if first_error else None,
                       'restore_errors': errors}
            try:
                (out / 'cpu-profile.json').write_text(json.dumps(receipt, indent=2) + '\n')
            except OSError as error:
                errors.append('cannot write profile receipt: ' + str(error))
                print(errors[-1], file=sys.stderr)
        finally:
            signal.signal(signal.SIGTERM, previous_handler)
            os.close(lock_fd)
        if errors and first_error is None:
            raise RuntimeError('; '.join(errors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    parser.add_argument('--sdk', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--transport', choices=('tcp', 'unix'), default='unix')
    parser.add_argument('--rates', default='100,300,500,1000')
    parser.add_argument('--delay-ms', type=float, default=4)
    parser.add_argument('--duration', type=int, default=60)
    parser.add_argument('--warmup', type=int, default=10)
    parser.add_argument('--drain', type=int, default=10)
    parser.add_argument('--performance', action='store_true',
                        help='temporarily select the performance governor and restore it on exit')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('network namespaces require root')
    args.out = args.out.resolve()
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    args.binary = args.binary.resolve()
    args.sdk = args.sdk.resolve()
    rates = [int(value) for value in args.rates.split(',')]
    if any(rate <= 0 for rate in rates):
        parser.error('offered rates must be positive')
    if len(rates) > 1:
        for rate in rates:
            command = [sys.executable, str(Path(__file__).resolve()),
                       '--binary', str(args.binary), '--sdk', str(args.sdk),
                       '--out', str(args.out / str(rate)), '--rates', str(rate),
                       '--transport', args.transport, '--delay-ms', str(args.delay_ms),
                       '--duration', str(args.duration), '--warmup', str(args.warmup),
                       '--drain', str(args.drain)]
            if args.performance:
                command.append('--performance')
            subprocess.run(command, check=True,
                           timeout=args.duration + args.warmup + args.drain + 60)
        return
    processes = []
    logs = []
    namespaces = []
    host_endpoints = []

    def run(command, **kwargs):
        return subprocess.run(command, check=True, text=True, capture_output=True,
                              timeout=15, **kwargs).stdout

    def start(command, filename, env):
        log = (args.out / filename).open('w')
        logs.append(log)
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env)
        processes.append(process)
        return process

    environment = dict(os.environ, LD_LIBRARY_PATH=str(args.sdk),
                       NDN_CLIENT_TRANSPORT='tcp4://127.0.0.1:16363')
    actor_environments = {}
    profile = ExitStack()
    try:
        if args.performance:
            profile.enter_context(cpu_performance_profile(args.out))
        for actor in ('a', 'b'):
            home = args.out / actor
            home.mkdir(mode=0o700)
            actor_env = dict(environment, NDN_CLIENT_PIB='pib-sqlite3:' + str(home / 'pib'),
                             NDN_CLIENT_TPM='tpm-file:' + str(home / 'tpm'))
            certificate = run(['ndnsec', 'key-gen', '-t', 'e', '/bench/' + actor], env=actor_env)
            (args.out / (actor + '.cert')).write_text(certificate)
            namespace = 'svs-rate-' + str(os.getpid()) + '-' + actor
            run(['ip', 'netns', 'add', namespace])
            namespaces.append(namespace)
            run(['ip', '-n', namespace, 'link', 'set', 'lo', 'up'])
            if args.transport == 'unix':
                actor_env['NDN_CLIENT_TRANSPORT'] = 'unix://' + str(home / 'nfd.sock')
            actor_environments[actor] = actor_env
        left, right = namespaces
        endpoint_prefix = 'svs' + str(os.getpid())
        left_endpoint, right_endpoint = endpoint_prefix + 'a', endpoint_prefix + 'b'
        if len(left_endpoint) > 15 or len(right_endpoint) > 15:
            raise RuntimeError('host interface name exceeds the Linux limit')
        run(['ip', 'link', 'add', left_endpoint, 'type', 'veth',
             'peer', 'name', right_endpoint])
        host_endpoints.extend((left_endpoint, right_endpoint))
        for namespace, interface, address in ((left, left_endpoint, '10.7.0.1'),
                                               (right, right_endpoint, '10.7.0.2')):
            run(['ip', 'link', 'set', interface, 'netns', namespace])
            run(['ip', '-n', namespace, 'addr', 'add', address + '/24', 'dev', interface])
            run(['ip', '-n', namespace, 'link', 'set', interface, 'up'])
            run(['ip', 'netns', 'exec', namespace, 'tc', 'qdisc', 'add', 'dev', interface,
                 'root', 'netem', 'delay', str(args.delay_ms) + 'ms'])
        policy = [
            """rule { id sync-data for data
  filter { type name name /bench/sync relation is-prefix-of }
  checker { type customized sig-type ecdsa-sha256
    key-locator { type name name /bench relation is-prefix-of } }
}
rule { id producer-data for data
  filter { type name name /bench relation is-prefix-of }
  checker { type hierarchical sig-type ecdsa-sha256 }
}
rule { id sync-interest for interest
  filter { type name name /bench/sync relation is-prefix-of }
  checker { type customized sig-type ecdsa-sha256
    key-locator { type name name /bench relation is-prefix-of } }
}"""]
        for actor in ('a', 'b'):
            policy.append('trust-anchor { type file file-name "' +
                          str(args.out / (actor + '.cert')) + '" }')
        schema = args.out / 'trust.conf'
        schema.write_text('\n'.join(policy) + '\n')
        config = Path(__file__).with_name('nfd.conf')
        for actor, namespace in zip(('a', 'b'), namespaces):
            node_config = args.out / actor / 'nfd.conf'
            node_config.write_text(config.read_text().replace(
                'BENCHMARK_SOCKET', str(args.out / actor / 'nfd.sock')))
            start(['ip', 'netns', 'exec', namespace, 'nfd', '--config', str(node_config)],
                  'nfd-' + actor + '.log', actor_environments[actor])
        time.sleep(2)
        for actor, namespace, remote in (('a', left, '10.7.0.2'), ('b', right, '10.7.0.1')):
            prefix = ['ip', 'netns', 'exec', namespace, 'nfdc']
            run(prefix + ['face', 'create', 'udp4://' + remote + ':16363'],
                env=actor_environments[actor])
            run(prefix + ['route', 'add', '/bench', 'udp4://' + remote + ':16363'],
                env=actor_environments[actor])
            run(prefix + ['strategy', 'set', '/bench/sync',
                          '/localhost/nfd/strategy/multicast'], env=actor_environments[actor])
        start(['ip', 'netns', 'exec', right, 'ndnpingserver', '/bench/rtt'],
              'ndnpingserver.log', actor_environments['b'])
        time.sleep(1)
        for rate in map(int, args.rates.split(',')):
            start_ns = time.monotonic_ns() + 3_000_000_000
            peers = []
            for actor, remote, namespace, offered, remote_rate in (
                    ('b', 'a', right, 0, rate), ('a', 'b', left, rate, 0)):
                command = ['ip', 'netns', 'exec', namespace, str(args.binary),
                           '--self', '/bench/' + actor, '--remote', '/bench/' + remote,
                           '--schema', str(schema), '--start-ns', str(start_ns),
                           '--rate', str(offered), '--remote-rate', str(remote_rate),
                           '--warmup', str(args.warmup), '--duration', str(args.duration),
                           '--drain', str(args.drain), '--payload', '256',
                           '--suppress-ms', '0', '--batch-ms', '0',
                           '--out', str(args.out / (str(rate) + '-' + actor + '.json'))]
                peers.append(start(command, str(rate) + '-' + actor + '.log', actor_environments[actor]))
            for actor, peer in zip(('b', 'a'), peers):
                expected = (args.sdk / 'libndn-svs.so').resolve()
                found = False
                for _ in range(100):
                    if peer.poll() is not None:
                        break
                    maps = Path(f'/proc/{peer.pid}/maps').read_text()
                    locations = {Path(line.split()[-1]).resolve() for line in maps.splitlines()
                                 if 'libndn-svs.so' in line}
                    if expected in locations:
                        (args.out / (str(rate) + '-' + actor + '-maps.txt')).write_text(maps)
                        found = True
                        break
                    time.sleep(.01)
                if not found:
                    raise RuntimeError('peer did not load the pinned SDK')
            measure_start_ns = start_ns + args.warmup * 1_000_000_000
            time.sleep(max(0, (measure_start_ns - time.monotonic_ns()) / 1_000_000_000))
            ping_start_ns = time.monotonic_ns()
            ping = start(['ip', 'netns', 'exec', left, 'ndnping', '-c',
                          str(args.duration), '-i', '1000', '/bench/rtt'],
                         str(rate) + '-rtt.log', actor_environments['a'])
            deadline = 3 + args.warmup + args.duration + args.drain + 10
            for peer in peers:
                if peer.wait(timeout=deadline) != 0:
                    raise RuntimeError('SVS peer failed at rate ' + str(rate))
            ping.wait(timeout=10)
            receipt = {actor: json.loads((args.out / (str(rate) + '-' + actor + '.json')).read_text())
                       for actor in ('a', 'b')}
            with (args.out / (str(rate) + '-a.json.csv')).open() as stream:
                sender = list(csv.DictReader(stream))
            with (args.out / (str(rate) + '-b.json.csv')).open() as stream:
                receiver = list(csv.DictReader(stream))
            admitted = {row['seq']: row for row in sender if row['event'] == 'admission'
                        and row['phase'] == 'measured' and row['status'] == 'admitted'}
            delivered = [row for row in receiver if row['event'] == 'delivery'
                         and row['phase'] == 'measured' and row['status'] == 'valid']
            unique = {row['seq']: row for row in delivered}
            matched = set(admitted) == set(unique)
            contents_exact = True
            for identity in set(admitted).intersection(unique):
                sent, received = admitted[identity], unique[identity]
                name_ok = sent['name'] == received['name']
                time_ok = int(received['recv_ns']) - int(sent['api_start_ns']) == int(received['latency_ns'])
                contents_exact = contents_exact and name_ok and time_ok
            exact = matched and len(unique) == len(delivered) and contents_exact
            independent = {
                'admitted': len(admitted), 'correct_unique': len(unique),
                'matched_exactly': exact,
                'matched_contents': contents_exact,
                'missing': len(set(admitted) - set(unique)),
                'unexpected': len(set(unique) - set(admitted)),
            }

            def sync_int(row, field):
                try:
                    return int(row[field])
                except (KeyError, TypeError, ValueError):
                    return None

            admitted_ids = {int(identity) for identity in admitted}
            callbacks = [row for row in sender if row['event'] == 'callback'
                         and row['status'] == 'ok']
            callback_by_library = {}
            callbacks_by_seq = {}
            sender_library_unique = True
            sender_identity_ok = True
            for row in callbacks:
                library_seq = sync_int(row, 'library_seq')
                seq = sync_int(row, 'seq')
                api_start_ns = sync_int(row, 'api_start_ns')
                if (library_seq is None or library_seq <= 0 or seq is None or seq <= 0
                        or api_start_ns is None or api_start_ns <= 0):
                    sender_identity_ok = False
                    continue
                previous = callback_by_library.get(library_seq)
                if previous is not None:
                    sender_library_unique = False
                    if (previous['seq'] != row['seq']
                            or previous['api_start_ns'] != row['api_start_ns']
                            or previous['phase'] != row['phase']):
                        sender_identity_ok = False
                    continue
                callback_by_library[library_seq] = row
                callbacks_by_seq.setdefault(seq, []).append(row)
            callbacks_for_admitted = all(
                len(callbacks_by_seq.get(seq, [])) == 1
                and callbacks_by_seq[seq][0]['phase'] == 'measured'
                for seq in admitted_ids
            )
            for identity in sorted(set(admitted).intersection(unique)):
                callback_rows = callbacks_by_seq.get(identity, [])
                if (len(callback_rows) != 1
                        or sync_int(callback_rows[0], 'library_seq')
                            != sync_int(unique[identity], 'library_seq')):
                    raise RuntimeError('receiver library sequence disagrees with sender callback at '
                                       'rate ' + str(rate) + ' seq ' + str(identity))

            receipt_failure_fields = (
                'duplicate_total', 'invalid_total', 'over_deadline_measured',
                'callback_failures_measured', 'publication_timeouts_measured',
                'unresolved_measured', 'library_publication_failures',
                'library_publication_cancelled', 'library_publication_outstanding',
                'sync_rows_rejected',
            )
            receipt_failures = [
                (actor, field)
                for actor in ('a', 'b')
                for field in receipt_failure_fields
                if receipt[actor].get(field, 0) != 0
            ]
            if receipt_failures:
                raise RuntimeError('receipt reports nonzero failure counters at rate '
                                   + str(rate) + ': ' + str(receipt_failures))

            sync_rows = [row for row in receiver if row['event'] == 'sync']
            sync_by_library = {}
            sync_row_counts = {}
            sync_rows_valid = True
            epochs = set()
            for row in sync_rows:
                library_seq = sync_int(row, 'library_seq')
                recv_ns = sync_int(row, 'recv_ns')
                epoch = sync_int(row, 'detail')
                if (library_seq is None or library_seq <= 0 or recv_ns is None
                        or recv_ns <= 0 or epoch is None or epoch <= 0
                        or row['name'] != receipt['a']['self']):
                    sync_rows_valid = False
                    continue
                epochs.add(epoch)
                sync_row_counts[library_seq] = sync_row_counts.get(library_seq, 0) + 1
                previous = sync_by_library.get(library_seq)
                if previous is not None:
                    if (previous['name'] != row['name']
                            or previous['detail'] != row['detail']):
                        sync_rows_valid = False
                    continue
                sync_by_library[library_seq] = row

            epoch_consistent = epochs == {receipt['a']['bootstrap_time']}
            matched_ids = set()
            sync_latencies = []
            unexpected = 0
            duplicates = 0
            warmup_sync = 0
            negative_delta = False
            for library_seq, row in sync_by_library.items():
                callback = callback_by_library.get(library_seq)
                if callback is None:
                    unexpected += 1
                    continue
                seq = sync_int(callback, 'seq')
                phase = callback['phase']
                if phase == 'warmup':
                    warmup_sync += 1
                    duplicates += sync_row_counts[library_seq] - 1
                    continue
                if phase != 'measured' or seq not in admitted_ids:
                    unexpected += 1
                    continue
                duplicates += sync_row_counts[library_seq] - 1
                api_start_ns = sync_int(callback, 'api_start_ns')
                recv_ns = sync_int(row, 'recv_ns')
                if api_start_ns is None or recv_ns is None:
                    sync_rows_valid = False
                    continue
                delta = recv_ns - api_start_ns
                if delta < 0:
                    negative_delta = True
                else:
                    sync_latencies.append(delta)
                matched_ids.add(seq)

            missing = len(admitted_ids - matched_ids)
            complete = missing == 0
            matched_contents = (
                sender_library_unique and sender_identity_ok and callbacks_for_admitted
                and sync_rows_valid and epoch_consistent and not negative_delta
                and receipt['b']['sync_rows_rejected'] == 0
                and len(sync_rows) == receipt['b']['sync_rows']
            )
            matched_sync = (matched_contents and complete and unexpected == 0
                            and duplicates == 0)
            independent_sync = {
                'count': len(matched_ids),
                'admitted': len(admitted_ids),
                'complete': complete,
                'completeness': (len(matched_ids) / len(admitted_ids)
                                 if admitted_ids else 0.0),
                'missing': missing,
                'unexpected': unexpected,
                'duplicates': duplicates,
                'warmup': warmup_sync,
                'matched_exactly': matched_sync,
                'matched_contents': matched_contents,
                'epoch_consistent': epoch_consistent,
                'remote_epoch': next(iter(epochs)) if len(epochs) == 1 else None,
                'latency_ns': {
                    'count': len(sync_latencies),
                    'p50': percentile(sync_latencies, .50),
                    'p95': percentile(sync_latencies, .95),
                    'p99': percentile(sync_latencies, .99),
                    'min': min(sync_latencies) if sync_latencies else 0,
                    'max': max(sync_latencies) if sync_latencies else 0,
                    'unit': 'ns',
                },
            }
            independent_sync['p50_ns'] = independent_sync['latency_ns']['p50']
            independent_sync['p95_ns'] = independent_sync['latency_ns']['p95']
            independent_sync['p99_ns'] = independent_sync['latency_ns']['p99']

            if len(unique) != receipt['b']['delivered_measured']:
                raise RuntimeError('receiver summary disagrees with receipt identities')
            result = {'rate': rate, 'receipts': receipt, 'independent': independent,
                      'cpu_profile': {
                          'requested': args.performance,
                          'receipt': str(args.out / 'cpu-profile.json')
                          if args.performance else None,
                      },
                      'rtt_sampling': {'start_ns': ping_start_ns,
                                       'measure_start_ns': measure_start_ns,
                                       'measure_end_ns': measure_start_ns + args.duration * 1_000_000_000,
                                       'requested_samples': args.duration},
                      'independent_sync': independent_sync}
            (args.out / (str(rate) + '-verified.json')).write_text(json.dumps(result, indent=2))
            print(json.dumps(result), flush=True)
            delivery_failed = (not independent['matched_exactly']
                               or not independent['matched_contents'])
            sync_failed = (not independent_sync['complete']
                           or not independent_sync['matched_contents']
                           or not independent_sync['matched_exactly']
                           or not independent_sync['epoch_consistent']
                           or independent_sync['unexpected'] != 0
                           or independent_sync['duplicates'] != 0)
            if delivery_failed:
                raise RuntimeError('delivery identities/content verification failed at rate '
                                   + str(rate))
            if sync_failed:
                raise RuntimeError('sync completeness/identity/epoch verification failed at rate '
                                   + str(rate))
    finally:
        failure = sys.exc_info()
        try:
            for process in reversed(processes):
                if process.poll() is None:
                    process.send_signal(signal.SIGTERM)
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)
            for namespace in reversed(namespaces):
                subprocess.run(['ip', 'netns', 'delete', namespace], capture_output=True)
            for interface in host_endpoints:
                if subprocess.run(['ip', 'link', 'show', 'dev', interface],
                                  capture_output=True).returncode == 0:
                    subprocess.run(['ip', 'link', 'delete', 'dev', interface],
                                   capture_output=True)
            for log in logs:
                log.close()
        finally:
            profile.__exit__(*(failure if failure[0] else sys.exc_info()))


if __name__ == '__main__':
    main()
