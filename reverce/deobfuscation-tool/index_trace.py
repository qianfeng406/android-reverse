"""Streaming D1 capture storage and bounded raw-window lookup."""
import argparse
from bisect import bisect_right
from contextlib import closing, nullcontext
import hashlib
import heapq
import json
import os
from pathlib import Path
import re
import sqlite3
from tempfile import NamedTemporaryFile


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS shards (
    version INTEGER PRIMARY KEY, binary_id TEXT NOT NULL, module TEXT NOT NULL,
    sha256 TEXT NOT NULL, bytes INTEGER NOT NULL, rows INTEGER NOT NULL,
    lower INTEGER, upper INTEGER, UNIQUE(binary_id, module, sha256)
);
CREATE TABLE IF NOT EXISTS invocations (
    id INTEGER PRIMARY KEY, version INTEGER NOT NULL REFERENCES shards,
    run TEXT NOT NULL, tid TEXT NOT NULL, invocation TEXT NOT NULL,
    input INTEGER NOT NULL, result INTEGER, entered INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', issue TEXT,
    idx INTEGER NOT NULL DEFAULT 0, start INTEGER, end INTEGER,
    UNIQUE(version, run, tid, invocation)
);
CREATE INDEX IF NOT EXISTS invocation_identity ON invocations(run,tid,invocation);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, invocation INTEGER NOT NULL REFERENCES invocations,
    idx INTEGER NOT NULL, kind TEXT NOT NULL, boundary TEXT,
    offset INTEGER NOT NULL, length INTEGER NOT NULL, digest BLOB NOT NULL,
    start INTEGER, end INTEGER, prev_start INTEGER, prev_end INTEGER,
    UNIQUE(invocation, idx)
);
CREATE INDEX IF NOT EXISTS event_nodes ON events(start,end,id)
    WHERE start IS NOT NULL;
CREATE INDEX IF NOT EXISTS event_occurrences ON events(start,id)
    WHERE start IS NOT NULL;
CREATE INDEX IF NOT EXISTS event_edges ON events(prev_start,prev_end,start,end,id)
    WHERE prev_start IS NOT NULL;
CREATE TABLE IF NOT EXISTS nodes (
    version INTEGER NOT NULL REFERENCES shards, complete INTEGER NOT NULL,
    start INTEGER NOT NULL, end INTEGER NOT NULL, count INTEGER NOT NULL,
    invocations INTEGER NOT NULL, first INTEGER NOT NULL REFERENCES events,
    PRIMARY KEY(version,complete,start,end)
);
CREATE TABLE IF NOT EXISTS edges (
    version INTEGER NOT NULL REFERENCES shards, complete INTEGER NOT NULL,
    source INTEGER NOT NULL, source_end INTEGER NOT NULL,
    target INTEGER NOT NULL, target_end INTEGER NOT NULL, count INTEGER NOT NULL,
    invocations INTEGER NOT NULL, first INTEGER NOT NULL REFERENCES events,
    PRIMARY KEY(version,complete,source,source_end,target,target_end)
);
"""

NODE_FIELDS = ('start', 'end')
EDGE_FIELDS = ('prev_start', 'prev_end', 'start', 'end')
EDGE_KEYS = 'source, source_end, target, target_end'
ALLOWED_DETAILS = frozenset(('block', 'call', 'ret', 'boundary', 'lost', 'truncated'))


def _connect(db, read_only=False):
    path = Path(db).resolve()
    address = path.as_uri() + '?mode=ro' if read_only else path
    con = sqlite3.connect(address, uri=read_only, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA cache_size = -8192')
    con.execute('PRAGMA temp_store = FILE')
    con.execute('PRAGMA foreign_keys = ON')
    return con


def _shards(db):
    path = Path(db).resolve()
    return path.with_name(path.name + '.shards')


def _identity(record):
    fields = [record.get(name) for name in ('run_id', 'thread_id', 'invocation_id')]
    if any(type(value) not in (int, str) or str(value) == '' for value in fields):
        raise ValueError('missing or invalid invocation identity')
    return tuple(map(str, fields))


def _position(address, module):
    if not isinstance(address, dict) or address.get('module') != module:
        return None
    offset = int(address['module_offset'], 16)
    if not 0 <= offset < 2**63:
        raise ValueError('module offset exceeds SQLite integer range')
    return offset


def _event(con, version, module, lower, upper, offset, raw, line):
    try:
        record = json.loads(raw)
        if not isinstance(record, dict):
            raise ValueError('expected JSON object')
        kind = record.get('type')
        if kind == 'error':
            raise ValueError(str(record.get('reason', 'collector error')))
        key = _identity(record)
        current = con.execute(
            'SELECT * FROM invocations WHERE version=? AND run=? AND tid=? AND invocation=?',
            (version, *key)).fetchone()
        if kind == 'enter':
            if current or record.get('module') != module or type(record.get('input')) is not int:
                raise ValueError('invalid enter')
            con.execute(
                'INSERT INTO invocations(version,run,tid,invocation,input,entered) VALUES (?,?,?,?,?,?)',
                (version, *key, record['input'], offset))
            return
        if current is None or current['status'] != 'open':
            raise ValueError('event outside open invocation')
        if kind == 'leave':
            if type(record.get('return_value')) is not int:
                raise ValueError('missing return value')
            con.execute(
                'UPDATE invocations SET status=?, result=? WHERE id=?',
                ('partial' if current['issue'] else 'complete', record['return_value'], current['id']))
            return
        if kind not in ALLOWED_DETAILS:
            raise ValueError('unknown detail type')
        index = record.get('event_index')
        if type(index) is not int or index <= current['idx']:
            raise ValueError('invalid event order')
        gap = index != current['idx'] + 1
        issue = current['issue']
        boundary = kind
        if kind in ('boundary', 'lost', 'truncated'):
            boundary = record.get('reason') or kind
            if not isinstance(boundary, str):
                raise ValueError('invalid boundary reason')
        start = end = None
        if kind == 'block':
            start = _position(record.get('start'), module)
            end = _position(record.get('end'), module)
            boundary = None
            if start is None or end is None:
                boundary = 'outside_module'
            elif end <= start:
                boundary = 'invalid_block_range'
                issue = issue or boundary
            elif lower is not None and (start < lower or end > upper):
                boundary = 'outside_range'
            if boundary:
                start = end = None
        if gap or kind in ('lost', 'truncated'):
            issue = issue or ('sequence_gap' if gap else kind)
        if kind == 'truncated' or current['issue'] == 'truncated':
            issue = 'truncated'
            start = end = None
        previous = (
            (current['start'], current['end'])
            if not (boundary or gap or start is None)
            else (None, None)
        )
        con.execute(
            """INSERT INTO events(invocation,idx,kind,boundary,offset,length,digest,
                                  start,end,prev_start,prev_end)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (current['id'], index, kind, 'sequence_gap' if gap else boundary,
             offset, len(raw), hashlib.sha256(raw).digest(), start, end, *previous))
        con.execute('UPDATE invocations SET idx=?,start=?,end=?,issue=? WHERE id=?',
                    (index, start, end, issue, current['id']))
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        raise ValueError(f'line {line}: {exc}') from exc


def _aggregate(con, version):
    for table, fields in [('nodes', NODE_FIELDS), ('edges', EDGE_FIELDS)]:
        keys = ','.join('e.' + name for name in fields)
        con.execute(
            f"""INSERT INTO {table}
                SELECT ?, i.status='complete', {keys}, COUNT(*),
                       COUNT(DISTINCT i.id), MIN(e.id)
                FROM invocations i JOIN events e ON e.invocation=i.id
                WHERE i.version=? AND e.{fields[0]} IS NOT NULL
                GROUP BY i.status='complete', {keys}""", (version, version))


def _report(con, version, duplicate, rows, size):
    shard = con.execute('SELECT * FROM shards WHERE version=?', (version,)).fetchone()
    counts = con.execute(
        """SELECT COUNT(*) AS invocations, COUNT(CASE WHEN status='complete' THEN 1 END) AS complete
           FROM invocations WHERE version=?""", (version,)).fetchone()
    return {**dict(shard), **dict(counts), 'duplicate': duplicate,
            'read_rows': rows, 'read_bytes': size}


def ingest(db, source, binary_id, module, *, bounds=None, max_bytes=None, max_line_bytes=1024**2,
           expected_sha256=None):
    """Publish a shard atomically. Budget or format failures leave the prior version readable."""
    lower, upper = bounds or (None, None)
    if bounds and not 0 <= lower < upper < 2**63:
        raise ValueError('expected a nonempty half-open module range')
    if max_line_bytes < 1 or (max_bytes is not None and max_bytes < 1):
        raise ValueError('budgets must be positive')
    if expected_sha256 is not None and (
            not isinstance(expected_sha256, str) or not re.fullmatch('[0-9a-f]{64}', expected_sha256)):
        raise ValueError('invalid expected SHA-256')
    directory = _shards(db)
    directory.mkdir(parents=True, exist_ok=True)
    staging = None
    try:
        with closing(_connect(db)) as con, open(source, 'rb') as stream:
            con.executescript(SCHEMA)
            with con, NamedTemporaryFile(dir=directory, delete=False) as saved:
                staging = Path(saved.name)
                con.execute('BEGIN IMMEDIATE')
                version = con.execute(
                    """INSERT INTO shards(binary_id,module,sha256,bytes,rows,lower,upper)
                       VALUES (?,?,'',0,0,?,?)""", (binary_id, module, lower, upper)).lastrowid
                digest = hashlib.sha256()
                size = rows = 0
                while True:
                    available = max_line_bytes if max_bytes is None else min(max_line_bytes, max_bytes - size)
                    raw = stream.readline(available + 1)
                    if not raw:
                        break
                    if len(raw) > available:
                        budget = 'byte' if max_bytes is not None and available == max_bytes - size else 'line'
                        raise ValueError(f'{budget} budget exceeded at line {rows + 1}')
                    rows += 1
                    _event(con, version, module, lower, upper, size, raw, rows)
                    saved.write(raw)
                    digest.update(raw)
                    size += len(raw)
                if not rows:
                    raise ValueError('empty capture')
                sha = digest.hexdigest()
                if expected_sha256 is not None and sha != expected_sha256:
                    raise ValueError('capture SHA-256 differs from expected input')
                previous = con.execute(
                    'SELECT version,lower,upper FROM shards WHERE binary_id=? AND module=? AND sha256=?',
                    (binary_id, module, sha)).fetchone()
                if previous:
                    if (previous['lower'], previous['upper']) != (lower, upper):
                        raise ValueError('capture already indexed with a different range')
                    con.rollback()
                    return _report(con, previous['version'], True, rows, size)
                different_range = con.execute(
                    """SELECT 1 FROM shards WHERE binary_id=? AND module=?
                       AND version<>? AND NOT (lower IS ? AND upper IS ?) LIMIT 1""",
                    (binary_id, module, version, lower, upper)).fetchone()
                if different_range:
                    raise ValueError('binary and module already indexed with a different range')
                conflict = con.execute(
                    """SELECT new.run,new.tid,new.invocation
                       FROM invocations new JOIN invocations old USING (run,tid,invocation)
                       JOIN shards s ON s.version=old.version
                       WHERE new.version=? AND old.version<>? AND s.binary_id=? AND s.module=?
                       LIMIT 1""", (version, version, binary_id, module)).fetchone()
                if conflict:
                    raise ValueError('invocation already exists in another shard: ' + ':'.join(conflict))
                con.execute(
                    """UPDATE invocations SET status='partial', issue=COALESCE(issue,'missing_leave')
                       WHERE version=? AND status='open'""", (version,))
                _aggregate(con, version)
                saved.flush()
                os.fsync(saved.fileno())
                saved.close()
                destination = directory / (sha + '.jsonl')
                os.replace(staging, destination)
                con.execute('UPDATE shards SET sha256=?, bytes=?, rows=? WHERE version=?',
                            (sha, size, rows, version))
                return _report(con, version, False, rows, size)
    finally:
        if staging is not None:
            staging.unlink(missing_ok=True)


def _stream_sha(path, destination=None, *, max_bytes=None):
    sha = hashlib.sha256()
    size = 0
    with Path(path).open('rb') as incoming:
        for chunk in iter(lambda: incoming.read(1024**2), b''):
            size += len(chunk)
            if max_bytes is not None and size > max_bytes:
                raise ValueError('capture exceeds sealed shard size')
            sha.update(chunk)
            if destination is not None:
                destination.write(chunk)
    return size, sha.hexdigest()


def _restore_shard(source, path, size, sha):
    staging = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=path.parent, delete=False) as output:
            staging = Path(output.name)
            if _stream_sha(source, output, max_bytes=size) != (size, sha):
                raise ValueError('source differs from sealed shard SHA-256 or size')
            output.flush()
            os.fsync(output.fileno())
        os.replace(staging, path)
    finally:
        if staging is not None:
            staging.unlink(missing_ok=True)


def verify_receipt(db, receipt, *, source=None, verify_sha256=False):
    """Validate a D1 receipt and optionally restore the matching immutable shard."""
    required = ('version', 'binary_id', 'module', 'sha256', 'bytes', 'rows')
    if not isinstance(receipt, dict) or any(key not in receipt for key in required):
        raise ValueError('invalid trace receipt')
    size, sha = receipt['bytes'], receipt['sha256']
    if (type(size) is not int or size <= 0
            or not isinstance(sha, str) or not re.fullmatch('[0-9a-f]{64}', sha)
            or type(receipt['version']) is not int or type(receipt['rows']) is not int
            or not isinstance(receipt['module'], str) or not isinstance(receipt['binary_id'], str)):
        raise ValueError('invalid trace receipt')
    with closing(_connect(db, read_only=True)) as con:
        if con.execute('SELECT 1 FROM shards WHERE version=?', (receipt['version'],)).fetchone() is None:
            raise ValueError('trace receipt version missing from index')
        indexed = _report(con, receipt['version'], False, 0, 0)
    compared = (*required, *(key for key in ('complete', 'invocations') if key in receipt))
    if any(indexed[key] != receipt[key] for key in compared):
        raise ValueError('trace receipt differs from index')
    path = _shards(db) / (sha + '.jsonl')
    try:
        valid = path.stat().st_size == size
        if valid and verify_sha256:
            valid = _stream_sha(path, max_bytes=size) == (size, sha)
    except (FileNotFoundError, ValueError):
        valid = False
    if not valid:
        if source is None:
            raise ValueError('sealed trace shard missing or damaged')
        _restore_shard(source, path, size, sha)
    result = {key: indexed[key] for key in (*required, 'complete', 'invocations')}
    result['restored'] = not valid
    return result


def _ref(row):
    return 'trace:{run}:{tid}:{invocation}:{idx}'.format(**dict(row))


def _scope(binary_id, module):
    where = []
    args = []
    for key, value in [('binary_id', binary_id), ('module', module)]:
        if value is not None:
            where.append(f's.{key}=?')
            args.append(value)
    return ''.join(' AND ' + item for item in where), args


def graph(db, *, version=None, limit=100, binary_id=None, module=None):
    """Return one snapshot and the first observations contributed by its latest shard."""
    if limit < 1:
        raise ValueError('limit must be positive')
    clause, args = _scope(binary_id, module)
    with closing(_connect(db, read_only=True)) as con:
        head = con.execute('SELECT MAX(version) FROM shards').fetchone()[0]
        version = head if version is None else version
        if head is None or not 1 <= version <= head:
            raise ValueError('unknown graph version')
        output = {'version': version}
        for table, keys in [('nodes', 'start, end'), ('edges', EDGE_KEYS)]:
            count_query = f"""SELECT s.binary_id,s.module,{keys},SUM(t.count) AS count,
                                     SUM(t.invocations) AS invocations,
                                     SUM(CASE WHEN complete THEN t.count ELSE 0 END) AS complete_count,
                                     MIN(t.first) AS first
                              FROM {table} t JOIN shards s ON t.version=s.version
                              WHERE t.version<=? {clause}
                              GROUP BY s.binary_id,s.module,{keys}"""
            total, new_total = con.execute(
                f"""SELECT COUNT(*), COUNT(CASE WHEN i.version=? THEN 1 END)
                    FROM ({count_query}) a JOIN events e ON a.first=e.id JOIN invocations i ON i.id=e.invocation""",
                (version, version, *args)).fetchone()
            rows = con.execute(
                f"""SELECT a.*, e.idx,i.run,i.tid,i.invocation,i.version AS first_version
                    FROM ({count_query}) a JOIN events e ON a.first=e.id JOIN invocations i ON i.id=e.invocation
                    ORDER BY a.first LIMIT ?""", (version, *args, limit))
            result = []
            for row in rows:
                item = {k: row[k] for k in ('binary_id', 'module', 'count', 'invocations', 'complete_count',
                                            'first_version')}
                item.update({key: hex(row[key]) for key in keys.split(', ')})
                item['reference'] = _ref(row)
                result.append(item)
            output[table] = result
            output[table + '_total'] = total
            output[table + '_omitted'] = total - len(result)
            output['new_' + table + '_total'] = new_total
        invocation_rows = con.execute(
            f"""WITH first_edges AS (
                    SELECT MIN(t.first) AS first FROM edges t JOIN shards s ON t.version=s.version
                    WHERE t.version<=? {clause} GROUP BY s.binary_id,s.module,{EDGE_KEYS}
                ), novelty AS (
                    SELECT e.invocation, COUNT(*) AS count FROM first_edges f JOIN events e ON e.id=f.first
                    GROUP BY e.invocation
                )
                SELECT i.run,i.tid,i.invocation,i.input,i.result,i.status,i.issue,i.idx,
                       COALESCE(n.count,0) AS new_edges
                FROM invocations i JOIN shards s ON i.version=s.version
                LEFT JOIN novelty n ON n.invocation=i.id
                WHERE i.version=? {clause} ORDER BY i.id LIMIT ?""", (version, *args, version, *args, limit))
        output['invocations'] = [dict(row) for row in invocation_rows]
        output['invocations_total'] = con.execute(
            f'SELECT COUNT(*) FROM invocations i JOIN shards s ON i.version=s.version WHERE i.version=? {clause}',
            (version, *args)).fetchone()[0]
        output['invocations_omitted'] = output['invocations_total'] - len(output['invocations'])
        return output


def window(db, binary_id, module, run_id, thread_id, invocation_id, start, end,
           *, max_events=128, max_bytes=128*1024):
    if start < 1 or end < start or max_events < 1 or max_bytes < 1:
        raise ValueError('invalid window or budget')
    if end - start + 1 > max_events:
        raise ValueError('window event budget exceeded')
    key = (str(run_id), str(thread_id), str(invocation_id))
    with closing(_connect(db, read_only=True)) as con:
        invocation = con.execute(
            """SELECT i.*,s.sha256 FROM invocations i JOIN shards s ON i.version=s.version
               WHERE s.binary_id=? AND s.module=? AND i.run=? AND i.tid=? AND i.invocation=?""",
            (binary_id, module, *key)).fetchone()
        if invocation is None:
            raise ValueError('unknown invocation')
        rows = con.execute(
            """SELECT idx,kind,boundary,offset,length,digest FROM events
               WHERE invocation=? AND idx BETWEEN ? AND ? ORDER BY idx""",
            (invocation['id'], start, end)).fetchall()
        size = sum(row['length'] for row in rows)
        if size > max_bytes:
            raise ValueError('window byte budget exceeded')
        boundaries = [{'event_index': r['idx'], 'reason': r['boundary']} for r in rows if r['boundary']]
        output = {
            'shard_sha256': invocation['sha256'], 'version': invocation['version'],
            'invocation_status': invocation['status'], 'issue': invocation['issue'],
            'continuous': len(rows) == end - start + 1 and not boundaries,
            'missing_events': end - start + 1 - len(rows), 'boundaries': boundaries,
            'events': [], 'read_bytes': 0, 'read_events': 0, 'available': True,
        }
        path = _shards(db) / (invocation['sha256'] + '.jsonl')
        try:
            with path.open('rb', buffering=0) as stream:
                for row in rows:
                    stream.seek(row['offset'])
                    raw = stream.read(row['length'])
                    output['read_bytes'] += len(raw)
                    output['read_events'] += 1
                    if hashlib.sha256(raw).digest() != row['digest']:
                        output.update(available=False, unavailable_reason='record_integrity_error', events=[])
                        break
                    output['events'].append({
                        'ref': f'trace:{":".join(key)}:{row["idx"]}',
                        'offset': row['offset'], 'length': row['length'],
                        'record': json.loads(raw),
                    })
        except FileNotFoundError:
            output.update(available=False, unavailable_reason='missing_shard')
        return output


def d2_summary(db, module, cfg_blocks, binary_id, *, version=None):
    """Align complete raw observations to half-open CFG ranges without loading JSONL."""
    blocks = cfg_blocks.values() if isinstance(cfg_blocks, dict) else cfg_blocks
    ranges = sorted((int(b['start'], 16), int(b['end_exclusive'], 16), b['start']) for b in blocks)
    starts = [item[0] for item in ranges]

    def mapped(start):
        index = bisect_right(starts, start) - 1
        if index >= 0 and start < ranges[index][1]:
            return ranges[index][2]
        return None

    clause, args = _scope(binary_id, module)
    visits = {block: 0 for _, _, block in ranges}
    visit_refs = {block: [] for block in visits}
    counts = {}
    edge_refs = {}
    connection = nullcontext(db) if isinstance(db, sqlite3.Connection) else closing(_connect(db, read_only=True))
    with connection as con:
        head = con.execute('SELECT MAX(version) FROM shards').fetchone()[0]
        version = head if version is None else version
        if head is None or not 1 <= version <= head:
            raise ValueError('unknown graph version')
        clause += ' AND s.version<=?'
        args.append(version)
        run_count = con.execute(
            f"""SELECT COUNT(*) FROM invocations i JOIN shards s ON i.version=s.version
                WHERE i.status='complete' {clause}""", args).fetchone()[0]
        for table, keys, event_fields in [('nodes', 'start, end', NODE_FIELDS), ('edges', EDGE_KEYS, EDGE_FIELDS)]:
            groups = con.execute(
                f"""SELECT {keys}, SUM(t.count)
                    FROM {table} t JOIN shards s ON t.version=s.version
                    WHERE t.complete=1 {clause} GROUP BY {keys}""", args)
            event_filter = ' AND '.join('e.' + field + '=?' for field in event_fields)
            for group in groups:
                raw_key = tuple(group[:-1])
                target = mapped(raw_key[-2])
                if target is None:
                    continue
                if table == 'nodes':
                    visits[target] += group[-1]
                    ref_list = visit_refs[target]
                else:
                    source = mapped(raw_key[0])
                    if source is None:
                        continue
                    edge = (source, target)
                    counts[edge] = counts.get(edge, 0) + group[-1]
                    ref_list = edge_refs.setdefault(edge, [])
                rows = con.execute(
                    f"""SELECT e.id,i.run,i.tid,i.invocation,e.idx
                        FROM events e JOIN invocations i ON e.invocation=i.id
                        JOIN shards s ON i.version=s.version
                        WHERE i.status='complete' AND {event_filter} {clause}
                        ORDER BY e.id LIMIT 20""", (*raw_key, *args))
                refs = [(number, f'trace:{run}:{tid}:{call}:{idx}') for number, run, tid, call, idx in rows]
                ref_list[:] = heapq.nsmallest(20, ref_list + refs)
    return {
        'version': version,
        'run_count': run_count,
        'visits': visits,
        'visit_refs': {block: [ref for _, ref in reps] for block, reps in visit_refs.items()},
        'observed': [{'source': source, 'target': target, 'count': count,
                      'event_evidence': [ref for _, ref in edge_refs[source, target]]}
                     for (source, target), count in sorted(counts.items())],
    }


def occurrences(db, binary_id, module, source, *, limit=20, after=0):
    """Locate a bounded page of raw block occurrences in recorder order."""
    if limit < 1 or after < 0:
        raise ValueError('invalid occurrence page')
    with closing(_connect(db, read_only=True)) as con:
        rows = con.execute(
            """SELECT e.id,e.idx,e.offset,e.length,i.run,i.tid,i.invocation,i.status,
                      s.version,s.sha256
               FROM events e JOIN invocations i ON e.invocation=i.id
               JOIN shards s ON i.version=s.version
               WHERE s.binary_id=? AND s.module=? AND e.start=? AND e.id>?
               ORDER BY e.id LIMIT ?""", (binary_id, module, source, after, limit + 1))
        result = []
        for row in rows:
            if len(result) == limit:
                return {'occurrences': result, 'next_after': result[-1]['id']}
            result.append({**dict(row), 'ref': _ref(row)})
        return {'occurrences': result, 'next_after': None}


def _int(value):
    return int(value, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    load = sub.add_parser('ingest')
    summary = sub.add_parser('graph')
    lookup = sub.add_parser('window')
    find = sub.add_parser('occurrences')
    for command in (load, summary, lookup, find):
        command.add_argument('db')
        command.add_argument('--binary-id', required=command is not summary)
        command.add_argument('--module', required=command is not summary)
    load.add_argument('source')
    load.add_argument('--range', dest='bounds', nargs=2, type=_int, metavar=('START', 'END'))
    load.add_argument('--max-bytes', type=int)
    load.add_argument('--max-line-bytes', type=int, default=1024**2)
    load.add_argument('--expected-sha256')
    summary.add_argument('--version', type=int)
    summary.add_argument('--limit', type=int, default=100)
    lookup.add_argument('--run-id', required=True)
    lookup.add_argument('--thread-id', required=True)
    lookup.add_argument('--invocation-id', required=True)
    lookup.add_argument('--start', type=int, required=True)
    lookup.add_argument('--end', type=int, required=True)
    lookup.add_argument('--max-events', type=int, default=128)
    lookup.add_argument('--max-bytes', type=int, default=128*1024)
    find.add_argument('--source', type=_int, required=True)
    find.add_argument('--limit', type=int, default=20)
    find.add_argument('--after', type=int, default=0)
    values = vars(parser.parse_args())
    commands = {'ingest': ingest, 'graph': graph, 'window': window, 'occurrences': occurrences}
    operation = commands[values.pop('command')]
    try:
        print(json.dumps(operation(**values), indent=2))
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(1, str(exc) + '\n')


if __name__ == '__main__':
    main()
