from flask import Flask, request, jsonify, send_from_directory, Response, stream_with_context
from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
from array import array
from bisect import bisect_left, bisect_right
from datetime import datetime, timezone
import csv
import io
import os
import re
import threading
import uuid
import json

app = Flask(__name__, static_folder='.')

# Store parsed results per session
sessions = {}
sessions_lock = threading.Lock()

NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'

LEVEL_MAP = {
    '0': 'Information',
    '1': 'Critical',
    '2': 'Error',
    '3': 'Warning',
    '4': 'Information',
    '5': 'Verbose',
}

SECURITY_EVENTS = {
    4624: 'Successful Logon',
    4625: 'Failed Logon',
    4634: 'Logoff',
    4648: 'Logon with Explicit Credentials',
    4672: 'Special Privileges Assigned',
    4688: 'Process Created',
    4698: 'Scheduled Task Created',
    4720: 'User Account Created',
    4722: 'User Account Enabled',
    4724: 'Password Reset Attempt',
    4726: 'User Account Deleted',
    4732: 'Member Added to Security Group',
    4756: 'Member Added to Universal Group',
    1102: 'Audit Log Cleared',
    7045: 'New Service Installed',
}


def parse_event(record):
    try:
        xml_str = record.xml()
        root = ET.fromstring(xml_str)

        system = root.find(f'{NS}System')
        if system is None:
            return None

        def get(tag):
            el = system.find(f'{NS}{tag}')
            return el.text if el is not None else ''

        def get_attr(tag, attr):
            el = system.find(f'{NS}{tag}')
            return el.get(attr, '') if el is not None else ''

        event_id_el = system.find(f'{NS}EventID')
        event_id = int(event_id_el.text) if event_id_el is not None else 0

        level_num = get('Level')
        level = LEVEL_MAP.get(level_num, 'Information')

        time_created = get_attr('TimeCreated', 'SystemTime')
        ts = None
        try:
            dt = datetime.fromisoformat(time_created.replace('Z', '+00:00'))
            # Normalize to UTC so the table, timeline, and exports agree.
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt = dt.astimezone(timezone.utc)
            time_str = dt.strftime('%Y-%m-%d %H:%M:%S')
            ts = int(dt.timestamp())
        except Exception:
            time_str = time_created

        provider = get_attr('Provider', 'Name')
        computer = get('Computer')
        task_cat = get('Task')
        channel = get('Channel')
        record_id = get_attr('EventRecordID', '') or get('EventRecordID')

        # EventData
        event_data = root.find(f'{NS}EventData')
        data_pairs = {}
        message_parts = []
        if event_data is not None:
            for child in event_data:
                name = child.get('Name', '')
                val = child.text or ''
                if name:
                    data_pairs[name] = val
                    message_parts.append(f'{name}: {val}')
                else:
                    message_parts.append(val)

        # Build human-readable message
        if event_id in SECURITY_EVENTS:
            base_msg = SECURITY_EVENTS[event_id]
        else:
            base_msg = provider.split('-')[-1] if provider else 'Event'

        message = base_msg
        if data_pairs:
            key_fields = ['SubjectUserName', 'TargetUserName', 'ProcessName',
                          'IpAddress', 'WorkstationName', 'ServiceName']
            extras = [f'{k}={data_pairs[k]}' for k in key_fields if k in data_pairs and data_pairs[k] not in ('-', '', None)]
            if extras:
                message += ' | ' + ', '.join(extras[:3])

        # Prefer the message rendered by Windows when the record carries one.
        render_info = root.find(f'{NS}RenderingInfo')
        if render_info is not None:
            msg_el = render_info.find(f'{NS}Message')
            if msg_el is not None and msg_el.text and msg_el.text.strip():
                message = ' '.join(msg_el.text.split())

        is_notable = event_id in SECURITY_EVENTS

        return {
            'record_id': record_id,
            'event_id': event_id,
            'level': level,
            'time': time_str,
            'ts': ts,
            'source': provider,
            'channel': channel,
            'computer': computer,
            'task': task_cat,
            'message': message,
            'data': data_pairs,
            'raw_xml': xml_str,
            'notable': is_notable,
        }
    except Exception:
        return None


BUCKET_STEPS = [1, 5, 10, 30, 60, 120, 300, 600, 900, 1800,
                3600, 7200, 10800, 21600, 43200, 86400, 172800,
                604800, 2592000, 7776000]

LEVEL_TO_KEY = {
    'Critical': 'crit',
    'Error': 'err',
    'Warning': 'warn',
    'Information': 'info',
    'Verbose': 'verb',
}


def build_timeline(events, max_buckets=120):
    """Aggregate events into time buckets for the volume histogram."""
    ts_list = [e['ts'] for e in events if e.get('ts') is not None]
    if not ts_list:
        return {'bucket': 0, 'start': 0, 'end': 0, 'buckets': []}

    start = min(ts_list)
    end = max(ts_list)
    span = max(end - start, 1)
    bucket = next((s for s in BUCKET_STEPS if span / s <= max_buckets), BUCKET_STEPS[-1])

    origin = (start // bucket) * bucket
    count = (end - origin) // bucket + 1
    buckets = [
        {'t': origin + i * bucket, 'total': 0,
         'crit': 0, 'err': 0, 'warn': 0, 'info': 0, 'verb': 0}
        for i in range(count)
    ]

    for ev in events:
        ts = ev.get('ts')
        if ts is None:
            continue
        idx = (ts - origin) // bucket
        b = buckets[idx]
        b['total'] += 1
        b[LEVEL_TO_KEY.get(ev['level'], 'info')] += 1

    return {'bucket': bucket, 'start': origin, 'end': origin + count * bucket,
            'buckets': buckets}


def parse_evtx_file(filepath, session_id):
    events = []
    errors = 0
    # Raw XML dominates memory on large logs, so stream it to a side file and
    # keep only offset + length per event; /event_detail reads one record back.
    xml_path = os.path.join(os.path.dirname(filepath), f'{session_id}.xml')
    try:
        with Evtx(filepath) as log, open(xml_path, 'wb') as xml_out:
            for record in log.records():
                ev = parse_event(record)
                if ev:
                    blob = (ev.pop('raw_xml', '') or '').encode('utf-8', 'replace')
                    ev['xml_off'] = xml_out.tell()
                    ev['xml_len'] = len(blob)
                    xml_out.write(blob)
                    events.append(ev)
                else:
                    errors += 1
    except Exception as e:
        with sessions_lock:
            sessions[session_id]['status'] = 'error'
            sessions[session_id]['error'] = str(e)
        return

    # Build summary
    level_counts = {}
    source_counts = {}
    event_id_counts = {}
    for ev in events:
        level_counts[ev['level']] = level_counts.get(ev['level'], 0) + 1
        source_counts[ev['source']] = source_counts.get(ev['source'], 0) + 1
        eid = str(ev['event_id'])
        event_id_counts[eid] = event_id_counts.get(eid, 0) + 1

    top_sources = sorted(source_counts.items(), key=lambda x: -x[1])[:20]
    top_event_ids = sorted(event_id_counts.items(), key=lambda x: -x[1])[:20]
    timeline = build_timeline(events)
    indexes = build_session_indexes(events)

    with sessions_lock:
        s = sessions[session_id]
        s.update(indexes)
        s['xml_path'] = xml_path
        s['events'] = events
        s['total'] = len(events)
        s['errors'] = errors
        s['level_counts'] = level_counts
        s['top_sources'] = top_sources
        s['top_event_ids'] = top_event_ids
        s['timeline'] = timeline
        s['status'] = 'done'


@app.route('/')
def index():
    return send_from_directory('.', 'index.html')


@app.route('/upload', methods=['POST'])
def upload():
    if 'file' not in request.files:
        return jsonify({'error': 'No file'}), 400

    f = request.files['file']
    if not f.filename.lower().endswith('.evtx'):
        return jsonify({'error': 'Only .evtx files allowed'}), 400

    session_id = str(uuid.uuid4())
    upload_dir = '/tmp/evtx_uploads'
    os.makedirs(upload_dir, exist_ok=True)
    filepath = os.path.join(upload_dir, f'{session_id}.evtx')
    f.save(filepath)

    with sessions_lock:
        sessions[session_id] = {
            'status': 'parsing',
            'events': [],
            'total': 0,
            'filepath': filepath,
        }

    thread = threading.Thread(target=parse_evtx_file, args=(filepath, session_id))
    thread.daemon = True
    thread.start()

    return jsonify({'session_id': session_id})


@app.route('/status/<session_id>')
def status(session_id):
    with sessions_lock:
        s = sessions.get(session_id)
    if not s:
        return jsonify({'error': 'Session not found'}), 404
    return jsonify({
        'status': s['status'],
        'total': s.get('total', 0),
        'error': s.get('error', ''),
    })


@app.route('/summary/<session_id>')
def summary(session_id):
    with sessions_lock:
        s = sessions.get(session_id)
    if not s or s['status'] != 'done':
        return jsonify({'error': 'Not ready'}), 404
    return jsonify({
        'total': s['total'],
        'errors': s['errors'],
        'level_counts': s['level_counts'],
        'top_sources': s['top_sources'],
        'top_event_ids': [
            {
                'id': int(eid),
                'count': cnt,
                'label': SECURITY_EVENTS.get(int(eid), ''),
            }
            for eid, cnt in s['top_event_ids']
        ],
        'timeline': s.get('timeline', {'bucket': 0, 'start': 0, 'end': 0, 'buckets': []}),
    })


def _data_matches(ev, needles, key_hints):
    data = ev.get('data') or {}
    for key, value in data.items():
        lower_key = key.lower()
        if any(hint in lower_key for hint in key_hints):
            lower_val = str(value).lower()
            if any(n in lower_val for n in needles):
                return True
    return False


def _search_terms(value):
    """Split free text into (negated, matcher) pairs. `/re/` is a regex."""
    terms = []
    for raw in value.split():
        negate = raw.startswith('-') and len(raw) > 1
        if negate:
            raw = raw[1:]
        if len(raw) >= 3 and raw.startswith('/') and raw.endswith('/'):
            pattern = raw[1:-1]
            if len(pattern) <= 200:
                try:
                    terms.append((negate, re.compile(pattern, re.IGNORECASE)))
                    continue
                except re.error:
                    pass
        terms.append((negate, raw.lower()))
    return terms


def _event_matches(ev, terms):
    parts = [
        ev.get('message', ''),
        str(ev.get('event_id', '')),
        ev.get('source', ''),
        ev.get('computer', ''),
        ev.get('channel', ''),
    ]
    data = ev.get('data') or {}
    parts.extend(str(v) for v in data.values())
    hay = ' '.join(parts).lower()

    for negate, term in terms:
        hit = bool(term.search(hay)) if isinstance(term, re.Pattern) else term in hay
        if hit == negate:
            return False
    return True


def _int_arg(name, default, minimum, maximum):
    """Parse an integer query parameter, clamping it to a safe range."""
    try:
        value = int(request.args.get(name, ''))
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


LEVEL_ORDER = {
    'Critical': 0,
    'Error': 1,
    'Warning': 2,
    'Information': 3,
    'Verbose': 4,
}

SORT_KEYS = {
    'level': lambda e: LEVEL_ORDER.get(e['level'], 9),
    'time': lambda e: (e.get('ts') is None, e.get('ts') or 0),
}


def build_session_indexes(events):
    """Precompute per-file orders and lookup tables.

    Sorting used to run on every request over the whole filtered set. With
    these arrays a request walks an existing order instead, and a timeline
    brush only walks the slice covered by the range. Orders are stored as
    4-byte arrays so 100k+ events do not turn into megabytes of pointers.
    """
    n = len(events)
    time_asc = array('i', sorted(range(n), key=lambda i: SORT_KEYS['time'](events[i])))
    time_desc = array('i', sorted(range(n), key=lambda i: SORT_KEYS['time'](events[i]),
                                  reverse=True))
    level_asc = array('i', sorted(range(n), key=lambda i: SORT_KEYS['level'](events[i])))
    level_desc = array('i', sorted(range(n), key=lambda i: SORT_KEYS['level'](events[i]),
                                   reverse=True))
    ts_count = sum(1 for e in events if e.get('ts') is not None)
    level_buckets = {}
    event_id_buckets = {}
    for i, e in enumerate(events):
        level_buckets.setdefault(e['level'], array('i')).append(i)
        event_id_buckets.setdefault(e['event_id'], array('i')).append(i)
    return {
        'by_record_id': {str(e.get('record_id')): e for e in events},
        'level_buckets': level_buckets,
        'event_id_buckets': event_id_buckets,
        'ts_order': time_asc,
        'ts_count': ts_count,
        'ts_values': array('q', (events[i]['ts'] for i in time_asc[:ts_count])),
        'orders': {
            ('time', 'asc'): time_asc,
            ('time', 'desc'): time_desc,
            ('level', 'asc'): level_asc,
            ('level', 'desc'): level_desc,
        },
    }


def ensure_indexes(session):
    """Build indexes for sessions created outside the upload path."""
    if 'ts_order' not in session:
        session.update(build_session_indexes(session['events']))

CSV_COLUMNS = ['event_id', 'level', 'time', 'source', 'channel',
               'computer', 'task', 'record_id', 'message']


def filter_events(session, args):
    """Apply the shared filter set in one pass over a precomputed order.

    Used by the list view and CSV export. A narrow time range (timeline brush,
    pivot) only scans the matching slice of the time index instead of every
    event, and sorting reuses the per-file order arrays.
    """
    ensure_indexes(session)
    events = session['events']
    total = len(events)

    def terms(value):
        return [v.strip() for v in value.split(',') if v.strip()]

    def int_arg(name):
        try:
            return int(args.get(name, ''))
        except (TypeError, ValueError):
            return None

    levels = set(terms(args.get('level', '')))
    event_ids = set()
    for v in terms(args.get('event_id', '')):
        try:
            event_ids.add(int(v))
        except ValueError:
            pass
    sources = [v.lower() for v in terms(args.get('source', ''))]
    computers = [v.lower() for v in terms(args.get('computer', ''))]
    channels = [v.lower() for v in terms(args.get('channel', ''))]
    users = [v.lower() for v in terms(args.get('user', ''))]
    ips = [v.lower() for v in terms(args.get('ip', ''))]
    notable_only = args.get('notable', '') == '1'
    search_terms = _search_terms(args.get('search', ''))
    time_from = int_arg('from')
    time_to = int_arg('to')
    has_time = time_from is not None or time_to is not None
    has_filters = bool(levels or event_ids or sources or computers or channels
                       or users or ips or notable_only or search_terms)

    sort_key = args.get('sort', '')
    if sort_key not in SORT_KEYS:
        sort_key = ''
    descending = args.get('dir', 'asc').lower() == 'desc'

    # Unfiltered: hand back the stored list, or walk a precomputed order.
    if not has_time and not has_filters:
        if not sort_key:
            return events
        order = session['orders'][(sort_key, 'desc' if descending else 'asc')]
        return [events[i] for i in order]

    # Narrow the candidate set first: time slice, then the smallest bucket.
    ts_slice = None
    if has_time and session.get('ts_count'):
        ts_values = session['ts_values']
        lo = bisect_left(ts_values, time_from) if time_from is not None else 0
        hi = bisect_right(ts_values, time_to) if time_to is not None else session['ts_count']
        if hi < lo:
            hi = lo
        if lo > 0 or hi < session['ts_count']:
            ts_slice = session['ts_order'][lo:hi]

    def union_buckets(kind, values):
        buckets = session.get(kind + '_buckets') or {}
        parts = [buckets[v] for v in values if v in buckets]
        if not parts:
            return ()
        if len(parts) == 1:
            return parts[0]
        merged = array('i')
        for part in parts:
            merged.extend(part)
        return array('i', sorted(merged))

    options = []
    if ts_slice is not None:
        options.append(ts_slice)
    if event_ids:
        options.append(union_buckets('event_id', event_ids))
    if levels:
        options.append(union_buckets('level', levels))
    candidates = min(options, key=len) if options else None
    time_sliced = candidates is not None and candidates is ts_slice

    idxs = []
    for i in (candidates if candidates is not None else range(total)):
        e = events[i]
        if has_time:
            ts = e.get('ts')
            if ts is None:
                continue
            if time_from is not None and ts < time_from:
                continue
            if time_to is not None and ts > time_to:
                continue
        if levels and e['level'] not in levels:
            continue
        if event_ids and e['event_id'] not in event_ids:
            continue
        if sources:
            src = e['source'].lower()
            if not any(v in src for v in sources):
                continue
        if computers:
            comp = e['computer'].lower()
            if not any(v in comp for v in computers):
                continue
        if channels:
            chan = e['channel'].lower()
            if not any(v in chan for v in channels):
                continue
        if users and not _data_matches(e, users, ('username',)):
            continue
        if ips and not _data_matches(
                e, ips, ('ipaddress', 'sourceip', 'destinationip', 'clientaddress')):
            continue
        if notable_only and not e['notable']:
            continue
        if search_terms and not _event_matches(e, search_terms):
            continue
        idxs.append(i)

    if sort_key:
        out = [events[i] for i in idxs]
        out.sort(key=SORT_KEYS[sort_key], reverse=descending)
        return out
    if time_sliced:
        idxs.sort()  # the time slice is time-ordered; restore record order
    return [events[i] for i in idxs]


def _csv_chunks(evs):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator='\n')
    writer.writerow(CSV_COLUMNS)
    # UTF-8 BOM so spreadsheet apps read non-ASCII values correctly.
    yield '\ufeff' + buf.getvalue()
    for ev in evs:
        buf.seek(0)
        buf.truncate(0)
        writer.writerow([ev.get(col, '') for col in CSV_COLUMNS])
        yield buf.getvalue()


@app.route('/events/<session_id>')
def events(session_id):
    with sessions_lock:
        s = sessions.get(session_id)
    if not s or s['status'] != 'done':
        return jsonify({'error': 'Not ready'}), 404

    page = _int_arg('page', 1, 1, 1000000)
    per_page = _int_arg('per_page', 100, 1, 1000)

    evs = filter_events(s, request.args)

    total_filtered = len(evs)
    start = (page - 1) * per_page
    end = start + per_page
    page_evs = evs[start:end]

    # Strip the detail-only payload (XML, raw data, disk offsets) from the list.
    slim = []
    for e in page_evs:
        slim.append({k: v for k, v in e.items()
                     if k not in ('raw_xml', 'data', 'xml_off', 'xml_len')})

    return jsonify({
        'total': total_filtered,
        'page': page,
        'per_page': per_page,
        'pages': (total_filtered + per_page - 1) // per_page,
        'events': slim,
    })


@app.route('/export/<session_id>')
def export_csv(session_id):
    with sessions_lock:
        s = sessions.get(session_id)
    if not s or s['status'] != 'done':
        return jsonify({'error': 'Not ready'}), 404

    evs = filter_events(s, request.args)
    resp = Response(stream_with_context(_csv_chunks(evs)), mimetype='text/csv')
    resp.headers['Content-Disposition'] = 'attachment; filename=evtx_events.csv'
    resp.headers['Cache-Control'] = 'no-store'
    return resp


def build_logon_sessions(events, limit=1000):
    """Pair 4624 logons with their 4634 logoff using the logon ID."""
    ordered = sorted(
        (e for e in events
         if e.get('event_id') in (4624, 4634) and e.get('ts') is not None),
        key=lambda e: e['ts'],
    )

    open_logons = {}
    paired = []
    for ev in ordered:
        data = ev.get('data') or {}
        logon_id = str(data.get('TargetLogonId') or '')
        if not logon_id:
            continue
        user = data.get('TargetUserName') or data.get('SubjectUserName') or ''
        key = (logon_id, user)

        if ev['event_id'] == 4624:
            open_logons.setdefault(key, []).append(ev)
            continue

        queue = open_logons.get(key)
        if not queue:
            continue
        logon = queue.pop(0)
        ldata = logon.get('data') or {}
        start, end = logon.get('ts'), ev.get('ts')
        paired.append({
            'user': user,
            'logon_id': logon_id,
            'logon_type': ldata.get('LogonType', ''),
            'computer': logon.get('computer') or ev.get('computer') or '',
            'ip': ldata.get('IpAddress') or data.get('IpAddress') or '',
            'start': start,
            'end': end,
            'start_time': logon.get('time', ''),
            'end_time': ev.get('time', ''),
            'duration': max(0, (end or 0) - (start or 0)),
            'record_id': logon.get('record_id'),
        })

    open_count = sum(len(q) for q in open_logons.values())
    paired.sort(key=lambda s: s['start'] or 0, reverse=True)
    return {
        'sessions': paired[:limit],
        'paired': len(paired),
        'open': open_count,
        'truncated': len(paired) > limit,
    }


@app.route('/logon_sessions/<session_id>')
def logon_sessions(session_id):
    with sessions_lock:
        s = sessions.get(session_id)
    if not s or s['status'] != 'done':
        return jsonify({'error': 'Not ready'}), 404

    cached = s.get('logon_sessions')
    if cached is None:
        cached = build_logon_sessions(s['events'])
        with sessions_lock:
            s['logon_sessions'] = cached
    return jsonify(cached)


@app.route('/event_detail/<session_id>/<int:idx>')
def event_detail(session_id, idx):
    with sessions_lock:
        s = sessions.get(session_id)
    if not s or s['status'] != 'done':
        return jsonify({'error': 'Not ready'}), 404

    # idx here is the EventRecordID from the selected row.
    ensure_indexes(s)
    ev = s['by_record_id'].get(str(idx))
    if not ev:
        return jsonify({'error': 'Not found'}), 404

    # XML lives on disk; read just this record back for the Details tab.
    xml = ev.get('raw_xml')
    if xml is None and s.get('xml_path') and ev.get('xml_len'):
        try:
            with open(s['xml_path'], 'rb') as fh:
                fh.seek(ev.get('xml_off', 0))
                xml = fh.read(ev['xml_len']).decode('utf-8', 'replace')
        except OSError:
            xml = ''

    payload = {k: v for k, v in ev.items() if k not in ('xml_off', 'xml_len')}
    payload['raw_xml'] = xml or ''
    return jsonify(payload)


if __name__ == '__main__':
    # Debug is opt-in only: the Werkzeug console allows code execution.
    app.run(debug=os.environ.get('EVTX_DEBUG') == '1', port=5000, threaded=True)
