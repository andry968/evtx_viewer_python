from flask import Flask, request, jsonify, send_from_directory
from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
from datetime import datetime
import os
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
    try:
        with Evtx(filepath) as log:
            for record in log.records():
                ev = parse_event(record)
                if ev:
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

    with sessions_lock:
        sessions[session_id]['events'] = events
        sessions[session_id]['total'] = len(events)
        sessions[session_id]['errors'] = errors
        sessions[session_id]['level_counts'] = level_counts
        sessions[session_id]['top_sources'] = top_sources
        sessions[session_id]['top_event_ids'] = top_event_ids
        sessions[session_id]['timeline'] = timeline
        sessions[session_id]['status'] = 'done'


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
    return all(term in hay for term in terms)


@app.route('/events/<session_id>')
def events(session_id):
    with sessions_lock:
        s = sessions.get(session_id)
    if not s or s['status'] != 'done':
        return jsonify({'error': 'Not ready'}), 404

    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 100))
    level_filter = request.args.get('level', '')
    search = request.args.get('search', '').lower()
    event_id_filter = request.args.get('event_id', '')
    source_filter = request.args.get('source', '')
    computer_filter = request.args.get('computer', '')
    channel_filter = request.args.get('channel', '')
    user_filter = request.args.get('user', '')
    ip_filter = request.args.get('ip', '')
    notable_only = request.args.get('notable', '') == '1'
    time_from = request.args.get('from', '').strip()
    time_to = request.args.get('to', '').strip()

    def terms(value):
        return [v.strip() for v in value.split(',') if v.strip()]

    evs = s['events']

    if time_from:
        try:
            tf = int(time_from)
            evs = [e for e in evs if e.get('ts') is not None and e['ts'] >= tf]
        except ValueError:
            pass

    if time_to:
        try:
            tt = int(time_to)
            evs = [e for e in evs if e.get('ts') is not None and e['ts'] <= tt]
        except ValueError:
            pass

    levels = terms(level_filter)
    if levels:
        evs = [e for e in evs if e['level'] in levels]

    event_ids = []
    for v in terms(event_id_filter):
        try:
            event_ids.append(int(v))
        except ValueError:
            pass
    if event_ids:
        wanted = set(event_ids)
        evs = [e for e in evs if e['event_id'] in wanted]

    sources = [v.lower() for v in terms(source_filter)]
    if sources:
        evs = [e for e in evs if any(v in e['source'].lower() for v in sources)]

    computers = [v.lower() for v in terms(computer_filter)]
    if computers:
        evs = [e for e in evs if any(v in e['computer'].lower() for v in computers)]

    channels = [v.lower() for v in terms(channel_filter)]
    if channels:
        evs = [e for e in evs if any(v in e['channel'].lower() for v in channels)]

    users = [v.lower() for v in terms(user_filter)]
    if users:
        evs = [e for e in evs if _data_matches(e, users, ('username',))]

    ips = [v.lower() for v in terms(ip_filter)]
    if ips:
        evs = [e for e in evs if _data_matches(
            e, ips, ('ipaddress', 'sourceip', 'destinationip', 'clientaddress'))]

    if notable_only:
        evs = [e for e in evs if e['notable']]

    search_terms = [t for t in search.split() if t]
    if search_terms:
        evs = [e for e in evs if _event_matches(e, search_terms)]

    total_filtered = len(evs)
    start = (page - 1) * per_page
    end = start + per_page
    page_evs = evs[start:end]

    # Strip raw_xml and data from list view for performance
    slim = []
    for e in page_evs:
        slim.append({k: v for k, v in e.items() if k not in ('raw_xml', 'data')})

    return jsonify({
        'total': total_filtered,
        'page': page,
        'per_page': per_page,
        'pages': (total_filtered + per_page - 1) // per_page,
        'events': slim,
    })


@app.route('/event_detail/<session_id>/<int:idx>')
def event_detail(session_id, idx):
    with sessions_lock:
        s = sessions.get(session_id)
    if not s or s['status'] != 'done':
        return jsonify({'error': 'Not ready'}), 404

    # idx here is the record's position in the filtered list. we use record_id lookup
    record_id = str(idx)
    ev = next((e for e in s['events'] if str(e['record_id']) == record_id), None)
    if not ev:
        return jsonify({'error': 'Not found'}), 404
    return jsonify(ev)


if __name__ == '__main__':
    app.run(debug=True, port=5000, threaded=True)
