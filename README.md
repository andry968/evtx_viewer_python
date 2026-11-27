# EVTX Viewer

![Python](https://img.shields.io/badge/Python-3.x-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.x-black?style=flat-square&logo=flask)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Security-red?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?style=flat-square&logo=linux)

A local-first web viewer for Windows Event Log (`.evtx`) files on Linux.
Open a log, filter it, inspect events, and export findings — without Windows, Wine, or a desktop app.

Built with a **Python/Flask** backend and a **single-file HTML/CSS/JS** frontend. No frontend framework, no build step.

---

## Table of Contents

- [Why EVTX Viewer](#why-evtx-viewer)
- [Features](#features)
- [Quick Start](#quick-start)
- [Usage Guide](#usage-guide)
- [Query Syntax](#query-syntax)
- [Filtering Reference](#filtering-reference)
- [Detail Panel](#detail-panel)
- [Notable Event IDs](#notable-event-ids)
- [How It Works](#how-it-works)
- [HTTP API](#http-api)
- [Limitations & Security Notes](#limitations--security-notes)
- [Troubleshooting](#troubleshooting)
- [Sample EVTX Files](#sample-evtx-files)
- [License](#license)

---

## Why EVTX Viewer

Analyzing `.evtx` files on Linux usually means installing Wine or moving the file to a Windows machine. This project lets you do the basics directly in your browser:

- Parse and browse events quickly.
- See the shape of a log at a glance (severity mix and volume over time).
- Drill into a suspicious window of time.
- Read the original XML when you need the raw record.

It is designed for **local analysis**: blue-team triage, DFIR work, CTF/Sherlock practice, and threat-hunting exercises.

---

## Features

### Triage at a glance

- **Summary strip** — total events plus counts for Critical, Error, Warning, and Information.
- **Severity rails** — each table row has a thin colored rail and dot, so Critical/Error/Warning stand out without turning the table into a wall of color.
- **Notable event highlighting** — security-relevant Event IDs (4624, 4625, 4688, 1102, 7045, and others) get a subtle tint and a `NOTABLE` badge.
- **Top Sources & Top Event IDs** — proportional bars in the sidebar with counts. Click any bar to filter instantly.

### Timeline and time-range filtering

- **Event volume histogram** above the table, stacked by severity.
- **Hover readout** — move the pointer over the histogram to see that bucket's UTC time range and its event counts (total, Critical, Error, Warning, Information/Verbose).
- **Brush to filter** — drag across the timeline to select a time range; the table updates immediately. The brush disables native text/image dragging, so a drag on the chart only ever selects time.
- **Reset range** button to return to the full log.
- The selected range stays active while you change pages, filters, or search terms.

### Search and filtering

- **One search box with query syntax** — combine structured filters and free text, e.g. `level:error event_id:4625 user:svc_backup "failed logon"`.
- **Active filter chips** — every parsed filter appears as a chip; click `×` to remove just that condition.
- **Autocomplete** — suggestions for filter keys, severity values, known sources, and top Event IDs.
- **Sidebar filters** — level checkboxes, Event ID, Source, and a Notable-only toggle.
- **Free-text search** covers message, Event ID, source, computer, channel, and EventData values.
- **Negation** — prefix a free-text term with `-` to exclude it (`-service`, `-4624`).
- **Regex** — wrap a free-text term in slashes for a case-insensitive regex (`/462[45]/`, `/0x0*5/`). Search terms are built into one haystack per event, so regex runs once per event.

### Event inspection

- **Resizable detail panel** — drag the splitter, double-click to collapse/restore, or use `Arrow Up` / `Arrow Down` while the splitter is focused. The height is remembered across reloads.
- **General tab** — normalized fields (Event ID, level, time, source, channel, computer, task, record ID, message) plus a structured EventData table.
- **Pivot buttons** — filter straight from a detail value: Event ID, Source, Channel, Computer, `user` (Target/SubjectUserName), `ip` (IpAddress and friends), and `±5m` / `±30m` time windows around the event.
- **Details (XML) tab** — the original event XML with syntax highlighting.
- **Logon Sessions overlay** — the **Logon Sessions** button on the right of the summary strip pairs 4624 logons with their 4634 logoff by logon ID, showing user, logon type, computer, IP, logon/logoff time, and session length; unpaired (still open) logons are counted. Click a row to filter by that user.
- **UTC everywhere** — the table, timeline range labels, and detail panel all show UTC timestamps, so times match across views and exports.
- **Server-side sorting** on Level and Date/Time across the whole filtered result set. Click the header again to reverse the direction.
- **Optional columns** — show or hide Computer and Channel from the **Columns** menu; the choice is remembered.
- **Rendered messages** — when a record carries `RenderingInfo`, the real Windows message is shown instead of the synthetic summary.

### Export and workflow

- **Drag & drop upload** with a progress overlay.
- **Server-side pagination** — 100 events per page, with first/prev/next/last and a **Go to…** box for jumping straight to a page on logs with thousands of pages.
- **CSV export** of the entire filtered result set, streamed from the server with a UTF-8 BOM for Excel.
- **Keyboard support** for autocomplete and the detail-panel splitter.
- **Dark, low-chroma UI** built for long analysis sessions.

---

## Quick Start

### Requirements

- Linux
- Python 3.8+
- A modern browser (Chrome, Firefox, Edge)
- `python3-venv` (on Debian/Ubuntu: `sudo apt install python3-venv`)

### Install

```bash
git clone https://github.com/andry968/evtx_viewer.git
cd evtx_viewer
chmod +x install.sh
./install.sh
```

`install.sh` creates a virtual environment in `venv/` and installs:

- `flask`
- `python-evtx`
- `lxml`

### Run

```bash
chmod +x run.sh
./run.sh
```

The script activates the virtual environment and starts the Flask server on port `5000`.

> Do **not** run with `sudo`. The app only needs to read your uploaded file and bind a local port.

### Open

```
http://localhost:5000
```

Upload a `.evtx` file by dragging it onto the page or clicking **Open .evtx File**.

---

## Usage Guide

### 1. Upload a log

Drop a `.evtx` file anywhere on the upload screen, or click **Open .evtx File**. Parsing runs in a background thread; the progress overlay stays visible until the log is fully parsed.

### 2. Read the summary

The top strip shows total events and the severity breakdown. The timeline below it shows volume over time, with Warning/Error/Critical stacked on top of the neutral Information/Verbose base.

### 3. Narrow the log

Use any combination of:

- Timeline brush (time range)
- Query syntax in the search box
- Sidebar level checkboxes, Event ID, Source, Notable-only
- Top Sources / Top Event IDs bars

The event count in the toolbar always reflects the current result set.

### 4. Inspect an event

Click a row to open it in the detail panel and switch between **General** and **Details (XML)**. **Logon Sessions** opens from the button at the right end of the summary strip (close with `Esc`, the × button, or a click outside).

Click a pivot button next to a field (Event ID, Source, Channel, Computer, user, IP) to add that value as a filter, or `±5m` / `±30m` to narrow to a window around the event.

### 5. Export

Click **Export CSV** to download every event matching the current filters, not just the visible page.

---

## Query Syntax

Type directly into the search box. Structured filters and free text can be mixed.

### Supported filters

| Filter | Example | Notes |
|---|---|---|
| `level:` | `level:error` | `crit`, `err`, `warn`, `info`, `verb` aliases accepted |
| `event_id:` / `eid:` | `event_id:4625` | Comma-separated for multiple IDs |
| `source:` | `source:"Microsoft-Windows-Security-Auditing"` | Substring match; quote values with spaces |
| `computer:` | `computer:DC01` | Substring match |
| `channel:` | `channel:Security` | Substring match |
| `user:` | `user:svc_backup` | Searches `TargetUserName` / `SubjectUserName` |
| `ip:` | `ip:10.20.4` | Searches `IpAddress`, `SourceIp`, `DestinationIp`, etc. |
| `notable:` | `notable:1` | `1` restricts to notable events; `0` disables the notable-only filter |

Anything that is not a recognized `key:value` token is treated as free text.

### Negation and regex (free text only)

| Syntax | Example | Meaning |
|---|---|---|
| `-term` | `logon -service` | Must contain `logon`, must not contain `service` |
| `/pattern/` | `/462[45]/` | Case-insensitive regex against the event's searchable text |

Both forms are ANDed with everything else. A quoted phrase (`"failed logon"`) is still split into words that must all appear.

```text
level:error -service /0x0*5/
```

means: level is Error **AND** the event does not contain `service` **AND** it matches the regex `0x0*5`.

### Logic rules

- **Different filters are ANDed.**
- **Multiple values for the same filter are ORed.**

```text
level:error event_id:4625 user:svc_backup "failed logon"
```

means: level is Error **AND** Event ID is 4625 **AND** the user matches `svc_backup` **AND** the event contains the phrase `failed logon`.

```text
level:crit,err ip:10.20.4
```

means: level is Critical **or** Error, **AND** the IP contains `10.20.4`.

### Examples

```text
level:error
notable:1
event_id:4624,4625
source:"Service Control Manager"
computer:DC01 level:warning,error
user:administrator ip:10.0.0.
"audit log cleared"
```

### Autocomplete and chips

- Typing `level:` shows severity suggestions.
- Typing `source:` or `event_id:` suggests values from the currently loaded file.
- Use `Arrow Up` / `Arrow Down` to move through suggestions, `Enter` to accept, `Escape` to dismiss.
- Parsed filters appear as chips below the toolbar. Click `×` to remove one condition.

### Interaction with the sidebar

- Typing a `level:`, `event_id:`, or `source:` filter updates the matching sidebar controls.
- Clicking **Apply Filters** makes the sidebar authoritative: those tokens are removed from the search box so your checkbox/input changes are not overwritten.
- Toggling a **Level** checkbox re-runs the search immediately; the other sidebar controls still use **Apply Filters**.

---

## Filtering Reference

| Control | What it does |
|---|---|
| Level checkboxes | Apply immediately (no Apply Filters needed) to show only selected severities |
| Event ID | Exact Event ID match |
| Source | Partial, case-insensitive provider match |
| Notable events only | Restrict to the built-in security Event ID list |
| Search box | Query syntax + free-text search |
| Timeline brush | Restrict to a time window |
| Top Sources bar | Filter by provider |
| Top Event IDs bar | Filter by Event ID |
| Reset range | Clear the timeline time range |

The sidebar filters, query filters, time range, and notable toggle combine with **AND**.

---

## Detail Panel

- **Resize**: drag the horizontal splitter above the panel.
- **Collapse / restore**: double-click the splitter.
- **Keyboard**: focus the splitter and press `Arrow Up` / `Arrow Down` to resize in 24px steps.
- The chosen height is saved in `localStorage`.

**General** shows normalized event fields and an EventData key/value table, with pivot buttons on filterable values and `±5m` / `±30m` time-window shortcuts.
**Details (XML)** shows the raw record with tag, attribute, and value highlighting.
**Logon Sessions** opens from the button on the right of the summary strip and pairs 4624 logons with 4634 logoffs by logon ID. It reports paired and still-open counts, and each row can be clicked to filter by that user. Sessions are computed once per uploaded file and cached for the session.

---

## Notable Event IDs

These Event IDs are flagged as notable and get a subtle highlight in the table:

| Event ID | Description |
|---|---|
| 1102 | Audit Log Cleared |
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4634 | Logoff |
| 4648 | Logon with Explicit Credentials |
| 4672 | Special Privileges Assigned |
| 4688 | Process Created |
| 4698 | Scheduled Task Created |
| 4720 | User Account Created |
| 4722 | User Account Enabled |
| 4724 | Password Reset Attempt |
| 4726 | User Account Deleted |
| 4732 | Member Added to Security Group |
| 4756 | Member Added to Universal Group |
| 7045 | New Service Installed |

The list is defined in `SECURITY_EVENTS` in `app.py`.

---

## How It Works

```
Browser (index.html)
  │
  ├─ POST /upload ──────────────► Flask saves file to /tmp/evtx_uploads
  │                                and starts a parsing thread
  │
  ├─ GET /status/<session_id> ──► parsing progress
  ├─ GET /summary/<session_id> ─► totals, level counts, top sources,
  │                                top Event IDs, timeline buckets
  ├─ GET /events/<session_id> ──► filtered + paginated event list
  └─ GET /event_detail/<id>/<record_id> ─► full event with EventData + raw XML
```

- Parsing uses [`python-evtx`](https://github.com/williballenthin/python-evtx).
- Each upload gets a random session ID; parsed fields live in memory for that session.
- Raw XML is streamed to a side file (`/tmp/evtx_uploads/<session_id>.xml`); each event stores only its byte offset and length, so the Details (XML) tab reads one record back on demand instead of keeping every record's XML in RAM.
- Each session precomputes a time index, per-column order arrays, level/Event ID buckets, and a record-ID lookup. Sorting and filtering reuse these, and a time-range brush only scans the slice inside the selected range.
- The timeline is pre-aggregated into adaptive buckets (1 second up to 90 days, aiming for ~120 buckets).
- The frontend parses query syntax and translates it into ordinary API parameters.

### Project structure

```text
evtx_viewer/
├── app.py          # Flask server, EVTX parsing, filtering, timeline
├── index.html      # Single-file UI (HTML + CSS + JS)
├── install.sh      # Create venv and install dependencies
├── run.sh          # Activate venv and start the server
├── README.md
└── LICENSE
```

---

## HTTP API

All endpoints return JSON unless noted.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Serves `index.html` |
| `POST` | `/upload` | Multipart upload with field `file`; returns `session_id` |
| `GET` | `/status/<session_id>` | `status`, `total`, `error` |
| `GET` | `/summary/<session_id>` | Totals, level counts, top sources, top Event IDs, timeline |
| `GET` | `/events/<session_id>` | Filtered, paginated events |
| `GET` | `/event_detail/<session_id>/<record_id>` | Full event including `data` and `raw_xml` |
| `GET` | `/logon_sessions/<session_id>` | 4624/4634 pairs plus paired/open counts (cached per session) |
| `GET` | `/export/<session_id>` | Streamed CSV of every event matching the current filters |

### `/events` parameters

| Parameter | Type | Description |
|---|---|---|
| `page` | int | Page number (default `1`) |
| `per_page` | int | Rows per page (default `100`) |
| `level` | string | Comma-separated severities |
| `event_id` | string | Comma-separated Event IDs |
| `source` | string | Comma-separated provider substrings |
| `computer` | string | Comma-separated computer substrings |
| `channel` | string | Comma-separated channel substrings |
| `user` | string | Comma-separated username substrings |
| `ip` | string | Comma-separated IP substrings |
| `notable` | `1` / `0` | Notable events only |
| `search` | string | Free-text terms (all must match); `-term` negates, `/re/` is a case-insensitive regex |
| `from` | epoch seconds | Inclusive time-range start |
| `to` | epoch seconds | Inclusive time-range end |
| `sort` | string | `level` or `time` |
| `dir` | string | `asc` (default) or `desc` |

Example:

```bash
curl "http://localhost:5000/events/<session_id>?level=Error,Critical&event_id=4625&page=1&per_page=100"
```

---

## Limitations & Security Notes

- **Local use only.** There is no authentication and no CSRF protection. Debug mode is off by default; set `EVTX_DEBUG=1` only for local troubleshooting (the Werkzeug console allows code execution). Do not expose this server to an untrusted network.
- **In-memory sessions.** Parsed events are kept in RAM and are lost when the server restarts.
- **Uploaded files are not cleaned up automatically.** The `.evtx` upload and its `.xml` side file are written to `/tmp/evtx_uploads`. Remove them manually when you are done.
- **Very large logs still need RAM for parsed fields**, but raw XML is no longer kept there; it is read from the side file when a record's Details tab is opened.
- **Dark theme only** at the moment.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: flask` / `Evtx` | Run `./install.sh`, then `./run.sh` (which activates `venv/`) |
| `python3 -m venv` fails | Install `python3-venv` for your distro |
| `lxml` fails to build | Install build tools (`build-essential`, `libxml2-dev`, `libxslt1-dev`) or use a wheel from your distro |
| Port 5000 already in use | Stop the other service or change the port in `app.py` |
| Upload rejected | Only files ending in `.evtx` are accepted |
| Parsing seems slow | Large files take time; parsing runs in the background and the overlay closes when it finishes |
| Timeline is empty | The log has no parseable timestamps |

---

## Sample EVTX Files

No `.evtx` file to test with? Try these:

- [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

Contributions and suggestions are welcome.
