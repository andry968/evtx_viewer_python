# EVTX VIEWER

![Python](https://img.shields.io/badge/Python-3.x-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.x-black?style=flat-square&logo=flask)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Security-red?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?style=flat-square&logo=linux)

A web-based Windows Event Log (`.evtx`) viewer for Linux, inspired by Windows Event Viewer.  
Built with a Python/Flask backend and a single-file HTML frontend. No frameworks, no fuss.

---

## Preview

<img width="1920" height="1001" alt="image" src="https://github.com/user-attachments/assets/23621847-b79f-4956-8641-6a33fbafc32c" />


---

## Why?

Analyzing `.evtx` files on Linux usually means installing Wine or transferring files to a Windows machine.  
This tool lets you open and analyze Event Logs directly in the browser. **No Windows needed.** The backend handles heavy parsing so the browser stays responsive even for large files.  

---

## Features

- **Windows Event Viewer-style layout**: sidebar, event table, detail panel
- **Streaming pagination**: handles large `.evtx` files without memory issues
- **Color-coded severity levels**: Critical, Error, Warning, Information, Verbose
- **Notable Event highlighting**: auto-flags security-relevant Event IDs (4624, 4625, 4672, 4688, etc.)
- **Multi-filter support**: by Level, Event ID, Source, keyword search
- **General & XML detail tabs**: per-event detail panel with raw XML view
- **Top Sources sidebar**: quick-click source filtering
- **Export to CSV**: export filtered results instantly
- **No frontend framework**: pure HTML/CSS/JS + Flask backend

---

## Installation & Quick Setup

Make sure Python 3 is installed, then clone and set up a virtual environment:

```bash
# Installation
git clone https://github.com/andry968/evtx_viewer.git
cd evtx_viewer
chmod +x install.sh
./install.sh

# Setup
chmod +x run.sh
```

---

## Requirements

- Linux
- Python 3.x
- Browser (Chrome, Firefox, etc.)

---

## Usage

1. Activate venv and run the server using run shell script

```bash
sudo ./run.sh
```

2. Open browser

```
http://localhost:5000
```

3. Upload your `.evtx` file via drag & drop or the **Open File** button

---


## Filtering

| Filter | How |
|---|---|
| Level | Checkbox sidebar (Critical / Error / Warning / Info / Verbose) |
| Event ID | Type exact ID, e.g. `4625` |
| Source | Type partial name, e.g. `Security` |
| Notable Only | Toggle to show security-relevant events only |
| Keyword | Search bar. Searches message, source, computer name |

Click **Apply Filters** after setting sidebar filters. Search bar is real-time.

---

## Use Cases

- **Blue Team / SOC**: quick triage of Windows event logs on Linux workstation
- **DFIR**: analyze exported `.evtx` artifacts during incident response
- **CTF / Practice**: examine HTB Sherlock or sample EVTX files without Windows
- **Threat Hunting**: filter notable events and export findings to CSV

---

## Notable Event IDs

These Event IDs are automatically highlighted:

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4648 | Logon with Explicit Credentials |
| 4672 | Special Privileges Assigned |
| 4688 | Process Created |
| 4698 | Scheduled Task Created |
| 4720 | User Account Created |
| 4726 | User Account Deleted |
| 1102 | Audit Log Cleared |
| 7045 | New Service Installed |

---

## Sample EVTX Files

No `.evtx` file to test with? Grab samples here:

- [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)

---

## License

MIT License – see [LICENSE](LICENSE) for details.

---

Contributions and suggestions are welcome!
