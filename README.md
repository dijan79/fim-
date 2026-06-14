# FIM-PKI Tool — File Integrity Monitoring with PKI, GUI & Docker Support

**Author:** Dijan Ghale
**Version:** 2.0.0

A desktop application for monitoring the integrity of files on disk using
a small in-house **Public Key Infrastructure (PKI)**. Each monitored file
is hashed (SHA-256) and digitally signed using a user's RSA private key.
A real-time watcher then continuously checks monitored files against this
signed baseline and raises **immediate alerts** if a file is modified,
deleted, or otherwise tampered with.

---

## ✨ Features

- **PKI Management** — issue and revoke per-user RSA key pairs and
  self-signed X.509 certificates directly from the GUI.
- **Signed Integrity Baseline** — register individual files or entire
  folders; each file's SHA-256 hash is digitally signed by the chosen
  user's private key and stored in a local SQLite database.
- **Real-Time Monitoring** — uses `watchdog` to watch folders for
  create/modify/delete/move events as they happen.
- **Real-Time Alerting** — any modification that breaks a file's signed
  baseline (or deletion of a monitored file) immediately raises a
  desktop alert and is logged at `ALERT` severity.
- **Structured Logging** — every event is recorded as a JSON line
  (`logs/activity.jsonl`) with timestamp, severity, event type, user,
  file path, and message — ready for ingestion into log analysis tools.
- **Encrypted Audit Trail** — a second, Fernet-encrypted copy of the log
  (`logs/monitor.enc`) provides a tamper-evident audit record.
- **CSV Export** — generate compliance-ready CSV reports of all logged
  activity at the click of a button.
- **Dashboard** — live charts showing event severity breakdown and
  baseline file status (OK / Tampered / Missing).
- **Periodic Background Scan** — independent of real-time monitoring,
  the app re-verifies every baselined file's signature every 30 seconds.
- **Dockerised** — ships with a `Dockerfile` and `docker-compose.yml`
  for consistent, reproducible deployment.

---

## 🗂️ Project Structure

```
fim_tool/
├── fim_gui.py            # Main GUI application (entry point)
├── config.py             # Central configuration & paths
├── pki_manager.py         # Certificate / key lifecycle management
├── signer.py              # File hashing + digital signature logic
├── db_manager.py          # SQLite-backed integrity baseline storage
├── log_manager.py         # Structured + encrypted logging, CSV export
├── realtime_monitor.py    # Watchdog event handler / integrity checks
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── .gitignore
├── keys/                  # Per-user encrypted private keys (generated)
├── certs/                 # Per-user X.509 certificates (generated)
├── data/                  # SQLite DB, revocation list, log key (generated)
├── logs/                  # activity.jsonl + monitor.enc (generated)
└── CSV_logs/              # Exported CSV reports (generated)
```

---

## 🖥️ Running Locally (without Docker)

### 1. Prerequisites
- Python 3.10+
- Tkinter (usually bundled with Python; on Linux: `sudo apt install python3-tk`)

### 2. Install dependencies
```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Run the application
```bash
python fim_gui.py
```

---

## 🐳 Running with Docker

The GUI uses Tkinter, which needs access to a display server. The
instructions below cover Linux (most common for coursework/demo setups).
If you're on Windows/Mac and only need to demonstrate the **backend logic**
(PKI, signing, monitoring, logging) without the GUI, see the
"Headless / CLI demo" note at the bottom.

### Linux (X11)

1. **Allow Docker to access your display** (run once per session):
   ```bash
   xhost +local:docker
   ```

2. **Build and run** with Docker Compose:
   ```bash
   docker compose up --build
   ```
   This will:
   - Build the image from the `Dockerfile`
   - Mount `keys/`, `certs/`, `data/`, `logs/`, `CSV_logs/` to your host
     so your PKI material and audit logs persist across rebuilds
   - Forward your X11 display so the Tkinter window appears on your
     desktop

3. **Stop the app**:
   ```bash
   docker compose down
   ```

### Monitoring a folder on your host machine

To monitor a real folder from inside the container, mount it as a volume.
Edit `docker-compose.yml` and uncomment / edit this line:
```yaml
    - /path/on/host/to/watch:/watched
```
Then, inside the app's **Monitor** tab, browse to `/watched` and start
monitoring — any changes you make to files in the host folder will be
detected by the container.

### Manual `docker run` (alternative to compose)

```bash
docker build -t fim-pki-tool .

docker run -it --rm \
  --net=host \
  -e DISPLAY=$DISPLAY \
  -v /tmp/.X11-unix:/tmp/.X11-unix \
  -v $(pwd)/data:/app/data \
  -v $(pwd)/keys:/app/keys \
  -v $(pwd)/certs:/app/certs \
  -v $(pwd)/logs:/app/logs \
  -v $(pwd)/CSV_logs:/app/CSV_logs \
  fim-pki-tool
```

### Windows / macOS

Running Linux GUI apps from Docker on Windows/macOS requires an X server
on the host (e.g. **VcXsrv** on Windows, **XQuartz** on macOS) and setting
`DISPLAY` to point to it. If your coursework only requires demonstrating
that the project **builds and runs in Docker**, you can show:
```bash
docker build -t fim-pki-tool .
docker run --rm fim-pki-tool python -c "import fim_gui; print('Build OK')"
```
as evidence the containerised environment is correctly configured, and run
the GUI natively (`python fim_gui.py`) for the live demo.

---

## 🔐 Security Notes

- Private keys are encrypted at rest using a passphrase. By default this
  is read from the `FIM_KEY_PASSWORD` environment variable (see
  `docker-compose.yml`); change it before any real deployment.
- The encrypted audit log key (`data/logkey.key`) and all PKI material in
  `keys/` and `certs/` are excluded from version control via `.gitignore`
  — **do not commit them**.
- Revoking a user's certificate causes all future signature verifications
  for files they signed to fail, simulating real-world certificate
  revocation.

---

## 📋 Typical Workflow

1. **PKI / Users tab** — issue a certificate for yourself (e.g. `dijan`).
2. **Baseline tab** — select your user, then add a file or folder to the
   signed integrity baseline.
3. **Monitor tab** — choose the same folder, select the active user, and
   click **Start Monitoring**.
4. Modify, delete, or tamper with a monitored file — an **Integrity
   Alert** pop-up appears immediately, and the event is recorded in the
   **Logs** tab (both structured JSON and encrypted audit log).
5. **Dashboard tab** — view live charts of activity.
6. **Logs tab** — export a CSV report for submission/review.

---

## 🧰 Tech Stack

- **Python 3** / **Tkinter** — GUI
- **cryptography** — RSA keys, X.509 certificates, digital signatures, Fernet encryption
- **watchdog** — real-time filesystem event monitoring
- **SQLite** — integrity baseline storage
- **matplotlib** — dashboard charts
- **Docker / Docker Compose** — containerised deployment
