<p align="center">
  <img src="assets/Wraith_banner.png" alt="WRAITH Banner" width="800">
</p>

# WRAITH: Autonomous AI Penetration Testing Agent

**WRAITH** is an AI-assisted security testing project with a Python CLI and Go scanner.

## v0.3.0-rc.1 offline preview candidate

The [release checklist](docs/releases/v0.3.0.md) tracks the development version.
Use Python 3.10 or 3.11 in a fresh virtual environment. From the repository root,
install the offline CLI dependencies, then try the disposable demo.

```sh
python -m pip install -r tests/requirements-report.txt
python agent/wraith.py demo --json
python agent/wraith.py privacy status --json
python agent/wraith.py providers
```

Use `python agent/wraith.py setup --interactive` to create a persistent catalog
and profile preference. The inventory does not configure the live runtime.
See the [changelog](CHANGELOG.md) for limitations and validation scope.

---

## ⚡ Features

- **Local Lock** blocks live CLI commands when enabled. The default is unlocked.
  Use external network isolation for stronger guarantees.
- **Decoupled Architecture**: 
  - **The Brain (Python)**: An AI orchestrator that maintains state, builds context, formulates attacks, and manages the test lifecycle.
  - **The Muscle (Go)**: A high-performance gRPC server that executes HTTP requests, crawls targets, and fingerprints technologies instantly.
- **Live Terminal Dashboard**: A stunning, split-screen UI built with `rich` that displays real-time AI reasoning, task progression, and discovered vulnerabilities.
- **Automated Reporting**: All findings are persisted in a local SQLite database and can be instantly exported into beautiful, hacker-aesthetic HTML reports.

---

## 🛠️ Prerequisites

WRAITH runs as two Docker containers built locally from this repository. To run WRAITH, you will need:
- **Docker & Docker Compose** installed on your machine.
- **Ollama** installed and running on your host machine to serve the local AI models.

---

## 🚀 Quick Start

Docker Compose builds the scanner and agent images locally. No pre-built images are published yet.

1. **Clone the repository:**
   ```bash
   git clone https://github.com/vectorcipher/Wraith.git
   cd Wraith
   ```

2. **Pull the AI Model:**
   Ensure Ollama is running (`ollama serve`) on your host machine, then pull the default model:
   ```bash
   ollama pull qwen3.5:4b
   ```

---

## 🎯 Usage

Running WRAITH is incredibly simple using Docker Compose.

### 1. Start the Go Scanner Engine
Open a terminal in the `Wraith` directory and start the high-speed gRPC engine in the background:
```bash
docker-compose up -d --build scanner
```

### 2. Launch an Autonomous Scan
Launch the Python AI agent against your target URL. The agent will boot up, connect to your local Ollama instance, and begin orchestrating the attack via the scanner container.
```bash
docker-compose run --rm agent scan http://example.com
```

WRAITH will now initialize, fingerprint the target, crawl for endpoints, formulate an attack strategy, and begin executing payloads!

### 3. Generate the Pentest Report
Once a scan completes (or is aborted), WRAITH saves all confirmed vulnerabilities to the local database. You can generate an HTML report using the unique `scan_id`:
```bash
docker-compose run --rm agent report <scan_id>
```
The scan database and generated HTML reports are stored in the `wraith_data` Docker named volume mounted at `/root/.wraith` inside the agent container, so they persist across container runs. To also write a report to a host directory, mount it and override the output directory:
```bash
docker-compose run --rm -v "${PWD}/reports:/reports" -e REPORT_OUTPUT_DIR=/reports agent report <scan_id>
```

---

## 🧪 Testing against a Mock Target

WRAITH includes a purposely vulnerable lightweight Python API for testing purposes. To run an end-to-end test safely:

1. **Start the vulnerable target locally (requires Python):**
   ```bash
   python tests/target_app.py
   ```
2. **Launch the agent against the host machine:**
   Because Docker runs in its own network, use `host.docker.internal` to attack the mock app running on your host machine!
   ```bash
   docker-compose run --rm agent scan http://host.docker.internal:5000
   ```

---

## ⚠️ Disclaimer

WRAITH is designed exclusively for authorized penetration testing, security research, and educational purposes. **Do not use WRAITH against targets without explicit, written permission from the owner.** The developers assume no liability for misuse.
