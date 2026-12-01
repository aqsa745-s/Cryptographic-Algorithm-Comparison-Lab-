# Backend workflow — Cryptographic Algorithm Comparison Lab

## Architecture

The deployed codebase in this repository is a **Flask + Python backend**, not a Streamlit application. The browser interface is served by Flask from `src/app.py`; cryptographic and experiment logic lives in `src/crypto_lab.py`. Chart.js renders returned results in the browser and Pandas structures experiment records and summaries.

```mermaid
flowchart TD
    A[Browser UI] --> B[Flask routes in src/app.py]
    B --> C{Request type}
    C -->|Interactive workflow| D[/api/workflow-demo]
    C -->|Benchmark| E[/api/benchmark]
    C -->|Frequency| F[/api/frequency]
    C -->|Avalanche| G[/api/avalanche]
    D --> H[crypto_lab.encrypt_decrypt]
    E --> I[crypto_lab.benchmark]
    F --> J[bit_frequency + byte_frequency]
    G --> K[avalanche_demo + Hamming distance]
    H --> L[JSON response: ciphertext, recovered text, verification, timings]
    I --> M[Pandas raw records + median/min/max/range]
    J --> N[Frequency data]
    K --> O[Changed bits + difference ratio]
    L --> P[Browser result panels]
    M --> Q[Chart.js + CSV downloads]
    N --> P
    O --> P
```

## Interactive encryption/decryption workflow

1. The user enters a short plaintext message and selects one of the three algorithms in the **Interactive Workflow** tab.
2. The browser sends a JSON POST request to `/api/workflow-demo`.
3. Flask validates the algorithm and message (maximum 4 KB).
4. The cryptographic engine creates a fresh random key and IV/nonce on the server.
5. It encrypts the plaintext and then decrypts the resulting ciphertext using the same per-run key and IV/nonce.
6. AES-GCM and ChaCha20-Poly1305 verify their authentication tags during decryption. DES-CBC has no authentication.
7. The backend compares recovered bytes with original bytes and returns `verified`, ciphertext, IV/nonce, tag (where applicable), timings and package size as JSON.
8. The browser displays the actual backend response. It does not simulate the cryptographic output. The secret key is not returned to the browser.

## API routes

| Route | Method | Purpose |
|---|---|---|
| `/` | GET | Serves the browser interface |
| `/api/info` | GET | Algorithm parameters, sample names, environment and trial limit |
| `/api/benchmark` | POST | Runs repeated encryption/decryption trials and returns raw and summary records |
| `/api/workflow-demo` | POST | Performs one real encryption → decryption → exact verification cycle |
| `/api/frequency` | POST | Calculates bit and byte frequency for an uploaded file |
| `/api/avalanche` | POST | Flips one input bit and measures ciphertext Hamming distance |

## Benchmark workflow

The same selected input bytes are passed to each selected algorithm. Every trial creates a fresh key and IV/nonce. Setup time is measured separately from the cipher operation. The backend records encryption/decryption timings, package size and exact round-trip correctness. Pandas groups the raw records and calculates median, minimum, maximum and range. The browser uses Chart.js to display median operation times and offers raw and summary CSV downloads.

## Statistical experiments

- **Bit frequency:** number of one bits divided by total bits; zero bits are also reported.
- **Byte frequency:** counts occurrences of each byte value (0–255).
- **Avalanche observation:** one input bit is flipped, ciphertexts are compared using Hamming distance, and the differing-bit fraction is returned.

These are descriptive classroom experiments. Frequency and a single avalanche measurement do not prove cryptographic security.

## Run locally

```bash
python -m venv .venv
# Windows PowerShell:
.venv\\Scripts\\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
python -m pip install -r requirements.txt
python -m flask --app src.app run
```

Open `http://127.0.0.1:5000`.

Run automated checks:

```bash
pytest -q
```

## Deployment note

This repository's current application entry point is Flask (`src/app.py`) and its README documents Vercel deployment. A Streamlit-hosted URL is a separate deployment target and must not be assumed to run this Flask revision. Confirm the hosting service's connected repository, branch, root directory and startup configuration before presenting a live URL as the deployment of this code.
