# Cryptographic Algorithm Analysis and Comparison Lab

A reproducible educational **Flask web application** comparing three symmetric encryption constructions:

- **DES-CBC** — historical/classroom comparison only; obsolete and insecure.
- **AES-256-GCM** — authenticated encryption (AEAD).
- **ChaCha20-Poly1305** — authenticated encryption (AEAD).

## What the artifact does

- Interactive browser interface served by Flask.
- Real backend encryption, decryption and exact plaintext verification.
- Repeated benchmark trials on the same input data for selected algorithms.
- Separate setup and cipher-operation timing.
- Median, minimum, maximum and range summaries.
- Chart.js performance visualizations and raw/summary CSV downloads.
- Bit-frequency and byte-frequency observations.
- One-bit-flip avalanche observation using Hamming distance.
- Algorithm parameter and server environment information.
- Automated unit and API tests.

## Backend architecture and complete workflow

The browser sends requests to Flask routes in `src/app.py`. The cryptographic engine in `src/crypto_lab.py` performs the actual operations using PyCryptodome. Pandas structures the experiment data and the browser displays returned results using Chart.js.

For the complete route-by-route workflow, request/response details, formulas, and local run instructions, see [docs/backend_workflow.md](docs/backend_workflow.md) and [docs/architecture.md](docs/architecture.md).

### Interactive Workflow tab

1. Enter plaintext and select an algorithm.
2. Browser sends a POST request to `/api/workflow-demo`.
3. Flask validates the request.
4. Backend generates a fresh random key and IV/nonce.
5. Backend encrypts and decrypts using the selected algorithm.
6. AEAD algorithms verify their authentication tag.
7. Backend compares recovered plaintext with the original.
8. Browser displays ciphertext, IV/nonce, tag (if applicable), recovered plaintext, timings, package size and verification status.

The secret key remains on the backend and is not sent to the browser.

## Algorithms and security properties

| Algorithm | Construction | Key | IV / nonce | Authentication |
|---|---|---:|---:|---|
| DES-CBC (educational) | CBC block mode | 56 effective bits | 8-byte IV | No |
| AES-256-GCM | AES counter mode + GHASH | 256 bits | 12-byte nonce | Yes, 16-byte tag |
| ChaCha20-Poly1305 | ChaCha20 + Poly1305 | 256 bits | 12-byte nonce | Yes, 16-byte tag |

DES-CBC requires PKCS#7 padding and does not detect tampering. AES-GCM and ChaCha20-Poly1305 are authenticated-encryption constructions. This is not a like-for-like security comparison: the constructions provide different security properties.

## Experimental method

Every benchmark trial creates a fresh random key and IV/nonce. Setup time includes key/nonce generation and cipher-object initialization. Operation timing measures the encryption or decryption call separately. Raw records preserve setup, operation and combined timings. All time values are milliseconds.

Run multiple trials and report the median and spread (range or IQR). Timing depends on CPU, operating system, Python, library version, background load, input size and implementation. Record the environment shown in the application.

## Windows setup (PowerShell)

```powershell
python -m venv venv
venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, use Command Prompt:

```cmd
venv\\Scripts\\activate.bat
python -m pip install -r requirements.txt
```

## Run the Flask application locally

From the repository root:

```powershell
python -m flask --app src.app run
```

Open `http://127.0.0.1:5000` in your browser.

## Run automated tests

```powershell
pytest -q
```

## Project structure

```text
├── dataset/                  # reproducible text and binary samples
├── docs/
│   ├── architecture.md
│   ├── backend_workflow.md
│   ├── architecture_flowchart.png
│   ├── reproducibility.md
│   ├── parameter_table.md
│   └── test_plan_and_evidence.md
├── evidence/
├── results/                  # historical CSVs, graphs and report outputs
├── src/
│   ├── app.py                # Flask UI and JSON API routes
│   └── crypto_lab.py         # cryptographic and experiment engine
├── tests/
│   ├── test_crypto_lab.py
│   └── test_api.py
├── report.pdf
├── report.docx
├── requirements.txt
└── README.md
```

## Interpretation and limitations

- DES is obsolete. Never use it for real or confidential information.
- Never reuse a nonce with the same key in AES-GCM or ChaCha20-Poly1305.
- The avalanche demonstration uses fixed lab-only parameters to make a classroom observation repeatable. Never copy those parameters into real encryption.
- Frequency and avalanche observations are not cryptanalysis, security certificates, or proof of resistance to attacks.
- Performance results describe these implementations under the recorded conditions; they are not a universal algorithm ranking.
- Use only synthetic or authorized data. This educational prototype is not a production security product.

## Deployment note

The current repository application is Flask, with the application entry point at `src/app.py`. The project homepage metadata points to the Vercel deployment. A Streamlit-hosted URL should not be presented as this Flask revision unless that deployment is explicitly configured to use the same repository and application entry point. Verify the hosting provider's repository, branch, root directory and startup settings before claiming the live deployment is synchronized.
