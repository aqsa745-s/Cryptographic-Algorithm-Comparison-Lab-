# System architecture and experiment flow

The current implementation is a **Flask web application**. The browser interface is served by `src/app.py`; Flask API routes call the cryptographic and experiment functions in `src/crypto_lab.py`. Pandas structures benchmark data, while Chart.js visualizes results in the browser.

```text
             User / Researcher
                    |
                    v
          Browser-based User Interface
                    |
                    v
            Flask Application
               src/app.py
                    |
          +---------+----------+-----------+
          |         |          |           |
          v         v          v           v
      /api/info  /api/      /api/       /api/
                benchmark  frequency  avalanche
          |         |          |           |
          |         v          v           v
          |    Experiment   Bit/byte    Hamming /
          |    Controller   counts      avalanche
          |         |
          |         v
          |    crypto_lab.py
          |         |
          |    +----+----------------+
          |    |         |          |
          |    v         v          v
          |  DES-CBC  AES-256-GCM  ChaCha20-
          |                         Poly1305
          |         |
          |         v
          |   Encrypt / Decrypt
          |   Setup + operation timers
          |         |
          |         v
          |   Exact plaintext comparison
          |         |
          |    +----+-----------+
          |    |                |
          |    v                v
          |  Raw trial rows  Correctness
          |    |
          |    v
          |  Pandas summary
          |  median / min / max / range
          |    |
          +----+------------------+
               |
               v
       JSON response to browser
               |
          +----+-----------+
          |                |
          v                v
       Chart.js         CSV exports
       visualizations   raw + summary
```

## Interactive workflow endpoint

The **Interactive Workflow** tab calls `POST /api/workflow-demo`. The backend validates the selected algorithm and plaintext, generates a fresh random key and IV/nonce, encrypts the input, decrypts the ciphertext, verifies the authentication tag for AEAD algorithms, and compares recovered bytes with the original. It returns ciphertext and metadata, recovered plaintext, timings, package size and a boolean verification result. The secret key is not returned to the browser.

## Benchmark data flow

1. User chooses built-in text/binary data or uploads a file.
2. Each selected algorithm processes the same input bytes for each trial.
3. Each trial uses a fresh random key and IV/nonce.
4. Setup and operation durations are measured separately.
5. The backend checks byte-for-byte decryption correctness.
6. Pandas summarizes raw measurements using median, minimum, maximum and range.
7. The browser displays tables and Chart.js plots and provides raw and summary CSV downloads.

## Statistical experiments

- `/api/frequency`: calculates the fraction of one/zero bits and byte counts.
- `/api/avalanche`: flips one input bit and measures ciphertext Hamming distance.
- These are descriptive classroom observations, not proof of security.

See [backend_workflow.md](backend_workflow.md) for endpoint details, local setup and the full workflow explanation.
