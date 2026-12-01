"""Flask web interface for the Cryptographic Algorithm Comparison Lab.

Vercel looks for a top-level `app` variable in src/app.py.
Educational benchmarking only. DES is obsolete and must never protect real data.
"""
import json
import sys
from pathlib import Path

from flask import Flask, Response, jsonify, request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from crypto_lab import (  # noqa: E402
    ALGORITHMS, PARAMETERS, avalanche_demo, benchmark, bit_frequency,
    byte_frequency, environment_info, summarize_results, encrypt_decrypt,
    encrypt_saved_message, decrypt_saved_message,
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # Vercel request limit is about 4.5 MB

MAX_TRIALS = 30  # keeps one request inside Vercel's function time limit

TEXT_SEED = (
    b"Cryptography is the study of techniques for secure communication. "
    b"This is a reproducible educational benchmark dataset.\n"
)
BINARY_SEED = bytes(range(256))
SIZES = {"empty": 0, "1KB": 1024, "10KB": 10 * 1024, "100KB": 100 * 1024}


def sample_files():
    """Deterministic in-memory samples (Vercel's disk is read-only, so nothing is written)."""
    files = {}
    for kind, seed, ext in [("text", TEXT_SEED, "txt"), ("binary", BINARY_SEED, "bin")]:
        for label, size in SIZES.items():
            data = (seed * (size // len(seed) + 1))[:size]
            files[f"{kind}_{label}.{ext}"] = data
    return files


SAMPLES = sample_files()


def df_to_records(df):
    return json.loads(df.to_json(orient="records"))


@app.get("/api/info")
def api_info():
    params = [
        {
            "Algorithm": name,
            "Mode": p["mode"],
            "Key bits": p["key_bits"],
            "IV/nonce bytes": p["nonce_or_iv_bytes"],
            "Authentication": p["authentication"],
            "Library": p["library"],
        }
        for name, p in PARAMETERS.items()
    ]
    return jsonify(
        algorithms=ALGORITHMS,
        samples=list(SAMPLES.keys()),
        default_samples=["text_1KB.txt", "binary_1KB.bin", "text_10KB.txt", "binary_10KB.bin"],
        params=params,
        environment=environment_info(),
        max_trials=MAX_TRIALS,
    )


@app.post("/api/benchmark")
def api_benchmark():
    algs = [a for a in request.form.getlist("algorithms") if a in ALGORITHMS]
    if not algs:
        return jsonify(error="Select at least one algorithm."), 400
    try:
        trials = int(request.form.get("trials", 10))
    except ValueError:
        return jsonify(error="Trials must be a number."), 400
    trials = max(3, min(trials, MAX_TRIALS))

    datasets = []
    upload = request.files.get("file")
    if upload and upload.filename:
        datasets.append((upload.filename, upload.read()))
    else:
        for name in request.form.getlist("samples"):
            if name in SAMPLES:
                datasets.append((name, SAMPLES[name]))
    if not datasets:
        return jsonify(error="Select at least one sample file or upload a file."), 400

    import pandas as pd

    raw = pd.concat([benchmark(data, algs, trials, name) for name, data in datasets], ignore_index=True)
    summary = summarize_results(raw)
    return jsonify(
        raw=df_to_records(raw),
        summary=df_to_records(summary),
        all_correct=bool(raw["correct"].all()),
        trials=trials,
    )


@app.post("/api/frequency")
def api_frequency():
    upload = request.files.get("file")
    if not upload or not upload.filename:
        return jsonify(error="Choose a file first."), 400
    data = upload.read()
    freq = bit_frequency(data)
    table = byte_frequency(data)
    top = table.sort_values("count", ascending=False).head(16)
    return jsonify(
        bytes=len(data),
        ones_fraction=freq["ones_fraction"],
        zeros_fraction=freq["zeros_fraction"],
        top_bytes=df_to_records(top),
        all_bytes=df_to_records(table),
    )


@app.post("/api/statistics-comparison")
def api_statistics_comparison():
    """Encrypt/decrypt one identical text or file input with every algorithm and compare byte statistics."""
    upload = request.files.get("file")
    if upload and upload.filename:
        data = upload.read()
        source_name = upload.filename
        source_type = "file"
    else:
        body = request.get_json(silent=True) or {}
        message = request.form.get("message", body.get("message", ""))
        if not isinstance(message, str) or not message:
            return jsonify(error="Enter text or choose a file first."), 400
        data = message.encode("utf-8")
        source_name = "Entered text"
        source_type = "text"
    if not data:
        return jsonify(error="The selected input is empty."), 400
    if len(data) > 1024 * 1024:
        return jsonify(error="Use an input of 1 MB or less for statistical comparison."), 400
    original_bits = bit_frequency(data)
    original_table = byte_frequency(data).sort_values("count", ascending=False).head(10)
    results = []
    for algorithm in ALGORITHMS:
        package, recovered, enc_setup, enc_ms, dec_setup, dec_ms, ciphertext = encrypt_decrypt(algorithm, data)
        freq = bit_frequency(ciphertext)
        table = byte_frequency(ciphertext).sort_values("count", ascending=False).head(10)
        if algorithm == "DES-CBC (educational)":
            overhead = 8
        else:
            overhead = 28
        results.append({
            "algorithm": algorithm, "ciphertext_bytes": len(ciphertext),
            "package_bytes": len(package), "ones_fraction": freq["ones_fraction"],
            "zeros_fraction": freq["zeros_fraction"], "top_bytes": df_to_records(table),
            "verified": recovered == data, "encryption_ms": enc_ms, "decryption_ms": dec_ms,
            "overhead_bytes": overhead,
        })
    return jsonify(source_type=source_type, source_name=source_name, input_bytes=len(data),
        original_ones=original_bits["ones_fraction"], original_zeros=original_bits["zeros_fraction"],
        original_top_bytes=df_to_records(original_table), results=results)

@app.post("/api/avalanche")
def api_avalanche():
    body = request.get_json(silent=True) or {}
    algorithm = body.get("algorithm", "")
    message = body.get("message", "")
    if algorithm not in ALGORITHMS:
        return jsonify(error="Unsupported algorithm."), 400
    if not message:
        return jsonify(error="Type a short message first."), 400
    return jsonify(avalanche_demo(algorithm, message.encode("utf-8")))


@app.post("/api/workflow-demo")
def api_workflow_demo():
    """Run a real encrypt/decrypt demonstration using the lab implementation."""
    body = request.get_json(silent=True) or {}
    algorithm, message = body.get("algorithm", ""), body.get("message", "")
    if algorithm not in ALGORITHMS:
        return jsonify(error="Select a supported algorithm."), 400
    if not isinstance(message, str) or not message:
        return jsonify(error="Enter a message first."), 400
    data = message.encode("utf-8")
    if len(data) > 4096:
        return jsonify(error="Use a message of 4 KB or less."), 400
    try:
        package, recovered, enc_setup, enc_ms, dec_setup, dec_ms, ciphertext = encrypt_decrypt(algorithm, data)
        if algorithm == "DES-CBC (educational)":
            iv, tag, cipher_bytes = package[:8], None, package[8:]
            key_note = "A fresh random 8-byte DES key (56 effective bits) was generated and kept server-side."
            mode_note = "CBC mode has no authentication tag; it does not detect tampering."
        else:
            iv, tag, cipher_bytes = package[:12], package[12:28], package[28:]
            key_note = "A fresh random 32-byte (256-bit) key was generated and kept server-side."
            mode_note = "AEAD: the authentication tag was checked during decryption."
        return jsonify(algorithm=algorithm, plaintext=message, plaintext_hex=data.hex(),
            ciphertext_hex=cipher_bytes.hex(), package_hex=package.hex(),
            iv_or_nonce_hex=iv.hex(), tag_hex=tag.hex() if tag else None,
            recovered=recovered.decode("utf-8", errors="replace"), verified=(recovered == data),
            key_note=key_note, mode_note=mode_note, encryption_ms=enc_ms,
            decryption_ms=dec_ms, input_bytes=len(data), package_bytes=len(package))
    except Exception as exc:
        return jsonify(error=f"Demo failed: {type(exc).__name__}: {exc}"), 400



@app.post("/api/vault/encrypt")
def api_vault_encrypt():
    body = request.get_json(silent=True) or {}
    algorithm, message, passphrase = body.get("algorithm"), body.get("message"), body.get("passphrase")
    if algorithm not in ALGORITHMS:
        return jsonify(error="Select a supported algorithm."), 400
    if not isinstance(message, str) or not message:
        return jsonify(error="Enter a message to encrypt."), 400
    if len(message.encode("utf-8")) > 1000000:
        return jsonify(error="Message must be 1 MB or smaller."), 400
    if not isinstance(passphrase, str) or len(passphrase) < 10:
        return jsonify(error="Use a passphrase with at least 10 characters."), 400
    try:
        envelope = encrypt_saved_message(algorithm, message.encode("utf-8"), passphrase)
        return jsonify(package=envelope, message_bytes=len(message.encode("utf-8")))
    except Exception as exc:
        return jsonify(error=f"Encryption failed: {type(exc).__name__}: {exc}"), 400


@app.post("/api/vault/decrypt")
def api_vault_decrypt():
    body = request.get_json(silent=True) or {}
    try:
        recovered = decrypt_saved_message(body.get("package"), body.get("passphrase", ""))
        return jsonify(message=recovered.decode("utf-8"), verified=True)
    except UnicodeDecodeError:
        return jsonify(error="Decrypted data is not valid UTF-8 text."), 400
    except Exception as exc:
        return jsonify(error=str(exc)), 400

@app.errorhandler(413)
def too_large(_):
    return jsonify(error="File is larger than 4 MB. Vercel limits request size; use a smaller file."), 413


@app.get("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cryptographic Algorithm Comparison Lab</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=Newsreader:opsz,wght@6..72,500;6..72,600&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
:root{
  --paper:#f2f5f6; --panel:#ffffff; --ink:#14232b; --muted:#566a74; --line:#cfdadf;
  --accent:#1f4e79; --des:#b5483a; --aes:#1f6f8b; --chacha:#5b7f3a; --warn-bg:#fbeae6; --ok-bg:#e6f2e9;
}
@media (prefers-color-scheme: dark){
  :root{ --paper:#0f1a20; --panel:#16252d; --ink:#e6eef1; --muted:#9db0b9; --line:#2a3d47;
         --accent:#6fb0e6; --warn-bg:#3a1f1a; --ok-bg:#1b3324; --des:#e0786a; --aes:#5bb5d1; --chacha:#98c472; }
}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 "IBM Plex Sans",system-ui,sans-serif}
header{padding:40px 24px 24px;max-width:1080px;margin:0 auto}
h1{font:600 clamp(28px,4.5vw,44px)/1.1 "Newsreader",Georgia,serif;margin:0 0 8px;letter-spacing:-.01em}
h2{font:600 22px/1.2 "Newsreader",Georgia,serif;margin:0 0 12px}
header p{margin:0;color:var(--muted);max-width:62ch}
.notice{max-width:1032px;margin:0 auto 16px;padding:12px 16px;background:var(--warn-bg);border-left:4px solid var(--des);border-radius:4px}
main{max-width:1080px;margin:0 auto;padding:0 24px 64px}
nav{display:flex;gap:4px;border-bottom:1px solid var(--line);margin:16px 0 24px;flex-wrap:wrap}
nav button{background:none;border:0;border-bottom:3px solid transparent;padding:10px 14px;font:500 15px "IBM Plex Sans",sans-serif;color:var(--muted);cursor:pointer}
nav button[aria-selected="true"]{color:var(--ink);border-bottom-color:var(--accent)}
nav button:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
section.tab{display:none}
section.tab.active{display:block}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:20px;margin-bottom:20px}
.row{display:flex;gap:24px;flex-wrap:wrap}
.row > div{flex:1 1 260px}
label.opt{display:flex;gap:8px;align-items:center;margin:6px 0}
input[type=number],select,textarea,input[type=file]{width:100%;padding:8px 10px;border:1px solid var(--line);border-radius:4px;background:var(--paper);color:var(--ink);font:inherit}
button.primary{background:var(--accent);color:#fff;border:0;border-radius:4px;padding:10px 18px;font:600 15px "IBM Plex Sans",sans-serif;cursor:pointer}
@media (prefers-color-scheme: dark){ button.primary{color:#0f1a20} }
button.primary:disabled{opacity:.5;cursor:wait}
button.secondary{background:transparent;color:var(--accent);border:1px solid var(--accent);border-radius:4px;padding:8px 14px;font:500 14px "IBM Plex Sans",sans-serif;cursor:pointer;margin-right:8px}
.status{margin:12px 0;min-height:1.5em;color:var(--muted)}
.status.error{color:var(--des);font-weight:500}
.banner{padding:10px 14px;border-radius:4px;margin:12px 0}
.banner.ok{background:var(--ok-bg)} .banner.bad{background:var(--warn-bg)}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{font-weight:600;background:var(--paper)}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.chartbox{position:relative;height:320px;margin:12px 0 24px}
.small{color:var(--muted);font-size:14px}
ol li{margin:6px 0}
.metrics{display:flex;gap:24px;flex-wrap:wrap;margin:12px 0}
.metrics div{min-width:120px}.metrics b{display:block;font-size:22px}
.flow{max-width:850px;margin:18px auto}
.flow-step{background:var(--paper);border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:6px;padding:14px 16px}
.flow-step b{display:block;font-size:16px}.flow-step p{margin:5px 0 0;color:var(--muted);font-size:14px}
.flow-num{float:right;color:var(--accent);font-weight:600;font-size:13px}
.flow-arrow{text-align:center;color:var(--accent);font-size:25px;line-height:1.6}
.flow-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.flow-branch{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:13px}
.flow-branch p{font-size:13px;color:var(--muted);margin:7px 0}
.flow-branch small{font-size:12px;color:var(--muted)}
@media(max-width:650px){.flow-grid{grid-template-columns:1fr}.flow{margin:12px 0}}
@media (prefers-reduced-motion: no-preference){ button.primary{transition:opacity .15s} }
</style>
</head>
<body>
<header>
  <h1>Cryptographic Algorithm Comparison Lab</h1>
  <p>Compare DES-CBC, AES-256-GCM and ChaCha20-Poly1305 on the same input: speed, package size, correctness and a one-bit avalanche check.</p>
</header>
<div class="notice">DES is obsolete and is included only for classroom comparison. Never use it to protect real data. This is not a production security product.</div>
<main>
<nav role="tablist">
  <button role="tab" aria-selected="true" data-tab="bench">Benchmark</button>
  <button role="tab" aria-selected="false" data-tab="stats">Statistical observations</button>
  <button role="tab" aria-selected="false" data-tab="params">Parameters and environment</button>
  <button role="tab" aria-selected="false" data-tab="workflow">Project Workflow</button>
  <button role="tab" aria-selected="false" data-tab="help">How to use</button>
</nav>

<section class="tab active" id="tab-bench">
  <div class="panel">
    <div class="row">
      <div>
        <h2>Algorithms</h2>
        <div id="algList"></div>
        <h2 style="margin-top:20px">Trials</h2>
        <input type="number" id="trials" value="10" min="3" max="30">
        <p class="small">3 to 30 trials per file and algorithm. Use 10 or more for the course experiment.</p>
      </div>
      <div>
        <h2>Input</h2>
        <label class="opt"><input type="radio" name="src" value="sample" checked> Built-in reproducible samples</label>
        <label class="opt"><input type="radio" name="src" value="upload"> Upload one file (up to 4 MB)</label>
        <div id="sampleBox"></div>
        <div id="uploadBox" style="display:none"><input type="file" id="benchFile"></div>
      </div>
    </div>
    <p class="small">Each selected input is tested unchanged against each selected algorithm. Setup time (key and nonce creation, cipher initialisation) is recorded separately from encryption and decryption time.</p>
    <button class="primary" id="runBtn">Run experiments</button>
    <div class="status" id="benchStatus" role="status"></div>
  </div>
  <div id="benchResults"></div>
</section>

<section class="tab" id="tab-stats">
  <div class="panel">
    <h2>Same-input statistical comparison</h2>
    <p class="small">Enter text or upload one file. The backend encrypts and decrypts that exact same input with DES-CBC, AES-256-GCM and ChaCha20-Poly1305, verifies recovery, then compares original and ciphertext bit/byte frequencies.</p>
    <div class="row">
      <div><label for="statsText">Enter text</label><textarea id="statsText" rows="4" placeholder="Type a message to compare all three algorithms...">Cryptography lab example</textarea></div>
      <div><label for="statsFile">Or upload a file (maximum 1 MB)</label><input type="file" id="statsFile"><p class="small">If a file is selected, it will be used instead of the text box.</p></div>
    </div>
    <p><button class="primary" id="statsRun">Compare all three algorithms</button></p>
    <div class="status" id="statsStatus" role="status"></div>
    <div id="statsResult"></div>
  </div>
  <div class="panel">
    <h2>One-bit-flip avalanche observation</h2>
    <p class="small">This is a separate controlled experiment: one input bit is changed and the resulting ciphertexts are compared.</p>
    <label for="avAlg">Algorithm</label><select id="avAlg"></select>
    <label for="avMsg" style="display:block;margin-top:12px">Short sample message</label>
    <textarea id="avMsg" rows="2">Cryptography lab example</textarea>
    <p><button class="primary" id="avBtn">Run avalanche observation</button></p>
    <div class="status" id="avStatus" role="status"></div><div id="avResult"></div>
    <p class="small">One controlled observation with fixed lab-only parameters. It is not a security certificate.</p>
  </div>
</section>

<section class="tab" id="tab-params">
  <div class="panel">
    <h2>Documented comparison parameters</h2>
    <div class="scroll" id="paramTable"></div>
    <p class="small">DES uses a 64-bit key representation with 56 effective key bits. AES and ChaCha use 256-bit keys. Nonces, IVs and authentication tags add to the stored package size.</p>
  </div>
  <div class="panel">
    <h2>Current computer and library versions</h2>
    <div class="scroll" id="envTable"></div>
    <p class="small">This shows the Vercel server that runs the benchmark, not your own computer. Timings can vary between runs on shared servers.</p>
  </div>
</section>

<section class="tab" id="tab-workflow">
  <div class="panel">
    <h2>What This Project Does</h2>
    <p>This project is an interactive cryptography comparison lab. It lets you test three encryption algorithms on the same message or file, observe how encryption and decryption work, and compare performance and selected statistical properties.</p>
    <div class="flow-grid">
      <div class="flow-branch"><b>1. Encrypt and decrypt</b><p>Enter a message, choose an algorithm, run encryption, decrypt the result and check whether the original message is recovered exactly.</p><small>Hands-on demonstration below</small></div>
      <div class="flow-branch"><b>2. Compare performance</b><p>Run repeated trials on the same input. The app measures setup, encryption and decryption time, then summarizes the results and provides charts and CSV files.</p><small>Use the Benchmark tab</small></div>
      <div class="flow-branch"><b>3. Explore output patterns</b><p>Inspect bit/byte frequencies and the effect of changing one input bit. These are classroom observations, not proof of security.</p><small>Use Statistical Observations</small></div>
    </div>
    <div class="panel" style="margin-top:20px">
      <h2>How the Backend Works</h2>
      <p class="small">This explains the actual server-side process in this project. Select a stage to understand what happens behind the screen. The live demo below runs the real backend functions.</p>
      <label for="backendStage">Explore a backend stage</label>
      <select id="backendStage">
        <option value="request">1. Frontend sends request</option>
        <option value="validation">2. Flask validates input</option>
        <option value="key">3. Backend creates key and IV/nonce</option>
        <option value="encrypt">4. PyCryptodome encrypts data</option>
        <option value="decrypt">5. Backend decrypts data</option>
        <option value="verify">6. Backend verifies the result</option>
        <option value="response">7. Backend returns output</option>
      </select>
      <div class="flow-step" style="margin-top:12px" id="backendStageDetail" aria-live="polite"></div>
      <h2 style="margin-top:22px">Choose an Algorithm to Learn How It Works</h2>
      <label for="backendAlg">Cryptographic algorithm</label>
      <select id="backendAlg">
        <option value="DES-CBC (educational)">DES-CBC (educational)</option>
        <option value="AES-256-GCM">AES-256-GCM</option>
        <option value="ChaCha20-Poly1305">ChaCha20-Poly1305</option>
      </select>
      <div class="flow-step" style="margin-top:12px" id="backendAlgDetail" aria-live="polite"></div>
      <p class="small">The explanations reflect the implementation in <code>src/crypto_lab.py</code>. Secret keys are generated on the server and are not displayed to the browser.</p>
    </div>
    <h2 style="margin-top:24px">How to Perform the Main Workflow</h2>
    <p class="small">Use the live controls below. The browser sends your message to the Python backend; the backend performs the real cryptographic operations and returns the result for display.</p>
    <div class="flow" aria-label="Encryption workflow">
      <div class="flow-step"><span class="flow-num">STEP 1</span><b>Plaintext input</b><p>Enter the message you want to protect.</p></div>
      <div class="flow-arrow" aria-hidden="true">↓</div>
      <div class="flow-step"><span class="flow-num">STEP 2</span><b>Algorithm selection</b><p>Choose DES-CBC, AES-256-GCM or ChaCha20-Poly1305.</p></div>
      <div class="flow-arrow" aria-hidden="true">↓</div>
      <div class="flow-step"><span class="flow-num">STEP 3</span><b>Encryption</b><p>The server generates a fresh key and IV/nonce, then creates ciphertext.</p></div>
      <div class="flow-arrow" aria-hidden="true">↓</div>
      <div class="flow-step"><span class="flow-num">STEP 4</span><b>Decryption</b><p>The server decrypts the ciphertext; AEAD algorithms also verify the authentication tag.</p></div>
      <div class="flow-arrow" aria-hidden="true">↓</div>
      <div class="flow-step"><span class="flow-num">STEP 5</span><b>Verification</b><p>The recovered message is compared with the original plaintext.</p></div>
    </div>
    <div class="row">
      <div><label for="wfAlg">Select algorithm</label><select id="wfAlg"><option>DES-CBC (educational)</option><option>AES-256-GCM</option><option>ChaCha20-Poly1305</option></select></div>
      <div><label for="wfMessage">Enter plaintext message</label><textarea id="wfMessage" rows="4" maxlength="4096">Hello! This is my cryptography experiment.</textarea></div>
    </div>
    <p><button class="primary" id="wfRun">Run Encryption + Decryption</button></p>
    <div class="status" id="wfStatus" role="status"></div><div id="wfOutput"></div>

    <div class="panel" id="messageVault">
      <h2>Encrypted Message Vault — Save, Download and Decrypt Later</h2>
      <p class="small">Encrypt a message with a passphrase, save the encrypted package in this browser, or download it as a JSON file. Later, retrieve or upload the package and enter the same passphrase to decrypt it.</p>
      <div class="row">
        <div><label for="vaultAlg">Encryption algorithm</label><select id="vaultAlg"><option>AES-256-GCM</option><option>ChaCha20-Poly1305</option><option>DES-CBC (educational)</option></select></div>
        <div><label for="vaultPass">Passphrase (minimum 10 characters)</label><input id="vaultPass" type="password" autocomplete="new-password" placeholder="Create a strong passphrase"></div>
      </div>
      <label for="vaultMessage">Message to encrypt and save</label><textarea id="vaultMessage" rows="3" maxlength="1000000" placeholder="Enter the message you want to protect..."></textarea>
      <p><button class="primary" id="vaultEncrypt">Encrypt + Save</button></p>
      <div class="status" id="vaultStatus" role="status"></div>
      <div id="vaultResult"></div>
      <hr style="border:0;border-top:1px solid var(--line);margin:20px 0">
      <h2>Saved messages in this browser</h2>
      <p class="small">Saved records are stored locally in this browser using IndexedDB. They are not uploaded to a central online database. Clearing browser data or changing device/browser can remove local records, so download a backup.</p>
      <p><button class="secondary" id="vaultRefresh">Refresh saved messages</button></p>
      <div id="vaultList" class="scroll"></div>
      <hr style="border:0;border-top:1px solid var(--line);margin:20px 0">
      <h2>Decrypt an encrypted package</h2>
      <label for="vaultImport">Choose previously downloaded JSON package</label><input type="file" id="vaultImport" accept=".json,application/json">
      <label for="vaultDecryptPass" style="display:block;margin-top:12px">Passphrase</label><input id="vaultDecryptPass" type="password" autocomplete="current-password" placeholder="Enter the original passphrase">
      <p><button class="primary" id="vaultDecrypt">Decrypt selected package</button></p>
      <div id="vaultDecryptResult"></div>
      <p class="small">The secret encryption key is derived from your passphrase and a random salt. It is not stored in the package. Keep your passphrase safe; if you lose it, the message cannot be recovered. DES is obsolete and is included for educational comparison only.</p>
    </div>

  </div>
  <div class="panel"><h2>Cryptographic algorithms and formulas</h2>
    <div class="row">
      <div><b>DES-CBC</b><p class="small">16-round Feistel block cipher; 64-bit key representation, 56 effective bits; 8-byte blocks and IV; PKCS#7 padding.</p><p><code>C₁ = Eₖ(P₁ ⊕ IV)</code></p><p class="small">Next blocks: <code>Cᵢ = Eₖ(Pᵢ ⊕ Cᵢ₋₁)</code>. Decryption reverses the block operation. CBC has no authentication.</p></div>
      <div><b>AES-256-GCM</b><p class="small">AES-256 uses 14 rounds. GCM combines counter-mode encryption with GHASH authentication.</p><p><code>C = GCTRₖ(IV, J₀, P)</code></p><p class="small"><code>T = Eₖ(J₀) ⊕ GHASH_H(A,C)</code>. The tag is verified during decryption.</p></div>
      <div><b>ChaCha20-Poly1305</b><p class="small">ChaCha20 uses add, rotate and XOR operations; Poly1305 authenticates ciphertext and associated data.</p><p><code>C = P ⊕ ChaCha20(K,N)</code></p><p class="small"><code>T = Poly1305(r,s,A,C)</code>. Tag verification is required before accepting plaintext.</p></div>
    </div>
  </div>
  <div class="panel"><h2>Mathematical analysis</h2>
    <p><b>XOR:</b> <code>A ⊕ B</code> — bitwise operation used in CBC and stream-cipher operations.</p>
    <p><b>Hamming Distance:</b> <code>HD(X,Y) = Σ bitcount(Xᵢ ⊕ Yᵢ)</code> — counts differing bits.</p>
    <p><b>Avalanche ratio:</b> <code>HD(C,C′) / total compared bits</code> — measures observed ciphertext change after a one-bit input change.</p>
    <p><b>Bit-one frequency:</b> <code>number of 1 bits / total bits</code> — a descriptive statistic, not proof of security.</p>
    <p class="small">Use the Statistical Observations tab to run the project's actual avalanche and bit-frequency experiments.</p>
  </div>
  <div class="panel"><h2>Interpretation and security notes</h2>
    <p class="small">A fresh random key is generated for each run and kept on the server; it is not exposed in the browser. The IV/nonce and tag are shown as demonstration metadata. DES is obsolete and must never protect real data. Never reuse a nonce with the same key in AES-GCM or ChaCha20-Poly1305.</p>
  </div>
</section>

<section class="tab" id="tab-help">
  <div class="panel">
    <h2>Reproducible workflow</h2>
    <ol>
      <li>Select the same samples and algorithms for every run.</li>
      <li>Use at least 10 trials (20 or more if practical).</li>
      <li>Confirm the correctness banner says every decryption recovered the original input.</li>
      <li>Download the raw and summary CSV files and keep them with your report.</li>
      <li>Compare median values and ranges, and explain the machine and software differences.</li>
      <li>Do not claim that timing, frequency or avalanche observations prove security.</li>
    </ol>
    <p><b>Fairness limitation.</b> DES-CBC is unauthenticated and uses padding. AES-GCM and ChaCha20-Poly1305 are authenticated encryption. Their security properties differ, so speed results are implementation observations and not a universal ranking.</p>
    <p><b>Nonce rule.</b> Never reuse a nonce with the same key in AES-GCM or ChaCha20-Poly1305. This benchmark creates a fresh random key and nonce for every trial.</p>
  </div>
</section>
</main>

<script>
const $ = id => document.getElementById(id);
const COLORS = {"DES-CBC (educational)":"#b5483a","AES-256-GCM":"#1f6f8b","ChaCha20-Poly1305":"#5b7f3a"};
let charts = [], lastRaw = [], lastSummary = [];

function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function fmt(v){ return typeof v === "number" && !Number.isInteger(v) ? v.toFixed(4) : v; }
function tableHTML(rows, cols){
  if(!rows.length) return "<p class='small'>No data.</p>";
  cols = cols || Object.keys(rows[0]);
  return "<table><thead><tr>" + cols.map(c=>"<th>"+esc(c)+"</th>").join("") + "</tr></thead><tbody>" +
    rows.map(r=>"<tr>"+cols.map(c=>"<td class='"+(typeof r[c]==="number"?"num":"")+"'>"+esc(fmt(r[c]))+"</td>").join("")+"</tr>").join("") +
    "</tbody></table>";
}
function toCSV(rows){
  if(!rows.length) return "";
  const cols = Object.keys(rows[0]);
  const q = v => '"' + String(v).replace(/"/g,'""') + '"';
  return [cols.join(",")].concat(rows.map(r=>cols.map(c=>q(r[c])).join(","))).join("\n");
}
function download(name, rows){
  const url = URL.createObjectURL(new Blob([toCSV(rows)], {type:"text/csv"}));
  const a = document.createElement("a"); a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
}
function setStatus(el, msg, isError){ el.textContent = msg; el.className = "status" + (isError ? " error" : ""); }

// tabs
document.querySelectorAll("nav button").forEach(b => b.addEventListener("click", () => {
  document.querySelectorAll("nav button").forEach(x => x.setAttribute("aria-selected", x === b));
  document.querySelectorAll("section.tab").forEach(s => s.classList.remove("active"));
  $("tab-" + b.dataset.tab).classList.add("active");
}));
document.querySelectorAll("input[name=src]").forEach(r => r.addEventListener("change", () => {
  const up = document.querySelector("input[name=src]:checked").value === "upload";
  $("uploadBox").style.display = up ? "block" : "none";
  $("sampleBox").style.display = up ? "none" : "block";
}));

const backendStages = {
  request: ["Frontend request", "When you click Run Encryption + Decryption, the browser sends the selected algorithm and message as JSON to the Flask endpoint POST /api/workflow-demo. The message is UTF-8 encoded by the backend."],
  validation: ["Input validation", "Flask checks that the algorithm is one of the three supported choices, that the message is text and non-empty, and that it is no larger than 4 KB. Invalid input receives an error response instead of being encrypted."],
  key: ["Key and IV/nonce generation", "The Python backend uses a cryptographically secure random source (os.urandom) to create a fresh secret key and IV/nonce for this run. The key remains on the server. DES uses an 8-byte key and 8-byte IV; AES-256-GCM and ChaCha20-Poly1305 use a 32-byte key and 12-byte nonce."],
  encrypt: ["Encryption with PyCryptodome", "The backend creates the selected cipher using PyCryptodome, then converts the plaintext into ciphertext. DES-CBC pads the message to an 8-byte block boundary before encryption. AES-GCM and ChaCha20-Poly1305 encrypt and create an authentication tag."],
  decrypt: ["Decryption", "The backend creates a decryption cipher using the same run's key and IV/nonce, then decrypts the ciphertext. DES-CBC removes its PKCS#7 padding. AES-GCM and ChaCha20-Poly1305 use decrypt_and_verify, which checks the authentication tag while recovering the plaintext."],
  verify: ["Correctness verification", "The backend compares the recovered bytes with the original input bytes. If they are identical, verified is true; otherwise it is false. For AES-GCM and ChaCha20-Poly1305, an invalid authentication tag causes decryption to fail."],
  response: ["Backend response to frontend", "Flask returns JSON containing the algorithm, plaintext and ciphertext representations, IV/nonce, authentication tag when used, recovered message, verification result, operation timings and encrypted package size. The browser displays these returned values. The secret key is deliberately not returned."]
};
const backendAlgorithms = {
  "DES-CBC (educational)": ["DES-CBC — 16-round Feistel block cipher", "The implementation generates an 8-byte key (64-bit representation; 56 effective key bits) and an 8-byte IV. The plaintext is PKCS#7-padded to 8-byte blocks. CBC combines each plaintext block with the previous ciphertext block (or IV for the first block) using XOR before DES encryption. The output package is IV + ciphertext. CBC does not authenticate data, and DES is obsolete; this option is for classroom comparison only."],
  "AES-256-GCM": ["AES-256-GCM — authenticated block-cipher mode", "The implementation generates a 32-byte (256-bit) key and a 12-byte nonce. AES-256 uses 14 rounds. GCM uses counter-mode encryption to produce ciphertext and GHASH to calculate an authentication tag. The output package is nonce + 16-byte tag + ciphertext. During decryption, decrypt_and_verify checks the tag; tampered data is rejected."],
  "ChaCha20-Poly1305": ["ChaCha20-Poly1305 — authenticated stream-cipher construction", "The implementation generates a 32-byte key and a 12-byte nonce. ChaCha20 produces a keystream using add, rotate and XOR operations; plaintext is XORed with that stream to create ciphertext. Poly1305 calculates a 16-byte authentication tag. The output package is nonce + tag + ciphertext. During decryption, decrypt_and_verify checks the tag before accepting the recovered message."]
};
function showBackendStage(){
  const item = backendStages[$("backendStage").value];
  $("backendStageDetail").innerHTML = "<b>" + esc(item[0]) + "</b><p>" + esc(item[1]) + "</p>";
}
function showBackendAlgorithm(){
  const item = backendAlgorithms[$("backendAlg").value];
  $("backendAlgDetail").innerHTML = "<b>" + esc(item[0]) + "</b><p>" + esc(item[1]) + "</p>";
}
$("backendStage").addEventListener("change", showBackendStage);
$("backendAlg").addEventListener("change", () => {
  $("wfAlg").value = $("backendAlg").value;
  showBackendAlgorithm();
});
$("wfAlg").addEventListener("change", () => {
  $("backendAlg").value = $("wfAlg").value;
  showBackendAlgorithm();
});
showBackendStage();
showBackendAlgorithm();

async function init(){
  try {
    const info = await (await fetch("/api/info")).json();
    $("trials").max = info.max_trials;
    $("algList").innerHTML = info.algorithms.map(a =>
      `<label class="opt"><input type="checkbox" name="alg" value="${esc(a)}" checked> ${esc(a)}</label>`).join("");
    $("sampleBox").innerHTML = info.samples.map(s =>
      `<label class="opt"><input type="checkbox" name="sample" value="${esc(s)}" ${info.default_samples.includes(s) ? "checked" : ""}> ${esc(s)}</label>`).join("");
    $("avAlg").innerHTML = info.algorithms.map(a => `<option>${esc(a)}</option>`).join("");
    $("paramTable").innerHTML = tableHTML(info.params);
    $("envTable").innerHTML = tableHTML(Object.entries(info.environment).map(([k,v]) => ({Item:k, Value:v})));
  } catch(e) {
    setStatus($("benchStatus"), "Could not load lab settings. Refresh the page.", true);
  }
}

function drawChart(canvasId, summary, metric, title){
  const datasets = [...new Set(summary.map(r => r.dataset))];
  const algs = [...new Set(summary.map(r => r.algorithm))];
  const ch = new Chart($(canvasId), {
    type: "bar",
    data: { labels: datasets, datasets: algs.map(a => ({
      label: a, backgroundColor: COLORS[a] || "#1f4e79",
      data: datasets.map(d => { const r = summary.find(x => x.dataset === d && x.algorithm === a); return r ? r[metric] : 0; })
    }))},
    options: { responsive: true, maintainAspectRatio: false,
      plugins: { title: { display: true, text: title } },
      scales: { y: { title: { display: true, text: "Median time (ms)" }, beginAtZero: true } } }
  });
  charts.push(ch);
}

$("runBtn").addEventListener("click", async () => {
  const fd = new FormData();
  document.querySelectorAll("input[name=alg]:checked").forEach(c => fd.append("algorithms", c.value));
  fd.append("trials", $("trials").value);
  const upload = document.querySelector("input[name=src]:checked").value === "upload";
  if (upload) { const f = $("benchFile").files[0]; if (f) fd.append("file", f); }
  else document.querySelectorAll("input[name=sample]:checked").forEach(c => fd.append("samples", c.value));

  $("runBtn").disabled = true;
  setStatus($("benchStatus"), "Running experiments. This can take several seconds...");
  try {
    const res = await fetch("/api/benchmark", {method:"POST", body: fd});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Benchmark failed.");
    lastRaw = data.raw; lastSummary = data.summary;
    charts.forEach(c => c.destroy()); charts = [];
    const cols = ["dataset","algorithm","input_bytes","package_bytes_median","encryption_median_ms","encryption_range_ms","decryption_median_ms","decryption_range_ms","encryption_setup_median_ms","all_correct"];
    $("benchResults").innerHTML = `
      <div class="panel">
        <h2>Summary (median and range)</h2>
        <div class="banner ${data.all_correct ? "ok" : "bad"}">${data.all_correct
          ? "All tested decryptions recovered the exact original input."
          : "At least one decryption correctness check failed. Do not use these results."}</div>
        <div class="scroll">${tableHTML(data.summary, cols)}</div>
        <p style="margin-top:16px"><button class="secondary" id="dlSummary">Download summary_results.csv</button>
        <button class="secondary" id="dlRaw">Download raw_results.csv</button></p>
      </div>
      <div class="panel">
        <h2>Median operation times</h2>
        <div class="chartbox"><canvas id="chEnc"></canvas></div>
        <div class="chartbox"><canvas id="chDec"></canvas></div>
      </div>
      <div class="panel">
        <h2>Raw trial records (first 50 of ${data.raw.length})</h2>
        <div class="scroll">${tableHTML(data.raw.slice(0, 50))}</div>
      </div>`;
    drawChart("chEnc", data.summary, "encryption_median_ms", "Median encryption time");
    drawChart("chDec", data.summary, "decryption_median_ms", "Median decryption time");
    $("dlSummary").onclick = () => download("summary_results.csv", lastSummary);
    $("dlRaw").onclick = () => download("raw_results.csv", lastRaw);
    setStatus($("benchStatus"), "Experiment finished. Check correctness before interpreting timing.");
  } catch (e) {
    setStatus($("benchStatus"), e.message, true);
  } finally {
    $("runBtn").disabled = false;
  }
});

$("wfRun").addEventListener("click", async () => {
  const btn = $("wfRun"); btn.disabled = true; $("wfOutput").innerHTML = "";
  setStatus($("wfStatus"), "Running real encryption and decryption on the backend...");
  try {
    const res = await fetch("/api/workflow-demo", {method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({algorithm:$("wfAlg").value, message:$("wfMessage").value})});
    const d = await res.json(); if (!res.ok) throw new Error(d.error || "Workflow failed.");
    const isDes = d.algorithm === "DES-CBC (educational)";
    const keySize = isDes ? "8 bytes (64-bit format; 56 effective bits)" : "32 bytes (256 bits)";
    const keyMethod = "A fresh key is created for this run using Python's cryptographically secure random generator (os.urandom). The key stays on the backend and is never shown or sent back to the browser.";
    const ivMethod = isDes ? "8-byte random IV; CBC uses it to start the first block." : "12-byte random nonce; it is required by this algorithm for this encryption run.";
    const encryptMethod = isDes
      ? "DES-CBC pads the message into 8-byte blocks, then encrypts each block using CBC chaining."
      : d.algorithm === "AES-256-GCM"
        ? "AES-256-GCM encrypts the message with counter mode and creates an authentication tag."
        : "ChaCha20 creates a keystream and combines it with the message; Poly1305 creates an authentication tag.";
    const decryptMethod = isDes
      ? "DES-CBC decrypts the ciphertext and removes the padding. CBC does not check an authentication tag."
      : "The backend decrypts the ciphertext and verifies the authentication tag before accepting the recovered message.";
    $("wfOutput").innerHTML = `
      <div class="banner ${d.verified ? "ok":"bad"}">${d.verified ? "SUCCESS — decryption recovered the exact original message.":"VERIFICATION FAILED — the recovered message is different."}</div>
      <div class="flow">
        <div class="flow-step"><span class="flow-num">RESULT 1 · INPUT</span><b>What did you enter?</b><p><strong>Original message:</strong> ${esc(d.plaintext)}</p><p><strong>Text size:</strong> ${esc(d.input_bytes)} bytes (UTF-8)</p><p class="small">The backend converts your text into bytes before encryption.</p></div>
        <div class="flow-arrow" aria-hidden="true">↓</div>
        <div class="flow-step"><span class="flow-num">RESULT 2 · KEY GENERATION</span><b>How was the secret key created?</b><p>${esc(keyMethod)}</p><p><strong>Key size:</strong> ${esc(keySize)}</p><p><strong>Key value:</strong> Hidden for security — the app never displays or returns it.</p><p><strong>IV / nonce:</strong> <code style="overflow-wrap:anywhere">${esc(d.iv_or_nonce_hex)}</code></p><p class="small">${esc(ivMethod)} The IV/nonce is not the secret key.</p></div>
        <div class="flow-arrow" aria-hidden="true">↓</div>
        <div class="flow-step"><span class="flow-num">RESULT 3 · ENCRYPTION</span><b>How did the message become ciphertext?</b><p>${esc(encryptMethod)}</p><p><strong>Selected algorithm:</strong> ${esc(d.algorithm)}</p><p><strong>Plaintext (hex):</strong> <code style="overflow-wrap:anywhere">${esc(d.plaintext_hex)}</code></p><p><strong>Ciphertext (hex):</strong> <code style="overflow-wrap:anywhere">${esc(d.ciphertext_hex)}</code></p><p><strong>Authentication tag:</strong> <code style="overflow-wrap:anywhere">${esc(d.tag_hex || "Not used by DES-CBC")}</code></p><p><strong>Encryption time:</strong> ${esc(d.encryption_ms)} ms</p></div>
        <div class="flow-arrow" aria-hidden="true">↓</div>
        <div class="flow-step"><span class="flow-num">RESULT 4 · DECRYPTION</span><b>How was the original message recovered?</b><p>${esc(decryptMethod)}</p><p><strong>Decrypted message:</strong> ${esc(d.recovered)}</p><p><strong>Decryption time:</strong> ${esc(d.decryption_ms)} ms</p></div>
        <div class="flow-arrow" aria-hidden="true">↓</div>
        <div class="flow-step"><span class="flow-num">RESULT 5 · VERIFICATION</span><b>Did decryption work correctly?</b><p>${d.verified ? "Yes. The original and decrypted messages match exactly, byte for byte." : "No. The messages do not match."}</p><p><strong>Encrypted package size:</strong> ${esc(d.package_bytes)} bytes</p><p><strong>Final result:</strong> ${d.verified ? "Encryption and decryption successful." : "Do not trust this result."}</p></div>
      </div>
      <p class="small">${esc(d.mode_note)} Remember: DES is obsolete and is included only for educational comparison.</p>`;
    setStatus($("wfStatus"), "Completed. Outputs above are from the actual cryptographic functions.");
  } catch(e) { setStatus($("wfStatus"), e.message, true); }
  finally { btn.disabled = false; }
});

$("statsRun").addEventListener("click", async () => {
  const file = $("statsFile").files[0];
  const message = $("statsText").value;
  if (!file && !message) { setStatus($("statsStatus"), "Enter text or choose a file first.", true); return; }
  const form = new FormData();
  if (file) form.append("file", file);
  else form.append("message", message);
  setStatus($("statsStatus"), "Encrypting, decrypting and analysing the same input with all three algorithms...");
  $("statsRun").disabled = true;
  try {
    const res = await fetch("/api/statistics-comparison", {method:"POST", body:form});
    const d = await res.json();
    if (!res.ok) throw new Error(d.error || "Comparison failed.");
    const rows = d.results.map(r => ({
      Algorithm:r.algorithm, "Ciphertext bytes":r.ciphertext_bytes, "Full package bytes":r.package_bytes,
      "Bit ones":r.ones_fraction.toFixed(4), "Bit zeros":r.zeros_fraction.toFixed(4),
      "Encryption ms":r.encryption_ms.toFixed(4), "Decryption ms":r.decryption_ms.toFixed(4),
      "Recovered correctly":r.verified ? "Yes" : "No"
    }));
    const allVerified = d.results.every(r => r.verified);
    let html = `<div class="banner ${allVerified ? "ok" : "bad"}">Same input: ${esc(d.source_name)} (${esc(d.source_type)}), ${d.input_bytes.toLocaleString()} bytes. ${allVerified ? "All three algorithms recovered the original input correctly." : "At least one algorithm did not recover the original input correctly."}</div>`;
    html += `<h2 style="font-size:18px">Original input statistics</h2><div class="metrics"><div><b>${d.input_bytes.toLocaleString()}</b>Input bytes</div><div><b>${d.original_ones.toFixed(4)}</b>Original bit ones</div><div><b>${d.original_zeros.toFixed(4)}</b>Original bit zeros</div></div><p class="small">Top 10 byte values in the original input:</p><div class="scroll">${tableHTML(d.original_top_bytes)}</div>`;
    html += `<h2 style="font-size:18px">All algorithms — same-input comparison</h2><div class="scroll">${tableHTML(rows)}</div>`;
    d.results.forEach(r => {
      html += `<div class="panel"><h2>${esc(r.algorithm)} — encrypted output statistics</h2><div class="metrics"><div><b>${r.ciphertext_bytes.toLocaleString()}</b>Ciphertext bytes</div><div><b>${r.ones_fraction.toFixed(4)}</b>Bit ones</div><div><b>${r.zeros_fraction.toFixed(4)}</b>Bit zeros</div><div><b>${r.verified ? "PASS" : "FAIL"}</b>Decryption verification</div></div><p class="small">Top 10 byte values in this algorithm’s ciphertext:</p><div class="scroll">${tableHTML(r.top_bytes)}</div></div>`;
    });
    $("statsResult").innerHTML = html;
    setStatus($("statsStatus"), "Comparison completed. All three algorithms were run against the same input.");
  } catch (e) { setStatus($("statsStatus"), e.message, true); }
  finally { $("statsRun").disabled = false; }
});


const VAULT_DB = "cryptographic-lab-vault";
function openVaultDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(VAULT_DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore("messages", {keyPath:"id"});
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function vaultPut(record) {
  const db = await openVaultDB();
  return new Promise((resolve,reject) => {
    const tx = db.transaction("messages","readwrite");
    tx.objectStore("messages").put(record);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}
async function vaultGetAll() {
  const db = await openVaultDB();
  return new Promise((resolve,reject) => {
    const tx = db.transaction("messages","readonly");
    const req = tx.objectStore("messages").getAll();
    req.onsuccess = () => { db.close(); resolve(req.result || []); };
    req.onerror = () => { db.close(); reject(req.error); };
  });
}
async function vaultDelete(id) {
  const db = await openVaultDB();
  return new Promise((resolve,reject) => {
    const tx = db.transaction("messages","readwrite");
    tx.objectStore("messages").delete(id);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}
function saveEnvelopeFile(envelope, filename) {
  const blob = new Blob([JSON.stringify(envelope,null,2)], {type:"application/json"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href=url; a.download=filename; a.click();
  URL.revokeObjectURL(url);
}
async function renderVaultList() {
  const list = await vaultGetAll();
  if (!list.length) { $("vaultList").innerHTML = '<p class="small">No messages saved in this browser yet.</p>'; return; }
  $("vaultList").innerHTML = '<table><thead><tr><th>ID</th><th>Algorithm</th><th>Saved</th><th>Size (bytes)</th><th>Actions</th></tr></thead><tbody>' +
    list.map(x => '<tr><td>'+esc(x.id)+'</td><td>'+esc(x.algorithm)+'</td><td>'+esc(x.savedAt)+'</td><td>'+esc(x.messageBytes)+'</td><td><button class="secondary" data-vault-open="'+esc(x.id)+'">Select</button><button class="secondary" data-vault-download="'+esc(x.id)+'">Download</button><button class="secondary" data-vault-delete="'+esc(x.id)+'">Delete</button></td></tr>').join('') +
    '</tbody></table>';
  $("vaultList").querySelectorAll("[data-vault-open]").forEach(b => b.onclick = async () => {
    const item=(await vaultGetAll()).find(x=>x.id===b.dataset.vaultOpen);
    if(item){ $("vaultImport").value=""; window.selectedVaultEnvelope=item.package; $("vaultDecryptPass").focus(); setStatus($("vaultStatus"),"Saved package selected. Enter its passphrase in the decrypt section below."); }
  });
  $("vaultList").querySelectorAll("[data-vault-download]").forEach(b => b.onclick = async () => {
    const item=(await vaultGetAll()).find(x=>x.id===b.dataset.vaultDownload);
    if(item) saveEnvelopeFile(item.package,"encrypted-message-"+item.id+".json");
  });
  $("vaultList").querySelectorAll("[data-vault-delete]").forEach(b => b.onclick = async () => {
    await vaultDelete(b.dataset.vaultDelete); await renderVaultList();
  });
}
$("vaultEncrypt").addEventListener("click", async () => {
  const message=$("vaultMessage").value, passphrase=$("vaultPass").value;
  if(!message){setStatus($("vaultStatus"),"Enter a message first.",true);return;}
  if(passphrase.length<10){setStatus($("vaultStatus"),"Passphrase must contain at least 10 characters.",true);return;}
  $("vaultEncrypt").disabled=true; setStatus($("vaultStatus"),"Encrypting message and saving encrypted package...");
  try{
    const res=await fetch("/api/vault/encrypt",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({algorithm:$("vaultAlg").value.trim(),message,passphrase})});
    const d=await res.json(); if(!res.ok) throw new Error(d.error||"Encryption failed.");
    const id=crypto.randomUUID();
    const record={id,algorithm:d.package.algorithm,savedAt:new Date().toLocaleString(),messageBytes:d.message_bytes,package:d.package};
    await vaultPut(record);
    $("vaultResult").innerHTML='<div class="banner ok">Encrypted package created and saved in this browser. The secret key is not included.</div><p><button class="secondary" id="vaultDownloadNew">Download encrypted JSON backup</button></p>';
    $("vaultDownloadNew").onclick=()=>saveEnvelopeFile(d.package,"encrypted-message-"+id+".json");
    setStatus($("vaultStatus"),"Saved successfully. Download a backup so you can move it to another browser or device.");
    await renderVaultList();
  }catch(e){setStatus($("vaultStatus"),e.message,true);}
  finally{$("vaultEncrypt").disabled=false;}
});
$("vaultRefresh").addEventListener("click",()=>renderVaultList().catch(e=>setStatus($("vaultStatus"),e.message,true)));
$("vaultDecrypt").addEventListener("click",async()=>{
  const passphrase=$("vaultDecryptPass").value;
  if(!passphrase){$("vaultDecryptResult").innerHTML='<div class="banner bad">Enter the passphrase.</div>';return;}
  let envelope=window.selectedVaultEnvelope;
  const file=$("vaultImport").files[0];
  try{
    if(file) envelope=JSON.parse(await file.text());
    if(!envelope) throw new Error("Select a saved message or upload its JSON package.");
    const res=await fetch("/api/vault/decrypt",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({package:envelope,passphrase})});
    const d=await res.json(); if(!res.ok) throw new Error(d.error||"Decryption failed.");
    $("vaultDecryptResult").innerHTML='<div class="banner ok">Decryption successful — authentication/format checks passed where supported.</div><h3>Recovered original message</h3><pre style="white-space:pre-wrap;overflow-wrap:anywhere;background:var(--paper);padding:12px;border-radius:4px"></pre>';
    $("vaultDecryptResult").querySelector("pre").textContent=d.message;
  }catch(e){$("vaultDecryptResult").innerHTML='<div class="banner bad">'+esc(e.message)+'</div>';}
});
renderVaultList().catch(e=>setStatus($("vaultStatus"),"Local browser storage is unavailable: "+e.message,true));

$("avBtn").addEventListener("click", async () => {
  setStatus($("avStatus"), "Running...");
  try {
    const res = await fetch("/api/avalanche", {method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({algorithm: $("avAlg").value, message: $("avMsg").value})});
    const d = await res.json();
    if (!res.ok) throw new Error(d.error || "Avalanche run failed.");
    $("avResult").innerHTML = `<div class="metrics">
      <div><b>${d.different_bits}</b>Different bits</div>
      <div><b>${d.compared_bits}</b>Compared bits</div>
      <div><b>${d.difference_fraction.toFixed(4)}</b>Difference fraction</div></div>`;
    setStatus($("avStatus"), "");
  } catch (e) { setStatus($("avStatus"), e.message, true); }
});

init();
</script>
</body>
</html>
"""
