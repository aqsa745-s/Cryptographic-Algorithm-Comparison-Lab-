import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from app import app  # noqa: E402


def test_info_endpoint_returns_algorithms_and_limits():
    response = app.test_client().get("/api/info")
    assert response.status_code == 200
    data = response.get_json()
    assert "AES-256-GCM" in data["algorithms"]
    assert "ChaCha20-Poly1305" in data["algorithms"]
    assert data["max_trials"] >= 3


def test_interactive_workflow_runs_real_round_trip_for_each_algorithm():
    client = app.test_client()
    message = "Backend workflow integration test."
    for algorithm in ["DES-CBC (educational)", "AES-256-GCM", "ChaCha20-Poly1305"]:
        response = client.post(
            "/api/workflow-demo",
            json={"algorithm": algorithm, "message": message},
        )
        assert response.status_code == 200
        data = response.get_json()
        assert data["verified"] is True
        assert data["plaintext"] == message
        assert data["recovered"] == message
        assert data["ciphertext_hex"]
        assert data["input_bytes"] == len(message.encode("utf-8"))
        if algorithm == "DES-CBC (educational)":
            assert data["tag_hex"] is None
        else:
            assert data["tag_hex"]


def test_workflow_rejects_invalid_algorithm_and_empty_message():
    client = app.test_client()
    bad_algorithm = client.post(
        "/api/workflow-demo",
        json={"algorithm": "not-an-algorithm", "message": "hello"},
    )
    empty_message = client.post(
        "/api/workflow-demo",
        json={"algorithm": "AES-256-GCM", "message": ""},
    )
    assert bad_algorithm.status_code == 400
    assert empty_message.status_code == 400


def test_benchmark_api_returns_raw_and_summary_results():
    response = app.test_client().post(
        "/api/benchmark",
        data={
            "algorithms": "AES-256-GCM",
            "trials": "3",
            "samples": "text_1KB.txt",
        },
    )
    assert response.status_code == 200
    data = response.get_json()
    assert len(data["raw"]) == 3
    assert len(data["summary"]) == 1
    assert data["all_correct"] is True
