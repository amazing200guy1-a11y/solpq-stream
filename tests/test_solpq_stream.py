"""Verification suite for SolPQ-Stream Pareto solver, WOTS+ Merkle parity & FastAPI API."""

from __future__ import annotations

import hashlib
from fastapi.testclient import TestClient

from backend.main import app
from backend.wots_engine import (
    build_merkle_tree,
    evaluate_pareto_candidate,
    get_merkle_siblings,
    sign_wots_message,
    solve_pareto_frontier,
    verify_chunked_wots_local,
)

client = TestClient(app)


def test_pareto_solver_selects_w16_as_optimal() -> None:
    frontier = solve_pareto_frontier(tree_height=10)
    assert frontier["optimal_w"] == 16
    w16 = evaluate_pareto_candidate(16, tree_height=10)
    w256 = evaluate_pareto_candidate(256, tree_height=10)
    # w=16 requires fewer chunk TXs than CU-bottlenecked w=256 and uses far fewer CU
    assert w16["chunks_required"] == 3
    assert w256["chunks_required"] > w16["chunks_required"]
    assert w16["fits_solana_mtu"] is True
    assert w16["fits_solana_cu"] is True


def test_chunked_wots_merkle_verify_and_tamper_rejection() -> None:
    master_seed = hashlib.sha256(b"test-master").digest()
    pub_seed = hashlib.sha256(b"test-pub").digest()
    msg_hash = hashlib.sha256(b"Recover 2.5 SOL").digest()

    tree = build_merkle_tree(master_seed, pub_seed, tree_height=4, w=16)
    sig_nodes = sign_wots_message(tree["sk_table"][3], pub_seed, msg_hash, w=16)
    siblings = get_merkle_siblings(tree["levels"], 3)

    chunks = [
        (0, sig_nodes[0:26]),
        (26, sig_nodes[26:52]),
        (52, sig_nodes[52:]),
    ]
    ok_res = verify_chunked_wots_local(
        pub_seed, tree["merkle_root"], msg_hash, 3, chunks, siblings, w=16
    )
    assert ok_res["verified"] is True
    assert all(ch["fits_1232_mtu"] for ch in ok_res["chunks"])

    # Tamper 1 byte in chunk 1 -> root mismatch must fail verification
    bad_sig = list(sig_nodes)
    bad_sig[10] = bytes([bad_sig[10][0] ^ 0xFF]) + bad_sig[10][1:]
    bad_chunks = [(0, bad_sig[0:26]), (26, bad_sig[26:52]), (52, bad_sig[52:])]
    bad_res = verify_chunked_wots_local(
        pub_seed, tree["merkle_root"], msg_hash, 3, bad_chunks, siblings, w=16
    )
    assert bad_res["verified"] is False


def test_fastapi_endpoints_end_to_end() -> None:
    assert client.get("/api/health").status_code == 200
    assert client.get("/").status_code == 200

    p_res = client.get("/api/pareto/solve?tree_height=10")
    assert p_res.status_code == 200
    assert p_res.json()["optimal_w"] == 16

    s_res = client.post(
        "/api/pq/sign-and-stream",
        json={"recovery_intent": "Emergency PQ Recovery 5 SOL", "winternitz_w": 16, "tree_height": 4, "leaf_index": 2},
    )
    assert s_res.status_code == 200
    body = s_res.json()
    assert body["verified"] is True
    assert len(body["chunk_instructions"]) == 3
    assert all(ix["raw_bytes_len"] <= 900 for ix in body["chunk_instructions"])
    assert "anti_hijack_binding" in body
    assert body["close_instruction"]["instruction"] == "close_pq_stream"


def test_randomized_security_invariants_fuzz() -> None:
    """Roster-inspired property/fuzz test checking 15 random trials & attack vectors."""
    import random
    import pytest
    from backend.wots_engine import derive_recovery_digest, evaluate_pareto_candidate

    rng = random.Random(20261209)
    master_seed = hashlib.sha256(b"fuzz-master").digest()
    pub_seed = hashlib.sha256(b"fuzz-pub").digest()
    vault_bytes = hashlib.sha256(b"fuzz-vault").digest()
    tree = build_merkle_tree(master_seed, pub_seed, tree_height=4, w=16)
    spent_mask = set()

    for trial in range(15):
        leaf_idx = trial % 16
        recipient = rng.randbytes(32)
        lamports = rng.randint(100_000, 10_000_000_000)

        msg_hash = derive_recovery_digest(vault_bytes, leaf_idx, recipient, lamports)
        sig_nodes = sign_wots_message(tree["sk_table"][leaf_idx], pub_seed, msg_hash, w=16)
        siblings = get_merkle_siblings(tree["levels"], leaf_idx)
        c_size = evaluate_pareto_candidate(16, tree_height=4)["chains_per_chunk"]
        chunks = [(i, sig_nodes[i : i + c_size]) for i in range(0, len(sig_nodes), c_size)]

        # Invariant 1: Valid signed recovery passes
        res = verify_chunked_wots_local(pub_seed, tree["merkle_root"], msg_hash, leaf_idx, chunks, siblings, w=16)
        assert res["verified"] is True
        assert leaf_idx not in spent_mask
        spent_mask.add(leaf_idx)

        # Invariant 2: Relayer hijacking recipient or +1 lamport invalidates digest & fails
        hijacked_hash = derive_recovery_digest(vault_bytes, leaf_idx, recipient, lamports + 1)
        hijack_res = verify_chunked_wots_local(pub_seed, tree["merkle_root"], hijacked_hash, leaf_idx, chunks, siblings, w=16)
        assert hijack_res["verified"] is False

        # Invariant 3: Out-of-order chunk raises immediately
        if len(chunks) >= 2:
            with pytest.raises(ValueError, match="Out of order"):
                verify_chunked_wots_local(pub_seed, tree["merkle_root"], msg_hash, leaf_idx, [chunks[1], chunks[0]], siblings, w=16)

        # Invariant 4: 1-bit flip in random chunk always fails
        corrupted = [list(ch[1]) for ch in chunks]
        target_chunk = rng.randrange(len(corrupted))
        target_chain = rng.randrange(len(corrupted[target_chunk]))
        orig = corrupted[target_chunk][target_chain]
        corrupted[target_chunk][target_chain] = bytes([orig[0] ^ 0x01]) + orig[1:]
        bad_chunks = [(chunks[i][0], corrupted[i]) for i in range(len(chunks))]
        bad_res = verify_chunked_wots_local(pub_seed, tree["merkle_root"], msg_hash, leaf_idx, bad_chunks, siblings, w=16)
        assert bad_res["verified"] is False


def test_alt_vs_mtu_and_hybrid_cresco_guardrail() -> None:
    from backend.rpc_scanner import compute_alt_vs_mtu_analysis

    alt = compute_alt_vs_mtu_analysis(sig_bytes=2464, num_accounts=12)
    assert alt["alt_savings_on_pq_signature_bytes"] == 0
    assert alt["still_exceeds_mtu_with_alt"] is True

    p_res = client.get("/api/pareto/solve?tree_height=10")
    assert p_res.status_code == 200
    assert "alt_comparison" in p_res.json()

    # CRESCO-style Hybrid Classical Cap tests
    allow_res = client.post(
        "/api/vault/evaluate-spend",
        json={"daily_cap_sol": 0.25, "spent_today_sol": 0.05, "requested_spend_sol": 0.10, "frozen_by_pq": False},
    ).json()
    assert allow_res["decision"] == "ALLOW"

    refuse_cap = client.post(
        "/api/vault/evaluate-spend",
        json={"daily_cap_sol": 0.25, "spent_today_sol": 0.05, "requested_spend_sol": 2.50, "frozen_by_pq": False},
    ).json()
    assert refuse_cap["decision"] == "REFUSE"
    assert refuse_cap["reason_code"] == "ClassicalCapExceededRequiresPq"

    refuse_frozen = client.post(
        "/api/vault/evaluate-spend",
        json={"daily_cap_sol": 0.25, "spent_today_sol": 0.05, "requested_spend_sol": 0.01, "frozen_by_pq": True},
    ).json()
    assert refuse_frozen["decision"] == "REFUSE"
    assert refuse_frozen["reason_code"] == "VaultFrozenByPostQuantum"

    # Extreme 100-year defenses: Bunker Mode (0.00 SOL classical exposure) + 512-bit (256-bit Grover) scaling
    bunker_res = client.post(
        "/api/vault/evaluate-spend",
        json={"daily_cap_sol": 0.0, "spent_today_sol": 0.0, "requested_spend_sol": 0.001, "frozen_by_pq": False},
    ).json()
    assert bunker_res["decision"] == "REFUSE"
    assert bunker_res["reason_code"] == "PureQuantumBunkerMode"

    extreme = solve_pareto_frontier(tree_height=10, digest_bits=512)
    assert extreme["grover_pq_security_bits"] == 256
    assert extreme["optimal"]["fits_solana_mtu"] is True
    assert extreme["optimal"]["fits_solana_cu"] is True

    # Transaction v1 (4,096B) mode: 2,464B collapses to 1 TX, 9,024B streams in 3 TXs
    v1 = client.get("/api/pareto/solve?tree_height=10&tx_format=tx_v1_4096").json()
    assert v1["solana_mtu_bytes"] == 4096
    assert v1["tx_v1_4096_preview"]["w16_standard_txs"] == 1
    assert v1["tx_v1_4096_preview"]["w16_extreme_txs"] == 3
