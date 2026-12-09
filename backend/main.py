"""SolPQ-Stream FastAPI Backend: Pareto Solver, WOTS+ Merkle Signer & Devnet Chunk Streamer."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from backend.rpc_scanner import compute_alt_vs_mtu_analysis, scan_solana_pubkey_exposure
from backend.wots_engine import (
    SAFE_CHUNK_BYTES,
    SAFE_CHUNK_BYTES_V1,
    build_merkle_tree,
    derive_recovery_digest,
    encode_begin_pq_stream_ix,
    encode_close_pq_stream_ix,
    encode_finalize_and_unlock_ix,
    encode_initialize_pq_vault_ix,
    encode_verify_wots_chunk_ix,
    evaluate_pareto_candidate,
    get_merkle_siblings,
    sign_wots_message,
    solve_pareto_frontier,
    verify_chunked_wots_local,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_HTML = ROOT_DIR / "frontend" / "index.html"
PROGRAM_ID = os.getenv("SOLPQ_PROGRAM_ID", "DCmoqSQ17fDWKcnDYuG4VzLmhJrm2ySayuFqJBeQr2LE")

app = FastAPI(
    title="SolPQ-Stream API",
    description="Post-Quantum WOTS+ Chunked State-Machine Verifier for Solana (1,232-Byte MTU Bypass)",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class SignStreamRequest(BaseModel):
    recovery_intent: str = Field("Recover 2.50 SOL to cold quantum-safe vault", min_length=3)
    winternitz_w: int = Field(16)
    tree_height: int = Field(4, ge=2, le=10)
    leaf_index: int = Field(0, ge=0)
    payout_lamports: int = Field(2_500_000_000, ge=0)
    passphrase: str = Field("solana-pq-demo-seed-2027", min_length=4)


class ExposureScanRequest(BaseModel):
    address: str = Field("Fg1fKEPgxMy3J4FKJ3m7NjHRbeuBY3JhUtxadZoWbiee", min_length=32)
    cluster: str = Field("devnet")


class HybridSpendRequest(BaseModel):
    daily_cap_sol: float = Field(0.25, ge=0.0)
    spent_today_sol: float = Field(0.05, ge=0.0)
    requested_spend_sol: float = Field(2.50, gt=0.0)
    frozen_by_pq: bool = False


@app.get("/", include_in_schema=False)
async def serve_frontend() -> FileResponse:
    return FileResponse(FRONTEND_HTML)


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "solpq-stream",
        "program_id": PROGRAM_ID,
        "roadmap_alignment": "Solana March 31, 2027 Post-Quantum Recovery Keys",
    }


@app.get("/api/pareto/solve")
async def pareto_solve(tree_height: int = 10, digest_bits: int = 256, tx_format: str = "legacy_1232") -> dict[str, Any]:
    h = max(2, min(16, int(tree_height)))
    bits = 512 if int(digest_bits) == 512 else 256
    chunk_bytes = SAFE_CHUNK_BYTES_V1 if tx_format == "tx_v1_4096" else SAFE_CHUNK_BYTES
    out = solve_pareto_frontier(tree_height=h, digest_bits=bits, safe_chunk_bytes=chunk_bytes)
    out["extreme_256pq_preview"] = solve_pareto_frontier(tree_height=h, digest_bits=512, safe_chunk_bytes=chunk_bytes)["optimal"]
    out["tx_v1_4096_preview"] = {
        "w16_standard_txs": solve_pareto_frontier(tree_height=h, digest_bits=256, safe_chunk_bytes=SAFE_CHUNK_BYTES_V1)["optimal"]["chunks_required"],
        "w16_extreme_txs": solve_pareto_frontier(tree_height=h, digest_bits=512, safe_chunk_bytes=SAFE_CHUNK_BYTES_V1)["optimal"]["chunks_required"],
        "slh_dsa_fips205_bytes": 7856,
    }
    out["alt_comparison"] = compute_alt_vs_mtu_analysis(sig_bytes=out["optimal"]["sig_bytes"])
    return out


@app.post("/api/scanner/exposure")
async def scanner_exposure(req: ExposureScanRequest) -> dict[str, Any]:
    return await scan_solana_pubkey_exposure(req.address, cluster=req.cluster)


@app.post("/api/vault/evaluate-spend")
async def evaluate_hybrid_spend(req: HybridSpendRequest) -> dict[str, Any]:
    """CRESCO-style Classical-vs-Quantum guardrail mirroring programs/solpq_verifier classical_spend."""
    if req.frozen_by_pq:
        return {
            "decision": "REFUSE",
            "reason_code": "VaultFrozenByPostQuantum",
            "tx_mode": "BLOCKED",
            "message": "Vault is frozen by Post-Quantum root; only a verified WOTS+ stream can unlock funds.",
        }
    if req.daily_cap_sol == 0.0:
        return {
            "decision": "REFUSE",
            "reason_code": "PureQuantumBunkerMode",
            "tx_mode": "ED25519_DISABLED_ZERO_EXPOSURE",
            "projected_sol": round(req.spent_today_sol + req.requested_spend_sol, 6),
            "daily_cap_sol": 0.0,
            "message": "Bunker Mode active (0.00 SOL Classical Cap): Ed25519 is 100% disabled against sub-400ms Shor attacks. Full WOTS+ stream required.",
        }
    projected = round(req.spent_today_sol + req.requested_spend_sol, 6)
    if projected > req.daily_cap_sol:
        return {
            "decision": "REFUSE",
            "reason_code": "ClassicalCapExceededRequiresPq",
            "tx_mode": "POST_QUANTUM_STREAM_REQUIRED",
            "projected_sol": projected,
            "daily_cap_sol": req.daily_cap_sol,
            "message": (
                f"Requested {req.requested_spend_sol} SOL pushes daily total ({projected} SOL) above classical cap "
                f"({req.daily_cap_sol} SOL). Single Ed25519 TX REFUSED -> 3-TX WOTS+ Post-Quantum Stream required."
            ),
        }
    return {
        "decision": "ALLOW",
        "reason_code": "WithinClassicalDailyCap",
        "tx_mode": "SINGLE_ED25519_FAST_PATH",
        "projected_sol": projected,
        "daily_cap_sol": req.daily_cap_sol,
        "message": f"Spend {req.requested_spend_sol} SOL allowed in 1 fast Ed25519 TX ({projected}/{req.daily_cap_sol} SOL used today).",
    }


@app.post("/api/pq/sign-and-stream")
async def sign_and_stream(req: SignStreamRequest) -> dict[str, Any]:
    pareto = evaluate_pareto_candidate(req.winternitz_w, tree_height=req.tree_height)
    master_seed = hashlib.sha256(f"MASTER:{req.passphrase}".encode("utf-8")).digest()
    pub_seed = hashlib.sha256(f"PUBSEED:{req.passphrase}".encode("utf-8")).digest()
    pq_vault_bytes = hashlib.sha256(f"VAULT:{req.passphrase}".encode("utf-8")).digest()
    recipient_bytes = hashlib.sha256(f"RECIPIENT:{req.recovery_intent}".encode("utf-8")).digest()

    leaf_idx = req.leaf_index % (1 << req.tree_height)
    message_hash = derive_recovery_digest(
        pq_vault_bytes=pq_vault_bytes,
        leaf_index=leaf_idx,
        recipient_bytes=recipient_bytes,
        payout_lamports=req.payout_lamports,
    )

    tree = build_merkle_tree(master_seed, pub_seed, tree_height=req.tree_height, w=req.winternitz_w)
    sig_nodes = sign_wots_message(tree["sk_table"][leaf_idx], pub_seed, message_hash, req.winternitz_w)
    siblings = get_merkle_siblings(tree["levels"], leaf_idx)

    chains_per_chunk = pareto["chains_per_chunk"]
    chunks: list[tuple[int, list[bytes]]] = []
    ix_payloads: list[dict[str, Any]] = []
    for start in range(0, len(sig_nodes), chains_per_chunk):
        slice_nodes = sig_nodes[start : start + chains_per_chunk]
        chunks.append((start, slice_nodes))
        ix_payloads.append(encode_verify_wots_chunk_ix(start, slice_nodes))

    verification = verify_chunked_wots_local(
        pub_seed=pub_seed,
        merkle_root=tree["merkle_root"],
        message_hash=message_hash,
        leaf_index=leaf_idx,
        chunks=chunks,
        merkle_siblings=siblings,
        w=req.winternitz_w,
    )
    init_ix = encode_initialize_pq_vault_ix(
        vault_id=1,
        merkle_root=tree["merkle_root"],
        pub_seed=pub_seed,
        tree_height=req.tree_height,
        winternitz_w=req.winternitz_w,
        deposit_lamports=req.payout_lamports,
    )
    begin_ix = encode_begin_pq_stream_ix(
        session_id=100 + leaf_idx,
        leaf_index=leaf_idx,
        recipient_bytes=recipient_bytes,
        payout_lamports=req.payout_lamports,
    )
    finalize_ix = encode_finalize_and_unlock_ix(siblings)
    close_ix = encode_close_pq_stream_ix()

    return {
        "verified": verification["verified"],
        "program_id": PROGRAM_ID,
        "merkle_root_hex": tree["merkle_root"].hex(),
        "message_hash_hex": message_hash.hex(),
        "anti_hijack_binding": "SHA256('SOLPQ_RECOVER' || pq_vault || leaf_index || recipient || payout_lamports)",
        "leaf_index": leaf_idx,
        "payout_lamports": req.payout_lamports,
        "pareto_metrics": pareto,
        "initialize_instruction": init_ix,
        "begin_instruction": begin_ix,
        "chunk_instructions": ix_payloads,
        "finalize_instruction": finalize_ix,
        "close_instruction": close_ix,
        "verification_trace": verification,
    }
