"""Bit-for-bit reference WOTS+ Merkle engine, Pareto solver & Anchor Borsh serializer.

Matches cpp_engine/solpq_optimizer.hpp and programs/solpq_verifier/src/{wots_math.rs, lib.rs}
byte-for-byte.
"""

from __future__ import annotations

import base64
import hashlib
import math
import struct
from typing import Any

SOLANA_MAX_PACKET_BYTES = 1232
SOLANA_TX_V1_MAX_BYTES = 4096
SAFE_CHUNK_BYTES = 900
SAFE_CHUNK_BYTES_V1 = 3600
MAX_TX_CU = 180_000
SHA256_CU_COST = 85
ANCHOR_OVERHEAD_CU = 12_000


def wots_lengths(w: int, digest_bits: int = 256) -> tuple[int, int]:
    log_w = {4: 2, 16: 4, 256: 8}.get(w)
    if log_w is None:
        raise ValueError("winternitz_w must be 4, 16, or 256")
    l1 = math.ceil(digest_bits / log_w)
    l2 = math.floor(math.log(l1 * (w - 1), w)) + 1
    return (l1, l2)


def evaluate_pareto_candidate(
    w: int,
    tree_height: int = 10,
    digest_bits: int = 256,
    safe_chunk_bytes: int = SAFE_CHUNK_BYTES,
    alpha_tx_weight: float = 100.0,
    beta_cu_weight: float = 0.001,
    gamma_byte_weight: float = 0.01,
) -> dict[str, Any]:
    l1, l2 = wots_lengths(w, digest_bits=digest_bits)
    node_bytes = 64 if digest_bits == 512 else 32
    total_chains = l1 + l2
    sig_bytes = node_bytes * (total_chains + tree_height)

    max_chains_by_mtu = (safe_chunk_bytes - 64) // node_bytes
    worst_steps_per_chain = w - 1
    cu_cost = SHA256_CU_COST * 2 if digest_bits == 512 else SHA256_CU_COST
    cu_per_chain_worst = max(1, worst_steps_per_chain) * cu_cost
    max_chains_by_cu = max(1, (MAX_TX_CU - ANCHOR_OVERHEAD_CU) // cu_per_chain_worst)

    chains_per_chunk = max(1, min(max_chains_by_mtu, max_chains_by_cu))
    chunks_required = (total_chains + chains_per_chunk - 1) // chains_per_chunk
    worst_chunk_cu = ANCHOR_OVERHEAD_CU + chains_per_chunk * worst_steps_per_chain * cu_cost
    avg_total_hashes = (total_chains * (w - 1)) // 2 + tree_height

    pareto_cost_j = (
        alpha_tx_weight * chunks_required
        + beta_cu_weight * worst_chunk_cu
        + gamma_byte_weight * sig_bytes
    )

    return {
        "w": w,
        "tree_height": tree_height,
        "digest_bits": digest_bits,
        "grover_pq_security_bits": digest_bits // 2,
        "l1": l1,
        "l2": l2,
        "total_chains": total_chains,
        "sig_bytes": sig_bytes,
        "chunks_required": chunks_required,
        "chains_per_chunk": chains_per_chunk,
        "worst_chunk_cu": worst_chunk_cu,
        "avg_hash_ops": avg_total_hashes,
        "pareto_cost_j": round(pareto_cost_j, 4),
        "fits_solana_cu": worst_chunk_cu <= MAX_TX_CU,
        "fits_solana_mtu": (chains_per_chunk * node_bytes + 64) <= safe_chunk_bytes,
    }


def solve_pareto_frontier(
    tree_height: int = 10,
    digest_bits: int = 256,
    safe_chunk_bytes: int = SAFE_CHUNK_BYTES,
) -> dict[str, Any]:
    candidates = [
        evaluate_pareto_candidate(w, tree_height, digest_bits=digest_bits, safe_chunk_bytes=safe_chunk_bytes)
        for w in (4, 16, 256)
    ]
    optimal = min(candidates, key=lambda c: c["pareto_cost_j"])
    return {
        "optimal_w": optimal["w"],
        "optimal": optimal,
        "tree_height": tree_height,
        "digest_bits": digest_bits,
        "grover_pq_security_bits": digest_bits // 2,
        "solana_mtu_bytes": SOLANA_TX_V1_MAX_BYTES if safe_chunk_bytes == SAFE_CHUNK_BYTES_V1 else SOLANA_MAX_PACKET_BYTES,
        "safe_chunk_bytes": safe_chunk_bytes,
        "candidates": candidates,
    }


def _sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def base_w_digits(message_hash: bytes, w: int) -> list[int]:
    if len(message_hash) != 32:
        raise ValueError("message_hash must be 32 bytes")
    l1, l2 = wots_lengths(w)
    log_w = {4: 2, 16: 4, 256: 8}[w]
    digits_per_byte = 8 // log_w
    mask = w - 1

    msg_digits: list[int] = []
    for i in range(l1):
        b_idx = i // digits_per_byte
        sub = i % digits_per_byte
        shift = 8 - log_w * (sub + 1)
        msg_digits.append((message_hash[b_idx] >> shift) & mask)

    csum = sum((w - 1) - d for d in msg_digits)
    csum_digits: list[int] = []
    for c_idx in range(l2):
        rem_pos = l2 - 1 - c_idx
        shift_bits = rem_pos * log_w
        csum_digits.append((csum >> shift_bits) & mask)

    return msg_digits + csum_digits


def wots_chain_step(pub_seed: bytes, chain_idx: int, step_idx: int, node: bytes) -> bytes:
    return _sha256(pub_seed, struct.pack(">HH", chain_idx, step_idx), node)


def derive_wots_keypair(master_seed: bytes, pub_seed: bytes, leaf_index: int, w: int) -> tuple[list[bytes], bytes]:
    l1, l2 = wots_lengths(w)
    total_chains = l1 + l2
    sk_nodes: list[bytes] = []
    acc = _sha256(b"WOTS_ACC_INIT", pub_seed)

    for c_idx in range(total_chains):
        sk = _sha256(b"WOTS_SK", master_seed, struct.pack(">IH", leaf_index, c_idx))
        sk_nodes.append(sk)
        node = sk
        for step in range(w - 1):
            node = wots_chain_step(pub_seed, c_idx, step, node)
        acc = _sha256(acc, struct.pack(">H", c_idx), node)

    leaf_digest = _sha256(b"WOTS_LEAF", pub_seed, acc)
    return sk_nodes, leaf_digest


def build_merkle_tree(master_seed: bytes, pub_seed: bytes, tree_height: int = 4, w: int = 16) -> dict[str, Any]:
    """Build a height-h WOTS+ Binary Merkle tree (default h=4 -> 16 one-time recovery leaves)."""
    num_leaves = 1 << tree_height
    leaves: list[bytes] = []
    sk_table: list[list[bytes]] = []
    for idx in range(num_leaves):
        sks, leaf = derive_wots_keypair(master_seed, pub_seed, idx, w)
        leaves.append(leaf)
        sk_table.append(sks)

    levels: list[list[bytes]] = [leaves]
    cur = leaves
    while len(cur) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(cur), 2):
            nxt.append(_sha256(b"MERKLE_NODE", cur[i], cur[i + 1]))
        levels.append(nxt)
        cur = nxt

    return {
        "merkle_root": cur[0],
        "pub_seed": pub_seed,
        "tree_height": tree_height,
        "w": w,
        "levels": levels,
        "sk_table": sk_table,
    }


def get_merkle_siblings(levels: list[list[bytes]], leaf_index: int) -> list[bytes]:
    siblings: list[bytes] = []
    idx = leaf_index
    for lvl in levels[:-1]:
        sib_idx = idx ^ 1
        siblings.append(lvl[sib_idx])
        idx >>= 1
    return siblings


def sign_wots_message(
    sk_nodes: list[bytes],
    pub_seed: bytes,
    message_hash: bytes,
    w: int,
) -> list[bytes]:
    digits = base_w_digits(message_hash, w)
    sig_nodes: list[bytes] = []
    for c_idx, d in enumerate(digits):
        node = sk_nodes[c_idx]
        for step in range(d):
            node = wots_chain_step(pub_seed, c_idx, step, node)
        sig_nodes.append(node)
    return sig_nodes


def verify_chunked_wots_local(
    pub_seed: bytes,
    merkle_root: bytes,
    message_hash: bytes,
    leaf_index: int,
    chunks: list[tuple[int, list[bytes]]],
    merkle_siblings: list[bytes],
    w: int,
) -> dict[str, Any]:
    """Simulate exact Anchor program state transitions step-by-step."""
    l1, l2 = wots_lengths(w)
    total_chains = l1 + l2
    digits = base_w_digits(message_hash, w)

    acc = _sha256(b"WOTS_ACC_INIT", pub_seed)
    next_chain = 0
    chunk_logs: list[dict[str, Any]] = []

    for c_idx, (start_chain, chain_sigs) in enumerate(chunks):
        if start_chain != next_chain:
            raise ValueError(f"Out of order chunk: expected {next_chain}, got {start_chain}")
        hashes_done = 0
        for offset, sig_node in enumerate(chain_sigs):
            idx = start_chain + offset
            cur = sig_node
            for step in range(digits[idx], w - 1):
                cur = wots_chain_step(pub_seed, idx, step, cur)
                hashes_done += 1
            acc = _sha256(acc, struct.pack(">H", idx), cur)
        next_chain += len(chain_sigs)
        est_cu = ANCHOR_OVERHEAD_CU + hashes_done * SHA256_CU_COST
        payload_bytes = 8 + 2 + 4 + 32 * len(chain_sigs)
        chunk_logs.append(
            {
                "chunk_index": c_idx,
                "start_chain": start_chain,
                "chain_count": len(chain_sigs),
                "payload_bytes": payload_bytes,
                "fits_1232_mtu": (payload_bytes + 180) <= SOLANA_MAX_PACKET_BYTES,
                "sha256_ops": hashes_done,
                "estimated_cu": est_cu,
                "rolling_acc_hex": acc.hex(),
            }
        )

    if next_chain != total_chains:
        raise ValueError(f"Incomplete WOTS stream: {next_chain}/{total_chains}")

    leaf_digest = _sha256(b"WOTS_LEAF", pub_seed, acc)
    cur = leaf_digest
    idx = leaf_index
    for sib in merkle_siblings:
        if (idx & 1) == 0:
            cur = _sha256(b"MERKLE_NODE", cur, sib)
        else:
            cur = _sha256(b"MERKLE_NODE", sib, cur)
        idx >>= 1

    return {
        "verified": cur == merkle_root,
        "computed_root_hex": cur.hex(),
        "expected_root_hex": merkle_root.hex(),
        "chunks": chunk_logs,
        "total_sig_bytes": 32 * (total_chains + len(merkle_siblings)),
    }


def anchor_discriminator(ix_name: str) -> bytes:
    return hashlib.sha256(f"global:{ix_name}".encode("utf-8")).digest()[:8]


def encode_verify_wots_chunk_ix(start_chain: int, chain_sigs: list[bytes]) -> dict[str, Any]:
    """Encode Anchor Borsh instruction payload for verify_wots_chunk."""
    disc = anchor_discriminator("verify_wots_chunk")
    body = struct.pack("<HI", start_chain, len(chain_sigs)) + b"".join(chain_sigs)
    raw = disc + body
    return {
        "instruction": "verify_wots_chunk",
        "start_chain": start_chain,
        "chain_count": len(chain_sigs),
        "raw_bytes_len": len(raw),
        "data_base64": base64.b64encode(raw).decode("ascii"),
    }


def encode_finalize_and_unlock_ix(merkle_siblings: list[bytes]) -> dict[str, Any]:
    """Encode Anchor Borsh instruction payload for finalize_and_unlock."""
    disc = anchor_discriminator("finalize_and_unlock")
    raw = disc + struct.pack("<I", len(merkle_siblings)) + b"".join(merkle_siblings)
    return {
        "instruction": "finalize_and_unlock",
        "proof_len": len(merkle_siblings),
        "raw_bytes_len": len(raw),
        "data_base64": base64.b64encode(raw).decode("ascii"),
    }


def derive_recovery_digest(
    pq_vault_bytes: bytes,
    leaf_index: int,
    recipient_bytes: bytes,
    payout_lamports: int,
) -> bytes:
    """Anti-hijack domain-bound recovery digest matching lib.rs begin_pq_stream bit-for-bit."""
    if len(pq_vault_bytes) != 32 or len(recipient_bytes) != 32:
        raise ValueError("pq_vault_bytes and recipient_bytes must be 32-byte Pubkeys")
    return _sha256(
        b"SOLPQ_RECOVER",
        pq_vault_bytes,
        struct.pack("<I", leaf_index),
        recipient_bytes,
        struct.pack("<Q", payout_lamports),
    )


def encode_initialize_pq_vault_ix(
    vault_id: int,
    merkle_root: bytes,
    pub_seed: bytes,
    tree_height: int,
    winternitz_w: int,
    deposit_lamports: int,
    classical_daily_cap_lamports: int = 100_000_000,
) -> dict[str, Any]:
    disc = anchor_discriminator("initialize_pq_vault")
    body = (
        struct.pack("<Q", vault_id)
        + merkle_root
        + pub_seed
        + struct.pack("<BHQQ", tree_height, winternitz_w, deposit_lamports, classical_daily_cap_lamports)
    )
    raw = disc + body
    return {
        "instruction": "initialize_pq_vault",
        "raw_bytes_len": len(raw),
        "data_base64": base64.b64encode(raw).decode("ascii"),
    }


def encode_begin_pq_stream_ix(
    session_id: int,
    leaf_index: int,
    recipient_bytes: bytes,
    payout_lamports: int,
) -> dict[str, Any]:
    disc = anchor_discriminator("begin_pq_stream")
    body = struct.pack("<QI", session_id, leaf_index) + recipient_bytes + struct.pack("<Q", payout_lamports)
    raw = disc + body
    return {
        "instruction": "begin_pq_stream",
        "raw_bytes_len": len(raw),
        "data_base64": base64.b64encode(raw).decode("ascii"),
    }


def encode_close_pq_stream_ix() -> dict[str, Any]:
    raw = anchor_discriminator("close_pq_stream")
    return {
        "instruction": "close_pq_stream",
        "raw_bytes_len": len(raw),
        "data_base64": base64.b64encode(raw).decode("ascii"),
    }
