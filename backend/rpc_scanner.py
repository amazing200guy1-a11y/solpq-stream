"""Live Solana RPC Shor-Exposure Scanner & Address Lookup Table (ALT) Bottleneck Analyzer."""

from __future__ import annotations

from typing import Any
import httpx

RPC_ENDPOINTS = {
    "mainnet": "https://api.mainnet-beta.solana.com",
    "devnet": "https://api.devnet.solana.com",
}


def compute_alt_vs_mtu_analysis(sig_bytes: int = 2464, num_accounts: int = 12) -> dict[str, Any]:
    """Prove mathematically why Solana Address Lookup Tables (ALTs) cannot bypass PQ signature size."""
    legacy_acct_bytes = num_accounts * 32
    alt_acct_bytes = num_accounts * 1 + 12
    alt_saved_acct_bytes = max(0, legacy_acct_bytes - alt_acct_bytes)

    single_tx_with_alt = sig_bytes + alt_acct_bytes + 128
    exceeds_1232 = single_tx_with_alt > 1232
    return {
        "sig_bytes": sig_bytes,
        "num_accounts": num_accounts,
        "legacy_account_bytes": legacy_acct_bytes,
        "alt_compressed_account_bytes": alt_acct_bytes,
        "alt_savings_on_accounts_bytes": alt_saved_acct_bytes,
        "alt_savings_on_pq_signature_bytes": 0,
        "total_single_tx_with_alt_bytes": single_tx_with_alt,
        "solana_mtu_limit_bytes": 1232,
        "still_exceeds_mtu_with_alt": exceeds_1232,
        "verdict": (
            f"ALT saves {alt_saved_acct_bytes}B on addresses but 0B on the {sig_bytes}B PQ signature "
            f"({single_tx_with_alt}B > 1232B MTU) -> Chunked streaming is mathematically mandatory."
        ),
    }


async def scan_solana_pubkey_exposure(
    address: str,
    cluster: str = "devnet",
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Query real Solana RPC to check if an address has exposed its Ed25519 pubkey on-chain."""
    rpc_url = RPC_ENDPOINTS.get(cluster.lower(), RPC_ENDPOINTS["devnet"])
    clean_addr = address.strip()

    try:
        async with httpx.AsyncClient(timeout=timeout_sec) as client:
            bal_req = client.post(
                rpc_url,
                json={"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [clean_addr]},
            )
            sig_req = client.post(
                rpc_url,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "getSignaturesForAddress",
                    "params": [clean_addr, {"limit": 10}],
                },
            )
            bal_resp, sig_resp = await bal_req, await sig_req
            bal_resp.raise_for_status()
            sig_resp.raise_for_status()

            lamports = int(((bal_resp.json().get("result") or {}).get("value")) or 0)
            sigs = sig_resp.json().get("result") or []
            tx_count = len(sigs)
            exposed = tx_count > 0

            return {
                "status": "live_rpc",
                "cluster": cluster,
                "address": clean_addr,
                "balance_sol": round(lamports / 1_000_000_000, 6),
                "recent_tx_observed": tx_count,
                "pubkey_exposed_on_ledger": exposed,
                "shor_risk_level": "HIGH (Ed25519 Key Permanently Recorded)" if exposed else "LOW (Unspent / Zero History)",
                "recommended_action": (
                    "Attach SolPQ-Stream WOTS+ Merkle Recovery Vault & set Classical Daily Cap"
                    if exposed
                    else "Pre-register SolPQ-Stream recovery root before first outbound TX"
                ),
                "alt_analysis": compute_alt_vs_mtu_analysis(),
            }
    except Exception as exc:
        return {
            "status": "rpc_unavailable",
            "cluster": cluster,
            "address": clean_addr,
            "reason": str(exc),
            "pubkey_exposed_on_ledger": True,
            "shor_risk_level": "ASSUMED EXPOSED (RPC Rate-Limited/Offline Fallback)",
            "alt_analysis": compute_alt_vs_mtu_analysis(),
        }
