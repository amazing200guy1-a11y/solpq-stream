#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace solpq {

inline constexpr int kSolanaMaxPacketBytes = 1232;
inline constexpr int kSafeInstructionChunkBytes = 900; // Leaves headroom for accounts + headers + fee-payer sig
inline constexpr int kMaxTxComputeUnits = 180000;    // Safe margin under Solana 200k default CU budget
inline constexpr int kSha256CuCost = 85;             // Approx sol_sha256 syscall CU cost
inline constexpr int kAnchorOverheadCu = 12000;      // Account deserialization + PDA checks

struct ParetoCandidate {
    int winternitz_w;
    int tree_height;
    int l1_chains;
    int l2_checksum_chains;
    int total_chains;
    int sig_bytes;
    int chunks_required;
    int chains_per_chunk;
    int worst_chunk_cu;
    int total_hash_ops_avg;
    double pareto_cost_j;
    bool fits_solana_cu;
    bool fits_solana_mtu;
};

inline int ilog2_pow2(int w) {
    switch (w) {
        case 4: return 2;
        case 16: return 4;
        case 256: return 8;
        default: throw std::invalid_argument("winternitz_w must be 4, 16, or 256");
    }
}

inline ParetoCandidate evaluate_wots_candidate(
    int w,
    int tree_height = 10,
    int digest_bits = 256,
    double alpha_tx_weight = 100.0,
    double beta_cu_weight = 0.001,
    double gamma_byte_weight = 0.01
) {
    const int log_w = ilog2_pow2(w);
    const int node_bytes = (digest_bits == 512) ? 64 : 32;
    const int l1 = static_cast<int>(std::ceil(static_cast<double>(digest_bits) / static_cast<double>(log_w)));
    const int l2 = static_cast<int>(std::floor(std::log2(static_cast<double>(l1 * (w - 1))) / static_cast<double>(log_w))) + 1;
    const int total_chains = l1 + l2;
    const int sig_bytes = node_bytes * (total_chains + tree_height);

    // Maximum WOTS+ chains per 900B chunk (each chain = node_bytes; reserve 64B header)
    const int max_chains_by_mtu = (kSafeInstructionChunkBytes - 64) / node_bytes;
    // Expected avg steps per chain is (w - 1) / 2, worst-case bound per chain is (w - 1)
    const int worst_steps_per_chain = w - 1;
    const int cu_cost_per_hash = (digest_bits == 512) ? (kSha256CuCost * 2) : kSha256CuCost;
    const int cu_per_chain_worst = std::max(1, worst_steps_per_chain) * cu_cost_per_hash;
    const int max_chains_by_cu = std::max(1, (kMaxTxComputeUnits - kAnchorOverheadCu) / cu_per_chain_worst);

    const int chains_per_chunk = std::max(1, std::min(max_chains_by_mtu, max_chains_by_cu));
    const int chunks_required = (total_chains + chains_per_chunk - 1) / chains_per_chunk;

    const int worst_chunk_cu = kAnchorOverheadCu + chains_per_chunk * worst_steps_per_chain * cu_cost_per_hash;
    const int avg_total_hashes = (total_chains * (w - 1)) / 2 + tree_height;

    const double cost_j =
        alpha_tx_weight * static_cast<double>(chunks_required) +
        beta_cu_weight * static_cast<double>(worst_chunk_cu) +
        gamma_byte_weight * static_cast<double>(sig_bytes);

    return ParetoCandidate{
        w,
        tree_height,
        l1,
        l2,
        total_chains,
        sig_bytes,
        chunks_required,
        chains_per_chunk,
        worst_chunk_cu,
        avg_total_hashes,
        cost_j,
        worst_chunk_cu <= kMaxTxComputeUnits,
        (chains_per_chunk * 32 + 64) <= kSafeInstructionChunkBytes,
    };
}

inline std::vector<ParetoCandidate> solve_pareto_frontier(int tree_height = 10) {
    std::vector<ParetoCandidate> results;
    for (int w : {4, 16, 256}) {
        results.push_back(evaluate_wots_candidate(w, tree_height));
    }
    return results;
}

inline ParetoCandidate select_optimal_w(int tree_height = 10) {
    auto frontier = solve_pareto_frontier(tree_height);
    return *std::min_element(
        frontier.begin(),
        frontier.end(),
        [](const ParetoCandidate& a, const ParetoCandidate& b) {
            return a.pareto_cost_j < b.pareto_cost_j;
        }
    );
}

} // namespace solpq
