#include "solpq_optimizer.hpp"

#include <cstdlib>
#include <iostream>

int main(int argc, char** argv) {
    int tree_height = 10;
    if (argc >= 2) {
        tree_height = std::max(2, std::min(20, std::atoi(argv[1])));
    }

    const auto frontier = solpq::solve_pareto_frontier(tree_height);
    const auto best = solpq::select_optimal_w(tree_height);

    std::cout << "{\n  \"optimal_w\": " << best.winternitz_w
              << ",\n  \"tree_height\": " << tree_height
              << ",\n  \"candidates\": [\n";
    for (size_t i = 0; i < frontier.size(); ++i) {
        const auto& c = frontier[i];
        std::cout << "    {"
                  << "\"w\": " << c.winternitz_w
                  << ", \"l1\": " << c.l1_chains
                  << ", \"l2\": " << c.l2_checksum_chains
                  << ", \"total_chains\": " << c.total_chains
                  << ", \"sig_bytes\": " << c.sig_bytes
                  << ", \"chunks_required\": " << c.chunks_required
                  << ", \"chains_per_chunk\": " << c.chains_per_chunk
                  << ", \"worst_chunk_cu\": " << c.worst_chunk_cu
                  << ", \"avg_hash_ops\": " << c.total_hash_ops_avg
                  << ", \"pareto_cost_j\": " << c.pareto_cost_j
                  << ", \"fits_solana_cu\": " << (c.fits_solana_cu ? "true" : "false")
                  << ", \"fits_solana_mtu\": " << (c.fits_solana_mtu ? "true" : "false")
                  << "}" << (i + 1 < frontier.size() ? "," : "") << "\n";
    }
    std::cout << "  ]\n}\n";
    return 0;
}
