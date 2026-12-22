#pragma once

#include "traceql_analysis/crypto_constants.h"
#include "traceql_analysis/crypto_dataset.h"
#include "traceql_analysis/crypto_heuristics.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <thread>
#include <vector>

namespace traceql {

    struct CryptoScanOptions {
        bool check_all_orders{true};
        bool check_xor_masked{true};
        bool use_dataset{true};
        bool check_heuristics{true};
        size_t max_core_per_sig{8};
        size_t max_dataset_per_sig{2};
        size_t max_heuristics{8};
    };

    struct CryptoScanResult {
        std::vector<CryptoHit> core_hits;
        std::vector<DatasetHit> dataset_hits;
        std::vector<CryptoHeuristicHit> heuristic_hits;
    };

    /// @brief Runs core signatures, dataset signatures, and S-Box heuristics in parallel
    ///        using a single std::jthread pool launch (identical results, zero quality loss).
    [[nodiscard]] inline CryptoScanResult scanAllCrypto(std::span<const uint8_t> data,
                                                        const CryptoScanOptions &opts = {}) {
        CryptoScanResult res;
        if (data.size() < 4) {
            return res;
        }
        const unsigned hw = std::thread::hardware_concurrency();
        if (data.size() < 512u * 1024u || hw < 3) {
            res.core_hits = scanCryptoConstants(data, opts.max_core_per_sig,
                                                opts.check_all_orders, opts.check_xor_masked);
            if (opts.use_dataset) {
                res.dataset_hits = CryptoDataset::instance().scan(data, opts.max_dataset_per_sig);
            }
            if (opts.check_heuristics) {
                res.heuristic_hits = scanSBoxHeuristics(data, opts.max_heuristics);
                for (const CryptoHeuristicHit &wh : scanWideStridedSBox(data, 4u)) {
                    res.heuristic_hits.push_back(wh);
                }
            }
            return res;
        }

        // Launch all 4 independent scanners concurrently in one jthread wave.
        std::vector<CryptoHeuristicHit> sbox_hits;
        std::vector<CryptoHeuristicHit> wide_hits;
        {
            std::jthread t_core([&]() {
                res.core_hits = scanCryptoConstants(data, opts.max_core_per_sig,
                                                    opts.check_all_orders, opts.check_xor_masked);
            });
            std::jthread t_ds([&]() {
                if (opts.use_dataset) {
                    res.dataset_hits = CryptoDataset::instance().scan(data, opts.max_dataset_per_sig);
                }
            });
            std::jthread t_heu([&]() {
                if (opts.check_heuristics) {
                    sbox_hits = scanSBoxHeuristics(data, opts.max_heuristics);
                }
            });
            if (opts.check_heuristics) {
                wide_hits = scanWideStridedSBox(data, 4u);
            }
        }
        res.heuristic_hits = std::move(sbox_hits);
        for (const CryptoHeuristicHit &wh : wide_hits) {
            res.heuristic_hits.push_back(wh);
        }
        return res;
    }

} // namespace traceql
