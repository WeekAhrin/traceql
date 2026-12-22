#include "traceql_ir/ir_crypto_rules.h"

#include "traceql_analysis/crypto_constants.h"
#include "traceql_analysis/crypto_heuristics.h"

#include "llvm/ADT/SmallSet.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/DebugLoc.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/raw_ostream.h"

#include <cctype>
#include <cstdlib>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

namespace traceql::ir_internal {

    namespace {

        void getInstLoc(const llvm::Instruction &I, std::string &file, unsigned &line) {
            line = 0;
            file.clear();
            if (const llvm::DebugLoc &DL = I.getDebugLoc()) {
                line = DL.getLine();
                if (const auto *Scope = llvm::dyn_cast_or_null<llvm::DIScope>(DL.getScope())) {
                    file = Scope->getFilename().str();
                }
            }
        }

        std::optional<unsigned> extractRotateAmount(const llvm::Instruction &I, bool &is_left) {
            if (const auto *II = llvm::dyn_cast<llvm::IntrinsicInst>(&I)) {
                const auto id = II->getIntrinsicID();
                if (id == llvm::Intrinsic::fshl || id == llvm::Intrinsic::fshr) {
                    if (const auto *CI = llvm::dyn_cast<llvm::ConstantInt>(II->getArgOperand(2))) {
                        if (CI->getBitWidth() <= 64) {
                            is_left = (id == llvm::Intrinsic::fshl);
                            return static_cast<unsigned>(CI->getZExtValue());
                        }
                    }
                }
            }
            if (I.getOpcode() == llvm::Instruction::Or) {
                const auto *shl = llvm::dyn_cast<llvm::BinaryOperator>(I.getOperand(0));
                const auto *lshr = llvm::dyn_cast<llvm::BinaryOperator>(I.getOperand(1));
                if (shl && lshr && shl->getOpcode() == llvm::Instruction::LShr &&
                    lshr->getOpcode() == llvm::Instruction::Shl) {
                    std::swap(shl, lshr);
                }
                if (shl && lshr && shl->getOpcode() == llvm::Instruction::Shl &&
                    lshr->getOpcode() == llvm::Instruction::LShr &&
                    shl->getOperand(0) == lshr->getOperand(0)) {
                    const auto *cl = llvm::dyn_cast<llvm::ConstantInt>(shl->getOperand(1));
                    const auto *cr = llvm::dyn_cast<llvm::ConstantInt>(lshr->getOperand(1));
                    const unsigned bw = I.getType()->getIntegerBitWidth();
                    if (cl && cr && cl->getBitWidth() <= 64 && cr->getBitWidth() <= 64 &&
                        cl->getZExtValue() + cr->getZExtValue() == bw) {
                        is_left = true;
                        return static_cast<unsigned>(cl->getZExtValue());
                    }
                }
            }
            return std::nullopt;
        }

        // Attempts to fold a shallow tree of constant/shift/or/zext/add/sub/xor
        // (including loads from global variables with constant initializers, even volatile).
        std::optional<uint64_t> tryFoldSimpleConst(const llvm::Value *V, unsigned depth = 0) {
            if (depth > 8 || V == nullptr) {
                return std::nullopt;
            }
            if (const auto *CI = llvm::dyn_cast<llvm::ConstantInt>(V)) {
                if (CI->getBitWidth() <= 64) {
                    return CI->getZExtValue();
                }
                return std::nullopt;
            }
            if (const auto *LI = llvm::dyn_cast<llvm::LoadInst>(V)) {
                if (const auto *GV = llvm::dyn_cast<llvm::GlobalVariable>(LI->getPointerOperand()->stripPointerCasts())) {
                    if (GV->hasInitializer()) {
                        if (const auto *CI = llvm::dyn_cast<llvm::ConstantInt>(GV->getInitializer())) {
                            if (CI->getBitWidth() <= 64) {
                                return CI->getZExtValue();
                            }
                        }
                    }
                }
                return std::nullopt;
            }
            if (const auto *Z = llvm::dyn_cast<llvm::ZExtInst>(V)) {
                return tryFoldSimpleConst(Z->getOperand(0), depth + 1);
            }
            if (const auto *T = llvm::dyn_cast<llvm::TruncInst>(V)) {
                const auto inner = tryFoldSimpleConst(T->getOperand(0), depth + 1);
                if (!inner) return std::nullopt;
                const unsigned bw = T->getType()->getIntegerBitWidth();
                return (bw >= 64) ? *inner : (*inner & ((uint64_t{1} << bw) - 1ULL));
            }
            if (const auto *CE = llvm::dyn_cast<llvm::ConstantExpr>(V)) {
                if (CE->getOpcode() == llvm::Instruction::ZExt) {
                    return tryFoldSimpleConst(CE->getOperand(0), depth + 1);
                }
            }
            if (const auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(V)) {
                const auto a = tryFoldSimpleConst(BO->getOperand(0), depth + 1);
                const auto b = tryFoldSimpleConst(BO->getOperand(1), depth + 1);
                if (!a || !b) {
                    return std::nullopt;
                }
                switch (BO->getOpcode()) {
                case llvm::Instruction::Shl:
                    return (*b < 64) ? std::optional<uint64_t>(*a << *b) : std::nullopt;
                case llvm::Instruction::LShr:
                    return (*b < 64) ? std::optional<uint64_t>(*a >> *b) : std::nullopt;
                case llvm::Instruction::Or:
                    return *a | *b;
                case llvm::Instruction::And:
                    return *a & *b;
                case llvm::Instruction::Add:
                    return *a + *b;
                case llvm::Instruction::Sub:
                    return *a - *b;
                case llvm::Instruction::Xor:
                    return *a ^ *b;
                default:
                    return std::nullopt;
                }
            }
            return std::nullopt;
        }

        // Scans InlineAsm strings for hex literals ($0x... or 0x...) and checks against known constants.
        void scanInlineAsmConstants(const llvm::InlineAsm *IA,
                                    const std::function<void(std::string_view, uint64_t)> &on_hit) {
            const std::string asm_str = IA->getAsmString().str();
            for (size_t i = 0; i + 4 < asm_str.size(); ++i) {
                if (asm_str[i] == '0' && (asm_str[i + 1] == 'x' || asm_str[i + 1] == 'X')) {
                    size_t j = i + 2;
                    while (j < asm_str.size() && std::isxdigit(static_cast<unsigned char>(asm_str[j]))) {
                        ++j;
                    }
                    const size_t digits = j - (i + 2);
                    if (digits >= 8 && digits <= 16) {
                        const uint64_t val = std::strtoull(asm_str.c_str() + i + 2, nullptr, 16);
                        const uint32_t bw = (digits > 8) ? 64u : 32u;
                        const std::string_view cname = identifyKnownCryptoConstant(val, bw);
                        if (!cname.empty()) {
                            on_hit(cname, val);
                        }
                    }
                    i = j;
                }
            }
        }

    } // namespace

    void collectCryptoFindings(IrPassContext &ctx) {
        std::unordered_set<std::string> seen_crypto;
        auto reportCrypto = [&](const std::string &fn_name, std::string_view cname, uint64_t val,
                                const std::string &file, unsigned line, std::string_view note = {}) {
            const std::string key = fn_name + '\x1f' + std::string(cname);
            if (!seen_crypto.insert(key).second) {
                return;
            }
            std::string hex_buf;
            {
                llvm::raw_string_ostream os(hex_buf);
                os << "0x" << llvm::utohexstr(val, /*LowerCase=*/true);
            }
            const std::string loc = !file.empty() ? (file + ":" + std::to_string(line) + ": ") : std::string{};
            llvm::errs() << loc << "warning: known crypto/hash constant '" << cname << "' (" << hex_buf
                         << (note.empty() ? "" : ", ") << note << ") [-Wcrypto/known-constant]\n";
            emitSinglePerfFinding(ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                                  PerfCategory::L1L3Locality, PerfSeverity::Info, "crypto/known-constant",
                                  "Known crypto/hash constant/pattern in IR: " + std::string(cname), fn_name, file,
                                  line, 0, 10u,
                                  "Detected '" + std::string(cname) + "' (" + hex_buf +
                                      (note.empty() ? "" : (", " + std::string(note))) + ").",
                                  "If unintentional in protected code, derive it from a key or seed instead.");
        };

        // Recursively inspect global constants (scalars, structs, arrays, wide integer tables).
        std::function<void(const std::string &, const llvm::Constant *, unsigned)> inspectConst =
            [&](const std::string &gname, const llvm::Constant *C, unsigned depth) {
                if (C == nullptr || depth > 4) {
                    return;
                }
                if (const auto *CI = llvm::dyn_cast<llvm::ConstantInt>(C)) {
                    if (CI->getBitWidth() <= 64) {
                        const uint64_t val = CI->getZExtValue();
                        endian::EndianOrder order = endian::EndianOrder::Little;
                        bool inverted = false;
                        const std::string_view cname =
                            identifyKnownCryptoConstant(val, CI->getBitWidth(), &order, &inverted);
                        if (!cname.empty()) {
                            std::string note;
                            if (order != endian::EndianOrder::Little) note = std::string(endianOrderLabel(order));
                            if (inverted) note += (note.empty() ? "~NOT" : ", ~NOT");
                            reportCrypto(gname, cname, val, ctx.M.getSourceFileName(), 0u, note);
                        }
                    }
                    return;
                }
                if (const auto *CDS = llvm::dyn_cast<llvm::ConstantDataSequential>(C)) {
                    const llvm::StringRef raw = CDS->getRawDataValues();
                    const std::span<const uint8_t> sp(reinterpret_cast<const uint8_t *>(raw.data()), raw.size());
                    for (const CryptoHit &h : scanCryptoConstants(sp, 1u, true, true)) {
                        std::string note;
                        if (h.order != endian::EndianOrder::Little) note = std::string(endianOrderLabel(h.order));
                        if (h.xor_masked) note += (note.empty() ? "xor-diff" : ", xor-diff");
                        reportCrypto(gname, h.name, 0u, ctx.M.getSourceFileName(), 0u, note);
                    }
                    for (const CryptoHeuristicHit &h : scanSBoxHeuristics(sp, 2u)) {
                        reportCrypto(gname, h.name, 0u, ctx.M.getSourceFileName(), 0u, h.detail);
                    }
                    // Wide-element projection (catches AES S-Box stored as uint16_t/uint32_t/uint64_t).
                    const uint64_t elem_bytes = CDS->getElementByteSize();
                    if (elem_bytes > 1 && elem_bytes <= 8) {
                        const std::vector<uint8_t> packed = packLowBytesIfNarrow(sp, static_cast<size_t>(elem_bytes));
                        if (!packed.empty()) {
                            for (const CryptoHit &h : scanCryptoConstants(packed, 1u, false, false)) {
                                reportCrypto(gname, h.name, 0u, ctx.M.getSourceFileName(), 0u, "wide-array");
                            }
                            for (const CryptoHeuristicHit &h : scanSBoxHeuristics(packed, 2u)) {
                                reportCrypto(gname, h.name, 0u, ctx.M.getSourceFileName(), 0u, "wide-array");
                            }
                        }
                    }
                    return;
                }
                if (const auto *CA = llvm::dyn_cast<llvm::ConstantAggregate>(C)) {
                    const unsigned n = CA->getNumOperands();
                    for (unsigned i = 0; i < n && i < 64u; ++i) {
                        inspectConst(gname, CA->getOperand(i), depth + 1);
                    }
                }
            };

        for (const llvm::GlobalVariable &GV : ctx.M.globals()) {
            if (GV.hasInitializer()) {
                inspectConst(GV.getName().str(), GV.getInitializer(), 0u);
            }
        }

        // Per-function scan: immediates, inline asm, split/folded constants, ARX & GF(2^8) heuristics.
        for (const llvm::Function &F : ctx.M) {
            if (F.isDeclaration() || F.isIntrinsic()) {
                continue;
            }
            const std::string fn_name = demangleFunctionName(F.getName());
            std::string first_file;
            unsigned first_line = 0;

            llvm::SmallSet<unsigned, 16> rotl_amounts;
            llvm::SmallSet<unsigned, 16> rotr_amounts;
            unsigned add_count = 0;
            unsigned xor_count = 0;
            bool saw_gf_poly = false;
            bool saw_shl_1 = false;
            bool saw_aes_affine = false;

            for (const llvm::BasicBlock &BB : F) {
                for (const llvm::Instruction &I : BB) {
                    if (first_line == 0) {
                        getInstLoc(I, first_file, first_line);
                    }
                    if (I.getOpcode() == llvm::Instruction::Add) ++add_count;
                    if (I.getOpcode() == llvm::Instruction::Xor) ++xor_count;

                    if (const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                        if (const auto *IA = llvm::dyn_cast<llvm::InlineAsm>(CB->getCalledOperand())) {
                            std::string f;
                            unsigned l = 0;
                            getInstLoc(I, f, l);
                            scanInlineAsmConstants(IA, [&](std::string_view cname, uint64_t val) {
                                reportCrypto(fn_name, cname, val, f, l, "inline-asm");
                            });
                        }
                    }

                    bool is_left = true;
                    if (auto amt = extractRotateAmount(I, is_left)) {
                        if (is_left) rotl_amounts.insert(*amt);
                        else rotr_amounts.insert(*amt);
                    }

                    // Fold split/constructed constants (hi<<32 | lo, add/sub, shl|or, xor).
                    const unsigned op = I.getOpcode();
                    if (op == llvm::Instruction::Or || op == llvm::Instruction::Add ||
                        op == llvm::Instruction::Sub || op == llvm::Instruction::Xor) {
                        if (auto folded = tryFoldSimpleConst(&I)) {
                            const unsigned bw = I.getType()->isIntegerTy() ? I.getType()->getIntegerBitWidth() : 64u;
                            if (bw >= 32) {
                                const std::string_view cname = identifyKnownCryptoConstant(*folded, bw);
                                if (!cname.empty()) {
                                    std::string f;
                                    unsigned l = 0;
                                    getInstLoc(I, f, l);
                                    reportCrypto(fn_name, cname, *folded, f, l, "folded-expr");
                                }
                            }
                        }
                    }

                    // GF(2^8) xtime / AES affine markers.
                    if (op == llvm::Instruction::Shl) {
                        if (const auto *c = llvm::dyn_cast<llvm::ConstantInt>(I.getOperand(1))) {
                            if (c->getBitWidth() <= 64 && c->getZExtValue() == 1) saw_shl_1 = true;
                        }
                    }
                    if (op == llvm::Instruction::Xor) {
                        if (const auto *c = llvm::dyn_cast<llvm::ConstantInt>(I.getOperand(1))) {
                            if (c->getBitWidth() <= 64) {
                                const uint64_t v = c->getZExtValue();
                                if (v == 0x1b || v == 0x11b) saw_gf_poly = true;
                                if (v == 0x63) saw_aes_affine = true;
                            }
                        }
                    }

                    // Direct scalar operands.
                    for (const llvm::Use &U : I.operands()) {
                        const auto *CI = llvm::dyn_cast<llvm::ConstantInt>(U.get());
                        if (CI == nullptr || CI->getBitWidth() < 32 || CI->getBitWidth() > 64) {
                            continue;
                        }
                        const uint64_t val = CI->getZExtValue();
                        endian::EndianOrder order = endian::EndianOrder::Little;
                        bool inverted = false;
                        const std::string_view cname =
                            identifyKnownCryptoConstant(val, CI->getBitWidth(), &order, &inverted);
                        if (cname.empty()) {
                            continue;
                        }
                        std::string note;
                        if (order != endian::EndianOrder::Little) note = std::string(endianOrderLabel(order));
                        if (inverted) note += (note.empty() ? "~NOT" : ", ~NOT");
                        std::string f;
                        unsigned l = 0;
                        getInstLoc(I, f, l);
                        reportCrypto(fn_name, cname, val, f, l, note);
                    }
                }
            }

            // Behavioral ARX heuristics (signature-free).
            auto countPresent = [](const llvm::SmallSet<unsigned, 16> &set, std::initializer_list<unsigned> target) {
                unsigned n = 0;
                for (unsigned v : target) {
                    if (set.count(v)) ++n;
                }
                return n;
            };
            if (add_count >= 4 && xor_count >= 4) {
                if (countPresent(rotl_amounts, {16, 12, 8, 7}) >= 4) {
                    reportCrypto(fn_name, "ChaCha20-ARX-Pattern", 0u, first_file, first_line, "heuristic rotl{16,12,8,7}");
                } else if (countPresent(rotr_amounts, {16, 12, 8, 7}) >= 4) {
                    reportCrypto(fn_name, "BLAKE2s/3-ARX-Pattern", 0u, first_file, first_line, "heuristic rotr{16,12,8,7}");
                } else if (countPresent(rotl_amounts, {7, 9, 13, 18}) >= 4) {
                    reportCrypto(fn_name, "Salsa20-ARX-Pattern", 0u, first_file, first_line, "heuristic rotl{7,9,13,18}");
                } else if (countPresent(rotr_amounts, {32, 24, 16, 63}) >= 4) {
                    reportCrypto(fn_name, "BLAKE2b-ARX-Pattern", 0u, first_file, first_line, "heuristic rotr{32,24,16,63}");
                } else if (countPresent(rotr_amounts, {2, 13, 22}) >= 3 && countPresent(rotr_amounts, {6, 11, 25}) >= 3) {
                    reportCrypto(fn_name, "SHA256-Sigma-ARX-Pattern", 0u, first_file, first_line, "heuristic rotr{2,13,22}+{6,11,25}");
                }
            }
            if (saw_shl_1 && saw_gf_poly && saw_aes_affine) {
                reportCrypto(fn_name, "AES-SBox-GF28-Gen", 0u, first_file, first_line, "heuristic xtime+0x1b/0x11b+0x63");
            }
        }
    }

} // namespace traceql::ir_internal
