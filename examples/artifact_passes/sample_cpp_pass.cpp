// Example external C++20 post-link artifact pass using the modular TraceQL Artifact SDK.
// Zero LLVM dependency; backed by the stable C ABI v1.
//
// Build:
//   c++ -std=c++20 -O2 -shared -fPIC \
//       -I<traceql_root> -I<traceql_root>/third_party/nlohmann/include \
//       sample_cpp_pass.cpp -o libsample_cpp_pass.so
#include "traceql_artifact/sdk/Artifact.h"
#include "traceql_artifact/sdk/Diagnostics.h"
#include "traceql_artifact/sdk/Options.h"
#include "traceql_artifact/sdk/Pass.h"

namespace ta = traceql::artifact;

class SampleCppAuditPass final : public ta::ArtifactPass {
  public:
    ta::PassInfo info() const noexcept override {
        return {
            .name = "cpp-sample-audit",
            .description = "Checks ELF hardening, .text budget, and reports sha256 via ArtifactSDK",
            .version = "1.0",
        };
    }

    ta::PassResult run(ta::PassContext &ctx) override {
        const ta::Artifact &bin = ctx.artifact();
        auto &diags = ctx.diagnostics();

        if (!bin.isElf()) {
            return ctx.fail("expected ELF artifact, got " + std::string(bin.formatString()));
        }

        const uint64_t text_sz = bin.sectionSize(".text");
        const uint64_t max_text = ctx.options().getUInt("maxTextBytes", 1024u * 1024u);

        diags.require(bin.security().pie, "plugin/pie-required", "Artifact must be PIE",
                      "Compile with -fPIE and link with -pie.");
        diags.require(bin.security().nx, "plugin/nx-required", "Artifact must have non-executable stack",
                      "Link with -Wl,-z,noexecstack.");
        diags.require(text_sz <= max_text, "plugin/text-budget-exceeded", ".text exceeds custom SDK budget",
                      "Enable -Os or LTO.",
                      ".text=" + std::to_string(text_sz) + "B > max=" + std::to_string(max_text) + "B");

        diags.info("plugin/cpp-sdk-ok", "Verified artifact via modular traceql::artifact SDK",
                   "format=" + std::string(bin.formatString()) + " .text=" + std::to_string(text_sz) +
                       "B libs=" + std::to_string(bin.deps().needed_libs.size()) +
                       " sha256=" + bin.sha256().substr(0, 12));

        return ctx.ok("format=" + std::string(bin.formatString()) + " .text=" + std::to_string(text_sz) + "B, " +
                      std::to_string(bin.deps().needed_libs.size()) + " libs");
    }
};

TRACEQL_REGISTER_ARTIFACT_PASS(SampleCppAuditPass)
