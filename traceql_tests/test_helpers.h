#pragma once

#include "traceql_analysis/perf_analyzer.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace traceql::test {

inline bool hasTag(const std::vector<std::string> &tags, std::string_view expected) {
            return std::find(tags.begin(), tags.end(), expected) != tags.end();
        }

        template <typename T> void writeStruct(std::ofstream &out, const T &val) {
            out.write(reinterpret_cast<const char *>(&val), sizeof(T));
        }

        struct TestElf32Hdr {
            uint8_t e_ident[16]{};
            uint16_t e_type = 3; // ET_DYN
            uint16_t e_machine = 3;
            uint32_t e_version = 1;
            uint32_t e_entry = 0;
            uint32_t e_phoff = 0;
            uint32_t e_shoff = 0;
            uint32_t e_flags = 0;
            uint16_t e_ehsize = 52;
            uint16_t e_phentsize = 0;
            uint16_t e_phnum = 0;
            uint16_t e_shentsize = 40;
            uint16_t e_shnum = 0;
            uint16_t e_shstrndx = 0;
        };

        struct TestElf32Shdr {
            uint32_t sh_name = 0;
            uint32_t sh_type = 0;
            uint32_t sh_flags = 0;
            uint32_t sh_addr = 0;
            uint32_t sh_offset = 0;
            uint32_t sh_size = 0;
            uint32_t sh_link = 0;
            uint32_t sh_info = 0;
            uint32_t sh_addralign = 0;
            uint32_t sh_entsize = 0;
        };

        struct TestElf32Sym {
            uint32_t st_name = 0;
            uint32_t st_value = 0;
            uint32_t st_size = 0;
            uint8_t st_info = 0;
            uint8_t st_other = 0;
            uint16_t st_shndx = 0;
        };

        struct TestElf32Dyn {
            int32_t d_tag = 0;
            uint32_t d_val = 0;
        };

        struct TestElf64Hdr {
            uint8_t e_ident[16]{};
            uint16_t e_type = 3; // ET_DYN
            uint16_t e_machine = 62;
            uint32_t e_version = 1;
            uint64_t e_entry = 0;
            uint64_t e_phoff = 0;
            uint64_t e_shoff = 0;
            uint32_t e_flags = 0;
            uint16_t e_ehsize = 64;
            uint16_t e_phentsize = 0;
            uint16_t e_phnum = 0;
            uint16_t e_shentsize = 64;
            uint16_t e_shnum = 0;
            uint16_t e_shstrndx = 0;
        };

        struct TestElf64Shdr {
            uint32_t sh_name = 0;
            uint32_t sh_type = 0;
            uint64_t sh_flags = 0;
            uint64_t sh_addr = 0;
            uint64_t sh_offset = 0;
            uint64_t sh_size = 0;
            uint32_t sh_link = 0;
            uint32_t sh_info = 0;
            uint64_t sh_addralign = 0;
            uint64_t sh_entsize = 0;
        };

        struct TestElf64Sym {
            uint32_t st_name = 0;
            uint8_t st_info = 0;
            uint8_t st_other = 0;
            uint16_t st_shndx = 0;
            uint64_t st_value = 0;
            uint64_t st_size = 0;
        };

        struct TestElf64Dyn {
            int64_t d_tag = 0;
            uint64_t d_val = 0;
        };

        template <typename Hdr, typename Shdr, typename Sym, typename Dyn>
        void writeSyntheticElf(const std::filesystem::path &path, uint8_t elf_class, const std::string &soname,
                               const std::string &symbol_name) {
            std::string strtab;
            strtab.push_back('\0');
            const uint32_t soname_off = static_cast<uint32_t>(strtab.size());
            strtab += soname;
            strtab.push_back('\0');
            const uint32_t sym_off = static_cast<uint32_t>(strtab.size());
            strtab += symbol_name;
            strtab.push_back('\0');

            std::array<Sym, 2> syms{};
            syms[1].st_name = sym_off;
            syms[1].st_info = static_cast<uint8_t>((1u << 4) | 2u); // STB_GLOBAL | STT_FUNC
            syms[1].st_shndx = 1;

            std::array<Dyn, 2> dyns{};
            dyns[0].d_tag = 14; // DT_SONAME
            dyns[0].d_val = soname_off;
            dyns[1].d_tag = 0; // DT_NULL
            dyns[1].d_val = 0;

            const uint32_t strtab_offset = sizeof(Hdr);
            const uint32_t dynsym_offset = strtab_offset + static_cast<uint32_t>(strtab.size());
            const uint32_t dynamic_offset = dynsym_offset + static_cast<uint32_t>(sizeof(syms));
            const uint32_t shoff = dynamic_offset + static_cast<uint32_t>(sizeof(dyns));

            Hdr hdr{};
            hdr.e_ident[0] = 0x7F;
            hdr.e_ident[1] = 'E';
            hdr.e_ident[2] = 'L';
            hdr.e_ident[3] = 'F';
            hdr.e_ident[4] = elf_class;
            hdr.e_ident[5] = 1; // ELFDATA2LSB
            hdr.e_ident[6] = 1; // EV_CURRENT
            hdr.e_shoff = shoff;
            hdr.e_shnum = 4;

            std::array<Shdr, 4> shdrs{};
            // Section 1: SHT_STRTAB (3)
            shdrs[1].sh_type = 3;
            shdrs[1].sh_offset = strtab_offset;
            shdrs[1].sh_size = strtab.size();
            // Section 2: SHT_DYNSYM (11)
            shdrs[2].sh_type = 11;
            shdrs[2].sh_offset = dynsym_offset;
            shdrs[2].sh_size = sizeof(syms);
            shdrs[2].sh_link = 1;
            shdrs[2].sh_entsize = sizeof(Sym);
            // Section 3: SHT_DYNAMIC (6)
            shdrs[3].sh_type = 6;
            shdrs[3].sh_offset = dynamic_offset;
            shdrs[3].sh_size = sizeof(dyns);
            shdrs[3].sh_link = 1;
            shdrs[3].sh_entsize = sizeof(Dyn);

            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            writeStruct(out, hdr);
            out.write(strtab.data(), static_cast<std::streamsize>(strtab.size()));
            out.write(reinterpret_cast<const char *>(syms.data()), sizeof(syms));
            out.write(reinterpret_cast<const char *>(dyns.data()), sizeof(dyns));
            out.write(reinterpret_cast<const char *>(shdrs.data()), sizeof(shdrs));
        }

#pragma pack(push, 1)
        struct TestArchiveMemberHeader {
            char Name[16];
            char Date[12];
            char UserID[6];
            char GroupID[6];
            char Mode[8];
            char Size[10];
            char EndHeader[2];
        };

        struct TestCoffShortImportHeader {
            uint16_t Sig1;
            uint16_t Sig2;
            uint16_t Version;
            uint16_t Machine;
            uint32_t TimeDateStamp;
            uint32_t SizeOfData;
            uint16_t OrdinalOrHint;
            uint16_t TypeInfo;
        };
#pragma pack(pop)

        inline void writeSyntheticCoffImportLib(const std::filesystem::path &path, const std::string &symbol_name,
                                         const std::string &dll_name) {
            std::string payload = symbol_name;
            payload.push_back('\0');
            payload += dll_name;
            payload.push_back('\0');

            const size_t member_size = sizeof(TestCoffShortImportHeader) + payload.size();

            TestArchiveMemberHeader ar{};
            std::memset(&ar, ' ', sizeof(ar));
            const std::string mem_name = dll_name + "/";
            std::memcpy(ar.Name, mem_name.data(), std::min(mem_name.size(), sizeof(ar.Name)));
            const std::string size_str = std::to_string(member_size);
            std::memcpy(ar.Size, size_str.data(), std::min(size_str.size(), sizeof(ar.Size)));
            ar.EndHeader[0] = '`';
            ar.EndHeader[1] = '\n';

            TestCoffShortImportHeader imp{};
            imp.Sig1 = 0x0000;
            imp.Sig2 = 0xFFFF;
            imp.Version = 0;
            imp.Machine = 0x8664; // AMD64
            imp.SizeOfData = static_cast<uint32_t>(payload.size());
            imp.TypeInfo = static_cast<uint16_t>(2u << 2); // IMPORT_NAME_NOPREFIX

            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            out.write("!<arch>\n", 8);
            writeStruct(out, ar);
            writeStruct(out, imp);
            out.write(payload.data(), static_cast<std::streamsize>(payload.size()));
            if ((member_size % 2) != 0) {
                out.put('\n');
            }
        }

    inline bool hasPerfRule(const std::vector<traceql::PerfFinding> &findings, std::string_view rule_id) {
        for (const auto &f : findings) {
            if (f.rule_id == rule_id) {
                return true;
            }
        }
        return false;
    }

    inline void pushSpvInsn(std::vector<uint32_t> &words, uint16_t opcode,
                     std::initializer_list<uint32_t> operands = {}) {
        const uint32_t word_count = static_cast<uint32_t>(1 + operands.size());
        words.push_back((word_count << 16) | opcode);
        for (const uint32_t op : operands) {
            words.push_back(op);
        }
    }

    inline std::vector<uint8_t> buildSyntheticFragmentSpirv() {
        std::vector<uint32_t> w;
        // SPIR-V header: magic, version 1.3, generator 0, bound 64, schema 0
        w.push_back(0x07230203u);
        w.push_back(0x00010300u);
        w.push_back(0u);
        w.push_back(64u);
        w.push_back(0u);

        // OpCapability Shader (17, 1)
        pushSpvInsn(w, 17, {1});
        // OpEntryPoint Fragment(4) %main(1) "main"
        pushSpvInsn(w, 15, {4, 1, 0x6E69616Du});
        // OpTypeVoid %2
        pushSpvInsn(w, 19, {2});
        // OpTypeFunction %3 %2
        pushSpvInsn(w, 33, {3, 2});
        // OpTypeFloat %4 32
        pushSpvInsn(w, 22, {4, 32});
        // OpTypeInt %5 32 0
        pushSpvInsn(w, 21, {5, 32, 0});
        // OpConstant %5 %6 = 16
        pushSpvInsn(w, 43, {5, 6, 16});
        // OpTypeArray %7 %4 %6 (float[16])
        pushSpvInsn(w, 28, {7, 4, 6});
        // OpTypePointer %8 Function(7) %7
        pushSpvInsn(w, 32, {8, 7, 7});
        // OpConstant %4 %9 = 1.0f
        pushSpvInsn(w, 43, {4, 9, 0x3F800000u});

        // OpFunction %2 %1 None(0) %3
        pushSpvInsn(w, 54, {2, 1, 0, 3});
        // OpLabel %10
        pushSpvInsn(w, 248, {10});
        // OpVariable %8 %11 Function(7)  -> float[16] local array
        pushSpvInsn(w, 59, {8, 11, 7});
        // 8 FP32 ALU ops (OpFAdd = 129, OpFMul = 133) with no Float16 capability
        for (uint32_t i = 0; i < 4; ++i) {
            pushSpvInsn(w, 129, {4, 20 + i, 9, 9});
            pushSpvInsn(w, 133, {4, 30 + i, 9, 9});
        }
        // OpKill (252)
        pushSpvInsn(w, 252);
        // OpFunctionEnd (56)
        pushSpvInsn(w, 56);

        std::vector<uint8_t> bytes(w.size() * sizeof(uint32_t));
        std::memcpy(bytes.data(), w.data(), bytes.size());
        return bytes;
    }

} // namespace traceql::test
