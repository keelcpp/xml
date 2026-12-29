#pragma once

#include "keel/core.h"
#include "keel/ref.h"

namespace keel::xml {

inline constexpr StringRef kXmlNamespaceUri   = "http://www.w3.org/XML/1998/namespace";
inline constexpr StringRef kXmlnsNamespaceUri = "http://www.w3.org/2000/xmlns/";

enum class NodeKind : u8 {
    Absent = 0u,
    Element,
    Text,
    CData,
    Comment,
    ProcessingInstruction
};

inline constexpr u32 kDefaultMaxDepth = 256u;
inline constexpr u32 kDefaultMaxAttributes = 256u;
inline constexpr usize kDefaultMaxInputBytes = 64u * 1024u * 1024u;

struct ParseOptions {
    bool allow_utf8_bom = true;
    bool validate_utf8 = true;
    bool resolve_namespaces = true;
    bool preserve_comments = false;
    bool preserve_processing_instructions = false;
    bool preserve_whitespace = false;
    bool allow_doctype = false;
    u32 max_depth = kDefaultMaxDepth;
    u32 max_attributes = kDefaultMaxAttributes;
    usize max_input_bytes = kDefaultMaxInputBytes;

    [[nodiscard]] static constexpr ParseOptions strict() noexcept {
        ParseOptions opts{};
        opts.allow_utf8_bom = false;
        return opts;
    }

    [[nodiscard]] static constexpr ParseOptions preserve_all() noexcept {
        ParseOptions opts{};
        opts.preserve_comments = true;
        opts.preserve_processing_instructions = true;
        opts.preserve_whitespace = true;
        return opts;
    }

    // Full W3C Infoset preservation mode (retains all whitespace, comments, PIs, and resolves namespaces).
    [[nodiscard]] static constexpr ParseOptions lossless() noexcept {
        return preserve_all();
    }
};

struct WriteOptions {
    bool pretty = false;
    u8 indent_spaces = 2u;
    bool write_declaration = false;
    bool self_close_empty = true;
    bool trailing_newline = false;

    [[nodiscard]] static constexpr WriteOptions compact() noexcept { return WriteOptions{}; }

    [[nodiscard]] static constexpr WriteOptions pretty_print(u8 indent = 2u) noexcept {
        WriteOptions opts{};
        opts.pretty = true;
        opts.indent_spaces = indent;
        return opts;
    }
};

// Splits an XML QName ("prefix:local" or "local") into (prefix, local_name).
constexpr void split_qname(StringRef qname, StringRef& out_prefix, StringRef& out_local) noexcept {
    const usize colon = qname.find(':');
    if (colon == kInvalidIndex) {
        out_prefix = StringRef{};
        out_local = qname;
    } else {
        out_prefix = qname.substr(0u, colon);
        out_local = qname.substr(colon + 1u);
    }
}

} // namespace keel::xml
