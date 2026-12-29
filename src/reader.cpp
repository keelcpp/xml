#include "keel/xml/reader.h"

#include "keel/arena.h"
#include "keel/array.h"
#include "keel/number.h"
#include "keel/utf8.h"
#include "keel/xml/writer.h"

namespace keel::xml {

namespace {

[[nodiscard]] constexpr bool is_xml_ws(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

[[nodiscard]] constexpr bool is_all_xml_ws(StringRef s) noexcept {
    for (usize i = 0u; i < s.size(); ++i) {
        if (!is_xml_ws(s[i])) return false;
    }
    return true;
}

[[nodiscard]] constexpr bool is_valid_xml_char(u32 cp) noexcept {
    return cp == 0x9u || cp == 0xAu || cp == 0xDu ||
           (cp >= 0x20u && cp <= 0xD7FFu) ||
           (cp >= 0xE000u && cp <= 0xFFFDu) ||
           (cp >= 0x10000u && cp <= 0x10FFFFu);
}

[[nodiscard]] constexpr bool is_name_start_cp(u32 cp) noexcept {
    return (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z') || cp == ':' || cp == '_' ||
           (cp >= 0xC0u && cp <= 0xD6u) || (cp >= 0xD8u && cp <= 0xF6u) || (cp >= 0xF8u && cp <= 0x2FFu) ||
           (cp >= 0x370u && cp <= 0x37Du) || (cp >= 0x37Fu && cp <= 0x1FFFu) ||
           (cp >= 0x200Cu && cp <= 0x200Du) || (cp >= 0x2070u && cp <= 0x218Fu) ||
           (cp >= 0x2C00u && cp <= 0x2FEFu) || (cp >= 0x3001u && cp <= 0xD7FFu) ||
           (cp >= 0xF900u && cp <= 0xFDCFu) || (cp >= 0xFDF0u && cp <= 0xFFFDu) ||
           (cp >= 0x10000u && cp <= 0xEFFFFu);
}

[[nodiscard]] constexpr bool is_name_char_cp(u32 cp) noexcept {
    return is_name_start_cp(cp) || cp == '-' || cp == '.' || (cp >= '0' && cp <= '9') ||
           cp == 0xB7u || (cp >= 0x0300u && cp <= 0x036Fu) || (cp >= 0x203Fu && cp <= 0x2040u);
}

[[nodiscard]] bool validate_xml_name(StringRef name, bool namespace_mode, bool ascii_only = false) noexcept {
    if (name.empty()) return false;
    if (ascii_only) {
        for (usize i = 0u; i < name.size(); ++i) {
            if (as<u8>(name[i]) >= 0x80u) return false;
        }
    } else if (!utf8_validate(name)) {
        return false;
    }
    usize pos = 0u;
    usize colon_count = 0u;
    bool expect_start = true;
    while (pos < name.size()) {
        const u8 b = as<u8>(name[pos]);
        u32 cp = 0u;
        if (b < 0x80u) {
            cp = as<u32>(b);
            ++pos;
        } else {
            cp = utf8_decode_next(name, pos);
        }
        if (namespace_mode && cp == ':') {
            if (expect_start || colon_count > 0u || pos >= name.size()) {
                return false;
            }
            ++colon_count;
            expect_start = true;
            continue;
        }
        if (expect_start) {
            if (!is_name_start_cp(cp)) return false;
            expect_start = false;
        } else {
            if (!is_name_char_cp(cp)) return false;
        }
    }
    return !expect_start;
}

[[nodiscard]] constexpr bool is_ascii_alpha(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

[[nodiscard]] constexpr bool is_enc_name_char(char c) noexcept {
    return is_ascii_alpha(c) || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

[[nodiscard]] constexpr bool consume_decl_ws(StringRef s, usize& p) noexcept {
    const usize start = p;
    while (p < s.size() && is_xml_ws(s[p])) {
        ++p;
    }
    return p > start;
}

[[nodiscard]] constexpr bool parse_decl_eq_quoted(StringRef s, usize& p, StringRef& out_val) noexcept {
    keel::discard(consume_decl_ws(s, p));
    if (p >= s.size() || s[p] != '=') return false;
    ++p;
    keel::discard(consume_decl_ws(s, p));
    if (p >= s.size() || (s[p] != '"' && s[p] != '\'')) return false;
    const char q = s[p++];
    const usize q_end = s.find(q, p);
    if (q_end == kInvalidIndex) return false;
    out_val = s.substr(p, q_end - p);
    p = q_end + 1u;
    return true;
}

// Validates W3C XML 1.0 5e §2.8 `[23] XMLDecl ::= '<?xml' VersionInfo EncodingDecl? SDDecl? S? '?>'`.
[[nodiscard]] XmlErrorCode validate_xml_declaration_data(
    StringRef data,
    bool had_leading_ws,
    bool had_utf8_bom,
    bool& out_ascii_only
) noexcept {
    if (!had_leading_ws || data.empty()) return XmlErrorCode::InvalidSyntax;
    usize p = 0u;

    // 1. Mandatory `VersionInfo`: `version` Eq ('1.' [0-9]+)
    if (!data.substr(p).starts_with("version")) return XmlErrorCode::InvalidSyntax;
    p += 7u;
    StringRef ver{};
    if (!parse_decl_eq_quoted(data, p, ver)) return XmlErrorCode::InvalidSyntax;
    if (ver.size() < 3u || ver[0] != '1' || ver[1] != '.') return XmlErrorCode::InvalidSyntax;
    for (usize i = 2u; i < ver.size(); ++i) {
        if (ver[i] < '0' || ver[i] > '9') return XmlErrorCode::InvalidSyntax;
    }

    bool had_sep = consume_decl_ws(data, p);
    if (p == data.size()) return XmlErrorCode::Ok;
    if (!had_sep) return XmlErrorCode::InvalidSyntax;

    // 2. Optional `EncodingDecl`: `encoding` Eq (`[A-Za-z] ([A-Za-z0-9._] | '-')*`)
    if (data.substr(p).starts_with("encoding")) {
        p += 8u;
        StringRef enc{};
        if (!parse_decl_eq_quoted(data, p, enc)) return XmlErrorCode::InvalidSyntax;
        if (enc.empty() || !is_ascii_alpha(enc[0])) return XmlErrorCode::InvalidSyntax;
        for (usize i = 1u; i < enc.size(); ++i) {
            if (!is_enc_name_char(enc[i])) return XmlErrorCode::InvalidSyntax;
        }
        if (enc.equals_ignore_ascii_case("UTF-8")) {
            // Native UTF-8
        } else if (enc.equals_ignore_ascii_case("US-ASCII") ||
                   enc.equals_ignore_ascii_case("ASCII") ||
                   enc.equals_ignore_ascii_case("ISO-646-US") ||
                   enc.equals_ignore_ascii_case("ANSI_X3.4-1968")) {
            if (had_utf8_bom) return XmlErrorCode::UnsupportedEncoding;
            out_ascii_only = true;
        } else {
            return XmlErrorCode::UnsupportedEncoding;
        }

        had_sep = consume_decl_ws(data, p);
        if (p == data.size()) return XmlErrorCode::Ok;
        if (!had_sep) return XmlErrorCode::InvalidSyntax;
    }

    // 3. Optional `SDDecl`: `standalone` Eq ('yes' | 'no')
    if (data.substr(p).starts_with("standalone")) {
        p += 10u;
        StringRef sd{};
        if (!parse_decl_eq_quoted(data, p, sd)) return XmlErrorCode::InvalidSyntax;
        if (sd != "yes" && sd != "no") return XmlErrorCode::InvalidSyntax;
        keel::discard(consume_decl_ws(data, p));
    }

    return (p == data.size()) ? XmlErrorCode::Ok : XmlErrorCode::InvalidSyntax;
}

// Strict XML 1.0 §4.1 `[66] CharRef ::= '&#' [0-9]+ ';' | '&#x' [0-9a-fA-F]+ ';'` (tolerant to arbitrarily many leading zeros).
[[nodiscard]] constexpr bool parse_xml_char_ref(StringRef ent, u32& out_cp) noexcept {
    if (ent.size() < 2u || ent[0] != '#') return false;
    u64 acc = 0u;
    if (ent[1] == 'x') {
        if (ent.size() < 3u) return false;
        for (usize i = 2u; i < ent.size(); ++i) {
            const char c = ent[i];
            u32 nib = 0u;
            if (c >= '0' && c <= '9') nib = as<u32>(c - '0');
            else if (c >= 'a' && c <= 'f') nib = as<u32>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') nib = as<u32>(c - 'A' + 10);
            else return false;
            acc = (acc << 4u) | as<u64>(nib);
            if (acc > 0x10FFFFULL) return false;
        }
    } else {
        for (usize i = 1u; i < ent.size(); ++i) {
            const char c = ent[i];
            if (c < '0' || c > '9') return false;
            acc = acc * 10u + as<u64>(c - '0');
            if (acc > 0x10FFFFULL) return false;
        }
    }
    out_cp = as<u32>(acc);
    return is_valid_xml_char(out_cp);
}

[[nodiscard]] StringRef copy_to_arena(Arena& arena, StringRef s) {
    if (s.empty()) return StringRef{};
    return arena.alloc_string(s);
}

} // namespace

namespace detail {

struct OpenElem {
    String qname;
    String prefix;
    String local_name;
    String ns_uri;
    usize ns_mark = 0u;
    bool preserve_ws = false;

    explicit OpenElem(Allocator* alloc) noexcept
        : qname(alloc), prefix(alloc), local_name(alloc), ns_uri(alloc) {}
};

struct NsBinding {
    String prefix;
    String uri;

    explicit NsBinding(Allocator* alloc) noexcept : prefix(alloc), uri(alloc) {}
};

struct RawAttr {
    StringRef qname{};
    StringRef value{};
    usize offset = 0u;
};

struct ReaderState {
    Allocator* alloc = nullptr;
    ParseOptions options{};
    bool in_memory = true;
    StringRef mem_input{};
    XmlReadSource source{};
    Array<u8> stream_buf;
    usize pos = 0u;
    usize base_offset = 0u;
    u32 line_at_base = 1u;
    u32 col_at_base = 1u;
    bool last_base_was_cr = false;
    bool stream_eof = false;
    bool checked_initial = false;
    bool had_utf8_bom = false;
    bool ascii_only = false;
    bool allow_xml_decl = true;
    bool saw_root = false;
    bool root_closed = false;
    bool pending_self_close = false;
    bool finished = false;
    Arena event_arena;
    Array<OpenElem> open_elems;
    Array<NsBinding> ns_stack;
    Array<char> unescape_buf;
    Array<RawAttr> raw_attrs;
    Array<XmlAttrView> user_attrs;
    Array<XmlAttrView> decl_attrs;

    explicit ReaderState(Allocator* a, ParseOptions opts) noexcept
        : alloc(a ? a : default_allocator()),
          options(opts),
          stream_buf(alloc),
          event_arena(16u * 1024u, alloc),
          open_elems(alloc),
          ns_stack(alloc),
          unescape_buf(alloc),
          raw_attrs(alloc),
          user_attrs(alloc),
          decl_attrs(alloc) {}

    [[nodiscard]] StringRef active_window() const noexcept {
        if (in_memory) return mem_input;
        return StringRef(reinterpret_cast<const char*>(stream_buf.data()), stream_buf.size());
    }

    [[nodiscard]] usize abs_offset(usize rel_pos) const noexcept {
        return base_offset + rel_pos;
    }

    [[nodiscard]] XmlError err_at(XmlErrorCode code, usize rel_pos, i32 os_err = 0) const noexcept {
        const StringRef win = active_window();
        const usize clamped = rel_pos < win.size() ? rel_pos : win.size();
        u32 line = line_at_base;
        u32 col = col_at_base;
        usize line_start = 0u;
        bool in_base_line = true;
        for (usize i = 0u; i < clamped; ++i) {
            const char c = win[i];
            if (i == 0u && last_base_was_cr && c == '\n') {
                line_start = 1u;
                col = 1u;
                in_base_line = false;
                continue;
            }
            if (c == '\r') {
                if (i + 1u < clamped && win[i + 1u] == '\n') {
                    ++i;
                }
                ++line;
                line_start = i + 1u;
                in_base_line = false;
            } else if (c == '\n') {
                ++line;
                line_start = i + 1u;
                in_base_line = false;
            }
        }
        u32 final_col = in_base_line ? col : 1u;
        usize p = line_start;
        const StringRef clamped_win = win.substr(0u, clamped);
        while (p < clamped) {
            keel::discard(utf8_decode_next(clamped_win, p));
            ++final_col;
        }
        return XmlError(code, abs_offset(clamped), line, final_col, os_err);
    }

    void compact_stream() {
        if (in_memory || pos < 8192u) return;
        const StringRef win = active_window();
        for (usize i = 0u; i < pos; ++i) {
            const char c = win[i];
            if (i == 0u && last_base_was_cr && c == '\n') {
                last_base_was_cr = false;
                continue;
            }
            last_base_was_cr = false;
            if (c == '\r') {
                if (i + 1u < pos && win[i + 1u] == '\n') {
                    ++i;
                } else {
                    last_base_was_cr = true;
                }
                ++line_at_base;
                col_at_base = 1u;
            } else if (c == '\n') {
                ++line_at_base;
                col_at_base = 1u;
            } else {
                const u8 b = as<u8>(c);
                if ((b & 0xC0u) != 0x80u) {
                    ++col_at_base;
                }
            }
        }
        const usize rem = stream_buf.size() - pos;
        if (rem > 0u) {
            mem_move(stream_buf.data(), stream_buf.data() + pos, rem);
        }
        stream_buf.resize(rem);
        base_offset += pos;
        pos = 0u;
    }

    [[nodiscard]] Result<bool, XmlError> fill_more() {
        if (in_memory || stream_eof) return false;
        u8 chunk[8192];
        const Result<usize> rd = source(MutByteRef(chunk, sizeof(chunk)));
        if (rd.is_err()) {
            return err_at(XmlErrorCode::IoError, pos, rd.error().os_error);
        }
        const usize n = rd.value();
        if (n == 0u) {
            stream_eof = true;
            return false;
        }
        if (base_offset + stream_buf.size() + n > options.max_input_bytes) {
            return err_at(XmlErrorCode::MaxSizeExceeded, pos);
        }
        const usize old_sz = stream_buf.size();
        stream_buf.resize(old_sz + n);
        mem_copy(stream_buf.data() + old_sz, chunk, n);
        return true;
    }

    [[nodiscard]] Result<bool, XmlError> ensure_avail(usize needed) {
        while (active_window().size() - pos < needed) {
            const auto more = fill_more();
            if (more.is_err()) return more.error();
            if (!more.value()) return false;
        }
        return true;
    }

    // Finds `needle` starting from `search_from` (pulling stream chunks if needed).
    [[nodiscard]] Result<Optional<usize>, XmlError> find_sub(StringRef needle, usize search_from) {
        usize cur = search_from;
        for (;;) {
            const StringRef win = active_window();
            const usize found = win.find(needle, cur);
            if (found != kInvalidIndex) {
                return Optional<usize>(found);
            }
            if (win.size() >= needle.size()) {
                const usize backtrack = win.size() - (needle.size() - 1u);
                if (backtrack > cur) cur = backtrack;
            }
            const auto more = fill_more();
            if (more.is_err()) return more.error();
            if (!more.value()) return Optional<usize>(kNullOpt);
        }
    }

    // Finds `ch` starting from `search_from` (pulling stream chunks if needed).
    [[nodiscard]] Result<Optional<usize>, XmlError> find_chr(char ch, usize search_from) {
        usize cur = search_from;
        for (;;) {
            const StringRef win = active_window();
            const usize found = win.find(ch, cur);
            if (found != kInvalidIndex) {
                return Optional<usize>(found);
            }
            cur = win.size();
            const auto more = fill_more();
            if (more.is_err()) return more.error();
            if (!more.value()) return Optional<usize>(kNullOpt);
        }
    }

    // Finds the closing `>` of a markup tag starting at `pos` (`<...>`), honoring single/double quoted strings.
    [[nodiscard]] Result<usize, XmlError> find_tag_end(usize start_pos) {
        usize i = start_pos + 1u;
        char quote = '\0';
        for (;;) {
            const StringRef win = active_window();
            while (i < win.size()) {
                const char c = win[i];
                if (quote != '\0') {
                    if (c == quote) quote = '\0';
                } else {
                    if (c == '"' || c == '\'') {
                        quote = c;
                    } else if (c == '>') {
                        return i;
                    } else if (c == '<') {
                        return err_at(XmlErrorCode::InvalidSyntax, i);
                    }
                }
                ++i;
            }
            const auto more = fill_more();
            if (more.is_err()) return more.error();
            if (!more.value()) return err_at(XmlErrorCode::UnexpectedEof, start_pos);
        }
    }

    [[nodiscard]] Optional<StringRef> resolve_prefix(StringRef prefix) const noexcept {
        if (prefix == "xml") return kXmlNamespaceUri;
        if (prefix == "xmlns") return kXmlnsNamespaceUri;
        for (usize idx = ns_stack.size(); idx > 0u; --idx) {
            const NsBinding& b = ns_stack[idx - 1u];
            if (b.prefix.as_ref() == prefix) {
                return b.uri.as_ref();
            }
        }
        if (prefix.empty()) return StringRef{};
        return kNullOpt;
    }

    [[nodiscard]] bool current_preserve_ws() const noexcept {
        if (options.preserve_whitespace) return true;
        if (!open_elems.empty()) return open_elems[open_elems.size() - 1u].preserve_ws;
        return false;
    }

    // Validates raw non-escaped XML content (Comment, CDATA, PI) against XML 1.0 Char rules & normalizes `\r\n`/`\r` -> `\n`.
    [[nodiscard]] Result<StringRef, XmlError> validate_and_normalize_raw(usize slice_rel_offset, StringRef raw, bool emit_copy) {
        if (raw.empty()) return StringRef{};
        bool has_cr = false;
        for (usize i = 0u; i < raw.size(); ++i) {
            const u8 b = as<u8>(raw[i]);
            if (b < 0x20u) {
                if (b != 0x09u && b != 0x0Au && b != 0x0Du) {
                    return err_at(XmlErrorCode::InvalidSyntax, slice_rel_offset + i);
                }
                if (b == 0x0Du) has_cr = true;
            } else if (ascii_only && b >= 0x80u) {
                return err_at(XmlErrorCode::InvalidUtf8, slice_rel_offset + i);
            }
        }
        if (!ascii_only) {
            if (options.validate_utf8 && !utf8_validate(raw)) {
                return err_at(XmlErrorCode::InvalidUtf8, slice_rel_offset);
            }
            usize p = 0u;
            while (p < raw.size()) {
                const u8 b = as<u8>(raw[p]);
                if (b < 0x80u) {
                    ++p;
                } else {
                    const usize cp_off = p;
                    const u32 cp = utf8_decode_next(raw, p);
                    if (!is_valid_xml_char(cp)) {
                        return err_at(XmlErrorCode::InvalidSyntax, slice_rel_offset + cp_off);
                    }
                }
            }
        }
        if (!emit_copy) return StringRef{};
        if (!has_cr) {
            return in_memory ? raw : copy_to_arena(event_arena, raw);
        }
        char* buf = event_arena.alloc_array<char>(raw.size());
        usize n = 0u;
        for (usize k = 0u; k < raw.size(); ++k) {
            if (raw[k] == '\r') {
                if (k + 1u < raw.size() && raw[k + 1u] == '\n') ++k;
                buf[n++] = '\n';
            } else {
                buf[n++] = raw[k];
            }
        }
        return StringRef(buf, n);
    }

    // Validates UTF-8 & XML 1.0 characters and unescapes entities + normalizes line endings.
    [[nodiscard]] Result<StringRef, XmlError> unescape_slice(usize slice_rel_offset, StringRef raw, bool is_attr) {
        if (raw.empty()) return StringRef{};

        bool needs_transform = false;
        for (usize i = 0u; i < raw.size(); ++i) {
            const u8 b = as<u8>(raw[i]);
            if (b < 0x20u) {
                if (b != 0x09u && b != 0x0Au && b != 0x0Du) {
                    return err_at(XmlErrorCode::InvalidSyntax, slice_rel_offset + i);
                }
                if (b == 0x0Du || is_attr) {
                    needs_transform = true;
                }
            } else if (ascii_only && b >= 0x80u) {
                return err_at(XmlErrorCode::InvalidUtf8, slice_rel_offset + i);
            } else if (b == '&') {
                needs_transform = true;
            } else if (is_attr && b == '<') {
                return err_at(XmlErrorCode::InvalidSyntax, slice_rel_offset + i);
            }
        }

        if (!ascii_only && options.validate_utf8 && !utf8_validate(raw)) {
            return err_at(XmlErrorCode::InvalidUtf8, slice_rel_offset);
        }

        // Reject forbidden non-characters U+FFFE / U+FFFF even in unescaped UTF-8.
        if (!ascii_only) {
            usize p = 0u;
            while (p < raw.size()) {
                const u8 b = as<u8>(raw[p]);
                if (b < 0x80u) {
                    ++p;
                } else {
                    const usize cp_off = p;
                    const u32 cp = utf8_decode_next(raw, p);
                    if (!is_valid_xml_char(cp)) {
                        return err_at(XmlErrorCode::InvalidSyntax, slice_rel_offset + cp_off);
                    }
                }
            }
        }

        if (!needs_transform) {
            if (in_memory) return raw;
            return copy_to_arena(event_arena, raw);
        }

        unescape_buf.resize(raw.size() + 8u);
        char* out = unescape_buf.data();
        usize out_len = 0u;

        for (usize i = 0u; i < raw.size(); ++i) {
            const char c = raw[i];
            if (c == '\r') {
                if (i + 1u < raw.size() && raw[i + 1u] == '\n') {
                    ++i;
                }
                out[out_len++] = is_attr ? ' ' : '\n';
                continue;
            }
            if (is_attr && (c == '\n' || c == '\t')) {
                out[out_len++] = ' ';
                continue;
            }
            if (c != '&') {
                out[out_len++] = c;
                continue;
            }

            const usize semi = raw.find(';', i + 1u);
            if (semi == kInvalidIndex || semi == i + 1u) {
                return err_at(XmlErrorCode::InvalidEntity, slice_rel_offset + i);
            }
            const StringRef ent = raw.substr(i + 1u, semi - (i + 1u));
            if (ent == "lt") {
                out[out_len++] = '<';
            } else if (ent == "gt") {
                out[out_len++] = '>';
            } else if (ent == "amp") {
                out[out_len++] = '&';
            } else if (ent == "quot") {
                out[out_len++] = '"';
            } else if (ent == "apos") {
                out[out_len++] = '\'';
            } else if (ent[0] == '#') {
                u32 cp = 0u;
                if (!parse_xml_char_ref(ent, cp)) {
                    return err_at(XmlErrorCode::InvalidCharRef, slice_rel_offset + i);
                }
                char u8_tmp[4]{};
                const usize u8_n = utf8_encode(cp, MutStringRef(u8_tmp, sizeof(u8_tmp)));
                for (usize k = 0u; k < u8_n; ++k) {
                    out[out_len++] = u8_tmp[k];
                }
            } else {
                if (!validate_xml_name(ent, options.resolve_namespaces, ascii_only) ||
                    (options.resolve_namespaces && ent.find(':') != kInvalidIndex)) {
                    return err_at(XmlErrorCode::InvalidName, slice_rel_offset + i + 1u);
                }
                return err_at(XmlErrorCode::InvalidEntity, slice_rel_offset + i);
            }
            i = semi;
        }

        return copy_to_arena(event_arena, StringRef(out, out_len));
    }
};

} // namespace detail

XmlReader::XmlReader(StringRef input, ParseOptions options, Allocator* alloc)
    : m_state(make_unique_in<detail::ReaderState>(alloc ? alloc : default_allocator(), alloc, options)) {
    m_state->in_memory = true;
    m_state->mem_input = input;
}

XmlReader::XmlReader(XmlReadSource source, ParseOptions options, Allocator* alloc)
    : m_state(make_unique_in<detail::ReaderState>(alloc ? alloc : default_allocator(), alloc, options)) {
    m_state->in_memory = false;
    m_state->source = source;
}

XmlReader::~XmlReader() noexcept = default;

u32 XmlReader::depth() const noexcept {
    if (!m_state) return 0u;
    return as<u32>(m_state->open_elems.size());
}

usize XmlReader::bytes_consumed() const noexcept {
    if (!m_state) return 0u;
    return m_state->abs_offset(m_state->pos);
}

Result<XmlEvent, XmlError> XmlReader::next() {
    if (!m_state) {
        return XmlError(XmlErrorCode::InvalidSyntax);
    }
    detail::ReaderState& st = *m_state;
    st.event_arena.reset();

    if (st.finished) {
        XmlEvent eof_ev{};
        eof_ev.offset = st.abs_offset(st.pos);
        return eof_ev;
    }

    if (st.pending_self_close) {
        st.pending_self_close = false;
        const usize idx = st.open_elems.size() - 1u;
        const detail::OpenElem& top = st.open_elems[idx];
        XmlEvent ev{};
        ev.kind = EventKind::EndElement;
        ev.qname = copy_to_arena(st.event_arena, top.qname.as_ref());
        ev.prefix = copy_to_arena(st.event_arena, top.prefix.as_ref());
        ev.local_name = copy_to_arena(st.event_arena, top.local_name.as_ref());
        ev.namespace_uri = copy_to_arena(st.event_arena, top.ns_uri.as_ref());
        ev.depth = as<u32>(idx);
        ev.offset = st.abs_offset(st.pos);
        ev.self_closing = true;
        const usize mark = top.ns_mark;
        st.open_elems.pop_back();
        while (st.ns_stack.size() > mark) {
            st.ns_stack.pop_back();
        }
        if (st.open_elems.empty()) {
            st.root_closed = true;
        }
        return ev;
    }

    st.compact_stream();

    if (!st.checked_initial) {
        st.checked_initial = true;
        if (st.in_memory && st.mem_input.size() > st.options.max_input_bytes) {
            return st.err_at(XmlErrorCode::MaxSizeExceeded, 0u);
        }
        const auto av = st.ensure_avail(4u);
        if (av.is_err()) return av.error();
        const StringRef win = st.active_window();
        if (win.size() >= 4u) {
            const u8 b0 = as<u8>(win[0]);
            const u8 b1 = as<u8>(win[1]);
            const u8 b2 = as<u8>(win[2]);
            const u8 b3 = as<u8>(win[3]);
            // UTF-32 BOM / signature, UTF-16 without BOM (`00 3C` / `3C 00`), or EBCDIC `<?xml` (`4C 6F A7 94`)
            if ((b0 == 0x00u && b1 == 0x00u && b2 == 0xFEu && b3 == 0xFFu) ||
                (b0 == 0xFFu && b1 == 0xFEu && b2 == 0x00u && b3 == 0x00u) ||
                (b0 == 0x00u && b1 == 0x00u && b2 == 0x00u && b3 == 0x3Cu) ||
                (b0 == 0x3Cu && b1 == 0x00u && b2 == 0x00u && b3 == 0x00u) ||
                (b0 == 0x00u && b1 == 0x3Cu && b2 == 0x00u) ||
                (b0 == 0x3Cu && b1 == 0x00u && b3 == 0x00u) ||
                (b0 == 0x4Cu && b1 == 0x6Fu && b2 == 0xA7u && b3 == 0x94u)) {
                return st.err_at(XmlErrorCode::UnsupportedEncoding, 0u);
            }
        }
        if (win.size() >= 2u) {
            const u8 b0 = as<u8>(win[0]);
            const u8 b1 = as<u8>(win[1]);
            if ((b0 == 0xFEu && b1 == 0xFFu) || (b0 == 0xFFu && b1 == 0xFEu)) {
                return st.err_at(XmlErrorCode::UnsupportedEncoding, 0u);
            }
        }
        if (win.size() >= 3u &&
            as<u8>(win[0]) == 0xEFu && as<u8>(win[1]) == 0xBBu && as<u8>(win[2]) == 0xBFu) {
            if (!st.options.allow_utf8_bom) {
                return st.err_at(XmlErrorCode::InvalidSyntax, 0u);
            }
            st.had_utf8_bom = true;
            st.pos = 3u;
        }
    }

    for (;;) {
        st.compact_stream();
        const auto has1 = st.ensure_avail(1u);
        if (has1.is_err()) return has1.error();
        if (!has1.value()) {
            if (!st.open_elems.empty()) {
                return st.err_at(XmlErrorCode::UnexpectedEof, st.pos);
            }
            if (!st.saw_root) {
                return st.err_at(XmlErrorCode::MissingRoot, st.pos);
            }
            st.finished = true;
            XmlEvent eof_ev{};
            eof_ev.offset = st.abs_offset(st.pos);
            return eof_ev;
        }

        const usize ev_rel_off = st.pos;
        if (st.active_window()[st.pos] != '<') {
            st.allow_xml_decl = false;
            const auto lt_res = st.find_chr('<', st.pos);
            if (lt_res.is_err()) return lt_res.error();
            const StringRef win = st.active_window();
            const usize end_pos = lt_res.value().has_value() ? *lt_res.value() : win.size();
            const StringRef raw_txt = win.substr(st.pos, end_pos - st.pos);

            // XML 1.0 §2.4 forbids literal "]]>" inside normal character data.
            const usize bad_cdata_end = raw_txt.find("]]>");
            if (bad_cdata_end != kInvalidIndex) {
                return st.err_at(XmlErrorCode::InvalidSyntax, st.pos + bad_cdata_end);
            }

            if (st.open_elems.empty()) {
                if (!is_all_xml_ws(raw_txt)) {
                    const XmlErrorCode code = st.root_closed ? XmlErrorCode::TrailingContent : XmlErrorCode::InvalidSyntax;
                    return st.err_at(code, st.pos);
                }
                st.pos = end_pos;
                continue;
            }

            if (!st.current_preserve_ws() && is_all_xml_ws(raw_txt)) {
                st.pos = end_pos;
                continue;
            }

            const auto unesc = st.unescape_slice(st.pos, raw_txt, false);
            if (unesc.is_err()) return unesc.error();
            st.pos = end_pos;
            const StringRef txt = unesc.value();
            if (txt.empty()) continue;
            XmlEvent ev{};
            ev.kind = EventKind::Text;
            ev.text = txt;
            ev.depth = as<u32>(st.open_elems.size());
            ev.offset = st.abs_offset(ev_rel_off);
            return ev;
        }

        // Starts with '<'
        const auto has4 = st.ensure_avail(4u);
        if (has4.is_err()) return has4.error();
        const StringRef win0 = st.active_window();
        const usize rem0 = win0.size() - st.pos;
        if (rem0 < 2u) {
            return st.err_at(XmlErrorCode::UnexpectedEof, st.pos);
        }

        const char c1 = win0[st.pos + 1u];
        const bool was_allow_xml_decl = st.allow_xml_decl;
        st.allow_xml_decl = false;

        // 1. Comment `<!-- ... -->`, CDATA `<![CDATA[ ... ]]>`, or `<!DOCTYPE ...>`
        if (c1 == '!') {
            if (rem0 >= 4u && win0.substr(st.pos, 4u) == "<!--") {
                const auto end_c = st.find_sub("-->", st.pos + 4u);
                if (end_c.is_err()) return end_c.error();
                if (!end_c.value().has_value()) {
                    return st.err_at(XmlErrorCode::UnexpectedEof, st.pos);
                }
                const usize c_end = *end_c.value();
                const StringRef c_body = st.active_window().substr(st.pos + 4u, c_end - (st.pos + 4u));
                // XML 1.0 §2.5 forbids `--` inside comments and trailing `-` immediately before `-->`.
                if (c_body.find("--") != kInvalidIndex || (!c_body.empty() && c_body[c_body.size() - 1u] == '-')) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, st.pos + 4u);
                }
                const auto norm_c = st.validate_and_normalize_raw(st.pos + 4u, c_body, st.options.preserve_comments);
                if (norm_c.is_err()) return norm_c.error();
                st.pos = c_end + 3u;
                if (!st.options.preserve_comments) {
                    continue;
                }
                XmlEvent ev{};
                ev.kind = EventKind::Comment;
                ev.text = norm_c.value();
                ev.depth = as<u32>(st.open_elems.size());
                ev.offset = st.abs_offset(ev_rel_off);
                return ev;
            }

            const auto has9 = st.ensure_avail(9u);
            if (has9.is_err()) return has9.error();
            const StringRef win9 = st.active_window();
            if (win9.size() - st.pos >= 9u && win9.substr(st.pos, 9u) == "<![CDATA[") {
                if (st.open_elems.empty()) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, st.pos);
                }
                const auto end_cd = st.find_sub("]]>", st.pos + 9u);
                if (end_cd.is_err()) return end_cd.error();
                if (!end_cd.value().has_value()) {
                    return st.err_at(XmlErrorCode::UnexpectedEof, st.pos);
                }
                const usize cd_end = *end_cd.value();
                const StringRef cd_body = st.active_window().substr(st.pos + 9u, cd_end - (st.pos + 9u));
                const auto norm_cd = st.validate_and_normalize_raw(st.pos + 9u, cd_body, true);
                if (norm_cd.is_err()) return norm_cd.error();
                st.pos = cd_end + 3u;
                XmlEvent ev{};
                ev.kind = EventKind::CData;
                ev.text = norm_cd.value();
                ev.depth = as<u32>(st.open_elems.size());
                ev.offset = st.abs_offset(ev_rel_off);
                return ev;
            }

            if (win9.size() - st.pos >= 9u && win9.substr(st.pos, 9u) == "<!DOCTYPE") {
                if (!st.options.allow_doctype || st.saw_root) {
                    return st.err_at(XmlErrorCode::DoctypeDisallowed, st.pos);
                }
                if (win9.size() - st.pos >= 10u && !is_xml_ws(win9[st.pos + 9u])) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, st.pos + 9u);
                }
                // Skip balanced entity-free DOCTYPE (`<!DOCTYPE Name S? ('[' intSubset ']' S?)? '>'`),
                // rejecting <!ENTITY, SYSTEM/PUBLIC external subsets, conditional sections `<![`, and `%pe;`.
                usize i = st.pos + 9u;
                for (;;) {
                    const auto av = st.ensure_avail((i - st.pos) + 8u);
                    if (av.is_err()) return av.error();
                    const StringRef w = st.active_window();
                    if (i >= w.size() || !is_xml_ws(w[i])) break;
                    ++i;
                }
                const usize dt_name_start = i;
                for (;;) {
                    const auto av = st.ensure_avail((i - st.pos) + 8u);
                    if (av.is_err()) return av.error();
                    const StringRef w = st.active_window();
                    if (i >= w.size() || is_xml_ws(w[i]) || w[i] == '[' || w[i] == '>') break;
                    ++i;
                }
                const StringRef dt_name = st.active_window().substr(dt_name_start, i - dt_name_start);
                if (!validate_xml_name(dt_name, st.options.resolve_namespaces, st.ascii_only)) {
                    return st.err_at(XmlErrorCode::InvalidName, dt_name_start);
                }

                u32 bracket_depth = 0u;
                bool saw_subset = false;
                bool after_subset = false;
                char quote = '\0';
                for (;;) {
                    const auto av = st.ensure_avail((i - st.pos) + 12u);
                    if (av.is_err()) return av.error();
                    const StringRef w = st.active_window();
                    if (i >= w.size()) {
                        return st.err_at(XmlErrorCode::UnexpectedEof, st.pos);
                    }
                    const char ch = w[i];
                    if (quote != '\0') {
                        if (ch == quote) quote = '\0';
                        ++i;
                        continue;
                    }
                    if (after_subset) {
                        if (is_xml_ws(ch)) {
                            ++i;
                            continue;
                        }
                        if (ch == '>') {
                            st.pos = i + 1u;
                            break;
                        }
                        return st.err_at(XmlErrorCode::InvalidSyntax, i);
                    }
                    if (w.size() - i >= 4u && w.substr(i, 4u) == "<!--") {
                        const auto ec = st.find_sub("-->", i + 4u);
                        if (ec.is_err()) return ec.error();
                        if (!ec.value().has_value()) return st.err_at(XmlErrorCode::UnexpectedEof, i);
                        const usize ce = *ec.value();
                        const StringRef cb = st.active_window().substr(i + 4u, ce - (i + 4u));
                        if (cb.find("--") != kInvalidIndex || (!cb.empty() && cb[cb.size() - 1u] == '-')) {
                            return st.err_at(XmlErrorCode::InvalidSyntax, i + 4u);
                        }
                        const auto nc = st.validate_and_normalize_raw(i + 4u, cb, false);
                        if (nc.is_err()) return nc.error();
                        i = ce + 3u;
                        continue;
                    }
                    if (w.size() - i >= 2u && w.substr(i, 2u) == "<?") {
                        const auto ep = st.find_sub("?>", i + 2u);
                        if (ep.is_err()) return ep.error();
                        if (!ep.value().has_value()) return st.err_at(XmlErrorCode::UnexpectedEof, i);
                        const usize pe = *ep.value();
                        const StringRef pinner = st.active_window().substr(i + 2u, pe - (i + 2u));
                        usize pt = 0u;
                        while (pt < pinner.size() && !is_xml_ws(pinner[pt])) ++pt;
                        const StringRef ptarget = pinner.substr(0u, pt);
                        if (ptarget.equals_ignore_ascii_case("xml") ||
                            !validate_xml_name(ptarget, st.options.resolve_namespaces, st.ascii_only) ||
                            (st.options.resolve_namespaces && ptarget.find(':') != kInvalidIndex)) {
                            return st.err_at(XmlErrorCode::InvalidName, i + 2u);
                        }
                        const auto np = st.validate_and_normalize_raw(i + 2u, pinner, false);
                        if (np.is_err()) return np.error();
                        i = pe + 2u;
                        continue;
                    }
                    if (w.size() - i >= 3u && w.substr(i, 3u) == "<![") {
                        return st.err_at(XmlErrorCode::InvalidSyntax, i);
                    }
                    if (ch == '"' || ch == '\'') {
                        quote = ch;
                        ++i;
                        continue;
                    }
                    if (ch == '[') {
                        if (bracket_depth == 0u && saw_subset) {
                            return st.err_at(XmlErrorCode::InvalidSyntax, i);
                        }
                        saw_subset = true;
                        ++bracket_depth;
                        ++i;
                        continue;
                    }
                    if (ch == ']') {
                        if (bracket_depth == 0u) return st.err_at(XmlErrorCode::InvalidSyntax, i);
                        --bracket_depth;
                        if (bracket_depth == 0u) after_subset = true;
                        ++i;
                        continue;
                    }
                    if (ch == '%' || (w.size() - i >= 8u && w.substr(i, 8u) == "<!ENTITY")) {
                        return st.err_at(XmlErrorCode::DoctypeDisallowed, i);
                    }
                    if (bracket_depth == 0u &&
                        ((w.size() - i >= 6u && (w.substr(i, 6u) == "SYSTEM" || w.substr(i, 6u) == "PUBLIC") &&
                          (i + 6u >= w.size() || is_xml_ws(w[i + 6u]))))) {
                        return st.err_at(XmlErrorCode::DoctypeDisallowed, i);
                    }
                    if (ch == '>' && bracket_depth == 0u) {
                        st.pos = i + 1u;
                        break;
                    }
                    ++i;
                }
                continue;
            }

            return st.err_at(XmlErrorCode::InvalidSyntax, st.pos);
        }

        // 2. Processing instruction or XML declaration `<?target data?>`
        if (c1 == '?') {
            const auto end_pi = st.find_sub("?>", st.pos + 2u);
            if (end_pi.is_err()) return end_pi.error();
            if (!end_pi.value().has_value()) {
                return st.err_at(XmlErrorCode::UnexpectedEof, st.pos);
            }
            const usize pi_end = *end_pi.value();
            const StringRef inner = st.active_window().substr(st.pos + 2u, pi_end - (st.pos + 2u));
            usize t_end = 0u;
            while (t_end < inner.size() && !is_xml_ws(inner[t_end])) {
                ++t_end;
            }
            const StringRef target = inner.substr(0u, t_end);
            if (!validate_xml_name(target, st.options.resolve_namespaces, st.ascii_only) ||
                (st.options.resolve_namespaces && target.find(':') != kInvalidIndex)) {
                return st.err_at(XmlErrorCode::InvalidName, st.pos + 2u);
            }
            usize d_start = t_end;
            while (d_start < inner.size() && is_xml_ws(inner[d_start])) {
                ++d_start;
            }
            const bool had_ws_after_target = (d_start > t_end);
            if (t_end < inner.size() && !had_ws_after_target) {
                return st.err_at(XmlErrorCode::InvalidSyntax, st.pos + 2u + t_end);
            }
            const StringRef data = inner.substr(d_start);

            if (target.equals_ignore_ascii_case("xml")) {
                if (target != "xml" || !was_allow_xml_decl) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, st.pos);
                }
                const XmlErrorCode decl_rc = validate_xml_declaration_data(
                    data, had_ws_after_target, st.had_utf8_bom, st.ascii_only);
                if (decl_rc != XmlErrorCode::Ok) {
                    return st.err_at(decl_rc, st.pos);
                }
                st.pos = pi_end + 2u;
                continue;
            }

            const auto norm_pi = st.validate_and_normalize_raw(
                st.pos + 2u + d_start, data, st.options.preserve_processing_instructions);
            if (norm_pi.is_err()) return norm_pi.error();

            st.pos = pi_end + 2u;
            if (!st.options.preserve_processing_instructions) {
                continue;
            }
            XmlEvent ev{};
            ev.kind = EventKind::ProcessingInstruction;
            ev.qname = st.in_memory ? target : copy_to_arena(st.event_arena, target);
            ev.local_name = ev.qname;
            ev.text = norm_pi.value();
            ev.depth = as<u32>(st.open_elems.size());
            ev.offset = st.abs_offset(ev_rel_off);
            return ev;
        }

        // 3. Closing tag `</name>`
        if (c1 == '/') {
            const auto gt_res = st.find_tag_end(st.pos);
            if (gt_res.is_err()) return gt_res.error();
            const usize gt_pos = gt_res.value();
            const StringRef tag_inner = st.active_window().substr(st.pos + 2u, gt_pos - (st.pos + 2u));
            usize n_end = 0u;
            while (n_end < tag_inner.size() && !is_xml_ws(tag_inner[n_end])) {
                ++n_end;
            }
            const StringRef close_qname = tag_inner.substr(0u, n_end);
            for (usize k = n_end; k < tag_inner.size(); ++k) {
                if (!is_xml_ws(tag_inner[k])) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, st.pos + 2u + k);
                }
            }
            if (st.open_elems.empty()) {
                return st.err_at(XmlErrorCode::MismatchedClosingTag, st.pos);
            }
            const usize top_idx = st.open_elems.size() - 1u;
            const detail::OpenElem& top = st.open_elems[top_idx];
            if (top.qname.as_ref() != close_qname) {
                return st.err_at(XmlErrorCode::MismatchedClosingTag, st.pos);
            }

            XmlEvent ev{};
            ev.kind = EventKind::EndElement;
            ev.qname = copy_to_arena(st.event_arena, top.qname.as_ref());
            ev.prefix = copy_to_arena(st.event_arena, top.prefix.as_ref());
            ev.local_name = copy_to_arena(st.event_arena, top.local_name.as_ref());
            ev.namespace_uri = copy_to_arena(st.event_arena, top.ns_uri.as_ref());
            ev.depth = as<u32>(top_idx);
            ev.offset = st.abs_offset(ev_rel_off);
            const usize mark = top.ns_mark;
            st.open_elems.pop_back();
            while (st.ns_stack.size() > mark) {
                st.ns_stack.pop_back();
            }
            st.pos = gt_pos + 1u;
            if (st.open_elems.empty()) {
                st.root_closed = true;
            }
            return ev;
        }

        // 4. Opening tag `<name attr="val" ...>` or `<name .../>`
        if (st.root_closed) {
            return st.err_at(XmlErrorCode::MultipleRoots, st.pos);
        }
        if (st.open_elems.size() >= st.options.max_depth) {
            return st.err_at(XmlErrorCode::MaxDepthExceeded, st.pos);
        }

        const auto gt_res = st.find_tag_end(st.pos);
        if (gt_res.is_err()) return gt_res.error();
        const usize gt_pos = gt_res.value();
        const StringRef win = st.active_window();

        usize cur = st.pos + 1u;
        const usize name_start = cur;
        while (cur < gt_pos && !is_xml_ws(win[cur]) && win[cur] != '/') {
            ++cur;
        }
        const StringRef elem_qname_raw = win.substr(name_start, cur - name_start);
        if (!validate_xml_name(elem_qname_raw, st.options.resolve_namespaces, st.ascii_only)) {
            return st.err_at(XmlErrorCode::InvalidName, name_start);
        }

        st.raw_attrs.clear();
        Array<detail::RawAttr>& raw_attrs = st.raw_attrs;
        bool self_closing = false;

        while (cur < gt_pos) {
            const bool had_ws = is_xml_ws(win[cur]);
            while (cur < gt_pos && is_xml_ws(win[cur])) {
                ++cur;
            }
            if (cur >= gt_pos) break;
            if (win[cur] == '/') {
                if (cur + 1u != gt_pos) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, cur);
                }
                self_closing = true;
                break;
            }
            if (!had_ws) {
                return st.err_at(XmlErrorCode::InvalidSyntax, cur);
            }
            if (raw_attrs.size() >= st.options.max_attributes) {
                return st.err_at(XmlErrorCode::MaxAttributesExceeded, cur);
            }

            const usize an_start = cur;
            while (cur < gt_pos && !is_xml_ws(win[cur]) && win[cur] != '=' && win[cur] != '/') {
                ++cur;
            }
            const StringRef attr_qname_raw = win.substr(an_start, cur - an_start);
            if (!validate_xml_name(attr_qname_raw, st.options.resolve_namespaces, st.ascii_only)) {
                return st.err_at(XmlErrorCode::InvalidName, an_start);
            }

            // Duplicate raw QName check
            for (usize d = 0u; d < raw_attrs.size(); ++d) {
                if (raw_attrs[d].qname == attr_qname_raw) {
                    return st.err_at(XmlErrorCode::DuplicateAttribute, an_start);
                }
            }

            while (cur < gt_pos && is_xml_ws(win[cur])) {
                ++cur;
            }
            if (cur >= gt_pos || win[cur] != '=') {
                return st.err_at(XmlErrorCode::InvalidSyntax, cur);
            }
            ++cur;
            while (cur < gt_pos && is_xml_ws(win[cur])) {
                ++cur;
            }
            if (cur >= gt_pos || (win[cur] != '"' && win[cur] != '\'')) {
                return st.err_at(XmlErrorCode::InvalidSyntax, cur);
            }
            const char q = win[cur++];
            const usize val_start = cur;
            while (cur < gt_pos && win[cur] != q) {
                ++cur;
            }
            if (cur >= gt_pos) {
                return st.err_at(XmlErrorCode::UnexpectedEof, val_start);
            }
            const StringRef val_raw = win.substr(val_start, cur - val_start);
            ++cur;

            const auto unesc_v = st.unescape_slice(val_start, val_raw, true);
            if (unesc_v.is_err()) return unesc_v.error();

            raw_attrs.push_back(detail::RawAttr{
                st.in_memory ? attr_qname_raw : copy_to_arena(st.event_arena, attr_qname_raw),
                unesc_v.value(),
                an_start
            });
        }

        const usize ns_mark = st.ns_stack.size();
        bool elem_preserve_ws = st.current_preserve_ws();

        st.user_attrs.clear();
        st.decl_attrs.clear();
        Array<XmlAttrView>& user_attrs = st.user_attrs;
        Array<XmlAttrView>& decl_attrs = st.decl_attrs;

        // First pass over attributes: extract `xmlns` declarations and `xml:space`.
        for (usize i = 0u; i < raw_attrs.size(); ++i) {
            const detail::RawAttr& ra = raw_attrs[i];
            if (ra.qname == "xml:space") {
                if (ra.value == "preserve") {
                    elem_preserve_ws = true;
                } else if (ra.value == "default") {
                    elem_preserve_ws = st.options.preserve_whitespace;
                }
            }
            if (!st.options.resolve_namespaces) continue;

            if (ra.qname == "xmlns") {
                if (ra.value == kXmlNamespaceUri || ra.value == kXmlnsNamespaceUri) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, ra.offset);
                }
                detail::NsBinding b(st.alloc);
                b.uri.assign(ra.value);
                st.ns_stack.push_back(keel::move(b));
                decl_attrs.push_back(XmlAttrView{ra.qname, StringRef{}, ra.qname, kXmlnsNamespaceUri, ra.value});
            } else if (ra.qname.starts_with("xmlns:")) {
                const StringRef pfx = ra.qname.substr(6u);
                if (pfx.empty() || pfx == "xmlns" || ra.value.empty()) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, ra.offset);
                }
                if (pfx == "xml" && ra.value != kXmlNamespaceUri) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, ra.offset);
                }
                if (pfx != "xml" && (ra.value == kXmlNamespaceUri || ra.value == kXmlnsNamespaceUri)) {
                    return st.err_at(XmlErrorCode::InvalidSyntax, ra.offset);
                }
                detail::NsBinding b(st.alloc);
                b.prefix.assign(pfx);
                b.uri.assign(ra.value);
                st.ns_stack.push_back(keel::move(b));
                decl_attrs.push_back(XmlAttrView{ra.qname, "xmlns", pfx, kXmlnsNamespaceUri, ra.value});
            }
        }

        // Resolve element QName
        const StringRef elem_qname = st.in_memory ? elem_qname_raw : copy_to_arena(st.event_arena, elem_qname_raw);
        StringRef elem_prefix{};
        StringRef elem_local{};
        if (st.options.resolve_namespaces) {
            split_qname(elem_qname, elem_prefix, elem_local);
        } else {
            elem_local = elem_qname;
        }

        StringRef elem_ns{};
        if (st.options.resolve_namespaces) {
            if (elem_prefix == "xmlns") {
                while (st.ns_stack.size() > ns_mark) st.ns_stack.pop_back();
                return st.err_at(XmlErrorCode::InvalidName, name_start);
            }
            const auto ns_opt = st.resolve_prefix(elem_prefix);
            if (!ns_opt.has_value()) {
                while (st.ns_stack.size() > ns_mark) st.ns_stack.pop_back();
                return st.err_at(XmlErrorCode::UnboundNamespacePrefix, name_start);
            }
            elem_ns = copy_to_arena(st.event_arena, *ns_opt);
        }

        // Second pass over attributes: resolve non-xmlns attributes & reject duplicate (ns_uri, local_name).
        for (usize i = 0u; i < raw_attrs.size(); ++i) {
            const detail::RawAttr& ra = raw_attrs[i];
            if (st.options.resolve_namespaces && (ra.qname == "xmlns" || ra.qname.starts_with("xmlns:"))) {
                continue;
            }
            StringRef apfx{};
            StringRef aloc{};
            StringRef ans{};
            if (st.options.resolve_namespaces) {
                split_qname(ra.qname, apfx, aloc);
                // Per XML Namespaces 1.0 §6.2, unprefixed attributes DO NOT inherit the default namespace!
                if (!apfx.empty()) {
                    const auto ns_opt = st.resolve_prefix(apfx);
                    if (!ns_opt.has_value()) {
                        while (st.ns_stack.size() > ns_mark) st.ns_stack.pop_back();
                        return st.err_at(XmlErrorCode::UnboundNamespacePrefix, ra.offset);
                    }
                    ans = copy_to_arena(st.event_arena, *ns_opt);
                }
                for (usize d = 0u; d < user_attrs.size(); ++d) {
                    if (!ans.empty() && user_attrs[d].namespace_uri == ans && user_attrs[d].local_name == aloc) {
                        while (st.ns_stack.size() > ns_mark) st.ns_stack.pop_back();
                        return st.err_at(XmlErrorCode::DuplicateAttribute, ra.offset);
                    }
                }
            } else {
                aloc = ra.qname;
            }
            user_attrs.push_back(XmlAttrView{ra.qname, apfx, aloc, ans, ra.value});
        }

        XmlAttrView* out_attrs = nullptr;
        if (!user_attrs.empty()) {
            out_attrs = st.event_arena.alloc_array<XmlAttrView>(user_attrs.size());
            for (usize i = 0u; i < user_attrs.size(); ++i) out_attrs[i] = user_attrs[i];
        }
        XmlAttrView* out_decls = nullptr;
        if (!decl_attrs.empty()) {
            out_decls = st.event_arena.alloc_array<XmlAttrView>(decl_attrs.size());
            for (usize i = 0u; i < decl_attrs.size(); ++i) out_decls[i] = decl_attrs[i];
        }

        const u32 cur_depth = as<u32>(st.open_elems.size());
        detail::OpenElem oe(st.alloc);
        oe.qname.assign(elem_qname);
        oe.prefix.assign(elem_prefix);
        oe.local_name.assign(elem_local);
        oe.ns_uri.assign(elem_ns);
        oe.ns_mark = ns_mark;
        oe.preserve_ws = elem_preserve_ws;
        st.open_elems.push_back(keel::move(oe));

        st.saw_root = true;
        st.pending_self_close = self_closing;
        st.pos = gt_pos + 1u;

        XmlEvent ev{};
        ev.kind = EventKind::StartElement;
        ev.qname = elem_qname;
        ev.prefix = elem_prefix;
        ev.local_name = elem_local;
        ev.namespace_uri = elem_ns;
        ev.attrs = ArrayRef<XmlAttrView>(out_attrs, user_attrs.size());
        ev.ns_decls = ArrayRef<XmlAttrView>(out_decls, decl_attrs.size());
        ev.depth = cur_depth;
        ev.offset = st.abs_offset(ev_rel_off);
        ev.self_closing = self_closing;
        return ev;
    }
}

Result<void, XmlError> XmlReader::skip_element() {
    if (!m_state || m_state->open_elems.empty()) {
        return XmlError(XmlErrorCode::InvalidSyntax);
    }
    const u32 target_depth = as<u32>(m_state->open_elems.size() - 1u);
    for (;;) {
        const auto ev_res = next();
        if (ev_res.is_err()) return ev_res.error();
        const XmlEvent& ev = ev_res.value();
        if (ev.kind == EventKind::EndElement && ev.depth == target_depth) {
            return {};
        }
        if (ev.kind == EventKind::Eof) {
            return XmlError(XmlErrorCode::UnexpectedEof);
        }
    }
}

Result<String, XmlError> XmlReader::read_inner_xml(Allocator* alloc) {
    if (!m_state || m_state->open_elems.empty()) {
        return XmlError(XmlErrorCode::InvalidSyntax);
    }
    Allocator* mr = alloc ? alloc : m_state->alloc;
    const u32 target_depth = as<u32>(m_state->open_elems.size() - 1u);
    String out(mr);
    XmlWriter writer(out, WriteOptions::compact());

    for (;;) {
        const auto ev_res = next();
        if (ev_res.is_err()) return ev_res.error();
        const XmlEvent& ev = ev_res.value();
        if (ev.kind == EventKind::EndElement && ev.depth == target_depth) {
            const Error fe = writer.finish();
            if (fe.is_err()) return XmlError(XmlErrorCode::IoError, bytes_consumed(), 1u, 1u, fe.os_error);
            return out;
        }
        switch (ev.kind) {
        case EventKind::StartElement:
            if (ev.prefix.empty() || !ev.namespace_uri.empty()) {
                writer.start_element_ns(ev.prefix, ev.local_name, ev.namespace_uri);
            } else {
                writer.start_element(ev.qname);
            }
            for (usize i = 0u; i < ev.ns_decls.size(); ++i) {
                const XmlAttrView& d = ev.ns_decls[i];
                const StringRef dpfx = (d.qname == "xmlns") ? StringRef{} : d.local_name;
                writer.declare_ns(dpfx, d.value);
            }
            for (usize i = 0u; i < ev.attrs.size(); ++i) {
                const XmlAttrView& a = ev.attrs[i];
                if (!a.prefix.empty() && !a.namespace_uri.empty()) {
                    writer.attr_ns(a.prefix, a.local_name, a.namespace_uri, a.value);
                } else {
                    writer.attr(a.qname, a.value);
                }
            }
            break;
        case EventKind::EndElement:
            writer.end_element();
            break;
        case EventKind::Text:
            writer.text(ev.text);
            break;
        case EventKind::CData:
            writer.cdata(ev.text);
            break;
        case EventKind::Comment:
            writer.comment(ev.text);
            break;
        case EventKind::ProcessingInstruction:
            writer.pi(ev.qname, ev.text);
            break;
        case EventKind::XmlDeclaration:
            break;
        case EventKind::Eof:
            return XmlError(XmlErrorCode::UnexpectedEof);
        }
    }
}

} // namespace keel::xml
