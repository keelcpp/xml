#include "keel/xml/writer.h"

#include "keel/format.h"
#include "keel/fs.h"
#include "keel/io.h"
#include "keel/number.h"

namespace keel::xml {

void escape_xml_text_into(StringRef text, String& out) {
    out.reserve(out.size() + text.size());
    for (usize i = 0u; i < text.size(); ++i) {
        const char c = text[i];
        switch (c) {
        case '&':
            out.append("&amp;");
            break;
        case '<':
            out.append("&lt;");
            break;
        case '>':
            out.append("&gt;");
            break;
        case '\r':
            out.append("&#xD;");
            break;
        default:
            out.push_back(c);
            break;
        }
    }
}

void escape_xml_attr_into(StringRef value, String& out) {
    out.reserve(out.size() + value.size());
    for (usize i = 0u; i < value.size(); ++i) {
        const char c = value[i];
        switch (c) {
        case '&':
            out.append("&amp;");
            break;
        case '<':
            out.append("&lt;");
            break;
        case '>':
            out.append("&gt;");
            break;
        case '"':
            out.append("&quot;");
            break;
        case '\t':
            out.append("&#x9;");
            break;
        case '\n':
            out.append("&#xA;");
            break;
        case '\r':
            out.append("&#xD;");
            break;
        default:
            out.push_back(c);
            break;
        }
    }
}

XmlWriter::XmlWriter(String& out, WriteOptions options) noexcept
    : m_alloc(default_allocator()),
      m_str_out(&out),
      m_options(options),
      m_scopes(m_alloc),
      m_ns_stack(m_alloc) {
    if (m_options.write_declaration) {
        write_declaration();
    }
}

XmlWriter::XmlWriter(XmlStreamSink sink, WriteOptions options, Allocator* alloc) noexcept
    : m_alloc(alloc ? alloc : default_allocator()),
      m_sink(sink),
      m_options(options),
      m_scopes(m_alloc),
      m_ns_stack(m_alloc) {
    if (m_options.write_declaration) {
        write_declaration();
    }
}

void XmlWriter::put_raw(StringRef s) {
    if (s.empty() || m_err.is_err()) return;
    if (m_str_out) {
        m_str_out->append(s);
        return;
    }
    if (!m_sink.write_fn) {
        m_err = Error{ErrorCode::InvalidArgument, 0};
        return;
    }
    usize pos = 0u;
    while (pos < s.size()) {
        const usize space = kInlineBufCap - m_buf_len;
        const usize rem = s.size() - pos;
        if (m_buf_len == 0u && rem >= kInlineBufCap) {
            m_err = m_sink.write_fn(m_sink.ctx, s.substr(pos));
            return;
        }
        const usize take = rem < space ? rem : space;
        mem_copy(m_buf + m_buf_len, s.data() + pos, take);
        m_buf_len += take;
        pos += take;
        if (m_buf_len == kInlineBufCap) {
            const Error fe = flush();
            if (fe.is_err()) return;
        }
    }
}

void XmlWriter::put_char(char c) {
    if (m_err.is_err()) return;
    if (m_str_out) {
        m_str_out->push_back(c);
        return;
    }
    if (!m_sink.write_fn) {
        m_err = Error{ErrorCode::InvalidArgument, 0};
        return;
    }
    m_buf[m_buf_len++] = c;
    if (m_buf_len == kInlineBufCap) {
        keel::discard(flush());
    }
}

void XmlWriter::put_escaped_text(StringRef s) {
    usize clean_start = 0u;
    for (usize i = 0u; i < s.size(); ++i) {
        StringRef esc{};
        switch (s[i]) {
        case '&':  esc = "&amp;"; break;
        case '<':  esc = "&lt;";  break;
        case '>':  esc = "&gt;";  break;
        case '\r': esc = "&#xD;"; break;
        default:   break;
        }
        if (!esc.empty()) {
            if (i > clean_start) put_raw(s.substr(clean_start, i - clean_start));
            put_raw(esc);
            clean_start = i + 1u;
        }
    }
    if (clean_start < s.size()) {
        put_raw(s.substr(clean_start));
    }
}

void XmlWriter::put_escaped_attr(StringRef s) {
    usize clean_start = 0u;
    for (usize i = 0u; i < s.size(); ++i) {
        StringRef esc{};
        switch (s[i]) {
        case '&':  esc = "&amp;";  break;
        case '<':  esc = "&lt;";   break;
        case '>':  esc = "&gt;";   break;
        case '"':  esc = "&quot;"; break;
        case '\t': esc = "&#x9;";  break;
        case '\n': esc = "&#xA;";  break;
        case '\r': esc = "&#xD;";  break;
        default:   break;
        }
        if (!esc.empty()) {
            if (i > clean_start) put_raw(s.substr(clean_start, i - clean_start));
            put_raw(esc);
            clean_start = i + 1u;
        }
    }
    if (clean_start < s.size()) {
        put_raw(s.substr(clean_start));
    }
}

void XmlWriter::write_indent(usize depth) {
    const usize total = depth * as<usize>(m_options.indent_spaces);
    static constexpr StringRef kSpaces = "                                ";
    usize rem = total;
    while (rem > 0u) {
        const usize take = rem < kSpaces.size() ? rem : kSpaces.size();
        put_raw(kSpaces.substr(0u, take));
        rem -= take;
    }
}

void XmlWriter::close_open_start_tag(bool self_close) {
    if (m_scopes.empty()) return;
    ElemScope& top = m_scopes[m_scopes.size() - 1u];
    if (!top.tag_open) return;
    top.tag_open = false;
    if (self_close) {
        put_raw("/>");
    } else {
        put_char('>');
    }
}

bool XmlWriter::is_ns_bound(StringRef prefix, StringRef ns_uri) const noexcept {
    if (prefix == "xml" && ns_uri == kXmlNamespaceUri) return true;
    if (prefix == "xmlns" && ns_uri == kXmlnsNamespaceUri) return true;
    for (usize i = m_ns_stack.size(); i > 0u; --i) {
        const NsBinding& b = m_ns_stack[i - 1u];
        if (b.prefix.as_ref() == prefix) {
            return b.uri.as_ref() == ns_uri;
        }
    }
    return prefix.empty() && ns_uri.empty();
}

void XmlWriter::write_declaration(StringRef version, StringRef encoding) {
    if (m_wrote_anything) return;
    put_raw("<?xml version=\"");
    put_escaped_attr(version);
    put_raw("\" encoding=\"");
    put_escaped_attr(encoding);
    put_raw("\"?>");
    if (m_options.pretty) {
        put_char('\n');
    }
    m_wrote_anything = true;
}

void XmlWriter::start_element(StringRef qname) {
    if (!m_scopes.empty()) {
        ElemScope& parent = m_scopes[m_scopes.size() - 1u];
        close_open_start_tag(false);
        if (m_options.pretty && !parent.has_text_child) {
            put_char('\n');
            write_indent(m_scopes.size());
        }
        parent.has_element_child = true;
    } else if (m_wrote_anything && m_options.pretty) {
        // Already emitted newline after declaration or comment if pretty.
    }

    put_char('<');
    put_raw(qname);

    ElemScope sc(m_alloc);
    sc.qname.assign(qname);
    sc.ns_mark = m_ns_stack.size();
    sc.tag_open = true;
    m_scopes.push_back(keel::move(sc));
    m_wrote_anything = true;
}

void XmlWriter::start_element_ns(StringRef prefix, StringRef local_name, StringRef ns_uri) {
    if (prefix.empty()) {
        start_element(local_name);
    } else {
        SmallString<128u> qn(m_alloc);
        qn.append(prefix);
        qn.push_back(':');
        qn.append(local_name);
        start_element(qn.as_ref());
    }
    if (!is_ns_bound(prefix, ns_uri)) {
        declare_ns(prefix, ns_uri);
    }
}

void XmlWriter::declare_ns(StringRef prefix, StringRef ns_uri) {
    if (m_scopes.empty() || !m_scopes[m_scopes.size() - 1u].tag_open) return;
    if (is_ns_bound(prefix, ns_uri)) return;
    if (prefix.empty()) {
        put_raw(" xmlns=\"");
    } else {
        put_raw(" xmlns:");
        put_raw(prefix);
        put_raw("=\"");
    }
    put_escaped_attr(ns_uri);
    put_char('"');

    NsBinding b(m_alloc);
    b.prefix.assign(prefix);
    b.uri.assign(ns_uri);
    m_ns_stack.push_back(keel::move(b));
}

void XmlWriter::attr(StringRef qname, StringRef value) {
    if (m_scopes.empty() || !m_scopes[m_scopes.size() - 1u].tag_open) return;
    put_char(' ');
    put_raw(qname);
    put_raw("=\"");
    put_escaped_attr(value);
    put_char('"');
}

void XmlWriter::attr_ns(StringRef prefix, StringRef local_name, StringRef ns_uri, StringRef value) {
    if (!prefix.empty() && !ns_uri.empty() && !is_ns_bound(prefix, ns_uri)) {
        declare_ns(prefix, ns_uri);
    }
    if (prefix.empty()) {
        attr(local_name, value);
    } else {
        SmallString<128u> qn(m_alloc);
        qn.append(prefix);
        qn.push_back(':');
        qn.append(local_name);
        attr(qn.as_ref(), value);
    }
}

void XmlWriter::attr_bool(StringRef qname, bool value) {
    attr(qname, value ? StringRef("true") : StringRef("false"));
}

void XmlWriter::attr_i64(StringRef qname, i64 value) {
    char buf[32]{};
    attr(qname, format_i64_to(value, MutStringRef(buf, sizeof(buf))));
}

void XmlWriter::attr_u64(StringRef qname, u64 value) {
    char buf[32]{};
    attr(qname, format_u64_to(value, MutStringRef(buf, sizeof(buf))));
}

void XmlWriter::attr_f64(StringRef qname, f64 value) {
    char buf[64]{};
    attr(qname, format_f64_to(value, MutStringRef(buf, sizeof(buf))));
}

void XmlWriter::text(StringRef value) {
    if (value.empty()) return;
    if (!m_scopes.empty()) {
        close_open_start_tag(false);
        m_scopes[m_scopes.size() - 1u].has_text_child = true;
    }
    put_escaped_text(value);
    m_wrote_anything = true;
}

void XmlWriter::text_bool(bool value) { text(value ? StringRef("true") : StringRef("false")); }

void XmlWriter::text_i64(i64 value) {
    char buf[32]{};
    text(format_i64_to(value, MutStringRef(buf, sizeof(buf))));
}

void XmlWriter::text_u64(u64 value) {
    char buf[32]{};
    text(format_u64_to(value, MutStringRef(buf, sizeof(buf))));
}

void XmlWriter::text_f64(f64 value) {
    char buf[64]{};
    text(format_f64_to(value, MutStringRef(buf, sizeof(buf))));
}

void XmlWriter::cdata(StringRef value) {
    if (!m_scopes.empty()) {
        close_open_start_tag(false);
        m_scopes[m_scopes.size() - 1u].has_text_child = true;
    }
    usize pos = 0u;
    for (;;) {
        const usize found = value.find("]]>", pos);
        if (found == kInvalidIndex) {
            put_raw("<![CDATA[");
            put_raw(value.substr(pos));
            put_raw("]]>");
            break;
        }
        put_raw("<![CDATA[");
        put_raw(value.substr(pos, (found + 2u) - pos));
        put_raw("]]>");
        pos = found + 2u;
    }
    m_wrote_anything = true;
}

void XmlWriter::comment(StringRef value) {
    if (m_err.is_err()) return;
    // XML 1.0 §2.5 forbids `--` inside comments, trailing `-` before `-->`, and control bytes.
    if (value.find("--") != kInvalidIndex || (!value.empty() && value[value.size() - 1u] == '-')) {
        m_err = Error{ErrorCode::InvalidArgument, 0};
        return;
    }
    for (usize i = 0u; i < value.size(); ++i) {
        const u8 b = as<u8>(value[i]);
        if (b < 0x20u && b != 0x09u && b != 0x0Au && b != 0x0Du) {
            m_err = Error{ErrorCode::InvalidArgument, 0};
            return;
        }
    }
    if (!m_scopes.empty()) {
        ElemScope& parent = m_scopes[m_scopes.size() - 1u];
        close_open_start_tag(false);
        if (m_options.pretty && !parent.has_text_child) {
            put_char('\n');
            write_indent(m_scopes.size());
        }
        parent.has_element_child = true;
    }
    put_raw("<!--");
    put_raw(value);
    put_raw("-->");
    if (m_scopes.empty() && m_options.pretty) {
        put_char('\n');
    }
    m_wrote_anything = true;
}

void XmlWriter::pi(StringRef target, StringRef data) {
    if (m_err.is_err()) return;
    // XML 1.0 §2.6 forbids empty/reserved `xml` target, whitespace/`?`/`>` in target, and `?>` in data.
    if (target.empty() || target.equals_ignore_ascii_case("xml") || data.find("?>") != kInvalidIndex) {
        m_err = Error{ErrorCode::InvalidArgument, 0};
        return;
    }
    for (usize i = 0u; i < target.size(); ++i) {
        const char c = target[i];
        if (as<u8>(c) <= 0x20u || c == '?' || c == '>' || c == '<' || c == '/') {
            m_err = Error{ErrorCode::InvalidArgument, 0};
            return;
        }
    }
    for (usize i = 0u; i < data.size(); ++i) {
        const u8 b = as<u8>(data[i]);
        if (b < 0x20u && b != 0x09u && b != 0x0Au && b != 0x0Du) {
            m_err = Error{ErrorCode::InvalidArgument, 0};
            return;
        }
    }
    if (!m_scopes.empty()) {
        ElemScope& parent = m_scopes[m_scopes.size() - 1u];
        close_open_start_tag(false);
        if (m_options.pretty && !parent.has_text_child) {
            put_char('\n');
            write_indent(m_scopes.size());
        }
        parent.has_element_child = true;
    }
    put_raw("<?");
    put_raw(target);
    if (!data.empty()) {
        put_char(' ');
        put_raw(data);
    }
    put_raw("?>");
    if (m_scopes.empty() && m_options.pretty) {
        put_char('\n');
    }
    m_wrote_anything = true;
}

void XmlWriter::raw_xml(StringRef raw) {
    if (raw.empty()) return;
    if (!m_scopes.empty()) {
        close_open_start_tag(false);
        m_scopes[m_scopes.size() - 1u].has_text_child = true;
    }
    put_raw(raw);
    m_wrote_anything = true;
}

void XmlWriter::end_element() {
    if (m_scopes.empty()) return;
    const usize idx = m_scopes.size() - 1u;
    ElemScope& top = m_scopes[idx];
    if (top.tag_open && m_options.self_close_empty) {
        close_open_start_tag(true);
    } else {
        if (top.tag_open) {
            close_open_start_tag(false);
        } else if (m_options.pretty && top.has_element_child && !top.has_text_child) {
            put_char('\n');
            write_indent(idx);
        }
        put_raw("</");
        put_raw(top.qname.as_ref());
        put_char('>');
    }

    const usize mark = top.ns_mark;
    m_scopes.pop_back();
    while (m_ns_stack.size() > mark) {
        m_ns_stack.pop_back();
    }
}

void XmlWriter::empty_element(StringRef qname) {
    start_element(qname);
    end_element();
}

void XmlWriter::empty_element_ns(StringRef prefix, StringRef local_name, StringRef ns_uri) {
    start_element_ns(prefix, local_name, ns_uri);
    end_element();
}

void XmlWriter::element_text(StringRef qname, StringRef value) {
    start_element(qname);
    text(value);
    end_element();
}

void XmlWriter::element_text_ns(StringRef prefix, StringRef local_name, StringRef ns_uri, StringRef value) {
    start_element_ns(prefix, local_name, ns_uri);
    text(value);
    end_element();
}

void XmlWriter::write_node(NodeView view) {
    if (!view.exists()) return;
    switch (view.kind()) {
    case NodeKind::Absent:
        return;
    case NodeKind::Text:
        text(view.text());
        return;
    case NodeKind::CData:
        cdata(view.text());
        return;
    case NodeKind::Comment:
        comment(view.text());
        return;
    case NodeKind::ProcessingInstruction:
        pi(view.qname(), view.text());
        return;
    case NodeKind::Element: {
        if (view.prefix().empty() || !view.namespace_uri().empty()) {
            start_element_ns(view.prefix(), view.local_name(), view.namespace_uri());
        } else {
            start_element(view.qname());
        }
        const ArrayRef<AttrView> decls = view.ns_decls();
        for (usize i = 0u; i < decls.size(); ++i) {
            const StringRef dpfx = (decls[i].qname == "xmlns") ? StringRef{} : decls[i].local_name;
            declare_ns(dpfx, decls[i].value);
        }
        const ArrayRef<AttrView> av = view.attrs();
        for (usize i = 0u; i < av.size(); ++i) {
            if (!av[i].prefix.empty() && !av[i].namespace_uri.empty()) {
                attr_ns(av[i].prefix, av[i].local_name, av[i].namespace_uri, av[i].value);
            } else {
                attr(av[i].qname, av[i].value);
            }
        }
        for (usize i = 0u; i < view.child_count(); ++i) {
            write_node(view[i]);
        }
        end_element();
        return;
    }
    }
}

void XmlWriter::write_node(const Node& node) {
    if (!node.exists()) return;
    switch (node.kind()) {
    case NodeKind::Absent:
        return;
    case NodeKind::Text:
        text(node.text());
        return;
    case NodeKind::CData:
        cdata(node.text());
        return;
    case NodeKind::Comment:
        comment(node.text());
        return;
    case NodeKind::ProcessingInstruction:
        pi(node.qname(), node.text());
        return;
    case NodeKind::Element: {
        if (node.prefix().empty() || !node.namespace_uri().empty()) {
            start_element_ns(node.prefix(), node.local_name(), node.namespace_uri());
        } else {
            start_element(node.qname());
        }
        const ArrayRef<Attr> av = node.attrs();
        for (usize i = 0u; i < av.size(); ++i) {
            const StringRef pfx = av[i].prefix();
            if (!pfx.empty() && !av[i].namespace_uri.empty()) {
                attr_ns(pfx, av[i].local_name(), av[i].namespace_uri.as_ref(), av[i].value.as_ref());
            } else {
                attr(av[i].qname.as_ref(), av[i].value.as_ref());
            }
        }
        const ArrayRef<Node> ch = node.children();
        for (usize i = 0u; i < ch.size(); ++i) {
            write_node(ch[i]);
        }
        end_element();
        return;
    }
    }
}

Error XmlWriter::flush() {
    if (m_err.is_err()) return m_err;
    if (m_buf_len > 0u && m_sink.write_fn) {
        const usize n = m_buf_len;
        m_buf_len = 0u;
        m_err = m_sink.write_fn(m_sink.ctx, StringRef(m_buf, n));
    }
    return m_err;
}

Error XmlWriter::finish() {
    while (!m_scopes.empty()) {
        end_element();
    }
    if (m_options.trailing_newline && m_wrote_anything) {
        put_char('\n');
    }
    return flush();
}

void write_to(NodeView view, String& out, WriteOptions options) {
    XmlWriter writer(out, options);
    writer.write_node(view);
    keel::discard(writer.finish());
}

String to_string(NodeView view, WriteOptions options, Allocator* alloc) {
    String out(alloc ? alloc : default_allocator());
    write_to(view, out, options);
    return out;
}

void write_to(const Node& node, String& out, WriteOptions options) {
    XmlWriter writer(out, options);
    writer.write_node(node);
    keel::discard(writer.finish());
}

String to_string(const Node& node, WriteOptions options, Allocator* alloc) {
    String out(alloc ? alloc : default_allocator());
    write_to(node, out, options);
    return out;
}

Error write_file(StringRef path, NodeView view, WriteOptions options) noexcept {
    String content = to_string(view, options);
    return fs_write_file(path, ByteRef(reinterpret_cast<const u8*>(content.data()), content.size()));
}

Error write_file_atomic(StringRef path, NodeView view, WriteOptions options) noexcept {
    String content = to_string(view, options);
    return fs_write_file_atomic(path, ByteRef(reinterpret_cast<const u8*>(content.data()), content.size()));
}

Error write_file(StringRef path, const Node& node, WriteOptions options) noexcept {
    String content = to_string(node, options);
    return fs_write_file(path, ByteRef(reinterpret_cast<const u8*>(content.data()), content.size()));
}

Error write_file_atomic(StringRef path, const Node& node, WriteOptions options) noexcept {
    String content = to_string(node, options);
    return fs_write_file_atomic(path, ByteRef(reinterpret_cast<const u8*>(content.data()), content.size()));
}

} // namespace keel::xml
