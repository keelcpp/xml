#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/memory.h"
#include "keel/ref.h"
#include "keel/small_array.h"
#include "keel/string.h"
#include "keel/xml/document.h"
#include "keel/xml/node.h"
#include "keel/xml/options.h"

namespace keel::xml {

// Streaming output sink allowing `XmlWriter` to stream directly into sockets, chunked HTTP bodies, or files
// with bounded inline batching and sticky `Error` propagation.
struct XmlStreamSink {
    void* ctx = nullptr;
    Error (*write_fn)(void* ctx, StringRef chunk) = nullptr;
};

void escape_xml_text_into(StringRef text, String& out);
void escape_xml_attr_into(StringRef value, String& out);

class XmlWriter {
public:
    explicit XmlWriter(String& out, WriteOptions options = {}) noexcept;
    explicit XmlWriter(XmlStreamSink sink, WriteOptions options = {}, Allocator* alloc = nullptr) noexcept;
    ~XmlWriter() noexcept = default;

    XmlWriter(const XmlWriter&) = delete;
    XmlWriter& operator=(const XmlWriter&) = delete;

    void write_declaration(StringRef version = "1.0", StringRef encoding = "UTF-8");

    void start_element(StringRef qname);
    void start_element_ns(StringRef prefix, StringRef local_name, StringRef ns_uri);

    // Declares `xmlns="ns_uri"` (when `prefix` is empty) or `xmlns:prefix="ns_uri"` on the currently open start tag.
    void declare_ns(StringRef prefix, StringRef ns_uri);

    void attr(StringRef qname, StringRef value);
    void attr_ns(StringRef prefix, StringRef local_name, StringRef ns_uri, StringRef value);
    void attr_bool(StringRef qname, bool value);
    void attr_i64(StringRef qname, i64 value);
    void attr_u64(StringRef qname, u64 value);
    void attr_f64(StringRef qname, f64 value);

    void text(StringRef value);
    void text_bool(bool value);
    void text_i64(i64 value);
    void text_u64(u64 value);
    void text_f64(f64 value);

    void cdata(StringRef value);
    void comment(StringRef value);
    void pi(StringRef target, StringRef data);
    void raw_xml(StringRef raw);

    void end_element();

    void empty_element(StringRef qname);
    void empty_element_ns(StringRef prefix, StringRef local_name, StringRef ns_uri);
    void element_text(StringRef qname, StringRef value);
    void element_text_ns(StringRef prefix, StringRef local_name, StringRef ns_uri, StringRef value);

    void write_node(NodeView view);
    void write_node(const Node& node);

    [[nodiscard]] Error flush();
    [[nodiscard]] Error finish();

    [[nodiscard]] constexpr Error error() const noexcept { return m_err; }
    [[nodiscard]] constexpr bool has_error() const noexcept { return m_err.is_err(); }
    [[nodiscard]] constexpr const WriteOptions& options() const noexcept { return m_options; }

private:
    struct ElemScope {
        String qname;
        usize ns_mark = 0u;
        bool tag_open = true;
        bool has_element_child = false;
        bool has_text_child = false;

        explicit ElemScope(Allocator* alloc) noexcept : qname(alloc) {}
    };

    struct NsBinding {
        String prefix;
        String uri;

        explicit NsBinding(Allocator* alloc) noexcept : prefix(alloc), uri(alloc) {}
    };

    void put_raw(StringRef s);
    void put_char(char c);
    void put_escaped_text(StringRef s);
    void put_escaped_attr(StringRef s);
    void write_indent(usize depth);
    void close_open_start_tag(bool self_close);
    [[nodiscard]] bool is_ns_bound(StringRef prefix, StringRef ns_uri) const noexcept;

    static constexpr usize kInlineBufCap = 4096u;

    Allocator* m_alloc = nullptr;
    String* m_str_out = nullptr;
    XmlStreamSink m_sink{};
    WriteOptions m_options{};
    Error m_err = Error::ok();
    SmallArray<ElemScope, 32u> m_scopes;
    SmallArray<NsBinding, 16u> m_ns_stack;
    char m_buf[kInlineBufCap]{};
    usize m_buf_len = 0u;
    bool m_wrote_anything = false;
};

void write_to(NodeView view, String& out, WriteOptions options = {});
[[nodiscard]] String to_string(NodeView view, WriteOptions options = {}, Allocator* alloc = nullptr);

void write_to(const Node& node, String& out, WriteOptions options = {});
[[nodiscard]] String to_string(const Node& node, WriteOptions options = {}, Allocator* alloc = nullptr);

[[nodiscard]] Error write_file(StringRef path, NodeView view, WriteOptions options = {}) noexcept;
[[nodiscard]] Error write_file_atomic(StringRef path, NodeView view, WriteOptions options = {}) noexcept;

[[nodiscard]] Error write_file(StringRef path, const Node& node, WriteOptions options = {}) noexcept;
[[nodiscard]] Error write_file_atomic(StringRef path, const Node& node, WriteOptions options = {}) noexcept;

} // namespace keel::xml
