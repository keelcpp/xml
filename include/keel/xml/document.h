#pragma once

#include "keel/arena.h"
#include "keel/core.h"
#include "keel/number.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"
#include "keel/xml/error.h"
#include "keel/xml/options.h"

namespace keel::xml {

class NodeView;
class ElementRange;
class ElementNsRange;

struct AttrView {
    StringRef qname{};
    StringRef prefix{};
    StringRef local_name{};
    StringRef namespace_uri{};
    StringRef value{};

    [[nodiscard]] constexpr bool operator==(const AttrView&) const noexcept = default;
};

namespace detail {

struct NodeData {
    NodeKind kind = NodeKind::Absent;
    u8 flags = 0u;
    u16 reserved = 0u;
    u32 offset = 0u;
    StringRef qname{};
    StringRef prefix{};
    StringRef local_name{};
    StringRef namespace_uri{};
    StringRef text{};
    const AttrView* attrs = nullptr;
    const AttrView* ns_decls = nullptr;
    const NodeData* children = nullptr;
    u32 attr_count = 0u;
    u32 ns_decl_count = 0u;
    u32 child_count = 0u;
    u32 pad = 0u;
};

[[nodiscard]] constexpr StringRef trim_xml_ws(StringRef s) noexcept {
    usize b = 0u;
    usize e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) {
        ++b;
    }
    while (e > b && (s[e - 1u] == ' ' || s[e - 1u] == '\t' || s[e - 1u] == '\r' || s[e - 1u] == '\n')) {
        --e;
    }
    return s.substr(b, e - b);
}

} // namespace detail

class ChildRange {
public:
    class Iterator {
    public:
        constexpr Iterator() noexcept = default;
        explicit constexpr Iterator(const detail::NodeData* ptr) noexcept : m_ptr(ptr) {}

        [[nodiscard]] constexpr NodeView operator*() const noexcept;
        constexpr Iterator& operator++() noexcept {
            ++m_ptr;
            return *this;
        }
        constexpr Iterator operator++(i32) noexcept {
            Iterator tmp = *this;
            ++m_ptr;
            return tmp;
        }
        [[nodiscard]] constexpr bool operator==(const Iterator&) const noexcept = default;

    private:
        const detail::NodeData* m_ptr = nullptr;
    };

    constexpr ChildRange() noexcept = default;
    constexpr ChildRange(const detail::NodeData* ptr, usize count) noexcept : m_ptr(ptr), m_count(count) {}

    [[nodiscard]] constexpr usize size() const noexcept { return m_count; }
    [[nodiscard]] constexpr bool empty() const noexcept { return m_count == 0u; }
    [[nodiscard]] constexpr NodeView operator[](usize index) const noexcept;
    [[nodiscard]] constexpr Iterator begin() const noexcept { return Iterator(m_ptr); }
    [[nodiscard]] constexpr Iterator end() const noexcept { return Iterator(m_ptr + m_count); }

private:
    const detail::NodeData* m_ptr = nullptr;
    usize m_count = 0u;
};

class NodeView {
public:
    constexpr NodeView() noexcept = default;
    explicit constexpr NodeView(const detail::NodeData* node) noexcept : m_node(node) {}

    [[nodiscard]] constexpr bool exists() const noexcept { return m_node != nullptr && m_node->kind != NodeKind::Absent; }
    [[nodiscard]] constexpr bool is_absent() const noexcept { return !exists(); }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return exists(); }

    [[nodiscard]] constexpr NodeKind kind() const noexcept { return m_node ? m_node->kind : NodeKind::Absent; }
    [[nodiscard]] constexpr usize source_offset() const noexcept { return m_node ? as<usize>(m_node->offset) : 0u; }

    [[nodiscard]] constexpr bool is_element() const noexcept { return kind() == NodeKind::Element; }
    [[nodiscard]] constexpr bool is_text() const noexcept { return kind() == NodeKind::Text; }
    [[nodiscard]] constexpr bool is_cdata() const noexcept { return kind() == NodeKind::CData; }
    [[nodiscard]] constexpr bool is_comment() const noexcept { return kind() == NodeKind::Comment; }
    [[nodiscard]] constexpr bool is_pi() const noexcept { return kind() == NodeKind::ProcessingInstruction; }

    [[nodiscard]] constexpr StringRef qname() const noexcept { return m_node ? m_node->qname : StringRef{}; }
    [[nodiscard]] constexpr StringRef prefix() const noexcept { return m_node ? m_node->prefix : StringRef{}; }
    [[nodiscard]] constexpr StringRef local_name() const noexcept { return m_node ? m_node->local_name : StringRef{}; }
    [[nodiscard]] constexpr StringRef namespace_uri() const noexcept { return m_node ? m_node->namespace_uri : StringRef{}; }

    [[nodiscard]] constexpr bool has_name(StringRef local_or_qname) const noexcept {
        return is_element() && (m_node->local_name == local_or_qname || m_node->qname == local_or_qname);
    }

    [[nodiscard]] constexpr bool has_name_ns(StringRef ns_uri, StringRef local) const noexcept {
        return is_element() && m_node->namespace_uri == ns_uri && m_node->local_name == local;
    }

    // Attributes
    [[nodiscard]] constexpr usize attr_count() const noexcept { return m_node ? as<usize>(m_node->attr_count) : 0u; }
    [[nodiscard]] constexpr ArrayRef<AttrView> attrs() const noexcept {
        return m_node ? ArrayRef<AttrView>(m_node->attrs, m_node->attr_count) : ArrayRef<AttrView>{};
    }
    [[nodiscard]] constexpr ArrayRef<AttrView> ns_decls() const noexcept {
        return m_node ? ArrayRef<AttrView>(m_node->ns_decls, m_node->ns_decl_count) : ArrayRef<AttrView>{};
    }

    [[nodiscard]] Optional<StringRef> attr(StringRef local_or_qname) const noexcept;
    [[nodiscard]] Optional<StringRef> attr_ns(StringRef ns_uri, StringRef local) const noexcept;

    [[nodiscard]] StringRef attr_or(StringRef local_or_qname, StringRef fallback = {}) const noexcept {
        return attr(local_or_qname).value_or(fallback);
    }
    [[nodiscard]] StringRef attr_ns_or(StringRef ns_uri, StringRef local, StringRef fallback = {}) const noexcept {
        return attr_ns(ns_uri, local).value_or(fallback);
    }

    // Children navigation (safe on absent NodeView)
    [[nodiscard]] constexpr usize child_count() const noexcept { return m_node ? as<usize>(m_node->child_count) : 0u; }
    [[nodiscard]] constexpr bool empty() const noexcept { return child_count() == 0u; }
    [[nodiscard]] constexpr ChildRange children() const noexcept {
        return m_node ? ChildRange(m_node->children, m_node->child_count) : ChildRange{};
    }
    [[nodiscard]] constexpr NodeView operator[](usize index) const noexcept {
        return (m_node && index < m_node->child_count) ? NodeView(m_node->children + index) : NodeView{};
    }

    [[nodiscard]] NodeView child(StringRef local_or_qname) const noexcept;
    [[nodiscard]] NodeView child_ns(StringRef ns_uri, StringRef local) const noexcept;
    [[nodiscard]] NodeView operator[](StringRef local_or_qname) const noexcept { return child(local_or_qname); }

    [[nodiscard]] constexpr ElementRange elements() const noexcept;
    [[nodiscard]] constexpr ElementNsRange elements_ns(StringRef ns_uri, StringRef local = {}) const noexcept;

    // Text & typed scalar accessors (symmetric with keel::json::ValueView)
    [[nodiscard]] constexpr StringRef text() const noexcept { return m_node ? m_node->text : StringRef{}; }
    [[nodiscard]] StringRef inner_text(Arena& arena) const;
    [[nodiscard]] String inner_xml(Allocator* alloc = nullptr) const;

    [[nodiscard]] constexpr Optional<StringRef> as_str() const noexcept {
        if (!exists()) return kNullOpt;
        return m_node->text;
    }

    template <typename T>
    [[nodiscard]] Optional<T> parse_as() const noexcept {
        if (!exists()) return kNullOpt;
        const auto res = keel::ParseTraits<T>::parse(detail::trim_xml_ws(m_node->text));
        if (res.is_ok()) return res.value();
        return kNullOpt;
    }

    [[nodiscard]] Optional<bool> as_bool() const noexcept {
        if (!exists()) return kNullOpt;
        const auto res = keel::parse_bool(detail::trim_xml_ws(m_node->text));
        if (res.is_ok()) return res.value();
        return kNullOpt;
    }
    [[nodiscard]] Optional<i64> as_i64() const noexcept { return parse_as<i64>(); }
    [[nodiscard]] Optional<i32> as_i32() const noexcept { return parse_as<i32>(); }
    [[nodiscard]] Optional<u64> as_u64() const noexcept { return parse_as<u64>(); }
    [[nodiscard]] Optional<u32> as_u32() const noexcept { return parse_as<u32>(); }
    [[nodiscard]] Optional<f64> as_f64() const noexcept { return parse_as<f64>(); }
    [[nodiscard]] Optional<f32> as_f32() const noexcept { return parse_as<f32>(); }

    [[nodiscard]] constexpr StringRef str_or(StringRef fallback = {}) const noexcept {
        return as_str().value_or(fallback);
    }
    [[nodiscard]] bool bool_or(bool fallback = false) const noexcept { return as_bool().value_or(fallback); }
    [[nodiscard]] i64 i64_or(i64 fallback = 0) const noexcept { return as_i64().value_or(fallback); }
    [[nodiscard]] i32 i32_or(i32 fallback = 0) const noexcept { return as_i32().value_or(fallback); }
    [[nodiscard]] u64 u64_or(u64 fallback = 0u) const noexcept { return as_u64().value_or(fallback); }
    [[nodiscard]] u32 u32_or(u32 fallback = 0u) const noexcept { return as_u32().value_or(fallback); }
    [[nodiscard]] f64 f64_or(f64 fallback = 0.0) const noexcept { return as_f64().value_or(fallback); }
    [[nodiscard]] f32 f32_or(f32 fallback = 0.0f) const noexcept { return as_f32().value_or(fallback); }

    [[nodiscard]] constexpr const detail::NodeData* raw_node() const noexcept { return m_node; }

private:
    const detail::NodeData* m_node = nullptr;
};

constexpr NodeView ChildRange::Iterator::operator*() const noexcept { return NodeView(m_ptr); }
constexpr NodeView ChildRange::operator[](usize index) const noexcept {
    return index < m_count ? NodeView(m_ptr + index) : NodeView{};
}

class ElementRange {
public:
    class Iterator {
    public:
        constexpr Iterator() noexcept = default;
        constexpr Iterator(const detail::NodeData* cur, const detail::NodeData* end) noexcept
            : m_cur(cur), m_end(end) {
            advance_to_valid();
        }

        [[nodiscard]] constexpr NodeView operator*() const noexcept { return NodeView(m_cur); }
        constexpr Iterator& operator++() noexcept {
            ++m_cur;
            advance_to_valid();
            return *this;
        }
        [[nodiscard]] constexpr bool operator==(const Iterator& other) const noexcept {
            return m_cur == other.m_cur;
        }

    private:
        constexpr void advance_to_valid() noexcept {
            while (m_cur < m_end && m_cur->kind != NodeKind::Element) {
                ++m_cur;
            }
        }

        const detail::NodeData* m_cur = nullptr;
        const detail::NodeData* m_end = nullptr;
    };

    constexpr ElementRange() noexcept = default;
    constexpr ElementRange(const detail::NodeData* ptr, usize count) noexcept
        : m_begin(ptr), m_end(ptr ? (ptr + count) : nullptr) {}

    [[nodiscard]] constexpr Iterator begin() const noexcept { return Iterator(m_begin, m_end); }
    [[nodiscard]] constexpr Iterator end() const noexcept { return Iterator(m_end, m_end); }

private:
    const detail::NodeData* m_begin = nullptr;
    const detail::NodeData* m_end = nullptr;
};

class ElementNsRange {
public:
    class Iterator {
    public:
        constexpr Iterator() noexcept = default;
        constexpr Iterator(const detail::NodeData* cur, const detail::NodeData* end,
                           StringRef ns_uri, StringRef local) noexcept
            : m_cur(cur), m_end(end), m_ns(ns_uri), m_local(local) {
            advance_to_valid();
        }

        [[nodiscard]] constexpr NodeView operator*() const noexcept { return NodeView(m_cur); }
        constexpr Iterator& operator++() noexcept {
            ++m_cur;
            advance_to_valid();
            return *this;
        }
        [[nodiscard]] constexpr bool operator==(const Iterator& other) const noexcept {
            return m_cur == other.m_cur;
        }

    private:
        constexpr void advance_to_valid() noexcept {
            while (m_cur < m_end) {
                if (m_cur->kind == NodeKind::Element && m_cur->namespace_uri == m_ns &&
                    (m_local.empty() || m_cur->local_name == m_local)) {
                    break;
                }
                ++m_cur;
            }
        }

        const detail::NodeData* m_cur = nullptr;
        const detail::NodeData* m_end = nullptr;
        StringRef m_ns{};
        StringRef m_local{};
    };

    constexpr ElementNsRange() noexcept = default;
    constexpr ElementNsRange(const detail::NodeData* ptr, usize count, StringRef ns_uri, StringRef local) noexcept
        : m_begin(ptr), m_end(ptr ? (ptr + count) : nullptr), m_ns(ns_uri), m_local(local) {}

    [[nodiscard]] constexpr Iterator begin() const noexcept { return Iterator(m_begin, m_end, m_ns, m_local); }
    [[nodiscard]] constexpr Iterator end() const noexcept { return Iterator(m_end, m_end, m_ns, m_local); }

private:
    const detail::NodeData* m_begin = nullptr;
    const detail::NodeData* m_end = nullptr;
    StringRef m_ns{};
    StringRef m_local{};
};

constexpr ElementRange NodeView::elements() const noexcept {
    return m_node ? ElementRange(m_node->children, m_node->child_count) : ElementRange{};
}

constexpr ElementNsRange NodeView::elements_ns(StringRef ns_uri, StringRef local) const noexcept {
    return m_node ? ElementNsRange(m_node->children, m_node->child_count, ns_uri, local) : ElementNsRange{};
}

[[nodiscard]] bool operator==(NodeView lhs, NodeView rhs) noexcept;
[[nodiscard]] inline bool operator!=(NodeView lhs, NodeView rhs) noexcept { return !(lhs == rhs); }

class Document {
public:
    Document() noexcept = default;
    explicit Document(usize reserve_bytes, Allocator* upstream = nullptr) noexcept : m_arena(reserve_bytes, upstream) {}
    Document(Arena&& arena, detail::NodeData root_node) noexcept : m_arena(keel::move(arena)), m_root(root_node) {}

    Document(const Document&) = delete;
    Document& operator=(const Document&) = delete;

    Document(Document&& other) noexcept : m_arena(keel::move(other.m_arena)), m_root(other.m_root) {
        other.m_root = detail::NodeData{};
    }

    Document& operator=(Document&& other) noexcept {
        if (this != &other) {
            m_arena = keel::move(other.m_arena);
            m_root = other.m_root;
            other.m_root = detail::NodeData{};
        }
        return *this;
    }

    [[nodiscard]] NodeView root() const noexcept KEEL_LIFETIMEBOUND { return NodeView(&m_root); }
    [[nodiscard]] NodeView child(StringRef local_or_qname) const noexcept KEEL_LIFETIMEBOUND {
        return root().child(local_or_qname);
    }
    [[nodiscard]] NodeView child_ns(StringRef ns_uri, StringRef local) const noexcept KEEL_LIFETIMEBOUND {
        return root().child_ns(ns_uri, local);
    }

    [[nodiscard]] Arena& arena() noexcept { return m_arena; }
    [[nodiscard]] const Arena& arena() const noexcept { return m_arena; }

private:
    Arena m_arena;
    detail::NodeData m_root{};
};

[[nodiscard]] Result<Document, XmlError> parse(StringRef input, ParseOptions options = {},
                                               Allocator* upstream = nullptr);
[[nodiscard]] Result<NodeView, XmlError> parse_into(Arena& arena, StringRef input, ParseOptions options = {});
[[nodiscard]] Result<Document, XmlError> parse_file(StringRef path, ParseOptions options = {},
                                                    Allocator* upstream = nullptr);

} // namespace keel::xml
