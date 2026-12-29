#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/memory.h"
#include "keel/number.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"
#include "keel/xml/document.h"
#include "keel/xml/error.h"
#include "keel/xml/options.h"

namespace keel::xml {

struct Attr {
    String qname;
    String namespace_uri;
    String value;

    Attr() noexcept = default;
    explicit Attr(Allocator* alloc) noexcept : qname(alloc), namespace_uri(alloc), value(alloc) {}
    Attr(String&& qn, String&& ns, String&& val) noexcept
        : qname(keel::move(qn)), namespace_uri(keel::move(ns)), value(keel::move(val)) {}

    Attr(const Attr&) = delete;
    Attr& operator=(const Attr&) = delete;
    Attr(Attr&&) noexcept = default;
    Attr& operator=(Attr&&) noexcept = default;
    ~Attr() noexcept = default;

    [[nodiscard]] StringRef prefix() const noexcept KEEL_LIFETIMEBOUND {
        StringRef p{};
        StringRef l{};
        split_qname(qname.as_ref(), p, l);
        return p;
    }

    [[nodiscard]] StringRef local_name() const noexcept KEEL_LIFETIMEBOUND {
        StringRef p{};
        StringRef l{};
        split_qname(qname.as_ref(), p, l);
        return l;
    }

    [[nodiscard]] Attr clone(Allocator* alloc = nullptr) const {
        return Attr(qname.clone(alloc), namespace_uri.clone(alloc), value.clone(alloc));
    }
};

// Owned mutable XML DOM node (symmetric with keel::json::Value).
class Node {
public:
    Node() noexcept;
    explicit Node(Allocator* alloc) noexcept;

    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;
    Node(Node&& other) noexcept;
    Node& operator=(Node&& other) noexcept;
    ~Node() noexcept;

    [[nodiscard]] static Node element(StringRef qname, StringRef ns_uri = {}, Allocator* alloc = nullptr);
    [[nodiscard]] static Node text_node(StringRef text_val, Allocator* alloc = nullptr);
    [[nodiscard]] static Node cdata_node(StringRef cdata_val, Allocator* alloc = nullptr);
    [[nodiscard]] static Node comment_node(StringRef comment_val, Allocator* alloc = nullptr);
    [[nodiscard]] static Node pi_node(StringRef target, StringRef data, Allocator* alloc = nullptr);
    [[nodiscard]] static Node from_view(NodeView view, Allocator* alloc = nullptr);

    [[nodiscard]] Node clone(Allocator* alloc = nullptr) const;

    [[nodiscard]] constexpr NodeKind kind() const noexcept { return m_kind; }
    [[nodiscard]] constexpr bool exists() const noexcept { return m_kind != NodeKind::Absent; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return exists(); }
    [[nodiscard]] constexpr bool is_element() const noexcept { return m_kind == NodeKind::Element; }
    [[nodiscard]] constexpr bool is_text() const noexcept { return m_kind == NodeKind::Text; }
    [[nodiscard]] constexpr bool is_cdata() const noexcept { return m_kind == NodeKind::CData; }
    [[nodiscard]] constexpr bool is_comment() const noexcept { return m_kind == NodeKind::Comment; }
    [[nodiscard]] constexpr bool is_pi() const noexcept { return m_kind == NodeKind::ProcessingInstruction; }

    [[nodiscard]] StringRef qname() const noexcept KEEL_LIFETIMEBOUND { return m_qname.as_ref(); }
    [[nodiscard]] StringRef namespace_uri() const noexcept KEEL_LIFETIMEBOUND { return m_ns_uri.as_ref(); }
    [[nodiscard]] StringRef prefix() const noexcept KEEL_LIFETIMEBOUND {
        StringRef p{};
        StringRef l{};
        split_qname(m_qname.as_ref(), p, l);
        return p;
    }
    [[nodiscard]] StringRef local_name() const noexcept KEEL_LIFETIMEBOUND {
        StringRef p{};
        StringRef l{};
        split_qname(m_qname.as_ref(), p, l);
        return l;
    }

    [[nodiscard]] bool has_name(StringRef local_or_qname) const noexcept {
        return is_element() && (local_name() == local_or_qname || m_qname.as_ref() == local_or_qname);
    }
    [[nodiscard]] bool has_name_ns(StringRef ns_uri, StringRef local) const noexcept {
        return is_element() && m_ns_uri.as_ref() == ns_uri && local_name() == local;
    }

    void set_name(StringRef qname, StringRef ns_uri = {});

    // Attributes
    [[nodiscard]] ArrayRef<Attr> attrs() const noexcept KEEL_LIFETIMEBOUND { return m_attrs.as_ref(); }
    [[nodiscard]] Optional<StringRef> attr(StringRef local_or_qname) const noexcept;
    [[nodiscard]] Optional<StringRef> attr_ns(StringRef ns_uri, StringRef local) const noexcept;
    [[nodiscard]] StringRef attr_or(StringRef local_or_qname, StringRef fallback = {}) const noexcept {
        return attr(local_or_qname).value_or(fallback);
    }
    [[nodiscard]] StringRef attr_ns_or(StringRef ns_uri, StringRef local, StringRef fallback = {}) const noexcept {
        return attr_ns(ns_uri, local).value_or(fallback);
    }

    void set_attr(StringRef qname, StringRef value, StringRef ns_uri = {});
    bool remove_attr(StringRef local_or_qname) noexcept;
    void clear_attrs() noexcept { m_attrs.clear(); }

    // Children
    [[nodiscard]] usize child_count() const noexcept;
    [[nodiscard]] bool empty() const noexcept { return child_count() == 0u; }
    [[nodiscard]] ArrayRef<Node> children() const noexcept KEEL_LIFETIMEBOUND;
    [[nodiscard]] MutArrayRef<Node> children_mut() noexcept KEEL_LIFETIMEBOUND;

    [[nodiscard]] const Node* child(StringRef local_or_qname) const noexcept;
    [[nodiscard]] Node* child_mut(StringRef local_or_qname) noexcept;
    [[nodiscard]] const Node* child_ns(StringRef ns_uri, StringRef local) const noexcept;
    [[nodiscard]] Node* child_ns_mut(StringRef ns_uri, StringRef local) noexcept;

    Node& add_child(Node&& child_node);
    Node& add_element(StringRef qname, StringRef ns_uri = {});
    Node& add_text_element(StringRef qname, StringRef text_val, StringRef ns_uri = {});
    void clear_children() noexcept;

    // Text & typed scalar accessors
    [[nodiscard]] StringRef text() const noexcept KEEL_LIFETIMEBOUND;
    [[nodiscard]] String collect_text(Allocator* alloc = nullptr) const;
    void set_text(StringRef text_val);

    template <typename T>
    [[nodiscard]] Optional<T> parse_as() const noexcept {
        if (!exists()) return kNullOpt;
        const auto res = keel::ParseTraits<T>::parse(detail::trim_xml_ws(text()));
        if (res.is_ok()) return res.value();
        return kNullOpt;
    }

    [[nodiscard]] Optional<bool> as_bool() const noexcept {
        if (!exists()) return kNullOpt;
        const auto res = keel::parse_bool(detail::trim_xml_ws(text()));
        if (res.is_ok()) return res.value();
        return kNullOpt;
    }
    [[nodiscard]] Optional<i64> as_i64() const noexcept { return parse_as<i64>(); }
    [[nodiscard]] Optional<i32> as_i32() const noexcept { return parse_as<i32>(); }
    [[nodiscard]] Optional<u64> as_u64() const noexcept { return parse_as<u64>(); }
    [[nodiscard]] Optional<u32> as_u32() const noexcept { return parse_as<u32>(); }
    [[nodiscard]] Optional<f64> as_f64() const noexcept { return parse_as<f64>(); }
    [[nodiscard]] Optional<f32> as_f32() const noexcept { return parse_as<f32>(); }

    [[nodiscard]] StringRef str_or(StringRef fallback = {}) const noexcept {
        return exists() ? text() : fallback;
    }
    [[nodiscard]] bool bool_or(bool fallback = false) const noexcept { return as_bool().value_or(fallback); }
    [[nodiscard]] i64 i64_or(i64 fallback = 0) const noexcept { return as_i64().value_or(fallback); }
    [[nodiscard]] i32 i32_or(i32 fallback = 0) const noexcept { return as_i32().value_or(fallback); }
    [[nodiscard]] u64 u64_or(u64 fallback = 0u) const noexcept { return as_u64().value_or(fallback); }
    [[nodiscard]] u32 u32_or(u32 fallback = 0u) const noexcept { return as_u32().value_or(fallback); }
    [[nodiscard]] f64 f64_or(f64 fallback = 0.0) const noexcept { return as_f64().value_or(fallback); }
    [[nodiscard]] f32 f32_or(f32 fallback = 0.0f) const noexcept { return as_f32().value_or(fallback); }

private:
    Array<Node>& children_vec() noexcept;
    const Array<Node>& children_vec() const noexcept;
    void sync_direct_text_cache();

    Allocator* m_alloc = nullptr;
    NodeKind m_kind = NodeKind::Absent;
    String m_qname;
    String m_ns_uri;
    String m_text;
    Array<Attr> m_attrs;
    alignas(void*) u8 m_children_raw[4u * sizeof(void*)]{};
};

[[nodiscard]] bool operator==(const Node& lhs, const Node& rhs) noexcept;
[[nodiscard]] inline bool operator!=(const Node& lhs, const Node& rhs) noexcept { return !(lhs == rhs); }

[[nodiscard]] bool operator==(const Node& lhs, NodeView rhs) noexcept;
[[nodiscard]] inline bool operator!=(const Node& lhs, NodeView rhs) noexcept { return !(lhs == rhs); }
[[nodiscard]] inline bool operator==(NodeView lhs, const Node& rhs) noexcept { return rhs == lhs; }
[[nodiscard]] inline bool operator!=(NodeView lhs, const Node& rhs) noexcept { return !(rhs == lhs); }

[[nodiscard]] Result<Node, XmlError> parse_node(StringRef input, ParseOptions options = {},
                                                Allocator* alloc = nullptr);

} // namespace keel::xml
