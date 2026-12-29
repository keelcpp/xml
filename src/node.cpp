#include "keel/xml/node.h"

namespace keel::xml {

using NodeArray = Array<Node>;

static_assert(sizeof(NodeArray) <= sizeof(void*) * 4u && alignof(NodeArray) <= alignof(void*),
              "Node::m_children_raw must fit Array<Node>");

Array<Node>& Node::children_vec() noexcept {
    return *reinterpret_cast<NodeArray*>(m_children_raw);
}

const Array<Node>& Node::children_vec() const noexcept {
    return *reinterpret_cast<const NodeArray*>(m_children_raw);
}

Node::Node() noexcept
    : m_alloc(default_allocator()), m_qname(m_alloc), m_ns_uri(m_alloc), m_text(m_alloc), m_attrs(m_alloc) {
    ::new (m_children_raw) NodeArray(m_alloc);
}

Node::Node(Allocator* alloc) noexcept
    : m_alloc(alloc ? alloc : default_allocator()),
      m_qname(m_alloc),
      m_ns_uri(m_alloc),
      m_text(m_alloc),
      m_attrs(m_alloc) {
    ::new (m_children_raw) NodeArray(m_alloc);
}

Node::Node(Node&& other) noexcept
    : m_alloc(other.m_alloc),
      m_kind(other.m_kind),
      m_qname(keel::move(other.m_qname)),
      m_ns_uri(keel::move(other.m_ns_uri)),
      m_text(keel::move(other.m_text)),
      m_attrs(keel::move(other.m_attrs)) {
    ::new (m_children_raw) NodeArray(keel::move(other.children_vec()));
    other.m_kind = NodeKind::Absent;
}

Node& Node::operator=(Node&& other) noexcept {
    if (this != &other) {
        m_alloc = other.m_alloc;
        m_kind = other.m_kind;
        m_qname = keel::move(other.m_qname);
        m_ns_uri = keel::move(other.m_ns_uri);
        m_text = keel::move(other.m_text);
        m_attrs = keel::move(other.m_attrs);
        children_vec() = keel::move(other.children_vec());
        other.m_kind = NodeKind::Absent;
    }
    return *this;
}

Node::~Node() noexcept {
    children_vec().~NodeArray();
}

Node Node::element(StringRef qname, StringRef ns_uri, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    Node n(mr);
    n.m_kind = NodeKind::Element;
    n.m_qname.assign(qname);
    n.m_ns_uri.assign(ns_uri);
    return n;
}

Node Node::text_node(StringRef text_val, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    Node n(mr);
    n.m_kind = NodeKind::Text;
    n.m_text.assign(text_val);
    return n;
}

Node Node::cdata_node(StringRef cdata_val, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    Node n(mr);
    n.m_kind = NodeKind::CData;
    n.m_text.assign(cdata_val);
    return n;
}

Node Node::comment_node(StringRef comment_val, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    Node n(mr);
    n.m_kind = NodeKind::Comment;
    n.m_text.assign(comment_val);
    return n;
}

Node Node::pi_node(StringRef target, StringRef data, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    Node n(mr);
    n.m_kind = NodeKind::ProcessingInstruction;
    n.m_qname.assign(target);
    n.m_text.assign(data);
    return n;
}

Node Node::from_view(NodeView view, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    if (!view.exists()) return Node(mr);
    Node n(mr);
    n.m_kind = view.kind();
    n.m_qname.assign(view.qname());
    n.m_ns_uri.assign(view.namespace_uri());
    if (!view.is_element()) {
        n.m_text.assign(view.text());
        return n;
    }
    const ArrayRef<AttrView> av = view.attrs();
    n.m_attrs.reserve(av.size());
    for (usize i = 0u; i < av.size(); ++i) {
        n.m_attrs.push_back(Attr(
            String::from(av[i].qname, mr),
            String::from(av[i].namespace_uri, mr),
            String::from(av[i].value, mr)
        ));
    }
    Array<Node>& ch = n.children_vec();
    ch.reserve(view.child_count());
    for (usize i = 0u; i < view.child_count(); ++i) {
        ch.push_back(Node::from_view(view[i], mr));
    }
    n.sync_direct_text_cache();
    return n;
}

Node Node::clone(Allocator* alloc) const {
    Allocator* mr = alloc ? alloc : (m_alloc ? m_alloc : default_allocator());
    Node n(mr);
    n.m_kind = m_kind;
    n.m_qname = m_qname.clone(mr);
    n.m_ns_uri = m_ns_uri.clone(mr);
    n.m_text = m_text.clone(mr);
    n.m_attrs.reserve(m_attrs.size());
    for (usize i = 0u; i < m_attrs.size(); ++i) {
        n.m_attrs.push_back(m_attrs[i].clone(mr));
    }
    const Array<Node>& src_ch = children_vec();
    Array<Node>& dst_ch = n.children_vec();
    dst_ch.reserve(src_ch.size());
    for (usize i = 0u; i < src_ch.size(); ++i) {
        dst_ch.push_back(src_ch[i].clone(mr));
    }
    return n;
}

void Node::set_name(StringRef qname, StringRef ns_uri) {
    m_qname.assign(qname);
    m_ns_uri.assign(ns_uri);
}

Optional<StringRef> Node::attr(StringRef local_or_qname) const noexcept {
    for (usize i = 0u; i < m_attrs.size(); ++i) {
        if (m_attrs[i].qname.as_ref() == local_or_qname || m_attrs[i].local_name() == local_or_qname) {
            return m_attrs[i].value.as_ref();
        }
    }
    return kNullOpt;
}

Optional<StringRef> Node::attr_ns(StringRef ns_uri, StringRef local) const noexcept {
    for (usize i = 0u; i < m_attrs.size(); ++i) {
        if (m_attrs[i].namespace_uri.as_ref() == ns_uri && m_attrs[i].local_name() == local) {
            return m_attrs[i].value.as_ref();
        }
    }
    return kNullOpt;
}

void Node::set_attr(StringRef qname, StringRef value, StringRef ns_uri) {
    Allocator* mr = m_alloc ? m_alloc : default_allocator();
    StringRef pfx{};
    StringRef loc{};
    split_qname(qname, pfx, loc);
    for (usize i = 0u; i < m_attrs.size(); ++i) {
        const bool same_qname = (m_attrs[i].qname.as_ref() == qname);
        const bool same_ns = (!ns_uri.empty() && m_attrs[i].namespace_uri.as_ref() == ns_uri && m_attrs[i].local_name() == loc);
        if (same_qname || same_ns) {
            m_attrs[i].qname.assign(qname);
            m_attrs[i].namespace_uri.assign(ns_uri);
            m_attrs[i].value.assign(value);
            return;
        }
    }
    m_attrs.push_back(Attr(String::from(qname, mr), String::from(ns_uri, mr), String::from(value, mr)));
}

bool Node::remove_attr(StringRef local_or_qname) noexcept {
    for (usize i = 0u; i < m_attrs.size(); ++i) {
        if (m_attrs[i].qname.as_ref() == local_or_qname || m_attrs[i].local_name() == local_or_qname) {
            m_attrs.remove_at(i);
            return true;
        }
    }
    return false;
}

usize Node::child_count() const noexcept {
    return children_vec().size();
}

ArrayRef<Node> Node::children() const noexcept {
    return children_vec().as_ref();
}

MutArrayRef<Node> Node::children_mut() noexcept {
    return children_vec().as_mut_ref();
}

void Node::clear_children() noexcept {
    children_vec().clear();
    if (m_kind == NodeKind::Element) {
        m_text.clear();
    }
}

void Node::sync_direct_text_cache() {
    if (m_kind != NodeKind::Element) return;
    const Array<Node>& ch = children_vec();
    usize count = 0u;
    usize total_bytes = 0u;
    for (usize i = 0u; i < ch.size(); ++i) {
        if (ch[i].is_text() || ch[i].is_cdata()) {
            ++count;
            total_bytes += ch[i].m_text.size();
        }
    }
    m_text.clear();
    if (count > 1u && total_bytes > 0u) {
        m_text.reserve(total_bytes);
        for (usize i = 0u; i < ch.size(); ++i) {
            if (ch[i].is_text() || ch[i].is_cdata()) {
                m_text.append(ch[i].m_text.as_ref());
            }
        }
    }
}

const Node* Node::child(StringRef local_or_qname) const noexcept {
    const Array<Node>& ch = children_vec();
    for (usize i = 0u; i < ch.size(); ++i) {
        if (ch[i].has_name(local_or_qname)) return &ch[i];
    }
    return nullptr;
}

Node* Node::child_mut(StringRef local_or_qname) noexcept {
    Array<Node>& ch = children_vec();
    for (usize i = 0u; i < ch.size(); ++i) {
        if (ch[i].has_name(local_or_qname)) return &ch[i];
    }
    return nullptr;
}

const Node* Node::child_ns(StringRef ns_uri, StringRef local) const noexcept {
    const Array<Node>& ch = children_vec();
    for (usize i = 0u; i < ch.size(); ++i) {
        if (ch[i].has_name_ns(ns_uri, local)) return &ch[i];
    }
    return nullptr;
}

Node* Node::child_ns_mut(StringRef ns_uri, StringRef local) noexcept {
    Array<Node>& ch = children_vec();
    for (usize i = 0u; i < ch.size(); ++i) {
        if (ch[i].has_name_ns(ns_uri, local)) return &ch[i];
    }
    return nullptr;
}

Node& Node::add_child(Node&& child_node) {
    const bool is_txt = child_node.is_text() || child_node.is_cdata();
    Array<Node>& ch = children_vec();
    ch.push_back(keel::move(child_node));
    if (is_txt && m_kind == NodeKind::Element) {
        sync_direct_text_cache();
    }
    return ch[ch.size() - 1u];
}

Node& Node::add_element(StringRef qname, StringRef ns_uri) {
    Allocator* mr = m_alloc ? m_alloc : default_allocator();
    return add_child(Node::element(qname, ns_uri, mr));
}

Node& Node::add_text_element(StringRef qname, StringRef text_val, StringRef ns_uri) {
    Node& el = add_element(qname, ns_uri);
    el.set_text(text_val);
    return el;
}

StringRef Node::text() const noexcept {
    if (m_kind != NodeKind::Element) {
        return m_text.as_ref();
    }
    if (!m_text.empty()) {
        return m_text.as_ref();
    }
    const Array<Node>& ch = children_vec();
    for (usize i = 0u; i < ch.size(); ++i) {
        if (ch[i].is_text() || ch[i].is_cdata()) {
            return ch[i].m_text.as_ref();
        }
    }
    return m_text.as_ref();
}

String Node::collect_text(Allocator* alloc) const {
    Allocator* mr = alloc ? alloc : (m_alloc ? m_alloc : default_allocator());
    String out(mr);
    if (m_kind == NodeKind::Text || m_kind == NodeKind::CData) {
        out.assign(m_text.as_ref());
        return out;
    }
    if (m_kind == NodeKind::Element) {
        const Array<Node>& ch = children_vec();
        for (usize i = 0u; i < ch.size(); ++i) {
            const String sub = ch[i].collect_text(mr);
            out.append(sub.as_ref());
        }
    }
    return out;
}

void Node::set_text(StringRef text_val) {
    if (m_kind != NodeKind::Element) {
        m_text.assign(text_val);
        return;
    }
    Allocator* mr = m_alloc ? m_alloc : default_allocator();
    Array<Node>& ch = children_vec();
    ch.clear();
    m_text.clear();
    if (!text_val.empty()) {
        ch.push_back(Node::text_node(text_val, mr));
    }
}

bool operator==(const Node& lhs, const Node& rhs) noexcept {
    if (lhs.kind() != rhs.kind()) return false;
    if (!lhs.exists()) return true;
    if (!lhs.is_element()) {
        return lhs.qname() == rhs.qname() && lhs.text() == rhs.text();
    }
    if (lhs.namespace_uri() != rhs.namespace_uri() || lhs.local_name() != rhs.local_name()) {
        return false;
    }
    if (lhs.attrs().size() != rhs.attrs().size() || lhs.child_count() != rhs.child_count()) {
        return false;
    }
    for (usize i = 0u; i < lhs.attrs().size(); ++i) {
        const Attr& a = lhs.attrs()[i];
        const Optional<StringRef> rv = !a.namespace_uri.empty()
                                           ? rhs.attr_ns(a.namespace_uri.as_ref(), a.local_name())
                                           : rhs.attr(a.qname.as_ref());
        if (!rv.has_value() || *rv != a.value.as_ref()) return false;
    }
    for (usize i = 0u; i < lhs.child_count(); ++i) {
        if (lhs.children()[i] != rhs.children()[i]) return false;
    }
    return true;
}

bool operator==(const Node& lhs, NodeView rhs) noexcept {
    if (lhs.kind() != rhs.kind()) return false;
    if (!lhs.exists()) return true;
    if (!lhs.is_element()) {
        return lhs.qname() == rhs.qname() && lhs.text() == rhs.text();
    }
    if (lhs.namespace_uri() != rhs.namespace_uri() || lhs.local_name() != rhs.local_name()) {
        return false;
    }
    if (lhs.attrs().size() != rhs.attr_count() || lhs.child_count() != rhs.child_count()) {
        return false;
    }
    for (usize i = 0u; i < lhs.attrs().size(); ++i) {
        const Attr& a = lhs.attrs()[i];
        const Optional<StringRef> rv = !a.namespace_uri.empty()
                                           ? rhs.attr_ns(a.namespace_uri.as_ref(), a.local_name())
                                           : rhs.attr(a.qname.as_ref());
        if (!rv.has_value() || *rv != a.value.as_ref()) return false;
    }
    for (usize i = 0u; i < lhs.child_count(); ++i) {
        if (lhs.children()[i] != rhs[i]) return false;
    }
    return true;
}

Result<Node, XmlError> parse_node(StringRef input, ParseOptions options, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(mr);
    const auto view_res = parse_into(scratch.arena(), input, options);
    if (view_res.is_err()) return view_res.error();
    return Node::from_view(view_res.value(), mr);
}

} // namespace keel::xml
