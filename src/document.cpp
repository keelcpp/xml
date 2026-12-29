#include "keel/xml/document.h"

#include "keel/array.h"
#include "keel/fs.h"
#include "keel/xml/reader.h"
#include "keel/xml/writer.h"

namespace keel::xml {

namespace {

[[nodiscard]] StringRef intern_str(Arena& arena, StringRef s) {
    if (s.empty()) return StringRef{};
    return arena.alloc_string(s);
}

struct BuilderFrame {
    detail::NodeData node{};
    Array<detail::NodeData> children;

    explicit BuilderFrame(Allocator* scratch_alloc) noexcept : children(scratch_alloc) {}
};

void collect_inner_text_rec(const detail::NodeData& n, Array<char>& buf) {
    if (n.kind == NodeKind::Text || n.kind == NodeKind::CData) {
        for (usize i = 0u; i < n.text.size(); ++i) {
            buf.push_back(n.text[i]);
        }
        return;
    }
    if (n.kind == NodeKind::Element) {
        for (u32 i = 0u; i < n.child_count; ++i) {
            collect_inner_text_rec(n.children[i], buf);
        }
    }
}

[[nodiscard]] Result<detail::NodeData, XmlError> build_dom_into(Arena& arena, StringRef input, ParseOptions options) {
    Arena* conflict = &arena;
    ArenaTemp scratch = get_scratch(&conflict, 1u);
    XmlReader reader(input, options, arena.upstream_allocator());

    Array<BuilderFrame> stack(scratch.allocator());
    detail::NodeData root_out{};
    bool has_root = false;

    for (;;) {
        const auto ev_res = reader.next();
        if (ev_res.is_err()) return ev_res.error();
        const XmlEvent& ev = ev_res.value();

        if (ev.kind == EventKind::Eof) {
            break;
        }

        if (ev.kind == EventKind::StartElement) {
            BuilderFrame frame(scratch.allocator());
            frame.node.kind = NodeKind::Element;
            frame.node.offset = ev.offset > as<usize>(Limits<u32>::kMax) ? Limits<u32>::kMax : as<u32>(ev.offset);
            frame.node.qname = intern_str(arena, ev.qname);
            frame.node.prefix = intern_str(arena, ev.prefix);
            frame.node.local_name = intern_str(arena, ev.local_name);
            frame.node.namespace_uri = intern_str(arena, ev.namespace_uri);

            if (!ev.attrs.empty()) {
                AttrView* av = arena.alloc_array<AttrView>(ev.attrs.size());
                for (usize i = 0u; i < ev.attrs.size(); ++i) {
                    av[i].qname = intern_str(arena, ev.attrs[i].qname);
                    av[i].prefix = intern_str(arena, ev.attrs[i].prefix);
                    av[i].local_name = intern_str(arena, ev.attrs[i].local_name);
                    av[i].namespace_uri = intern_str(arena, ev.attrs[i].namespace_uri);
                    av[i].value = intern_str(arena, ev.attrs[i].value);
                }
                frame.node.attrs = av;
                frame.node.attr_count = as<u32>(ev.attrs.size());
            }

            if (!ev.ns_decls.empty()) {
                AttrView* dv = arena.alloc_array<AttrView>(ev.ns_decls.size());
                for (usize i = 0u; i < ev.ns_decls.size(); ++i) {
                    dv[i].qname = intern_str(arena, ev.ns_decls[i].qname);
                    dv[i].prefix = intern_str(arena, ev.ns_decls[i].prefix);
                    dv[i].local_name = intern_str(arena, ev.ns_decls[i].local_name);
                    dv[i].namespace_uri = intern_str(arena, ev.ns_decls[i].namespace_uri);
                    dv[i].value = intern_str(arena, ev.ns_decls[i].value);
                }
                frame.node.ns_decls = dv;
                frame.node.ns_decl_count = as<u32>(ev.ns_decls.size());
            }

            stack.push_back(keel::move(frame));
            continue;
        }

        if (ev.kind == EventKind::EndElement) {
            if (stack.empty()) {
                return XmlError(XmlErrorCode::MismatchedClosingTag, ev.offset);
            }
            const usize top_i = stack.size() - 1u;
            detail::NodeData finished = stack[top_i].node;
            const Array<detail::NodeData>& ch = stack[top_i].children;

            if (!ch.empty()) {
                detail::NodeData* dst = arena.alloc_array<detail::NodeData>(ch.size());
                usize direct_text_count = 0u;
                usize direct_text_bytes = 0u;
                usize single_text_idx = 0u;
                for (usize i = 0u; i < ch.size(); ++i) {
                    dst[i] = ch[i];
                    if (ch[i].kind == NodeKind::Text || ch[i].kind == NodeKind::CData) {
                        ++direct_text_count;
                        direct_text_bytes += ch[i].text.size();
                        single_text_idx = i;
                    }
                }
                finished.children = dst;
                finished.child_count = as<u32>(ch.size());

                if (direct_text_count == 1u) {
                    finished.text = dst[single_text_idx].text;
                } else if (direct_text_count > 1u && direct_text_bytes > 0u) {
                    char* joined = arena.alloc_array<char>(direct_text_bytes + 1u);
                    usize p = 0u;
                    for (usize i = 0u; i < ch.size(); ++i) {
                        if (ch[i].kind == NodeKind::Text || ch[i].kind == NodeKind::CData) {
                            mem_copy(joined + p, ch[i].text.data(), ch[i].text.size());
                            p += ch[i].text.size();
                        }
                    }
                    joined[p] = '\0';
                    finished.text = StringRef(joined, p);
                }
            }

            stack.pop_back();
            if (stack.empty()) {
                root_out = finished;
                has_root = true;
            } else {
                stack[stack.size() - 1u].children.push_back(finished);
            }
            continue;
        }

        // Leaf node (Text, CData, Comment, ProcessingInstruction)
        if (stack.empty()) {
            // Comments or PIs outside root element are valid XML prolog/epilog; ignore outside root node.
            continue;
        }

        detail::NodeData leaf{};
        leaf.offset = ev.offset > as<usize>(Limits<u32>::kMax) ? Limits<u32>::kMax : as<u32>(ev.offset);
        if (ev.kind == EventKind::Text) {
            leaf.kind = NodeKind::Text;
            leaf.text = intern_str(arena, ev.text);
        } else if (ev.kind == EventKind::CData) {
            leaf.kind = NodeKind::CData;
            leaf.text = intern_str(arena, ev.text);
        } else if (ev.kind == EventKind::Comment) {
            leaf.kind = NodeKind::Comment;
            leaf.text = intern_str(arena, ev.text);
        } else if (ev.kind == EventKind::ProcessingInstruction) {
            leaf.kind = NodeKind::ProcessingInstruction;
            leaf.qname = intern_str(arena, ev.qname);
            leaf.local_name = leaf.qname;
            leaf.text = intern_str(arena, ev.text);
        } else {
            continue;
        }
        stack[stack.size() - 1u].children.push_back(leaf);
    }

    if (!has_root) {
        return make_error_at(XmlErrorCode::MissingRoot, input, input.size());
    }
    return root_out;
}

} // namespace

Optional<StringRef> NodeView::attr(StringRef local_or_qname) const noexcept {
    if (!m_node) return kNullOpt;
    for (u32 i = 0u; i < m_node->attr_count; ++i) {
        const AttrView& a = m_node->attrs[i];
        if (a.qname == local_or_qname || a.local_name == local_or_qname) {
            return a.value;
        }
    }
    return kNullOpt;
}

Optional<StringRef> NodeView::attr_ns(StringRef ns_uri, StringRef local) const noexcept {
    if (!m_node) return kNullOpt;
    for (u32 i = 0u; i < m_node->attr_count; ++i) {
        const AttrView& a = m_node->attrs[i];
        if (a.namespace_uri == ns_uri && a.local_name == local) {
            return a.value;
        }
    }
    return kNullOpt;
}

NodeView NodeView::child(StringRef local_or_qname) const noexcept {
    if (!m_node) return NodeView{};
    for (u32 i = 0u; i < m_node->child_count; ++i) {
        const detail::NodeData& c = m_node->children[i];
        if (c.kind == NodeKind::Element && (c.local_name == local_or_qname || c.qname == local_or_qname)) {
            return NodeView(&c);
        }
    }
    return NodeView{};
}

NodeView NodeView::child_ns(StringRef ns_uri, StringRef local) const noexcept {
    if (!m_node) return NodeView{};
    for (u32 i = 0u; i < m_node->child_count; ++i) {
        const detail::NodeData& c = m_node->children[i];
        if (c.kind == NodeKind::Element && c.namespace_uri == ns_uri && c.local_name == local) {
            return NodeView(&c);
        }
    }
    return NodeView{};
}

StringRef NodeView::inner_text(Arena& arena) const {
    if (!m_node) return StringRef{};
    if (m_node->kind != NodeKind::Element) return m_node->text;
    Arena* conflict = &arena;
    ArenaTemp scratch = get_scratch(&conflict, 1u);
    Array<char> tmp(scratch.allocator());
    collect_inner_text_rec(*m_node, tmp);
    if (tmp.empty()) return StringRef{};
    return arena.alloc_string(StringRef(tmp.data(), tmp.size()));
}

String NodeView::inner_xml(Allocator* alloc) const {
    String out(alloc ? alloc : default_allocator());
    if (!m_node) return out;
    if (m_node->kind != NodeKind::Element) {
        escape_xml_text_into(m_node->text, out);
        return out;
    }
    XmlWriter writer(out, WriteOptions::compact());
    for (u32 i = 0u; i < m_node->child_count; ++i) {
        writer.write_node(NodeView(&m_node->children[i]));
    }
    keel::discard(writer.finish());
    return out;
}

bool operator==(NodeView lhs, NodeView rhs) noexcept {
    if (lhs.kind() != rhs.kind()) return false;
    if (lhs.is_absent()) return true;
    if (!lhs.is_element()) {
        return lhs.qname() == rhs.qname() && lhs.text() == rhs.text();
    }
    if (lhs.namespace_uri() != rhs.namespace_uri() || lhs.local_name() != rhs.local_name()) {
        return false;
    }
    if (lhs.attr_count() != rhs.attr_count() || lhs.child_count() != rhs.child_count()) {
        return false;
    }
    const ArrayRef<AttrView> la = lhs.attrs();
    for (usize i = 0u; i < la.size(); ++i) {
        const Optional<StringRef> rv = !la[i].namespace_uri.empty()
                                           ? rhs.attr_ns(la[i].namespace_uri, la[i].local_name)
                                           : rhs.attr(la[i].qname);
        if (!rv.has_value() || *rv != la[i].value) return false;
    }
    for (usize i = 0u; i < lhs.child_count(); ++i) {
        if (lhs[i] != rhs[i]) return false;
    }
    return true;
}

Result<Document, XmlError> parse(StringRef input, ParseOptions options, Allocator* upstream) {
    const usize reserve = input.size() < 4096u ? 8192u : (input.size() * 2u);
    Arena arena(reserve, upstream);
    const auto root_res = build_dom_into(arena, input, options);
    if (root_res.is_err()) return root_res.error();
    return Document(keel::move(arena), root_res.value());
}

Result<NodeView, XmlError> parse_into(Arena& arena, StringRef input, ParseOptions options) {
    const auto root_res = build_dom_into(arena, input, options);
    if (root_res.is_err()) return root_res.error();
    detail::NodeData* slot = arena.alloc_array<detail::NodeData>(1u);
    *slot = root_res.value();
    return NodeView(slot);
}

Result<Document, XmlError> parse_file(StringRef path, ParseOptions options, Allocator* upstream) {
    Allocator* mr = upstream ? upstream : default_allocator();
    const auto bytes_res = fs_read_file(path, mr);
    if (bytes_res.is_err()) {
        return XmlError(XmlErrorCode::IoError, 0u, 1u, 1u, bytes_res.error().os_error);
    }
    const Array<u8>& bytes = bytes_res.value();
    if (bytes.size() > options.max_input_bytes) {
        return XmlError(XmlErrorCode::MaxSizeExceeded, 0u, 1u, 1u, 0);
    }
    return parse(StringRef(reinterpret_cast<const char*>(bytes.data()), bytes.size()), options, upstream);
}

} // namespace keel::xml
