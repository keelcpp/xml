#pragma once

#include "keel/core.h"
#include "keel/function_ref.h"
#include "keel/memory.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/smart_ptr.h"
#include "keel/string.h"
#include "keel/xml/error.h"
#include "keel/xml/options.h"

namespace keel::xml {

namespace detail {
struct ReaderState;
} // namespace detail

enum class EventKind : u8 {
    StartElement = 0u,
    EndElement,
    Text,
    CData,
    Comment,
    ProcessingInstruction,
    XmlDeclaration,
    Eof
};

struct XmlAttrView {
    StringRef qname{};
    StringRef prefix{};
    StringRef local_name{};
    StringRef namespace_uri{};
    StringRef value{};
};

struct XmlEvent {
    EventKind kind = EventKind::Eof;
    StringRef qname{};
    StringRef prefix{};
    StringRef local_name{};
    StringRef namespace_uri{};
    StringRef text{};
    ArrayRef<XmlAttrView> attrs{};
    ArrayRef<XmlAttrView> ns_decls{};
    u32 depth = 0u;
    usize offset = 0u;
    bool self_closing = false;
};

// Pull callback returning `0` on clean EOF.
using XmlReadSource = FunctionRef<Result<usize>(MutByteRef buf)>;

// Streaming pull (StAX) XML 1.0 + Namespaces parser.
// - In-memory `StringRef` mode yields zero-copy slices directly into `input` whenever unescaped.
// - Streaming `XmlReadSource` mode parses arbitrarily large streams in bounded `O(1)` memory.
// Note: slices inside a returned `XmlEvent` remain valid until the next call to `next()`,
// `skip_element()`, or `read_inner_xml()`.
class XmlReader {
public:
    constexpr XmlReader() noexcept = default;
    explicit XmlReader(StringRef input, ParseOptions options = {}, Allocator* alloc = nullptr);
    explicit XmlReader(XmlReadSource source, ParseOptions options = {}, Allocator* alloc = nullptr);
    ~XmlReader() noexcept;

    XmlReader(const XmlReader&) = delete;
    XmlReader& operator=(const XmlReader&) = delete;

    XmlReader(XmlReader&& other) noexcept = default;
    XmlReader& operator=(XmlReader&& other) noexcept = default;

    // Advances to the next XML event. Self-closing `<tag/>` emits `StartElement` (`self_closing == true`)
    // followed immediately on the subsequent `next()` call by its matching `EndElement`.
    [[nodiscard]] Result<XmlEvent, XmlError> next();

    // When called immediately after a `StartElement` event, skips all nested content through its matching `EndElement`.
    [[nodiscard]] Result<void, XmlError> skip_element();

    // When called immediately after a `StartElement` event, consumes all nested content through its matching
    // `EndElement` and returns the canonical serialized inner XML fragment.
    [[nodiscard]] Result<String, XmlError> read_inner_xml(Allocator* alloc = nullptr);

    [[nodiscard]] u32 depth() const noexcept;
    [[nodiscard]] usize bytes_consumed() const noexcept;

private:
    UniquePtr<detail::ReaderState> m_state;
};

} // namespace keel::xml
