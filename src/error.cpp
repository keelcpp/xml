#include "keel/xml/error.h"

#include "keel/format.h"
#include "keel/utf8.h"

namespace keel::xml {

StringRef error_message(XmlErrorCode code) noexcept {
    switch (code) {
    case XmlErrorCode::Ok:
        return "ok";
    case XmlErrorCode::UnexpectedEof:
        return "unexpected end of XML input";
    case XmlErrorCode::InvalidSyntax:
        return "invalid XML syntax";
    case XmlErrorCode::InvalidName:
        return "invalid XML name or QName";
    case XmlErrorCode::MismatchedClosingTag:
        return "mismatched XML closing tag";
    case XmlErrorCode::DuplicateAttribute:
        return "duplicate XML attribute";
    case XmlErrorCode::UnboundNamespacePrefix:
        return "unbound XML namespace prefix";
    case XmlErrorCode::InvalidEntity:
        return "unknown or malformed XML entity reference";
    case XmlErrorCode::InvalidCharRef:
        return "invalid XML character reference";
    case XmlErrorCode::InvalidUtf8:
        return "invalid UTF-8 byte sequence";
    case XmlErrorCode::UnsupportedEncoding:
        return "unsupported non-UTF-8 XML encoding";
    case XmlErrorCode::DoctypeDisallowed:
        return "DOCTYPE and ENTITY declarations are disallowed";
    case XmlErrorCode::MaxDepthExceeded:
        return "maximum XML nesting depth exceeded";
    case XmlErrorCode::MaxAttributesExceeded:
        return "maximum XML attribute count exceeded";
    case XmlErrorCode::MaxSizeExceeded:
        return "maximum XML input size exceeded";
    case XmlErrorCode::TrailingContent:
        return "unexpected content outside root element";
    case XmlErrorCode::MultipleRoots:
        return "multiple root elements in XML document";
    case XmlErrorCode::MissingRoot:
        return "missing root element in XML document";
    case XmlErrorCode::IoError:
        return "I/O error";
    }
    return "unknown XML error";
}

LineColumn compute_line_column(StringRef input, usize byte_offset) noexcept {
    const usize limit = byte_offset < input.size() ? byte_offset : input.size();
    u32 line = 1u;
    usize line_start = 0u;
    for (usize i = 0u; i < limit; ++i) {
        const char c = input[i];
        if (c == '\r') {
            if (i + 1u < limit && input[i + 1u] == '\n') {
                ++i;
            }
            ++line;
            line_start = i + 1u;
        } else if (c == '\n') {
            ++line;
            line_start = i + 1u;
        }
    }
    u32 col = 1u;
    usize pos = line_start;
    const StringRef line_slice = input.substr(0u, limit);
    while (pos < limit) {
        keel::discard(utf8_decode_next(line_slice, pos));
        ++col;
    }
    return LineColumn{line, col};
}

Error XmlError::to_error() const noexcept {
    switch (code) {
    case XmlErrorCode::Ok:
        return Error::ok();
    case XmlErrorCode::MaxDepthExceeded:
    case XmlErrorCode::MaxAttributesExceeded:
    case XmlErrorCode::MaxSizeExceeded:
        return Error{ErrorCode::Overflow, os_error};
    case XmlErrorCode::IoError:
        return Error{ErrorCode::IoError, os_error};
    default:
        return Error{ErrorCode::InvalidData, os_error};
    }
}

FixedString<128u> XmlError::format() const noexcept {
    if (is_ok()) {
        return FixedString<128u>("ok");
    }
    return format_fixed<128u>("line {}, column {}: {}", line, column, message());
}

} // namespace keel::xml
