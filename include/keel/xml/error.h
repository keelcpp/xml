#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/string.h"

namespace keel::xml {

enum class XmlErrorCode : u16 {
    Ok = 0u,
    UnexpectedEof,
    InvalidSyntax,
    InvalidName,
    MismatchedClosingTag,
    DuplicateAttribute,
    UnboundNamespacePrefix,
    InvalidEntity,
    InvalidCharRef,
    InvalidUtf8,
    UnsupportedEncoding,
    DoctypeDisallowed,
    MaxDepthExceeded,
    MaxAttributesExceeded,
    MaxSizeExceeded,
    TrailingContent,
    MultipleRoots,
    MissingRoot,
    IoError
};

struct LineColumn {
    u32 line = 1u;
    u32 column = 1u;

    [[nodiscard]] constexpr bool operator==(const LineColumn&) const noexcept = default;
};

[[nodiscard]] StringRef error_message(XmlErrorCode code) noexcept;
[[nodiscard]] LineColumn compute_line_column(StringRef input, usize byte_offset) noexcept;

struct [[nodiscard]] XmlError {
    XmlErrorCode code = XmlErrorCode::Ok;
    usize offset = 0u;
    u32 line = 1u;
    u32 column = 1u;
    i32 os_error = 0;

    constexpr XmlError() noexcept = default;
    constexpr XmlError(XmlErrorCode c, usize off = 0u, u32 ln = 1u, u32 col = 1u, i32 os = 0) noexcept
        : code(c), offset(off), line(ln), column(col), os_error(os) {}

    [[nodiscard]] static constexpr XmlError ok() noexcept { return XmlError{}; }

    [[nodiscard]] constexpr bool is_ok() const noexcept { return code == XmlErrorCode::Ok; }
    [[nodiscard]] constexpr bool is_err() const noexcept { return code != XmlErrorCode::Ok; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_ok(); }

    [[nodiscard]] StringRef message() const noexcept { return error_message(code); }
    [[nodiscard]] Error to_error() const noexcept;

    // Formats a human-readable diagnostic (e.g. "line 3, column 12: mismatched closing tag") with zero heap allocation.
    [[nodiscard]] FixedString<128u> format() const noexcept;

    [[nodiscard]] constexpr bool operator==(const XmlError& other) const noexcept = default;
};

[[nodiscard]] inline XmlError make_error_at(XmlErrorCode code, StringRef input, usize byte_offset) noexcept {
    const LineColumn lc = compute_line_column(input, byte_offset);
    return XmlError(code, byte_offset, lc.line, lc.column, 0);
}

} // namespace keel::xml
