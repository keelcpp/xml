# keel::xml

Fast, strict XML 1.0 + XML Namespaces C++20 streaming pull parser (`XmlReader`), immutable arena-backed DOM (`Document` / `NodeView`), mutable DOM (`Node`), and streaming `XmlWriter` built exclusively on [`keel`](https://github.com/keelcpp/keel).

## SAST Tools

[![PVS-Studio](https://img.shields.io/badge/PVS--Studio-SAST%20Verified-01a8e5?style=for-the-badge)](https://pvs-studio.com/pvs-studio/?utm_source=website&utm_medium=github&utm_campaign=open_source)

[PVS-Studio](https://pvs-studio.com/pvs-studio/?utm_source=website&utm_medium=github&utm_campaign=open_source) - static code analyzer for Enterprise (C, C++, C#, Go, and Java) and Web (JS and TS) development.

## Features

- **Zero STL** in headers and implementation (`keel::*` primitives, arenas, UTF-8, numbers, and filesystem I/O only).
- **Zero exceptions / RTTI required** (`Result<Document, XmlError>` with 1-based `line`, `column`, and byte `offset`; tested under `-fno-exceptions -fno-rtti`).
- **Secure by default**: `<!DOCTYPE` and external/internal `<!ENTITY` declarations are rejected out of the box (`ParseOptions::allow_doctype = false`), eliminating XXE and Billion Laughs expansion attacks alongside configurable depth, attribute, and input size caps.
- **Full XML Namespaces 1.0**: scoped `xmlns` and `xmlns:prefix` bindings (plus built-in `xml:` and `xml:space="preserve"`), namespace-aware lookups (`child_ns`, `elements_ns`, `attr_ns`), and automatic `xmlns` emission in `XmlWriter`.
- **Three-tier architecture**:
  - `XmlReader`: zero-copy `StringRef` and `O(1)`-memory chunked stream StAX pull parser with `read_inner_xml` and `skip_element`.
  - `Document` / `parse_into(Arena&, ...)` + `NodeView`: contiguous `keel::Arena` storage with safe absent-node chaining (`doc.root().child_ns("DAV:", "prop").child_ns("DAV:", "getcontentlength").u64_or(0)`).
  - `Node` + `XmlWriter`: owned mutable DOM (`clone`, `from_view`) and streaming serializer targeting `String&` or custom `XmlStreamSink` callbacks with atomic file writes (`write_file_atomic`).
- **Reference-verified W3C XML 1.0 (5th Edition) + Namespaces 1.0 conformance**: differential CTest suite (`tests/verify_reference.py`, 2,300+ curated & fuzzed cases against C Expat across full-buffer, 3-byte streaming, and `XmlWriter` round-trips) plus full official W3C `xmlconf` (`xmlts20130923`) verification (`python tests/verify_reference.py <path/to/test_xml> --w3c-xmlconf`).

## Building & Running Tests

```bash
cmake -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## License

Zero-Clause BSD ([0BSD](LICENSE)).
