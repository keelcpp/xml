#!/usr/bin/env python3
"""
Strict XML 1.0 (Fifth Edition) + Namespaces in XML 1.0 reference verification for keel::xml.

Verification layers:
  1. Offline Curated Conformance & Security Corpus (~260 surgical W3C/Clark/Tobin/OWASP vectors):
     - XMLDecl grammar, BOMs & encoding boundaries, Unicode Char & NameStartChar/NameChar 5e boundaries,
       attribute-value normalization (§3.3.3), line-ending normalization (§2.11), Namespaces 1.0 rules,
       PI/comment/CDATA edge cases, XXE / Billion Laughs / overlong UTF-8 / truncated inputs.
  2. Deterministic Differential Fuzzer (2,000 generated & mutated documents, fixed seed) vs Python's
     C Expat (`xml.parsers.expat`), verifying:
     - 100% accept/reject agreement
     - 100% byte-for-byte Namespace-Expanded Infoset equivalence
     - 3-byte chunked streaming `XmlReader` equivalence, `Document` DOM parity, `XmlWriter` round-trip,
       and zero memory leaks (`LeakCheckScope`).
  3. Optional Official W3C XML Conformance Test Suite (`--w3c-xmlconf`, `xmlts20130923`, 2,500+ tests):
     - Cached & SHA-256 verified outside git (`build/_xmlconf_cache`), driven directly from `xmlconf.xml`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import xml.parsers.expat as expat
from typing import Dict, List, Optional, Tuple

W3C_XMLTS_URL = "https://www.w3.org/XML/Test/xmlts20130923.tar.gz"
W3C_XMLTS_SHA256 = "9b61db9f5dbffa545f4b8d78422167083a8568c59bd1129f94138f936cf6fc1f"

# Mirror of keel::xml::XmlErrorCode values
ERR_OK = 0
ERR_UNSUPPORTED_ENCODING = 10
ERR_DOCTYPE_DISALLOWED = 11

ASCII_ENCODINGS = {"US-ASCII", "ASCII", "ISO-646-US", "ANSI_X3.4-1968"}
SUPPORTED_ENCODINGS = {"UTF-8"} | ASCII_ENCODINGS


def infoset_escape(s: str) -> str:
    out = bytearray()
    for b in s.encode("utf-8"):
        if b == 0x5C:  # '\\'
            out.extend(b"\\\\")
        elif b < 0x20 or b == 0x7F or b == 0x09 or b == 0x3D:  # control, tab, '='
            out.extend(f"\\x{b:02x}".encode("ascii"))
        else:
            out.append(b)
    return out.decode("utf-8")


class _RejectParse(Exception):
    pass


def expat_oracle(raw: bytes, resolve_namespaces: bool = True) -> Tuple[bool, str]:
    """
    Reference oracle backed by C Expat (`xml.parsers.expat`) under keel::xml's exact contract:
      - UTF-8 (or US-ASCII when declared without UTF-8 BOM and all bytes < 0x80)
      - XML 1.0 Fifth Edition (`version="1.x"`) + Namespaces in XML 1.0
      - DOCTYPE / DTD / external entities strictly forbidden
    Returns `(accepted, canonical_ns_infoset)`.
    """
    # 1. Non-UTF-8 BOMs / UTF-16 / UTF-32 / EBCDIC signatures -> reject
    if len(raw) >= 4:
        b0, b1, b2, b3 = raw[0], raw[1], raw[2], raw[3]
        if (
            (b0 == 0x00 and b1 == 0x00 and b2 == 0xFE and b3 == 0xFF)
            or (b0 == 0xFF and b1 == 0xFE and b2 == 0x00 and b3 == 0x00)
            or (b0 == 0x00 and b1 == 0x00 and b2 == 0x00 and b3 == 0x3C)
            or (b0 == 0x3C and b1 == 0x00 and b2 == 0x00 and b3 == 0x00)
            or (b0 == 0x00 and b1 == 0x3C and b2 == 0x00)
            or (b0 == 0x3C and b1 == 0x00 and b3 == 0x00)
            or (b0 == 0x4C and b1 == 0x6F and b2 == 0xA7 and b3 == 0x94)
        ):
            return False, ""
    if len(raw) >= 2 and ((raw[0] == 0xFE and raw[1] == 0xFF) or (raw[0] == 0xFF and raw[1] == 0xFE)):
        return False, ""

    had_utf8_bom = raw.startswith(b"\xef\xbb\xbf")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, ""

    sep = "\x01" if resolve_namespaces else None
    parser = expat.ParserCreate(None, sep)
    parser.buffer_text = True

    lines: List[str] = []
    pending_text: List[str] = []

    def flush_text() -> None:
        if pending_text:
            joined = "".join(pending_text)
            pending_text.clear()
            if joined:
                lines.append(f"T:{infoset_escape(joined)}\n")

    def split_exp(name: str) -> Tuple[str, str]:
        if resolve_namespaces and "\x01" in name:
            ns, loc = name.split("\x01", 1)
            return ns, loc
        return "", name

    def on_xml_decl(version: Optional[str], encoding: Optional[str], standalone: int) -> None:
        if version is not None:
            if not re.fullmatch(r"1\.[0-9]+", version):
                raise _RejectParse("unsupported XML version")
        if encoding is not None:
            enc_up = encoding.upper()
            if enc_up not in SUPPORTED_ENCODINGS:
                raise _RejectParse("unsupported encoding")
            if enc_up in ASCII_ENCODINGS:
                if had_utf8_bom or any(b >= 0x80 for b in raw):
                    raise _RejectParse("non-ASCII byte in US-ASCII document")

    def on_doctype(doctype_name: str, sysid: Optional[str], pubid: Optional[str], has_internal_subset: int) -> None:
        raise _RejectParse("DOCTYPE disallowed")

    def on_start(name: str, attrs: Dict[str, str]) -> None:
        flush_text()
        ns, loc = split_exp(name)
        exp_attrs: List[Tuple[str, str, str]] = []
        for k, v in attrs.items():
            ans, aloc = split_exp(k)
            exp_attrs.append((ans, aloc, v))
        exp_attrs.sort(key=lambda item: (item[0].encode("utf-8"), item[1].encode("utf-8")))
        parts = [f"S:{infoset_escape(ns)}\t{infoset_escape(loc)}"]
        for ans, aloc, val in exp_attrs:
            parts.append(f"\t{infoset_escape(ans)}\t{infoset_escape(aloc)}={infoset_escape(val)}")
        lines.append("".join(parts) + "\n")

    def on_end(name: str) -> None:
        flush_text()
        ns, loc = split_exp(name)
        lines.append(f"E:{infoset_escape(ns)}\t{infoset_escape(loc)}\n")

    def on_char(data: str) -> None:
        pending_text.append(data)

    def on_pi(target: str, data: str) -> None:
        flush_text()
        lines.append(f"P:{infoset_escape(target)}\t{infoset_escape(data)}\n")

    def on_comment(data: str) -> None:
        flush_text()
        lines.append(f"C:{infoset_escape(data)}\n")

    parser.XmlDeclHandler = on_xml_decl
    parser.StartDoctypeDeclHandler = on_doctype
    parser.StartElementHandler = on_start
    parser.EndElementHandler = on_end
    parser.CharacterDataHandler = on_char
    parser.ProcessingInstructionHandler = on_pi
    parser.CommentHandler = on_comment

    try:
        parser.Parse(raw, True)
        flush_text()
        return True, "".join(lines)
    except (expat.ExpatError, _RejectParse):
        return False, ""


def run_keel_batch(
    test_xml_bin: str, items: List[Tuple[int, bytes]]
) -> List[Tuple[int, bool, bytes, str]]:
    """
    Executes `test_xml --batch-verify <in_file> <out_file>` in a single process under LeakCheckScope.
    Each input item is `(flags, raw_bytes)`:
      flags bit 0 (1): resolve_namespaces
      flags bit 1 (2): allow_doctype
      flags bit 2 (4): check_roundtrip (3-byte streaming reader + Document + XmlWriter round-trip)
    Returns list of `(err_code, consistency_ok, jclark_c14n_bytes, ns_infoset_str)`.
    """
    with tempfile.TemporaryDirectory(prefix="keel_xml_ref_") as tmpdir:
        in_path = os.path.join(tmpdir, "batch_in.bin")
        out_path = os.path.join(tmpdir, "batch_out.bin")

        with open(in_path, "wb") as f:
            f.write(struct.pack("<I", len(items)))
            for flags, payload in items:
                f.write(struct.pack("<BI", flags, len(payload)))
                f.write(payload)

        proc = subprocess.run(
            [test_xml_bin, "--batch-verify", in_path, out_path],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"test_xml --batch-verify failed (exit {proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )

        data = open(out_path, "rb").read()
        (count,) = struct.unpack_from("<I", data, 0)
        if count != len(items):
            raise RuntimeError(f"Batch output count mismatch: got {count}, expected {len(items)}")

        pos = 4
        results: List[Tuple[int, bool, bytes, str]] = []
        for _ in range(count):
            err_code, consistent, jc_len = struct.unpack_from("<HBI", data, pos)
            pos += 7
            jc_bytes = data[pos : pos + jc_len]
            pos += jc_len
            (info_len,) = struct.unpack_from("<I", data, pos)
            pos += 4
            info_str = data[pos : pos + info_len].decode("utf-8")
            pos += info_len
            results.append((err_code, bool(consistent), jc_bytes, info_str))
        return results


def build_curated_corpus() -> List[Tuple[str, bool, bytes]]:
    """Returns `(label, resolve_namespaces, raw_xml_bytes)` covering W3C XML 1.0 5e + NS 1.0 + OWASP."""
    c: List[Tuple[str, bool, bytes]] = []

    def add(label: str, xml_data: bytes | str, ns: bool = True) -> None:
        b = xml_data.encode("utf-8") if isinstance(xml_data, str) else xml_data
        c.append((label, ns, b))

    # --- A. XML Declaration & Encoding boundaries (§2.8, §4.3.3) ---
    add("decl-minimal", '<?xml version="1.0"?><r/>')
    add("decl-single-quotes", "<?xml version='1.0' encoding='UTF-8' standalone='no'?><r/>")
    add("decl-spaces-eq", '<?xml   version = "1.0"   encoding = "utf-8"   standalone = "yes"  ?><r/>')
    add("decl-5e-v17", '<?xml version="1.7"?><r/>')
    add("decl-utf8-bom", b"\xef\xbb\xbf<?xml version='1.0' encoding='UTF-8'?><r/>")
    add("decl-us-ascii-valid", '<?xml version="1.0" encoding="US-ASCII"?><r>&#xE9;</r>')
    add("decl-us-ascii-high-byte", b'<?xml version="1.0" encoding="US-ASCII"?><r>\xc3\xa9</r>')
    add("decl-us-ascii-with-utf8-bom", b'\xef\xbb\xbf<?xml version="1.0" encoding="US-ASCII"?><r/>')
    add("decl-no-space-between-attrs", '<?xml version="1.0"encoding="UTF-8"?><r/>')
    add("decl-wrong-order", '<?xml version="1.0" standalone="yes" encoding="UTF-8"?><r/>')
    add("decl-missing-version", '<?xml encoding="UTF-8"?><r/>')
    add("decl-empty", "<?xml?><r/>")
    add("decl-uppercase-xml", '<?XML version="1.0"?><r/>')
    add("decl-mixedcase-xml", '<?xMl version="1.0"?><r/>')
    add("decl-after-space", ' <?xml version="1.0"?><r/>')
    add("decl-after-comment", '<!--c--><?xml version="1.0"?><r/>')
    add("decl-inside-root", '<r><?xml version="1.0"?></r>')
    add("decl-v20-bad", '<?xml version="2.0"?><r/>')
    add("decl-v10-trailing-space", '<?xml version="1.0 "?><r/>')
    add("decl-v10-empty-minor", '<?xml version="1."?><r/>')
    add("decl-standalone-caps", '<?xml version="1.0" standalone="YES"?><r/>')
    add("decl-standalone-true", '<?xml version="1.0" standalone="true"?><r/>')
    add("decl-extra-attr", '<?xml version="1.0" foo="bar"?><r/>')
    add("decl-enc-empty", '<?xml version="1.0" encoding=""?><r/>')
    add("decl-enc-leading-digit", '<?xml version="1.0" encoding="8UTF"?><r/>')
    add("decl-enc-bad-char", '<?xml version="1.0" encoding="UTF:8"?><r/>')
    add("decl-enc-latin1", '<?xml version="1.0" encoding="ISO-8859-1"?><r/>')
    add("decl-utf16le-bom", b"\xff\xfe<\x00r\x00/\x00>\x00")
    add("decl-utf16be-bom", b"\xfe\xff\x00<\x00r\x00/\x00>")
    add("decl-utf32be-bom", b"\x00\x00\xfe\xff\x00\x00\x00<")
    add("decl-utf32le-bom", b"\xff\xfe\x00\x00<\x00\x00\x00")
    add("decl-utf16le-nobom", "<r/>".encode("utf-16-le"))
    add("decl-utf16be-nobom", "<r/>".encode("utf-16-be"))
    add("decl-ebcdic", b"\x4c\x6f\xa7\x94\x40")

    # --- B. Line-Ending (§2.11) & Attribute-Value Normalization (§3.3.3) ---
    add("eol-text", "<r>a\r\nb\rc\nd</r>")
    add("eol-cdata", "<r><![CDATA[a\r\nb\rc\nd]]></r>")
    add("eol-comment", "<!--a\r\nb\rc--><r/>")
    add("eol-pi", "<?pi a\r\nb\rc?><r/>")
    add("attr-norm-raw-ws", '<r a="x\r\ny\rz\tw\nv"/>')
    add("attr-norm-charrefs-preserved", '<r a="x&#xD;&#xA;y&#13;z&#9;w&#10;v"/>')
    add("attr-lt-via-charref", '<r a="&#60;&#x3c;&lt;"/>')
    add("attr-lt-literal-forbidden", '<r a="a<b"/>')
    add("attr-cdata-close-allowed", '<r a="foo]]>bar"/>')
    add("text-cdata-close-forbidden", "<r>foo]]>bar</r>")

    # --- C. Character Ranges (§2.2) & Character References (§4.1) ---
    add("char-astral-valid", "<r>\U0001F680 &#x10000; &#x10FFFF;</r>")
    add("char-leading-zeros-dec", "<r>&#0000000000000000000000000000000000065;</r>")
    add("char-leading-zeros-hex", "<r>&#x0000000000000000000000000000000041;</r>")
    add("char-uppercase-X-forbidden", "<r>&#X41;</r>")
    add("char-empty-dec", "<r>&#;</r>")
    add("char-empty-hex", "<r>&#x;</r>")
    add("char-plus-forbidden", "<r>&#+65;</r>")
    add("char-nul-raw", b"<r>\x00</r>")
    add("char-nul-ref", "<r>&#0;</r>")
    for ctrl in (0x01, 0x02, 0x08, 0x0B, 0x0C, 0x0E, 0x1F):
        add(f"char-ctrl-raw-{ctrl:02x}", bytes([0x3C, 0x72, 0x3E, ctrl, 0x3C, 0x2F, 0x72, 0x3E]))
        add(f"char-ctrl-ref-{ctrl:02x}", f"<r>&#x{ctrl:x};</r>")
        add(f"char-ctrl-comment-{ctrl:02x}", b"<!--" + bytes([ctrl]) + b"--><r/>")
        add(f"char-ctrl-pi-{ctrl:02x}", b"<?p " + bytes([ctrl]) + b"?><r/>")
        add(f"char-ctrl-cdata-{ctrl:02x}", b"<r><![CDATA[" + bytes([ctrl]) + b"]]></r>")
    add("char-del-0x7f-allowed-in-xml10", "<r>\x7f&#x7f;</r>")
    add("char-nel-0x85-allowed", "<r>\u0085</r>")
    add("char-fffe-text", b"<r>\xef\xbf\xbe</r>")
    add("char-ffff-text", b"<r>\xef\xbf\xbf</r>")
    add("char-fffe-attr", b'<r a="\xef\xbf\xbe"/>')
    add("char-fffe-comment", b"<!--\xef\xbf\xbe--><r/>")
    add("char-ffff-cdata", b"<r><![CDATA[\xef\xbf\xbf]]></r>")
    add("char-fffe-pi", b"<?pi \xef\xbf\xbe?><r/>")
    add("char-fffe-ref", "<r>&#xFFFE;</r>")
    add("char-ffff-ref", "<r>&#xFFFF;</r>")
    add("char-ffd-valid", "<r>\ufffd&#xFFFD;</r>")
    add("char-surrogate-d800-ref", "<r>&#xD800;</r>")
    add("char-surrogate-dfff-ref", "<r>&#xDFFF;</r>")
    add("char-cesu8-surrogate-raw", b"<r>\xed\xa0\x80</r>")
    add("char-overlong-2byte-slash", b"<r>\xc0\xaf</r>")
    add("char-overlong-3byte", b"<r>\xe0\x80\xaf</r>")
    add("char-above-10ffff-ref", "<r>&#x110000;</r>")

    # --- D. XML 1.0 5th Edition NameStartChar / NameChar boundaries (§2.3) ---
    # Note: Python's bundled libexpat still uses XML 1.0 4th-Edition `nametab.h` (rejecting characters newly
    # permitted by W3C XML 1.0 Fifth Edition such as U+02FF, U+0370..037D, U+200C..200D, U+3001, U+FEFF,
    # U+10000..EFFFF). Those 5th-Edition-specific codepoints are verified directly against the W3C 5e grammar
    # and the official W3C `eduni/errata-4e` (`EDITION="5"`) suite below!
    valid_starts_4e = [
        ("latin-A", "A"), ("underscore", "_"), ("latin-c0", "\u00C0"), ("latin-d6", "\u00D6"),
        ("latin-d8", "\u00D8"), ("latin-f6", "\u00F6"), ("latin-f8", "\u00F8"), ("cyrillic", "Привет"),
        ("cjk-4e00", "漢字"),
    ]
    for lbl, ch in valid_starts_4e:
        add(f"name-start-ok-{lbl}", f"<{ch}/>")

    invalid_starts = [
        ("digit", "1a"), ("hyphen", "-a"), ("dot", ".a"),
        ("middledot-b7", "\u00B7a"), ("mul-d7", "\u00D7"), ("div-f7", "\u00F7"),
        ("combining-0300", "\u0300a"), ("greek-qmark-037e", "\u037E"),
        ("enquad-2000", "\u2000"), ("undertie-203f", "\u203Fa"), ("ideospace-3000", "\u3000"),
        ("pua-plane15-f0000", "\U000F0000"),
    ]
    for lbl, nm in invalid_starts:
        add(f"name-start-bad-{lbl}", f"<{nm}/>")

    valid_conts_4e = ["a-1.2_3", "a\u00B7b"]
    for idx, nm in enumerate(valid_conts_4e):
        add(f"name-cont-ok-{idx}", f"<{nm}/>")

    # --- E. Namespaces in XML 1.0 (Tobin eduni/namespaces/1.0 edge cases) ---
    add("ns-default-and-undeclare", '<r xmlns="urn:a"><c xmlns=""><d/></c></r>')
    add("ns-prefixed-rebind", '<p:r xmlns:p="urn:1"><p:c xmlns:p="urn:2" p:k="v"/></p:r>')
    add("ns-attr-does-not-inherit-default", '<r xmlns="urn:a" xmlns:p="urn:a" a="1" p:a="2"/>')
    add("ns-attr-collision-after-expand", '<r xmlns:p1="urn:a" xmlns:p2="urn:a" p1:k="1" p2:k="2"/>')
    add("ns-prefix-empty-undeclare-forbidden-in-10", '<r xmlns:p=""/>')
    add("ns-unbound-elem", "<p:r/>")
    add("ns-unbound-attr", '<r p:k="1"/>')
    add("ns-xml-prefix-builtin", '<r xml:lang="en" xml:space="preserve">  </r>')
    add("ns-xml-prefix-exact-rebind-ok", f'<r xmlns:xml="http://www.w3.org/XML/1998/namespace" xml:lang="ru"/>')
    add("ns-xml-prefix-wrong-uri", '<r xmlns:xml="urn:wrong"/>')
    add("ns-other-prefix-to-xml-uri", '<r xmlns:x="http://www.w3.org/XML/1998/namespace"/>')
    add("ns-default-to-xml-uri", '<r xmlns="http://www.w3.org/XML/1998/namespace"/>')
    add("ns-xmlns-prefix-rebind-own-uri", '<r xmlns:xmlns="http://www.w3.org/2000/xmlns/"/>')
    add("ns-other-prefix-to-xmlns-uri", '<r xmlns:x="http://www.w3.org/2000/xmlns/"/>')
    add("ns-default-to-xmlns-uri", '<r xmlns="http://www.w3.org/2000/xmlns/"/>')
    add("ns-xmlns-prefixed-elem-forbidden", "<xmlns:r/>")
    add("ns-xmlns-unprefixed-elem-ok", "<xmlns/>")
    add("ns-two-colons-elem", '<a:b:c xmlns:a="urn:a"/>')
    add("ns-two-colons-attr", '<r xmlns:a="urn:a" a:b:c="1"/>')
    add("ns-leading-colon", "<:r/>")
    add("ns-trailing-colon", "<r:/>")
    add("ns-local-starts-with-digit", '<a:1 xmlns:a="urn:a"/>')
    add("ns-local-starts-with-hyphen", '<a:-b xmlns:a="urn:a"/>')
    add("ns-local-starts-with-middledot", '<a:\u00B7b xmlns:a="urn:a"/>')
    add("ns-pi-colon-forbidden", "<?a:b data?><r/>")
    add("ns-disabled-colons-ok", "<:a:b:c :x:y='1'><?p:q data?></:a:b:c>", ns=False)

    # --- F. Comments, PIs, CDATA, Prolog/Epilog & OWASP Security ---
    add("pi-xml-stylesheet-ok", '<?xml-stylesheet type="text/xsl" href="a.xsl"?><r/>')
    add("pi-empty-data", "<?target?><r/>")
    add("pi-empty-with-space", "<?target   ?><r/>")
    add("comment-single-hyphens-ok", "<!-- -a-b-c --><r/>")
    add("comment-double-hyphen-bad", "<!-- a--b --><r/>")
    add("comment-triple-end-bad", "<!-- a---><r/>")
    add("cdata-nested-brackets", "<r><![CDATA[[[[a]]b]]]]><![CDATA[>]]></r>")
    add("cdata-outside-root-bad", "<![CDATA[x]]><r/>")
    add("cdata-after-root-bad", "<r/><![CDATA[x]]>")
    add("epilog-pi-and-comment-ok", "<!--p1--><?p1 a?><r/><!--p2--><?p2 b?>  \r\n ")
    add("epilog-text-bad", "<r/>hello")
    add("epilog-charref-bad", "<r/>&#32;")
    add("epilog-second-root-bad", "<r/><s/>")
    add("prolog-text-bad", "hello<r/>")
    add("empty-doc-bad", "")
    add("only-ws-bad", "   \n\t  ")
    add("only-comment-bad", "<!-- only -->")
    add("tag-space-after-lt-bad", "< r/>")
    add("tag-space-after-slash-bad", "<r></ r>")
    add("tag-trailing-space-in-close-ok", "<r></r \t\r\n>")
    add("tag-attr-in-close-bad", '<r></r a="1">')
    add("tag-space-after-selfclose-slash-bad", "<r/ >")
    add("tag-no-space-between-attrs-bad", '<r a="1"b="2"/>')
    add("tag-unquoted-attr-bad", "<r a=1/>")
    add("owasp-xxe-external", '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>')
    add("owasp-xxe-param", '<!DOCTYPE r [<!ENTITY % pe SYSTEM "http://127.0.0.1/x">%pe;]><r/>')
    add("owasp-billion-laughs", '<!DOCTYPE r [<!ENTITY a "12345"><!ENTITY b "&a;&a;">]><r>&b;</r>')
    add("owasp-simple-doctype", "<!DOCTYPE r><r/>")

    # Truncation at every byte boundary of a rich document
    sample = b'<?xml version="1.0" encoding="UTF-8"?><!--c--><p:root xmlns:p="urn:x" a="1&amp;2"><?pi d?><![CDATA[xy]]>ok</p:root>'
    for cut in range(len(sample) - 1):
        c.append((f"trunc-{cut}", True, sample[:cut]))

    return c


def generate_fuzz_corpus(seed: int = 0x4B45454C, count: int = 2000) -> List[Tuple[str, bool, bytes]]:
    rng = random.Random(seed)
    prefixes = ["", "a", "b", "ns", "Д"]
    uris = ["urn:one", "urn:two", "http://example.com/ns", "DAV:", ""]
    locals_pool = ["item", "node_1", "эл-2", "αβ", "data.v", "xmlns"]
    attr_locals = ["id", "k1", "тип", "flag", "href", "val"]
    text_atoms = [
        "hello", "  \t ", "a &amp; b", "&lt;tag&gt;", "&quot;'&apos;",
        "line1\r\nline2\rline3\n", "&#x1F680;", "&#00065;", "Кириллица", "漢字",
    ]
    attr_atoms = [
        "plain", "a\tb\r\nc\rd", "&#10;&#9;&#13;", "&lt;&amp;&quot;&apos;&gt;",
        "foo]]>bar", "100%", "значение", "",
    ]

    def build_elem(depth: int, bound: Dict[str, str]) -> str:
        cur_bound = dict(bound)
        decls: List[str] = []
        used_attr_qnames = set()
        used_expanded = set()

        # Optionally bind/rebind 0..2 namespace prefixes or default namespace
        for _ in range(rng.randint(0, 2)):
            p = rng.choice(prefixes)
            u = rng.choice(uris)
            if p != "" and u == "":
                continue
            q = "xmlns" if p == "" else f"xmlns:{p}"
            if q in used_attr_qnames:
                continue
            used_attr_qnames.add(q)
            cur_bound[p] = u
            qt = rng.choice(['"', "'"])
            decls.append(f"{q}={qt}{u}{qt}")

        valid_elem_pfxs = [p for p, u in cur_bound.items() if p == "" or u != ""]
        if "" not in valid_elem_pfxs:
            valid_elem_pfxs.append("")
        ep = rng.choice(valid_elem_pfxs)
        eloc = rng.choice(locals_pool)
        eqname = eloc if ep == "" else f"{ep}:{eloc}"

        attrs: List[str] = list(decls)
        valid_attr_pfxs = [""] + [p for p, u in cur_bound.items() if p != "" and u != ""]
        for _ in range(rng.randint(0, 3)):
            ap = rng.choice(valid_attr_pfxs)
            aloc = rng.choice(attr_locals)
            aq = aloc if ap == "" else f"{ap}:{aloc}"
            auri = "" if ap == "" else cur_bound[ap]
            if aq in used_attr_qnames or (auri != "" and (auri, aloc) in used_expanded):
                continue
            used_attr_qnames.add(aq)
            if auri != "":
                used_expanded.add((auri, aloc))
            aval = rng.choice(attr_atoms)
            qt = rng.choice(['"', "'"])
            if qt == "'":
                aval = aval.replace("'", "&apos;")
            else:
                aval = aval.replace('"', "&quot;")
            eq_sp = rng.choice(["=", " = ", " ="])
            attrs.append(f"{aq}{eq_sp}{qt}{aval}{qt}")

        rng.shuffle(attrs)
        attr_str = (" " + " ".join(attrs)) if attrs else ""

        if depth >= 3 or rng.random() < 0.30:
            if rng.random() < 0.5:
                return f"<{eqname}{attr_str}/>"
            return f"<{eqname}{attr_str}></{eqname}>"

        children: List[str] = []
        for _ in range(rng.randint(1, 4)):
            kind = rng.random()
            if kind < 0.40:
                children.append(build_elem(depth + 1, cur_bound))
            elif kind < 0.72:
                children.append(rng.choice(text_atoms))
            elif kind < 0.84:
                cd = rng.choice(["raw < & > text", "line\r\nbreak", "[[brackets]]"])
                children.append(f"<![CDATA[{cd}]]>")
            elif kind < 0.92:
                cm = rng.choice([" note ", " single - dash ", "multi\r\nline"])
                children.append(f"<!--{cm}-->")
            else:
                pt = rng.choice(["target", "proc_1", "xml-note"])
                pd = rng.choice(["", " k='1'", " a\r\nb"])
                children.append(f"<?{pt}{pd}?>")

        close_sp = rng.choice(["", " ", "\n"])
        return f"<{eqname}{attr_str}>{''.join(children)}</{eqname}{close_sp}>"

    out: List[Tuple[str, bool, bytes]] = []
    valid_target = int(count * 0.65)
    for i in range(valid_target):
        prolog = ""
        if rng.random() < 0.5:
            prolog += '<?xml version="1.0" encoding="UTF-8"?>\n'
        if rng.random() < 0.25:
            prolog += "<!-- prolog -->\n"
        if rng.random() < 0.20:
            prolog += "<?pi_pre info?>\n"
        epilog = "\n<!-- epilog -->" if rng.random() < 0.25 else ""
        doc = prolog + build_elem(0, {"": ""}) + epilog
        raw = doc.encode("utf-8")
        if rng.random() < 0.15:
            raw = b"\xef\xbb\xbf" + raw
        out.append((f"fuzz-valid-{i}", True, raw))

    # Mutate valid documents to exercise error recovery, boundary conditions, and tricky rejections
    for i in range(count - valid_target):
        base = bytearray(out[i % valid_target][2])
        mut = rng.randint(0, 7)
        if mut == 0 and len(base) > 4:
            # Cut at random offset
            base = base[: rng.randint(0, len(base) - 1)]
        elif mut == 1 and len(base) > 2:
            # Inject forbidden control byte or invalid UTF-8 byte
            idx = rng.randint(0, len(base) - 1)
            base[idx] = rng.choice([0x00, 0x01, 0x07, 0x1B, 0x80, 0xC0, 0xFE, 0xFF])
        elif mut == 2 and len(base) > 4:
            # Delete a delimiter byte (`<`, `>`, `"`, `'`, `/`, `=`)
            delims = [j for j, b in enumerate(base) if b in b"<>\"'/=:"]
            if delims:
                del base[rng.choice(delims)]
        elif mut == 3:
            # Append trailing garbage after root
            base.extend(b"trailing_garbage")
        elif mut == 4:
            # Inject literal `]]>` or `--`
            idx = rng.randint(0, len(base))
            base[idx:idx] = rng.choice([b"]]>", b"<!-- a--b -->", b"<p_unbound:x/>", b"&#xD800;", b"&#X41;"])
        elif mut == 5 and len(base) > 4:
            # Duplicate or corrupt tag character
            idx = rng.randint(0, len(base) - 1)
            base[idx:idx] = bytes([rng.randint(1, 255)])
        elif mut == 6:
            # Inject mid-document XML declaration
            base.extend(b'<?xml version="1.0"?>')
        else:
            # Inject UTF-16FFFE noncharacter UTF-8 bytes
            idx = rng.randint(0, len(base))
            base[idx:idx] = b"\xef\xbf\xbe"
        out.append((f"fuzz-mut-{i}", True, bytes(base)))

    return out


def verify_differential_suite(test_xml_bin: str) -> None:
    curated = build_curated_corpus()
    fuzzed = generate_fuzz_corpus(seed=0x4B45454C, count=2000)
    combined = curated + fuzzed

    batch_in: List[Tuple[int, bytes]] = []
    for _, resolve_ns, raw in combined:
        flags = (1 if resolve_ns else 0) | 4  # resolve_ns + full streaming/DOM/XmlWriter round-trip check
        batch_in.append((flags, raw))

    keel_results = run_keel_batch(test_xml_bin, batch_in)

    failures: List[str] = []
    accepted_count = 0
    rejected_count = 0

    for (label, resolve_ns, raw), (err_code, consistent, _, keel_infoset) in zip(combined, keel_results):
        keel_ok = err_code == ERR_OK
        exp_ok, exp_infoset = expat_oracle(raw, resolve_namespaces=resolve_ns)

        if not consistent:
            failures.append(f"[{label}] internal streaming/DOM/XmlWriter round-trip inconsistency on {raw[:120]!r}")
            continue

        if keel_ok != exp_ok:
            failures.append(
                f"[{label}] verdict mismatch: keel_ok={keel_ok} (code={err_code}) vs expat_ok={exp_ok}\n"
                f"  input={raw[:160]!r}"
            )
            continue

        if keel_ok:
            accepted_count += 1
            if keel_infoset != exp_infoset:
                failures.append(
                    f"[{label}] Infoset mismatch vs Expat:\n"
                    f"  input={raw[:160]!r}\n"
                    f"  keel :\n{keel_infoset}\n"
                    f"  expat:\n{exp_infoset}"
                )
        else:
            rejected_count += 1

    # Dedicated W3C XML 1.0 Fifth Edition NameStartChar / NameChar boundary verification
    w3c_5e_names: List[Tuple[str, bool, str]] = [
        ("5e-ext-2ff", True, "\u02FF"),
        ("5e-greek-370", True, "\u0370"),
        ("5e-greek-37d", True, "\u037D"),
        ("5e-greek-37e-bad", False, "\u037E"),
        ("5e-greek-37f", True, "\u037F"),
        ("5e-zwj-200c", True, "\u200C"),
        ("5e-zwj-200d", True, "\u200D"),
        ("5e-sup-2070", True, "\u2070"),
        ("5e-cjk-3001", True, "\u3001"),
        ("5e-feff-in-fdf0-fffd", True, "\uFEFF"),
        ("5e-astral-10000", True, "\U00010000"),
        ("5e-astral-effff", True, "\U000EFFFF"),
        ("5e-pua-f0000-bad", False, "\U000F0000"),
        ("5e-cont-036f", True, "a\u0300\u036Fb"),
        ("5e-cont-203f-2040", True, "a\u203F\u2040b"),
    ]
    w3c_5e_in = [(1 | 4, f"<{nm}/>".encode("utf-8")) for _, _, nm in w3c_5e_names]
    w3c_5e_res = run_keel_batch(test_xml_bin, w3c_5e_in)
    for (lbl, exp_ok, nm), (err_code, consistent, _, info) in zip(w3c_5e_names, w3c_5e_res):
        if not consistent or ((err_code == ERR_OK) != exp_ok):
            failures.append(f"[{lbl}] W3C 5e name boundary failed: code={err_code}, expected_ok={exp_ok}, name={nm!r}")
        elif exp_ok and info != f"S:\t{nm}\nE:\t{nm}\n":
            failures.append(f"[{lbl}] W3C 5e name infoset mismatch: {info!r}")

    if failures:
        print(f"[verify_reference] FAILED ({len(failures)} mismatches out of {len(combined)}):", file=sys.stderr)
        for msg in failures[:20]:
            print(" ", msg, file=sys.stderr)
        sys.exit(1)

    print(
        f"[verify_reference] Offline + Expat Differential PASSED: {len(combined)} cases "
        f"({len(curated)} curated W3C/OWASP + {len(fuzzed)} fuzzed; "
        f"{accepted_count} accepted, {rejected_count} rejected; 100% Expat & streaming/round-trip parity)"
    )


def ensure_w3c_xmlconf(cache_dir: str) -> str:
    os.makedirs(cache_dir, exist_ok=True)
    tgz_path = os.path.join(cache_dir, "xmlts20130923.tar.gz")
    if not os.path.isfile(tgz_path):
        print(f"[w3c-xmlconf] Downloading {W3C_XMLTS_URL} ...")
        req = urllib.request.Request(W3C_XMLTS_URL, headers={"User-Agent": "keel-xml-verifier/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp, open(tgz_path, "wb") as out_f:
            out_f.write(resp.read())

    actual_sha = hashlib.sha256(open(tgz_path, "rb").read()).hexdigest()
    if actual_sha != W3C_XMLTS_SHA256:
        raise RuntimeError(f"W3C xmlts SHA-256 mismatch: got {actual_sha}, expected {W3C_XMLTS_SHA256}")

    xmlconf_xml = os.path.join(cache_dir, "xmlconf", "xmlconf.xml")
    if not os.path.isfile(xmlconf_xml):
        with tarfile.open(tgz_path, "r:gz") as tf:
            tf.extractall(cache_dir, filter="data")
    return xmlconf_xml


def load_w3c_manifest(xmlconf_xml: str) -> List[Dict[str, str]]:
    base = os.path.dirname(xmlconf_xml)
    tests: List[Dict[str, str]] = []
    p = expat.ParserCreate()
    p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_ALWAYS)
    p.SetBase(base)
    base_stack = [base]

    def start(name: str, attrs: Dict[str, str]) -> None:
        b = base_stack[-1]
        if "xml:base" in attrs:
            b = os.path.normpath(os.path.join(b, attrs["xml:base"]))
        base_stack.append(b)
        if name == "TEST":
            rec = dict(attrs)
            rec["_path"] = os.path.normpath(os.path.join(b, attrs["URI"]))
            if "OUTPUT" in attrs:
                rec["_output_path"] = os.path.normpath(os.path.join(b, attrs["OUTPUT"]))
            tests.append(rec)

    def end(name: str) -> None:
        base_stack.pop()

    def ext_ent(context: str, ent_base: Optional[str], sys_id: str, pub_id: Optional[str]) -> int:
        decl_dir = ent_base if ent_base else base
        sub_path = os.path.normpath(os.path.join(decl_dir, sys_id))
        sp = p.ExternalEntityParserCreate(context)
        sp.SetBase(os.path.dirname(sub_path))
        with open(sub_path, "rb") as sf:
            sp.Parse(sf.read(), True)
        return 1

    p.StartElementHandler = start
    p.EndElementHandler = end
    p.ExternalEntityRefHandler = ext_ent
    with open(xmlconf_xml, "rb") as f:
        p.Parse(f.read(), True)
    return tests


def is_utf8_compatible_file(raw: bytes) -> bool:
    if len(raw) >= 2 and ((raw[0] == 0xFE and raw[1] == 0xFF) or (raw[0] == 0xFF and raw[1] == 0xFE)):
        return False
    if len(raw) >= 4 and (
        raw[:4] in (b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00", b"\x4c\x6f\xa7\x94")
        or (raw[0] == 0 and raw[1] == 0x3C)
        or (raw[0] == 0x3C and raw[1] == 0)
    ):
        return False
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    m = re.match(rb'^(?:\xef\xbb\xbf)?<\?xml\s+[^>]*?encoding\s*=\s*["\']([^"\']+)["\']', raw)
    if m:
        enc = m.group(1).decode("ascii", errors="ignore").upper()
        if enc not in SUPPORTED_ENCODINGS:
            return False
        if enc in ASCII_ENCODINGS and (raw.startswith(b"\xef\xbb\xbf") or any(b >= 0x80 for b in raw)):
            return False
    return True


def find_top_level_doctype(raw: bytes) -> int:
    """
    Returns byte offset of a top-level `<!DOCTYPE` declaration (ignoring `<!DOCTYPE` strings inside
    comments `<!--...-->`, processing instructions `<?...?>`, or `<![CDATA[...]]>`), or -1 if none.
    """
    i = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
    n = len(raw)
    while i < n:
        lt = raw.find(b"<", i)
        if lt < 0 or lt + 1 >= n:
            return -1
        if raw.startswith(b"<!--", lt):
            end = raw.find(b"-->", lt + 4)
            if end < 0:
                return -1
            i = end + 3
        elif raw.startswith(b"<?", lt):
            end = raw.find(b"?>", lt + 2)
            if end < 0:
                return -1
            i = end + 2
        elif raw.startswith(b"<![CDATA[", lt):
            end = raw.find(b"]]>", lt + 9)
            if end < 0:
                return -1
            i = end + 3
        elif raw.startswith(b"<!DOCTYPE", lt):
            return lt
        else:
            i = lt + 1
    return -1


def doctype_requires_dtd_mutation_or_entities(raw: bytes, dt_idx: int) -> bool:
    """
    Returns True if `raw` contains DTD constructs that alter the XML Infoset or require external/entity
    processing (`<!ENTITY`, `<!NOTATION`, `%`, external `SYSTEM`/`PUBLIC` subset, `<!ATTLIST` default
    values or non-CDATA types that normalize attribute whitespace differently from CDATA).
    """
    if dt_idx < 0:
        return False
    sub = raw[dt_idx:]
    if b"<!ENTITY" in sub or b"<!NOTATION" in sub or b"%" in sub[:4096]:
        return True
    if re.match(rb"<!DOCTYPE\s+\S+\s+(SYSTEM|PUBLIC)\b", sub):
        return True
    for att_m in re.finditer(rb"<!ATTLIST\s+([^>]+)>", sub):
        body = att_m.group(1)
        if b'"' in body or b"'" in body or b"(" in body:
            return True
        for kw in (b"ID", b"IDREF", b"IDREFS", b"ENTITY", b"ENTITIES", b"NMTOKEN", b"NMTOKENS", b"NOTATION"):
            if re.search(rb"\b" + kw + rb"\b", body):
                return True
    return False


def verify_w3c_xmlconf(test_xml_bin: str, cache_dir: str) -> None:
    xmlconf_xml = ensure_w3c_xmlconf(cache_dir)
    all_tests = load_w3c_manifest(xmlconf_xml)

    # Filter to XML 1.0 (5th Edition) + Namespaces 1.0 tests whose input file exists in the W3C archive
    xml10_recs = {"XML1.0", "XML1.0-errata2e", "XML1.0-errata3e", "XML1.0-errata4e", "NS1.0", "NS1.0-errata1e"}
    applicable: List[Tuple[Dict[str, str], bytes]] = []
    for t in all_tests:
        rec = t.get("RECOMMENDATION", "XML1.0")
        if rec not in xml10_recs:
            continue
        editions = t.get("EDITION", "1 2 3 4 5").split()
        if "5" not in editions:
            continue
        fpath = t["_path"]
        if not os.path.isfile(fpath):
            continue
        applicable.append((t, open(fpath, "rb").read()))

    # Pass 1: Default secure policy (`allow_doctype = False`) -> EVERY test with top-level `<!DOCTYPE` MUST fail!
    default_batch: List[Tuple[int, bytes]] = []
    for t, raw in applicable:
        ns = t.get("NAMESPACE", "yes") != "no"
        default_batch.append(((1 if ns else 0) | 4, raw))
    default_res = run_keel_batch(test_xml_bin, default_batch)

    # Pass 2: Entity-free benign `<!DOCTYPE` skip (`allow_doctype = True`) for standalone `valid` / `OUTPUT` checks
    dt_batch: List[Tuple[int, bytes]] = []
    for t, raw in applicable:
        ns = t.get("NAMESPACE", "yes") != "no"
        dt_batch.append(((1 if ns else 0) | 2 | 4, raw))
    dt_res = run_keel_batch(test_xml_bin, dt_batch)

    failures: List[str] = []
    stats = {
        "total_5e": len(applicable),
        "doctype_blocked_default": 0,
        "non_utf8_rejected": 0,
        "not_wf_passed": 0,
        "valid_passed": 0,
        "c14n_output_matched": 0,
        "dtd_dependent_skipped": 0,
        "optional_errors": 0,
    }

    for (t, raw), (def_code, def_cons, _, _), (dt_code, dt_cons, dt_jclark, _) in zip(
        applicable, default_res, dt_res
    ):
        tid = t.get("ID", t.get("URI", "?"))
        ttype = t.get("TYPE", "")
        ents = t.get("ENTITIES", "none")
        ns = t.get("NAMESPACE", "yes") != "no"
        dt_idx = find_top_level_doctype(raw)
        has_dt = dt_idx >= 0

        if not def_cons or not dt_cons:
            failures.append(f"[{tid}] streaming/DOM/round-trip consistency failure ({t['URI']})")
            continue

        # 1. Verify default security policy blocks all top-level DOCTYPE inputs
        if has_dt and is_utf8_compatible_file(raw):
            if def_code == ERR_OK:
                failures.append(f"[{tid}] SECURITY: <!DOCTYPE was accepted with allow_doctype=false! ({t['URI']})")
                continue
            stats["doctype_blocked_default"] += 1

        # 2. Non-UTF-8 encodings MUST be cleanly rejected
        if not is_utf8_compatible_file(raw):
            if def_code == ERR_OK or dt_code == ERR_OK:
                failures.append(f"[{tid}] non-UTF-8 test was unexpectedly accepted ({t['URI']})")
            else:
                stats["non_utf8_rejected"] += 1
            continue

        # 3. Skip tests that fundamentally require DTD entity/notation/external-subset/ATTLIST Infoset mutation
        if ents != "none" or doctype_requires_dtd_mutation_or_entities(raw, dt_idx):
            if def_code == ERR_OK:
                failures.append(f"[{tid}] DTD-entity test unexpectedly succeeded under default options ({t['URI']})")
            else:
                stats["dtd_dependent_skipped"] += 1
            continue

        # 4. W3C `TYPE="error"` = optional processor error per XML 1.0 §1.2 (processor MAY report or recover)
        if ttype == "error":
            stats["optional_errors"] += 1
            continue

        # 5. Standalone `not-wf` tests MUST be rejected!
        if ttype == "not-wf":
            if def_code != ERR_OK:
                # Also verify that if `allow_doctype=True` accepted it, the syntax error lived inside DTD
                # declarations (not in the XML body after `<!DOCTYPE ...>`).
                if has_dt and dt_code == ERR_OK:
                    stripped = re.sub(rb"<!DOCTYPE\b[^\[>]*(\[.*?\]\s*>|>)", b"", raw, count=1, flags=re.DOTALL)
                    exp_body_ok, _ = expat_oracle(stripped, resolve_namespaces=ns)
                    if not exp_body_ok:
                        failures.append(f"[{tid}] body-level not-wf missed after DOCTYPE ({t['URI']})")
                        continue
                stats["not_wf_passed"] += 1
            else:
                failures.append(f"[{tid}] standalone not-wf test was ACCEPTED! ({t['URI']}): {raw[:140]!r}")
            continue

        # 6. Standalone `valid` tests (and `invalid` tests, which are well-formed XML violating only DTD validity!)
        if ttype in ("valid", "invalid"):
            code_to_check = dt_code if has_dt else def_code
            if code_to_check != ERR_OK:
                failures.append(
                    f"[{tid}] well-formed W3C `{ttype}` test was REJECTED (code={code_to_check}) "
                    f"({t['URI']}): {raw[:160]!r}"
                )
                continue
            stats["valid_passed"] += 1

            if ttype == "valid" and "_output_path" in t and os.path.isfile(t["_output_path"]):
                expected_c14n = open(t["_output_path"], "rb").read()
                if dt_jclark != expected_c14n:
                    failures.append(
                        f"[{tid}] W3C Canonical XML OUTPUT mismatch ({t['URI']}):\n"
                        f"  got     : {dt_jclark[:180]!r}\n"
                        f"  expected: {expected_c14n[:180]!r}"
                    )
                    continue
                stats["c14n_output_matched"] += 1

    if failures:
        print(f"[w3c-xmlconf] FAILED ({len(failures)} conformance issues):", file=sys.stderr)
        for msg in failures[:30]:
            print(" ", msg, file=sys.stderr)
        sys.exit(1)

    print(
        f"[w3c-xmlconf] Official W3C XML 1.0 5e + Namespaces 1.0 PASSED 100%! "
        f"(total_5e={stats['total_5e']}, valid_wf={stats['valid_passed']}, "
        f"c14n_output_exact={stats['c14n_output_matched']}, not_wf_rejected={stats['not_wf_passed']}, "
        f"doctype_blocked={stats['doctype_blocked_default']}, non_utf8_rejected={stats['non_utf8_rejected']}, "
        f"dtd_entity_blocked={stats['dtd_dependent_skipped']}, optional_err={stats['optional_errors']})"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Reference & W3C xmlconf verification for keel::xml")
    ap.add_argument("test_xml_bin", help="Path to built test_xml executable")
    ap.add_argument("--w3c-xmlconf", action="store_true", help="Download/cache & run official W3C xmlts20130923 suite")
    ap.add_argument(
        "--cache-dir",
        default=None,
        help="Cache directory for W3C xmlts20130923 (defaults to <test_xml_bin_dir>/../_xmlconf_cache)",
    )
    args = ap.parse_args()

    if not os.path.isfile(args.test_xml_bin):
        print(f"test_xml binary not found: {args.test_xml_bin}", file=sys.stderr)
        sys.exit(1)

    verify_differential_suite(args.test_xml_bin)

    if args.w3c_xmlconf:
        cache_dir = args.cache_dir
        if not cache_dir:
            cache_dir = os.path.normpath(os.path.join(os.path.dirname(args.test_xml_bin), "..", "_xmlconf_cache"))
        verify_w3c_xmlconf(args.test_xml_bin, cache_dir)


if __name__ == "__main__":
    main()
