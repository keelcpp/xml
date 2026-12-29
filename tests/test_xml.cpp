#include "keel/xml.h"

#include "keel/format.h"
#include "keel/fs.h"
#include "keel/memory_diag.h"

namespace {

keel::u32 g_passed = 0u;
keel::u32 g_failed = 0u;

void check_impl(bool ok, keel::StringRef expr, keel::i32 line) {
    if (ok) {
        ++g_passed;
    } else {
        ++g_failed;
        keel::eprintln("[FAIL] test_xml.cpp:{}: {}", line, expr);
    }
}

#define TEST_CHECK(expr) check_impl((expr) ? true : false, keel::StringRef(#expr), __LINE__)

void test_basic_dom_and_absent_chaining() {
    using namespace keel;
    using namespace keel::xml;

    static constexpr StringRef kXml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!-- header comment & literal -->\n"
        "<config version=\"2\" enabled=\"true\">\n"
        "  <server host=\"127.0.0.1\" port=\"8080\"/>\n"
        "  <limits max_bytes=\"1048576\" timeout_s=\"15.5\" retries=\"-3\">  42  </limits>\n"
        "  <greeting>Hello &lt;keel&gt; &amp; &#x1F680; &#33;</greeting>\n"
        "  <raw><![CDATA[<tag>&not_an_entity;]]></raw>\n"
        "  <spaced xml:space=\"preserve\">   </spaced>\n"
        "</config>\n";

    auto doc_res = parse(kXml);
    TEST_CHECK(doc_res.is_ok());
    if (!doc_res.is_ok()) return;

    const Document& doc = doc_res.value();
    const NodeView root = doc.root();
    TEST_CHECK(root.exists() && root.is_element());
    TEST_CHECK(root.local_name() == "config");
    TEST_CHECK(root.attr_or("version") == "2");
    TEST_CHECK(root.attr_or("missing", "def") == "def");

    const NodeView srv = root["server"];
    TEST_CHECK(srv.exists());
    TEST_CHECK(srv.attr_or("host") == "127.0.0.1");
    TEST_CHECK(srv.attr_or("port") == "8080");

    const NodeView lim = root.child("limits");
    TEST_CHECK(lim.u64_or(0u) == 42u);
    TEST_CHECK(lim.i32_or(0) == 42);
    TEST_CHECK(lim.attr_or("timeout_s") == "15.5");

    // Safe absent-node chaining without null checks
    const NodeView missing = root["does"]["not"]["exist"];
    TEST_CHECK(missing.is_absent() && !missing);
    TEST_CHECK(missing.u64_or(999u) == 999u);
    TEST_CHECK(missing.bool_or(true) == true);
    TEST_CHECK(missing.str_or("fallback") == "fallback");
    TEST_CHECK(missing.attr_or("k", "v") == "v");

    TEST_CHECK(root["greeting"].text() == "Hello <keel> & \xF0\x9F\x9A\x80 !");
    TEST_CHECK(root["raw"].text() == "<tag>&not_an_entity;");
    TEST_CHECK(root["spaced"].text() == "   ");
}

void test_webdav_namespaces() {
    using namespace keel;
    using namespace keel::xml;

    // Mix prefixed DAV:, default xmlns="DAV:", custom namespace, and undeclared xmlns=""
    static constexpr StringRef kMultiStatus =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<D:multistatus xmlns:D=\"DAV:\" xmlns:Z=\"urn:example:props\">\n"
        "  <D:response>\n"
        "    <D:href>/dav/report.pdf</D:href>\n"
        "    <D:propstat>\n"
        "      <prop xmlns=\"DAV:\">\n"
        "        <getcontentlength>65536</getcontentlength>\n"
        "        <resourcetype/>\n"
        "        <Z:author xml:lang=\"ru\">Иван</Z:author>\n"
        "        <plain xmlns=\"\">no-ns</plain>\n"
        "      </prop>\n"
        "      <D:status>HTTP/1.1 200 OK</D:status>\n"
        "    </D:propstat>\n"
        "  </D:response>\n"
        "  <D:response>\n"
        "    <D:href>/dav/sub/</D:href>\n"
        "    <D:propstat>\n"
        "      <D:prop>\n"
        "        <D:resourcetype><D:collection/></D:resourcetype>\n"
        "      </D:prop>\n"
        "      <D:status>HTTP/1.1 200 OK</D:status>\n"
        "    </D:propstat>\n"
        "  </D:response>\n"
        "</D:multistatus>";

    auto doc_res = parse(kMultiStatus);
    TEST_CHECK(doc_res.is_ok());
    if (!doc_res.is_ok()) return;

    const NodeView root = doc_res.value().root();
    TEST_CHECK(root.has_name_ns("DAV:", "multistatus"));

    usize count = 0u;
    for (const NodeView resp : root.elements_ns("DAV:", "response")) {
        const StringRef href = resp.child_ns("DAV:", "href").text();
        const NodeView prop = resp.child_ns("DAV:", "propstat").child_ns("DAV:", "prop");
        TEST_CHECK(prop.exists());
        if (count == 0u) {
            TEST_CHECK(href == "/dav/report.pdf");
            TEST_CHECK(prop.child_ns("DAV:", "getcontentlength").u64_or(0u) == 65536u);
            TEST_CHECK(!prop.child_ns("DAV:", "resourcetype").child_ns("DAV:", "collection").exists());
            const NodeView auth = prop.child_ns("urn:example:props", "author");
            TEST_CHECK(auth.text() == "Иван");
            TEST_CHECK(auth.attr_ns_or(kXmlNamespaceUri, "lang") == "ru");
            const NodeView plain = prop.child_ns("", "plain");
            TEST_CHECK(plain.exists() && plain.text() == "no-ns");
        } else if (count == 1u) {
            TEST_CHECK(href == "/dav/sub/");
            TEST_CHECK(prop.child_ns("DAV:", "resourcetype").child_ns("DAV:", "collection").exists());
        }
        ++count;
    }
    TEST_CHECK(count == 2u);
}

void test_streaming_reader_and_inner_xml() {
    using namespace keel;
    using namespace keel::xml;

    // Build a 1,500-item WebDAV-like stream and feed it in tiny 7-byte chunks to exercise sliding compaction!
    String big_xml;
    {
        XmlWriter w(big_xml, WriteOptions::compact());
        w.write_declaration();
        w.start_element_ns("D", "multistatus", "DAV:");
        w.declare_ns("Z", "urn:custom");
        for (u32 i = 0u; i < 1500u; ++i) {
            w.start_element_ns("D", "response", "DAV:");
            char hbuf[64]{};
            const StringRef num = format_u64_to(i, MutStringRef(hbuf, sizeof(hbuf)));
            SmallString<64> href;
            href.append("/files/item_");
            href.append(num);
            href.append(".bin");
            w.element_text_ns("D", "href", "DAV:", href.as_ref());
            w.start_element_ns("D", "prop", "DAV:");
            w.start_element_ns("Z", "meta", "urn:custom");
            w.element_text_ns("Z", "idx", "urn:custom", num);
            w.end_element(); // Z:meta
            w.end_element(); // D:prop
            w.end_element(); // D:response
        }
        w.end_element();
        TEST_CHECK(w.finish().is_ok());
    }

    usize cursor = 0u;
    auto pull_7_bytes = [&](MutByteRef dst) -> Result<usize> {
        if (cursor >= big_xml.size()) return usize{0u};
        const usize rem = big_xml.size() - cursor;
        const usize take = rem < 7u ? rem : (dst.size() < 7u ? dst.size() : 7u);
        mem_copy(dst.data(), big_xml.data() + cursor, take);
        cursor += take;
        return take;
    };

    XmlReader reader{XmlReadSource{pull_7_bytes}};
    u32 seen_responses = 0u;
    String sample_inner;
    for (;;) {
        auto ev_r = reader.next();
        TEST_CHECK(ev_r.is_ok());
        if (ev_r.is_err()) break;
        const XmlEvent& ev = ev_r.value();
        if (ev.kind == EventKind::Eof) break;
        if (ev.kind == EventKind::StartElement && ev.namespace_uri == "DAV:" && ev.local_name == "response") {
            if (seen_responses == 42u) {
                // Capture self-contained inner XML of response #42, else skip some & read some
                auto in_r = reader.read_inner_xml();
                TEST_CHECK(in_r.is_ok());
                if (in_r.is_ok()) sample_inner = keel::move(in_r.value());
            } else if ((seen_responses & 1u) != 0u) {
                TEST_CHECK(reader.skip_element().is_ok());
            }
            ++seen_responses;
        }
    }
    TEST_CHECK(seen_responses == 1500u);
    TEST_CHECK(sample_inner.as_ref().contains("/files/item_42.bin"));
    TEST_CHECK(sample_inner.as_ref().contains("xmlns:Z=\"urn:custom\""));
}

void test_mutable_node_and_writer_roundtrip() {
    using namespace keel;
    using namespace keel::xml;

    Node root = Node::element("D:propupdate", "DAV:");
    Node& set_el = root.add_element("D:set", "DAV:");
    Node& prop_el = set_el.add_element("D:prop", "DAV:");
    prop_el.add_text_element("D:displayname", "Проект & Документы <2026>", "DAV:");
    Node& cdata_holder = prop_el.add_element("Z:script", "urn:custom");
    cdata_holder.set_attr("lang", "lua");
    cdata_holder.add_child(Node::cdata_node("if a < b and c > d then print(']]>') end"));

    WriteOptions wopts = WriteOptions::pretty_print(2u);
    wopts.write_declaration = true;
    wopts.trailing_newline = true;
    const String xml_text = to_string(root, wopts);
    TEST_CHECK(xml_text.as_ref().contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    TEST_CHECK(xml_text.as_ref().contains("xmlns:D=\"DAV:\""));
    TEST_CHECK(xml_text.as_ref().contains("xmlns:Z=\"urn:custom\""));

    auto reparsed = parse(xml_text.as_ref());
    TEST_CHECK(reparsed.is_ok());
    if (reparsed.is_ok()) {
        const NodeView rv = reparsed.value().root();
        const NodeView disp = rv.child_ns("DAV:", "set").child_ns("DAV:", "prop").child_ns("DAV:", "displayname");
        TEST_CHECK(disp.text() == "Проект & Документы <2026>");
        const NodeView scr = rv.child_ns("DAV:", "set").child_ns("DAV:", "prop").child_ns("urn:custom", "script");
        TEST_CHECK(scr.attr_or("lang") == "lua");
        TEST_CHECK(scr.text() == "if a < b and c > d then print(']]>') end");

        const Node cloned = root.clone();
        TEST_CHECK(cloned == root);

        const auto pn = parse_node(xml_text.as_ref());
        TEST_CHECK(pn.is_ok());
        if (pn.is_ok()) {
            const Node* ps = pn.value().child_ns("DAV:", "set");
            const Node* pp = ps ? ps->child_ns("DAV:", "prop") : nullptr;
            const Node* pscr = pp ? pp->child_ns("urn:custom", "script") : nullptr;
            TEST_CHECK(pscr != nullptr &&
                       pscr->text() == "if a < b and c > d then print(']]>') end" &&
                       pscr->collect_text().as_ref() == "if a < b and c > d then print(']]>') end");
            // Re-serializing `pn.value()` and reparsing produces structurally identical `Node` trees
            const String xml_text2 = to_string(pn.value(), wopts);
            const auto pn2 = parse_node(xml_text2.as_ref());
            TEST_CHECK(pn2.is_ok() && pn2.value() == pn.value());
        }

    // Default namespace undeclaration (`xmlns=""`) round-trip test
    {
        Node def_ns_root = Node::element("prop", "DAV:");
        def_ns_root.add_text_element("plain", "no-ns-val", "");
        const String def_xml = to_string(def_ns_root, WriteOptions::compact());
        TEST_CHECK(def_xml.as_ref().contains("xmlns=\"\""));
        const auto def_doc = parse(def_xml.as_ref());
        TEST_CHECK(def_doc.is_ok());
        if (def_doc.is_ok()) {
            const NodeView pl = def_doc.value().root().child_ns("", "plain");
            TEST_CHECK(pl.exists() && pl.namespace_uri().empty() && pl.text() == "no-ns-val");
        }
    }

    // Explicit whitespace character references (`&#x20;`, `&#10;`) preserved even with `preserve_whitespace = false`
    {
        const auto ws_doc = parse("<root><sp>&#x20;</sp><nl>&#10;</nl><empty>   </empty></root>");
        TEST_CHECK(ws_doc.is_ok());
        if (ws_doc.is_ok()) {
            TEST_CHECK(ws_doc.value().root()["sp"].text() == " ");
            TEST_CHECK(ws_doc.value().root()["nl"].text() == "\n");
            TEST_CHECK(ws_doc.value().root()["empty"].text().empty());
        }
    }

    // Comment & PI breakout/injection rejection in XmlWriter
    {
        String bad_out;
        XmlWriter bw1(bad_out);
        bw1.start_element("r");
        bw1.comment("illegal -- inside comment");
        bw1.end_element();
        TEST_CHECK(bw1.finish().code == ErrorCode::InvalidArgument);

        String bad_out2;
        XmlWriter bw2(bad_out2);
        bw2.start_element("r");
        bw2.pi("target", "breakout ?> <evil/>");
        bw2.end_element();
        TEST_CHECK(bw2.finish().code == ErrorCode::InvalidArgument);
    }
    }

    // Streaming sink error propagation test
    struct FailingSinkCtx {
        u32 calls = 0u;
    };
    FailingSinkCtx fctx{};
    XmlStreamSink bad_sink{
        &fctx,
        +[](void* raw, StringRef) -> Error {
            auto* c = static_cast<FailingSinkCtx*>(raw);
            ++c->calls;
            return Error{ErrorCode::IoError, 5};
        }
    };
    XmlWriter sw(bad_sink);
    sw.start_element("root");
    sw.text("hello");
    sw.end_element();
    const Error fe = sw.finish();
    TEST_CHECK(fe.is_err() && fe.code == ErrorCode::IoError);

    // Atomic file write + parse_file round-trip
    auto tmp_dir = fs_temp_dir();
    TEST_CHECK(tmp_dir.is_ok());
    if (tmp_dir.is_ok()) {
        const String tmp_file = path_join(tmp_dir.value().as_ref(), "keel_test_xml_atomic.xml");
        TEST_CHECK(write_file_atomic(tmp_file.as_ref(), root, WriteOptions::compact()).is_ok());
        auto fdoc = parse_file(tmp_file.as_ref());
        TEST_CHECK(fdoc.is_ok());
        keel::discard(fs_remove(tmp_file.as_ref()));
    }
}

void test_security_and_malformed_rejections() {
    using namespace keel;
    using namespace keel::xml;

    // 1. XXE & Billion Laughs DOCTYPE/ENTITY MUST be rejected by default
    TEST_CHECK(parse("<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>").error().code ==
               XmlErrorCode::DoctypeDisallowed);
    ParseOptions allow_dt{};
    allow_dt.allow_doctype = true;
    // Even with allow_doctype=true, <!ENTITY inside internal subset is strictly rejected!
    TEST_CHECK(parse("<!DOCTYPE foo [<!ENTITY lol \"lol\">]><foo/>", allow_dt).error().code ==
               XmlErrorCode::DoctypeDisallowed);
    TEST_CHECK(parse("<!DOCTYPE html><html/>", allow_dt).is_ok());

    // 2. Malformed tags, attributes, entities, surrogates, and namespaces
    TEST_CHECK(parse("").error().code == XmlErrorCode::MissingRoot);
    TEST_CHECK(parse("<!-- only comment -->").error().code == XmlErrorCode::MissingRoot);
    TEST_CHECK(parse("<x><y></x></y>").error().code == XmlErrorCode::MismatchedClosingTag);
    TEST_CHECK(parse("<a>").error().code == XmlErrorCode::UnexpectedEof);
    TEST_CHECK(parse("<a/><b/>").error().code == XmlErrorCode::MultipleRoots);
    TEST_CHECK(parse("<a/>trailing").error().code == XmlErrorCode::TrailingContent);
    TEST_CHECK(parse("<a k=\"1\" k=\"2\"/>").error().code == XmlErrorCode::DuplicateAttribute);
    TEST_CHECK(parse("<a xmlns:p1=\"urn:x\" xmlns:p2=\"urn:x\" p1:k=\"1\" p2:k=\"2\"/>").error().code ==
               XmlErrorCode::DuplicateAttribute);
    TEST_CHECK(parse("<p:a/>").error().code == XmlErrorCode::UnboundNamespacePrefix);
    TEST_CHECK(parse("<a p:k=\"1\"/>").error().code == XmlErrorCode::UnboundNamespacePrefix);
    TEST_CHECK(parse("<a k=\"1\"m=\"2\"/>").error().code == XmlErrorCode::InvalidSyntax);
    TEST_CHECK(parse("<a k=\"<\"/>").error().code == XmlErrorCode::InvalidSyntax);
    TEST_CHECK(parse("<a>bad ]]> text</a>").error().code == XmlErrorCode::InvalidSyntax);
    TEST_CHECK(parse("<!-- bad -- comment --><a/>").error().code == XmlErrorCode::InvalidSyntax);
    TEST_CHECK(parse("<a>&unknown_entity;</a>").error().code == XmlErrorCode::InvalidEntity);
    TEST_CHECK(parse("<a>&#0;</a>").error().code == XmlErrorCode::InvalidCharRef);
    TEST_CHECK(parse("<a>&#xD800;</a>").error().code == XmlErrorCode::InvalidCharRef);
    TEST_CHECK(parse("<a>&#x110000;</a>").error().code == XmlErrorCode::InvalidCharRef);
    TEST_CHECK(parse("<a/> <?xml version=\"1.0\"?>").error().code == XmlErrorCode::InvalidSyntax);

    // 3. Resource caps (max_depth, max_attributes, max_input_bytes)
    ParseOptions capped{};
    capped.max_depth = 2u;
    TEST_CHECK(parse("<a><b><c/></b></a>", capped).error().code == XmlErrorCode::MaxDepthExceeded);

    capped = ParseOptions{};
    capped.max_attributes = 2u;
    TEST_CHECK(parse("<a x=\"1\" y=\"2\" z=\"3\"/>", capped).error().code == XmlErrorCode::MaxAttributesExceeded);

    capped = ParseOptions{};
    capped.max_input_bytes = 8u;
    TEST_CHECK(parse("<long_element/>", capped).error().code == XmlErrorCode::MaxSizeExceeded);

    // 4. Line & column error reporting check
    const auto err_res = parse("<root>\n  <child>\n    </wrong>\n</root>");
    TEST_CHECK(err_res.is_err());
    if (err_res.is_err()) {
        TEST_CHECK(err_res.error().code == XmlErrorCode::MismatchedClosingTag);
        TEST_CHECK(err_res.error().line == 3u && err_res.error().column == 5u);
        TEST_CHECK(err_res.error().format().as_ref().contains("line 3, column 5"));
    }
}

} // namespace

int main() {
    {
        keel::LeakCheckScope leak_check;
        test_basic_dom_and_absent_chaining();
        test_webdav_namespaces();
        test_streaming_reader_and_inner_xml();
        test_mutable_node_and_writer_roundtrip();
        test_security_and_malformed_rejections();
    }
    if (g_failed != 0u) {
        keel::eprintln("[test_xml] FAILED ({} failed, {} passed)", g_failed, g_passed);
        return 1;
    }
    keel::println("[test_xml] ALL PASSED ({} assertions)", g_passed);
    return 0;
}
