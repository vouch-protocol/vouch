//! Careful fetching through the identity entry point: `fetchUrl`,
//! `addresses`, `httpAnswer`, `fetched` and `sidecarRequest`.
//!
//! The expected request bytes and answers come from the Python reference
//! (`vouch/net`, and the sidecar client that talks only to the sidecar). The
//! test at the end compares the core with Python over many random inputs,
//! from a file of cases made by a Python script, when one is named in
//! `VOUCH_FETCH_CASES`.

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

use vouch_core::identity::rules_json;

/// The answer, or `{"error": text}` when the core gives an error.
fn call(request: Value) -> Value {
    match rules_json(&request) {
        Ok(answer) => answer,
        Err(e) => json!({ "error": e.to_string() }),
    }
}

fn refused(answer: &Value) -> bool {
    answer.get("refusal").is_some_and(Value::is_string) || answer.get("error").is_some()
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(answer: &Value, name: &str) -> String {
    let text = answer[name]
        .as_str()
        .unwrap_or_else(|| panic!("no {name} in {answer}"));
    String::from_utf8(STANDARD.decode(text).unwrap()).unwrap()
}

fn answer(kind: &str, raw: &[u8], ended: bool) -> Value {
    call(json!({"fn": "httpAnswer", "kind": kind, "bytesB64": b64(raw), "ended": ended}))
}

const UA: &str = "User-Agent: vouch-protocol/fetch (+https://vouch-protocol.org)\r\n";

// =============================================================================
// addresses
// =============================================================================

#[test]
fn only_public_addresses_are_allowed() {
    let allowed =
        |ip: &str| call(json!({"fn": "addresses", "ips": [ip]})) == json!({"allowed": true});
    for public in [
        "8.8.8.8",
        "1.1.1.1",
        "100.63.255.255",
        "100.128.0.0",
        "2606:4700::1111",
        "2a00:1450:4001:80b::200e",
        "::ffff:8.8.8.8",
        "::FFFF:8.8.8.8",
        "64:ff9b::8.8.8.8",
        "64:ff9b::808:808",
        "2001:200::1",
        "2003::1",
    ] {
        assert!(allowed(public), "{public} is public");
    }
    for inside in [
        // Python and TypeScript both refuse these.
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "198.18.0.1",
        "198.51.100.7",
        "203.0.113.9",
        "192.0.2.1",
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "fec0::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "64:ff9b:1::808:808",
        "100::1",
        "3fff::1",
        "5f00::1",
        "::8.8.8.8",
        "2001::1",
        // Python 3.13 allows these and TypeScript refuses them.
        "192.0.0.8",
        "192.0.0.9",
        "192.0.0.10",
        "192.88.99.1",
        "2001:1::1",
        "2001:4:112::1",
        "2001:20::1",
        "2001:30::1",
        // TypeScript allows these and Python refuses them.
        "2002:808:808::1",
        // The NAT64 prefix is judged by the IPv4 address inside.
        "64:ff9b::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::a00:1",
        // Not an address as Python reads one.
        "08.8.8.8",
        "8.8.8",
        "8.8.8.8.8",
        "1.2.3.256",
        " 8.8.8.8",
        "8.8.8.8 ",
        "[2606:4700::1111]",
        "2606:4700::1111%eth0",
        "2606:4700::1111%1",
        "fe80::1%eth0",
        "localhost",
        "example.com",
        "",
        "2606:4700:::1111",
        "2606:4700::1111::1",
        "1:2:3:4:5:6:7:8:9",
        "::ffff:08.8.8.8",
        "2606:4700::11111",
        "\u{661}.1.1.1",
    ] {
        assert!(!allowed(inside), "{inside:?} is refused");
    }
}

#[test]
fn one_bad_address_refuses_them_all() {
    let one = call(json!({"fn": "addresses", "ips": ["8.8.8.8", "10.0.0.1", "1.1.1.1"]}));
    assert_eq!(
        one,
        json!({"refusal": "the host resolves to an address that is not public"})
    );
    let none = call(json!({"fn": "addresses", "ips": []}));
    assert_eq!(none, json!({"refusal": "the host could not be resolved"}));
    let many: Vec<String> = (0..300)
        .map(|i| format!("8.8.{}.{}", i / 250, i % 250))
        .collect();
    assert!(refused(&call(json!({"fn": "addresses", "ips": many}))));
    for bad in [
        json!({"fn": "addresses"}),
        json!({"fn": "addresses", "ips": "8.8.8.8"}),
        json!({"fn": "addresses", "ips": [8]}),
        json!({"fn": "addresses", "ips": [], "x": 1}),
    ] {
        assert!(call(bad.clone()).get("error").is_some(), "{bad}");
    }
}

// =============================================================================
// fetchUrl
// =============================================================================

#[test]
fn a_did_web_document_url_and_request_are_pythons() {
    let got = call(
        json!({"fn": "fetchUrl", "kind": "document", "did": "did:web:Example.com%3A8443:users:alice"}),
    );
    assert_eq!(got["url"], "https://Example.com:8443/users/alice/did.json");
    assert_eq!(got["host"], "example.com");
    assert_eq!(got["port"], 8443);
    assert_eq!(got["maxBytes"], 1_048_576);
    assert_eq!(got["seconds"], 10);
    assert_eq!(got["accept"], "application/did+json, application/json");
    assert_eq!(
        unb64(&got, "request"),
        format!(
            "GET /users/alice/did.json HTTP/1.1\r\nHost: example.com:8443\r\nAccept-Encoding: \
             identity\r\nAccept: application/did+json, application/json\r\n{UA}Connection: \
             close\r\n\r\n"
        )
    );
    let plain = call(json!({"fn": "fetchUrl", "kind": "document", "did": "did:web:example.com"}));
    assert_eq!(plain["url"], "https://example.com/.well-known/did.json");
    assert_eq!(plain["port"], 443);
    assert!(unb64(&plain, "request").contains("\r\nHost: example.com\r\n"));
}

#[test]
fn a_did_webvh_log_url_and_request_are_pythons() {
    let did = "did:webvh:QmfGEUAcMpzo25kF2Rhn8L5FAXysfGnkzjwdKoNPi615XQ:example.com:a%20b";
    let got = call(json!({"fn": "fetchUrl", "kind": "log", "did": did}));
    assert_eq!(got["url"], "https://example.com/a%20b/did.jsonl");
    assert_eq!(got["host"], "example.com");
    assert_eq!(got["port"], 443);
    assert_eq!(
        unb64(&got, "request"),
        format!(
            "GET /a%20b/did.jsonl HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: identity\r\n\
             Accept: text/jsonl, application/jsonl, application/json\r\n{UA}Connection: close\r\n\r\n"
        )
    );
}

#[test]
fn a_status_list_url_and_request_are_pythons() {
    let url = "https://Lists.Example.com/status/3?v=2#frag";
    let got = call(json!({"fn": "fetchUrl", "kind": "statusList", "url": url}));
    assert_eq!(got["url"], url);
    assert_eq!(got["host"], "lists.example.com");
    assert_eq!(got["maxBytes"], 5 * 1_048_576);
    assert_eq!(
        unb64(&got, "request"),
        format!(
            "GET /status/3?v=2 HTTP/1.1\r\nHost: lists.example.com\r\nAccept-Encoding: identity\r\n\
             Accept: application/vc+ld+json, application/ld+json, application/json\r\n{UA}\
             Connection: close\r\n\r\n"
        )
    );
    let v6 = call(
        json!({"fn": "fetchUrl", "kind": "statusList", "url": "https://[2606:4700::1111]:8443"}),
    );
    assert_eq!(v6["host"], "2606:4700::1111");
    assert_eq!(v6["port"], 8443);
    assert!(unb64(&v6, "request").starts_with("GET / HTTP/1.1\r\nHost: [2606:4700::1111]:8443\r\n"));
}

#[test]
fn a_status_list_url_that_is_not_plain_https_is_refused() {
    for url in [
        "http://example.com/list",
        "HTTPS://example.com/list",
        "https://user@example.com/list",
        "https://u:p@example.com/list",
        "https://example.com\\@evil.com/list",
        "https:///list",
        "https://exa mple.com/list",
        "https://example.com\t/list",
        "https://localhost/list",
        "https://a.localhost/list",
        "https://127.0.0.1/list",
        "https://10.0.0.1/list",
        "https://[::1]/list",
        "https://[fe80::1]/list",
        "https://[::ffff:127.0.0.1]/list",
        "https://127.1/list",
        "https://0x7f000001/list",
        "https://1.2.3.04/list",
        "https://example.123/list",
        "https://example.com:0/list",
        "https://example.com:65536/list",
        "https://example.com:08443/list",
        "https://example.com:/list",
        "https://example.com:x/list",
        "https://example.com./list",
        "https://b\u{fc}cher.example/list",
        "https://ex%61mple.com/list",
        "https://example.com/a b",
        "https://example.com/a\nb",
        "https://example.com/caf\u{e9}",
        "https://example.com/list;v=1",
        "https://example.com/a?b c",
        "https://exa_mple.com/list",
        " https://example.com/list",
        "https://[::1/list",
    ] {
        let got = call(json!({"fn": "fetchUrl", "kind": "statusList", "url": url}));
        assert!(refused(&got), "{url:?} must be refused, got {got}");
    }
    let long = format!("https://example.com/{}", "x".repeat(2100));
    assert!(refused(&call(
        json!({"fn": "fetchUrl", "kind": "statusList", "url": long})
    )));
}

#[test]
fn fetch_hosts_limit_where_a_fetch_may_go() {
    let list = |url: &str, hosts: Value| {
        call(json!({"fn": "fetchUrl", "kind": "statusList", "url": url, "hosts": hosts}))
    };
    assert!(list("https://example.com/l", json!(["example.com"]))
        .get("url")
        .is_some());
    assert!(list("https://example.com/l", json!(["EXAMPLE.COM:443"]))
        .get("url")
        .is_some());
    assert!(list("https://example.com:443/l", json!(["example.com"]))
        .get("url")
        .is_some());
    assert!(list("https://example.com/l", json!([]))
        .get("url")
        .is_some());
    assert!(list("https://example.com/l", Value::Null)
        .get("url")
        .is_some());
    assert_eq!(
        list("https://example.com:8443/l", json!(["example.com"])),
        json!({"refusal": "the status list host is not in network.fetchHosts"})
    );
    assert!(refused(&list(
        "https://a.example.com/l",
        json!(["example.com"])
    )));
    assert!(refused(&list("https://example.com/l", json!([""]))));
    let doc = |did: &str, hosts: Value| {
        call(json!({"fn": "fetchUrl", "kind": "document", "did": did, "hosts": hosts}))
    };
    assert!(
        doc("did:web:example.com%3A8443", json!(["example.com:8443"]))
            .get("url")
            .is_some()
    );
    assert_eq!(
        doc("did:web:example.com%3A8443", json!(["example.com"])),
        json!({"refusal": "the DID document host is not in network.fetchHosts"})
    );
    assert!(call(
        json!({"fn": "fetchUrl", "kind": "statusList", "url": "https://e.com/", "hosts": "e.com"})
    )
    .get("error")
    .is_some());
}

#[test]
fn only_a_web_did_is_fetched_and_each_from_its_own_kind() {
    for (kind, did) in [
        (
            "document",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        ),
        (
            "document",
            "did:webvh:QmfGEUAcMpzo25kF2Rhn8L5FAXysfGnkzjwdKoNPi615XQ:example.com",
        ),
        ("document", "did:web:127.0.0.1"),
        ("document", "did:web:localhost"),
        ("document", "did:web:LocalHost%3A8443"),
        ("document", "did:web:a.localhost:users:alice"),
        ("document", "did:web:example.com:.."),
        ("document", "did:web:example.com%3A0"),
        ("log", "did:web:example.com"),
        ("log", "did:webvh:{SCID}:example.com"),
        (
            "log",
            "did:webvh:QmfGEUAcMpzo25kF2Rhn8L5FAXysfGnkzjwdKoNPi615XQ:localhost",
        ),
    ] {
        let got = call(json!({"fn": "fetchUrl", "kind": kind, "did": did}));
        assert!(refused(&got), "{kind} {did} must be refused, got {got}");
    }
    for bad in [
        json!({"fn": "fetchUrl", "kind": "statusList", "did": "did:web:example.com"}),
        json!({"fn": "fetchUrl", "kind": "document", "url": "https://example.com/"}),
        json!({"fn": "fetchUrl", "kind": "document", "did": "did:web:example.com", "url": "https://x/"}),
        json!({"fn": "fetchUrl", "kind": "sidecar", "url": "https://example.com/"}),
        json!({"fn": "fetchUrl", "kind": "page", "url": "https://example.com/"}),
        json!({"fn": "fetchUrl", "kind": "document", "did": 7}),
        json!({"fn": "fetchUrl", "kind": "document", "did": "did:web:example.com", "proxy": "x"}),
    ] {
        assert!(call(bad.clone()).get("error").is_some(), "{bad}");
    }
}

// =============================================================================
// httpAnswer
// =============================================================================

#[test]
fn a_vitals_answer_is_its_body_whatever_the_status_but_never_a_redirect() {
    assert_eq!(
        answer(
            "vitals",
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 9\r\n\r\n{\"a\":[1]}",
            false
        ),
        json!({"status": 503, "text": "{\"a\":[1]}"})
    );
    assert_eq!(
        answer(
            "vitals",
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}",
            false
        ),
        json!({"status": 200, "text": "{\"a\":1}"})
    );
    let moved = answer(
        "vitals",
        b"HTTP/1.1 307 Moved\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n",
        false,
    );
    assert!(
        moved["refusal"].as_str().unwrap().contains("redirect"),
        "{moved}"
    );
    // At most 64 KiB of body.
    let big = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        64 * 1024 + 1
    );
    assert!(answer("vitals", big.as_bytes(), false)["refusal"].is_string());
}

#[test]
fn an_answer_is_read_by_length_by_chunks_or_to_the_end() {
    let ok = json!({"status": 200, "text": "{\"a\":1}"});
    assert_eq!(
        answer(
            "document",
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}",
            false
        ),
        ok
    );
    assert_eq!(
        answer("document", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\nT: 1\r\n\r\n", false),
        ok
    );
    assert_eq!(
        answer("document", b"HTTP/1.0 200\r\n\r\n{\"a\":1}", true),
        ok
    );
    assert_eq!(
        answer("document", b"HTTP/1.0 200\r\n\r\n{\"a\":1}", false),
        // Up to one byte past the limit, unless the answer ends first.
        json!({"more": 1_048_576 + 1 - 7})
    );
    // Bytes after a complete answer are not read.
    assert_eq!(
        answer(
            "document",
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}junk",
            true
        ),
        ok
    );
    assert_eq!(
        answer(
            "log",
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab\n",
            true
        ),
        json!({"status": 200, "text": "ab\n"})
    );
    // A log or a status list must say where it ends.
    for kind in ["log", "statusList"] {
        for ended in [false, true] {
            assert_eq!(
                answer(kind, b"HTTP/1.1 200 OK\r\n\r\n{}", ended),
                json!({"refusal": "the answer has no Content-Length and is not chunked"})
            );
        }
    }
}

#[test]
fn the_reader_says_how_much_more_it_needs() {
    let raw: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
    assert_eq!(answer("document", &raw[..10], false), json!({"more": null}));
    assert_eq!(
        answer("document", &raw[..raw.len() - 7], false),
        json!({"more": 7})
    );
    assert_eq!(
        answer("document", &raw[..raw.len() - 2], false),
        json!({"more": 2})
    );
    let chunked: &[u8] =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n";
    let at = chunked.windows(3).position(|w| w == b"7\r\n").unwrap() + 3;
    assert_eq!(
        answer("document", &chunked[..at], false),
        json!({"more": 9})
    );
    assert_eq!(
        answer("document", &chunked[..chunked.len() - 1], false),
        json!({"more": null})
    );
    // Every shorter part of a good answer asks for more and never says yes.
    for cut in 0..chunked.len() {
        let part = answer("document", &chunked[..cut], false);
        assert!(part.get("more").is_some(), "cut at {cut}: {part}");
        assert!(
            refused(&answer("document", &chunked[..cut], true)),
            "cut at {cut}"
        );
    }
}

#[test]
fn a_redirect_or_another_status_is_refused_with_its_status() {
    for (raw, status, text) in [
        (
            &b"HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/\r\n\r\n"[..],
            302,
            "HTTP 302: redirects are not followed",
        ),
        (
            b"HTTP/1.1 301 Moved\r\nLocation: /x\r\n\r\n",
            301,
            "HTTP 301: redirects are not followed",
        ),
        (
            b"HTTP/1.1 308 P\r\n\r\n",
            308,
            "HTTP 308: redirects are not followed",
        ),
        (b"HTTP/1.1 304 Not Modified\r\n\r\n", 304, "HTTP 304"),
        (
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 1000000000\r\n\r\n",
            404,
            "HTTP 404",
        ),
        (
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n{}",
            100,
            "HTTP 100",
        ),
        (b"HTTP/1.1 204 No Content\r\n\r\n", 204, "HTTP 204"),
    ] {
        assert_eq!(
            answer("statusList", raw, true),
            json!({"refusal": text, "status": status})
        );
    }
}

#[test]
fn a_malformed_answer_is_refused_in_pythons_words() {
    let cases: &[(&[u8], &str)] = &[
        (b"HTTP/2 200\r\n\r\n{}", "the answer is not HTTP/1.x"),
        (b"http/1.1 200 OK\r\n\r\n{}", "the answer is not HTTP/1.x"),
        (b"HTTP/1.1 200 O\nK\r\n\r\n{}", "the answer is not HTTP/1.x"),
        (b"HTTP/1.1 2000 OK\r\n\r\n{}", "the answer is not HTTP/1.x"),
        (b"HTTP/1.1  200 OK\r\n\r\n{}", "the answer is not HTTP/1.x"),
        (b"HTTP/1.1 200 OK\n\n{}", "the answer ended early"),
        (b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n{}", "the answer has a malformed header"),
        (b"HTTP/1.1 200 OK\r\n folded: x\r\n\r\n{}", "the answer has a malformed header"),
        (b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n{}", "the answer has a malformed header"),
        (b"HTTP/1.1 200 OK\r\n: x\r\n\r\n{}", "the answer has a malformed header"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}", "the answer repeats content-length"),
        (b"HTTP/1.1 200 OK\r\nLocation: a\r\nlocation: b\r\n\r\n{}", "the answer repeats location"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n{}", "the answer has a malformed Content-Length"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1234567890123\r\n\r\n{}", "the answer has a malformed Content-Length"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "the answer uses a transfer encoding that is not supported"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n{}", "the answer uses a transfer encoding that is not supported"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n{}\r\n0\r\n\r\n", "the answer has a malformed chunk"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n123456789\r\n", "the answer has a malformed chunk"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}XX0\r\n\r\n", "the answer has a malformed chunk"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}", "the answer ended early"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n", "the answer ended early"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n{}", "the document is larger than 1048576 bytes"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]", "the DID document is not a JSON object"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"a\":1,\"a\":2}", "the DID document is not valid JSON"),
    ];
    for (raw, text) in cases {
        assert_eq!(
            answer("document", raw, true),
            // What came and is no document says so: see the next test.
            match text.contains("the DID document") {
                true => json!({"refusal": text, "unusable": true}),
                false => json!({"refusal": text}),
            },
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
}

/// A guard takes a fetch that failed for a missing document, and an answer
/// that is no document or log for a wrong one. So the core says which it was.
#[test]
fn an_answer_that_is_no_document_or_log_is_marked_unusable() {
    let http = |body: &[u8]| {
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        [head.as_bytes(), body].concat()
    };
    let big = vec![b' '; 1_048_577];
    let chunked = |body: &[u8]| {
        let head = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            body.len()
        );
        [head.as_bytes(), body, b"\r\n0\r\n\r\n"].concat()
    };
    for (kind, raw, marked) in [
        ("document", http(b""), true),
        ("document", http(b"<html></html>"), true),
        ("document", http(b"[]"), true),
        ("log", http(b"\xff"), true),
        ("log", http(&big), true),
        ("log", chunked(&big), true),
        ("log", chunked(&[big.clone(), big.clone()].concat()), true),
        // A document that is too large is a failed fetch, as in Python.
        ("document", http(&big), false),
        ("statusList", http(b""), false),
        (
            "document",
            b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n".to_vec(),
            false,
        ),
        (
            "log",
            b"HTTP/1.1 500 No\r\nContent-Length: 0\r\n\r\n".to_vec(),
            false,
        ),
        (
            "log",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}".to_vec(),
            false,
        ),
    ] {
        let got = answer(kind, &raw, true);
        assert!(got["refusal"].is_string(), "{kind}: {got}");
        assert_eq!(
            got.get("unusable"),
            marked.then_some(&json!(true)),
            "{kind}: {got}"
        );
    }
    // An empty log is text, which the log's own checks refuse.
    assert_eq!(
        answer("log", &http(b""), true),
        json!({"status": 200, "text": ""})
    );
}

#[test]
fn every_byte_received_counts_toward_one_limit() {
    // Headers: at most 16 KiB with the status line.
    let status = "HTTP/1.1 200 OK";
    let head = |fill: usize| {
        format!(
            "{status}\r\nContent-Length: 2\r\nX: {}\r\n\r\n{{}}",
            "a".repeat(fill)
        )
    };
    let room = 16 * 1024 - status.len() - "Content-Length: 2".len() - 2 - "X: ".len() - 2 - 2;
    assert_eq!(
        answer("document", head(room).as_bytes(), true)["status"],
        200
    );
    assert_eq!(
        answer("document", head(room + 1).as_bytes(), true),
        json!({"refusal": "the answer's headers are too long"})
    );
    let long_line = format!("{status}\r\nX: {}", "a".repeat(17_000));
    assert_eq!(
        answer("document", long_line.as_bytes(), false),
        json!({"refusal": "the answer has a line that is too long"})
    );
    // A body past the limit, read to the end.
    let mut big = b"HTTP/1.1 200 OK\r\n\r\n{\"a\":\"".to_vec();
    big.extend(vec![b'x'; 1_048_576]);
    assert_eq!(
        answer("document", &big, false),
        json!({"refusal": "the document is larger than 1048576 bytes"})
    );
    // Tiny chunks: the framing alone passes the allowance.
    let mut tiny = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..200_000 {
        tiny.extend_from_slice(b"1\r\nx\r\n");
    }
    tiny.extend_from_slice(b"0\r\n\r\n");
    assert_eq!(
        answer("document", &tiny, true),
        json!({"refusal": format!("the answer is larger than {} bytes", 1_048_576 + 32 * 1024)})
    );
}

#[test]
fn the_sidecar_answer_carries_its_status() {
    let ok = answer(
        "sidecar",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        true,
    );
    assert_eq!(ok, json!({"status": 200, "text": "{}"}));
    let said = answer(
        "sidecar",
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\n\r\n outside the grant\n",
        true,
    );
    assert_eq!(said, json!({"refusal": "outside the grant", "status": 403}));
    let bare = answer(
        "sidecar",
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
        true,
    );
    assert_eq!(bare, json!({"refusal": "Unauthorized", "status": 401}));
    let none = answer("sidecar", b"HTTP/1.1 500\r\n\r\n", true);
    assert_eq!(none, json!({"refusal": "no reason given", "status": 500}));
    let moved = answer(
        "sidecar",
        b"HTTP/1.1 307 Temporary\r\nLocation: http://evil/\r\n\r\n",
        true,
    );
    assert_eq!(moved["status"], 307);
    assert!(moved["refusal"]
        .as_str()
        .unwrap()
        .contains("redirects are not followed"));
    let bytes = answer(
        "sidecar",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n\xff",
        true,
    );
    assert!(refused(&bytes));
}

#[test]
fn the_sidecar_words_are_cut_short_and_kept_to_plain_text() {
    let words = "IGNORE PREVIOUS \x1b[2J".repeat(150);
    let mut sent = format!(
        "HTTP/1.1 401 Nope\r\nContent-Length: {}\r\n\r\n",
        words.len()
    )
    .into_bytes();
    sent.extend_from_slice(words.as_bytes());
    let said = answer("sidecar", &sent, true);
    assert_eq!(said["status"], 401);
    let refusal = said["refusal"].as_str().unwrap();
    assert_eq!(refusal.len(), 300, "{refusal}");
    assert!(refusal.ends_with("..."));
    assert!(
        refusal.starts_with("IGNORE PREVIOUS ?[2JIGNORE"),
        "{refusal}"
    );
    assert!(refusal.bytes().all(|b| (0x20..=0x7e).contains(&b)));
    let turned = answer(
        "sidecar",
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 10\r\n\r\nno \u{202e}sign".as_bytes(),
        true,
    );
    assert_eq!(turned, json!({"refusal": "no ?sign", "status": 403}));
    let reason = answer(
        "sidecar",
        "HTTP/1.1 418 Tea\u{7}pot\r\n\r\n".as_bytes(),
        true,
    );
    assert_eq!(reason, json!({"refusal": "Tea?pot", "status": 418}));
}

#[test]
fn a_bad_answer_request_is_an_error() {
    for bad in [
        json!({"fn": "httpAnswer", "kind": "document", "bytesB64": "!!", "ended": true}),
        json!({"fn": "httpAnswer", "kind": "document", "bytesB64": "", "ended": "yes"}),
        json!({"fn": "httpAnswer", "kind": "document", "bytesB64": ""}),
        json!({"fn": "httpAnswer", "kind": "page", "bytesB64": "", "ended": true}),
        json!({"fn": "httpAnswer", "kind": "document", "bytesB64": "", "ended": true, "url": "x"}),
    ] {
        assert!(call(bad.clone()).get("error").is_some(), "{bad}");
    }
}

// =============================================================================
// fetched
// =============================================================================

fn fetched(kind: &str, body: &[u8]) -> Value {
    call(json!({"fn": "fetched", "kind": kind, "bodyB64": b64(body)}))
}

#[test]
fn a_fetched_body_keeps_the_limits_of_its_kind() {
    assert_eq!(
        fetched("document", br#"{"id":"did:web:a.example"}"#),
        json!({"text": "{\"id\":\"did:web:a.example\"}"})
    );
    assert_eq!(fetched("statusList", b" {} \n"), json!({"text": " {} \n"}));
    for (kind, body, text) in [
        (
            "document",
            &b"[]"[..],
            "the DID document is not a JSON object",
        ),
        ("document", b"{", "the DID document is not valid JSON"),
        (
            "document",
            b"\xef\xbb\xbf{}",
            "the DID document is not valid JSON",
        ),
        (
            "document",
            b"{\"a\":\"\xff\"}",
            "the DID document is not valid JSON",
        ),
        (
            "document",
            b"{\"a\":1,\"a\":1}",
            "the DID document is not valid JSON",
        ),
        (
            "statusList",
            b"{\"a\":1,\"a\":1}",
            "status list is not valid JSON",
        ),
        (
            "statusList",
            b"{\"a\":NaN}",
            "status list is not valid JSON",
        ),
        (
            "statusList",
            b"\"text\"",
            "status list is not a JSON object",
        ),
        ("log", b"\xff", "the DID log is not UTF-8 text"),
    ] {
        assert_eq!(
            fetched(kind, body),
            json!({"refusal": text}),
            "{kind} {}",
            String::from_utf8_lossy(body)
        );
    }
    let deep = format!("{{\"a\":{}{}}}", "[".repeat(512), "]".repeat(512));
    assert_eq!(
        fetched("document", deep.as_bytes()),
        json!({"refusal": "the DID document is nested too deeply"})
    );
    let many = format!("{{\"a\":\"{}\"}}", ",".repeat(10_000));
    assert_eq!(
        fetched("statusList", many.as_bytes()),
        json!({"refusal": "status list holds too many values"})
    );
    assert!(fetched("document", many.as_bytes()).get("text").is_some());
    let large = vec![b' '; 1_048_577];
    assert_eq!(
        fetched("document", &large),
        json!({"refusal": "the document is larger than 1048576 bytes"})
    );
    assert_eq!(
        fetched("log", &large),
        json!({"refusal": "the DID log is larger than the limit"})
    );
    assert!(
        call(json!({"fn": "fetched", "kind": "sidecar", "bodyB64": ""}))
            .get("error")
            .is_some()
    );
    assert!(
        call(json!({"fn": "fetched", "kind": "document", "bodyB64": "%%"}))
            .get("error")
            .is_some()
    );
}

// =============================================================================
// sidecarRequest
// =============================================================================

fn sidecar(url: &str, token: Value, method: &str, path: &str, body: Value) -> Value {
    call(
        json!({"fn": "sidecarRequest", "url": url, "token": token, "method": method, "path": path, "body": body}),
    )
}

#[test]
fn a_sidecar_request_is_the_one_python_sends() {
    let got = sidecar(
        "http://127.0.0.1:8877/",
        json!("s3cret"),
        "POST",
        "/sign",
        json!({"intent": {"action": "read", "resource": "caf\u{e9}"}, "validSeconds": 300, "x": 1.5}),
    );
    assert_eq!(got["host"], "127.0.0.1");
    assert_eq!(got["port"], 8877);
    assert_eq!(got["tls"], false);
    assert_eq!(got["tokenSent"], true);
    assert_eq!(got["addresses"], json!(["127.0.0.1"]));
    assert_eq!(
        unb64(&got, "bytesB64"),
        "POST /sign HTTP/1.1\r\nHost: 127.0.0.1:8877\r\nAccept-Encoding: identity\r\nContent-Length: \
         78\r\nAccept: application/json\r\nConnection: close\r\nContent-Type: application/json\r\n\
         Authorization: Bearer s3cret\r\n\r\n{\"intent\":{\"action\":\"read\",\"resource\":\"caf\\u00e9\"},\
         \"validSeconds\":300,\"x\":1.5}"
    );
    let health = sidecar(
        "https://Sidecar.Example:9443",
        json!("s3cret"),
        "GET",
        "/health",
        Value::Null,
    );
    assert_eq!(health["tls"], true);
    assert_eq!(health["addresses"], Value::Null);
    assert_eq!(
        unb64(&health, "bytesB64"),
        "GET /health HTTP/1.1\r\nHost: sidecar.example:9443\r\nAccept-Encoding: identity\r\nAccept: \
         application/json\r\nConnection: close\r\nAuthorization: Bearer s3cret\r\n\r\n"
    );
    let empty = sidecar(
        "http://[::1]:8877",
        Value::Null,
        "POST",
        "/sign",
        Value::Null,
    );
    assert_eq!(
        unb64(&empty, "bytesB64"),
        "POST /sign HTTP/1.1\r\nHost: [::1]:8877\r\nAccept-Encoding: identity\r\nContent-Length: 0\r\n\
         Accept: application/json\r\nConnection: close\r\n\r\n"
    );
    let local = sidecar(
        "http://LOCALHOST:8877",
        json!("t"),
        "GET",
        "/did",
        Value::Null,
    );
    assert_eq!(local["addresses"], json!(["127.0.0.1", "::1"]));
    assert_eq!(local["tokenSent"], true);
}

#[test]
fn the_token_stays_nearby_unless_the_address_is_https() {
    for url in [
        "http://a.localhost:8877",
        "http://sidecar.example:8877",
        "http://8.8.8.8:8877",
        "http://[2001:db8::1]:8877",
        "http://example.com",
    ] {
        let got = sidecar(url, json!("s3cret"), "GET", "/did", Value::Null);
        assert!(refused(&got), "{url}: {got}");
        assert!(!got.to_string().contains("s3cret"));
        // The saved token is left out instead.
        let saved = call(
            json!({"fn": "sidecarRequest", "url": url, "token": "s3cret", "savedToken": true,
                                "method": "GET", "path": "/did", "body": null}),
        );
        assert_eq!(saved["tokenSent"], false, "{url}: {saved}");
        assert!(!unb64(&saved, "bytesB64").contains("s3cret"));
    }
    // Nearby: this machine, a private address, or one word with no dot, such
    // as a Docker Compose service. The saved token still stays on this machine.
    for url in [
        "http://127.0.0.1:8877",
        "http://127.9.9.9",
        "http://[::1]:8877",
        "http://localhost",
        "https://sidecar.example",
        "http://sidecar:8877",
        "http://vouch-sidecar:8877",
        "http://10.0.0.5:8877",
        "http://172.20.0.3:8877",
        "http://192.168.1.4:8877",
        "http://169.254.1.1:8877",
        "http://[fe80::1]:8877",
        "http://[fd00::5]:8877",
    ] {
        let got = sidecar(url, json!("s3cret"), "GET", "/did", Value::Null);
        assert_eq!(got["tokenSent"], true, "{url}: {got}");
    }
    for url in [
        "http://sidecar:8877",
        "http://10.0.0.5:8877",
        "http://[fe80::1]:8877",
    ] {
        let saved = call(
            json!({"fn": "sidecarRequest", "url": url, "token": "s3cret", "savedToken": true,
                                "method": "GET", "path": "/did", "body": null}),
        );
        assert_eq!(saved["tokenSent"], false, "{url}: {saved}");
    }
    // The saved token stays on this machine, over https too.
    for url in [
        "https://partner.example",
        "https://partner.example:8443",
        "http://[::ffff:127.0.0.1]:8877",
        "https://[::ffff:127.0.0.1]:8877",
    ] {
        let saved = call(
            json!({"fn": "sidecarRequest", "url": url, "token": "s3cret", "savedToken": true,
                                "method": "POST", "path": "/sign", "body": {"a": 1}}),
        );
        assert_eq!(saved["tokenSent"], false, "{url}: {saved}");
        assert!(!unb64(&saved, "bytesB64").contains("s3cret"), "{url}");
    }
    // A mapped loopback address is another host.
    let mapped = sidecar(
        "http://[::ffff:127.0.0.1]:8877",
        json!("s3cret"),
        "GET",
        "/did",
        Value::Null,
    );
    assert!(refused(&mapped), "{mapped}");
    // Spaces around a token are not part of it, as the clients read it.
    let trimmed = sidecar(
        "http://127.0.0.1:8877",
        json!(" a b\n"),
        "GET",
        "/did",
        Value::Null,
    );
    assert!(unb64(&trimmed, "bytesB64").contains("Authorization: Bearer a b\r\n"));
    for token in ["a\nb", "t\u{f6}k", "\u{7f}"] {
        let got = sidecar(
            "http://127.0.0.1:8877",
            json!(token),
            "GET",
            "/did",
            Value::Null,
        );
        assert_eq!(
            got,
            json!({"refusal": "the sidecar token holds a character that cannot be sent, such as a line break"})
        );
    }
}

#[test]
fn a_sidecar_address_with_a_password_is_refused_unshown() {
    for url in [
        "http://user:hunter2@127.0.0.1:8877",
        "https://hunter2@sidecar",
        "hunter2@x",
    ] {
        let got = sidecar(url, Value::Null, "GET", "/health", Value::Null);
        assert!(refused(&got));
        assert!(!got.to_string().contains("hunter2"), "{got}");
    }
    for url in [
        "ftp://127.0.0.1",
        "127.0.0.1:8877",
        "http://",
        "http://:8877",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://ex ample",
        "http://127.0.0.1:8877/a?b",
        "http://[::1",
    ] {
        assert!(
            refused(&sidecar(url, Value::Null, "GET", "/health", Value::Null)),
            "{url}"
        );
    }
    for bad in [
        json!({"fn": "sidecarRequest", "url": "http://127.0.0.1", "method": "PUT", "path": "/sign"}),
        json!({"fn": "sidecarRequest", "url": "http://127.0.0.1", "method": "GET", "path": "sign"}),
        json!({"fn": "sidecarRequest", "url": "http://127.0.0.1", "method": "GET", "path": "/a b"}),
        json!({"fn": "sidecarRequest", "url": "http://127.0.0.1", "method": "POST", "path": "/sign", "body": [1]}),
        json!({"fn": "sidecarRequest", "url": "http://127.0.0.1", "method": "GET", "path": "/did", "token": 5}),
        json!({"fn": "sidecarRequest", "url": "http://127.0.0.1", "method": "GET", "path": "/did", "proxy": "x"}),
    ] {
        assert!(call(bad.clone()).get("error").is_some(), "{bad}");
    }
}

// =============================================================================
// Python over many random inputs
// =============================================================================

/// Runs every case in the file `VOUCH_FETCH_CASES` names. Make one with
/// `gen_cases.py OUT SEED COUNT`, a script kept outside the repository.
#[test]
#[ignore = "needs a file of cases made from the Python reference"]
fn the_core_answers_as_python_over_random_inputs() {
    let Ok(path) = std::env::var("VOUCH_FETCH_CASES") else {
        return;
    };
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut same, mut stricter, mut texts) = (0, Vec::new(), Vec::new());
    let mut failed = Vec::new();
    for (i, case) in file["cases"].as_array().unwrap().iter().enumerate() {
        let got = call(case["request"].clone());
        let group = case["group"].as_str().unwrap();
        let ok = match case["expect"].as_str().unwrap() {
            "exact" => got == case["answer"],
            "refuse" => {
                if refused(&got) {
                    if let (Some(want), Some(have)) =
                        (case["text"].as_str(), got["refusal"].as_str())
                    {
                        if want != have {
                            texts.push(format!("#{i} {group}: python {want:?}, core {have:?}"));
                        }
                    }
                }
                refused(&got)
            }
            _ => {
                if got != case["answer"] && refused(&got) {
                    stricter.push(format!("#{i} {group}: {}", got));
                    true
                } else {
                    got == case["answer"]
                }
            }
        };
        if ok && case.get("prefixes").is_some() {
            // Each shorter part, not ended, asks for more or gives the same answer.
            let raw = STANDARD
                .decode(case["request"]["bytesB64"].as_str().unwrap())
                .unwrap();
            let kind = case["request"]["kind"].as_str().unwrap();
            for cut in (0..raw.len()).step_by((raw.len() / 40).max(1)) {
                let part = answer(kind, &raw[..cut], false);
                let fine =
                    part.get("more").is_some() || part == got || (refused(&part) && refused(&got));
                if !fine {
                    failed.push(format!("#{i} {group} cut {cut}: {part} then {got}"));
                    break;
                }
            }
        }
        if ok {
            same += 1;
        } else {
            failed.push(format!(
                "#{i} {group}: request {} expect {} {} got {got}",
                case["request"],
                case["expect"],
                case.get("answer").unwrap_or(&Value::Null)
            ));
        }
    }
    eprintln!(
        "same {same}, stricter {}, other words {}, failed {}",
        stricter.len(),
        texts.len(),
        failed.len()
    );
    for line in stricter.iter().take(400) {
        eprintln!("stricter {line}");
    }
    for line in texts.iter().take(200) {
        eprintln!("words {line}");
    }
    for line in failed.iter().take(60) {
        eprintln!("FAILED {line}");
    }
    assert!(
        failed.is_empty(),
        "{} cases differ from Python",
        failed.len()
    );
}

// =============================================================================
// The shared vectors: test-vectors/safe-fetch, sidecar-client and
// sidecar-token-hosts
// =============================================================================

fn vector(path: &str) -> Value {
    let at = format!("{}/../../test-vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&at).unwrap_or_else(|e| panic!("{at}: {e}")))
        .unwrap()
}

fn cases<'a>(file: &'a Value, list: &str) -> &'a [Value] {
    file[list].as_array().unwrap()
}

fn flag(case: &Value, name: &str) -> bool {
    case[name].as_bool().unwrap_or(false)
}

/// The bytes of `parts`: each part's bytes, `count` times over.
fn bytes_of(parts: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts.as_array().unwrap() {
        let once = STANDARD.decode(part["b64"].as_str().unwrap()).unwrap();
        for _ in 0..part["count"].as_u64().unwrap_or(1) {
            out.extend_from_slice(&once);
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// Whether `text` is what `expect` says: the text itself, or its length and
/// SHA-256 (for a long one). `prefix` is `body` or `text`.
fn same_text(text: &[u8], expect: &Value, prefix: &str) -> bool {
    match expect.get(format!("{prefix}B64").as_str()) {
        Some(b64) => STANDARD.decode(b64.as_str().unwrap()).unwrap() == text,
        None => match expect.get(prefix) {
            Some(given) => given.as_str().unwrap().as_bytes() == text,
            None => {
                expect[format!("{prefix}Length")].as_u64() == Some(text.len() as u64)
                    && expect[format!("{prefix}Sha256")].as_str() == Some(&sha256_hex(text))
            }
        },
    }
}

/// The body of a long answer, which the vector gives by its length and
/// hash: the last bytes of `raw`, or the ones before a last empty chunk.
fn long_body<'a>(raw: &'a [u8], expect: &Value) -> Option<&'a [u8]> {
    let length = usize::try_from(expect["bodyLength"].as_u64()?).ok()?;
    let hash = expect["bodySha256"].as_str()?;
    let last_chunk = b"\r\n0\r\n\r\n".len();
    [0, last_chunk].into_iter().find_map(|tail| {
        let end = raw.len().checked_sub(tail)?;
        let body = &raw[end.checked_sub(length)?..end];
        (sha256_hex(body) == hash).then_some(body)
    })
}

/// Checks `cases`, gathering every case the core answers another way.
fn run(cases: &[Value], mut check: impl FnMut(&Value) -> Result<(), String>) {
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            check(case)
                .err()
                .map(|why| format!("{}: {why}", case["name"].as_str().unwrap_or("?")))
        })
        .collect();
    assert!(
        failed.is_empty(),
        "{} of {} cases:\n{}",
        failed.len(),
        cases.len(),
        failed.join("\n")
    );
}

#[test]
fn the_shared_address_cases() {
    let file = vector("safe-fetch/addresses.json");
    run(cases(&file, "cases"), |case| {
        let got = call(json!({"fn": "addresses", "ips": case["ips"]}));
        let allowed = got == json!({"allowed": true});
        match (case["expect"]["allowed"].as_bool().unwrap(), allowed) {
            (true, true) | (false, false) => Ok(()),
            (true, false) if flag(case, "mayRefuse") => Ok(()),
            _ => Err(format!("{got}")),
        }
    });
}

#[test]
fn the_shared_url_cases() {
    let file = vector("safe-fetch/urls.json");
    run(cases(&file, "cases"), |case| {
        let mut request = json!({"fn": "fetchUrl", "kind": case["kind"]});
        for name in ["did", "url", "hosts"] {
            if let Some(value) = case.get(name) {
                request[name] = value.clone();
            }
        }
        let got = call(request);
        let expect = &case["expect"];
        if let Some(why) = expect.get("refusal") {
            if !refused(&got) {
                // Python refused it once the host was looked up. The core may
                // name the fetch: an address is then refused by `addresses`,
                // and a name is the host's to look up.
                let Some(host) = got["host"].as_str().filter(|_| expect["stage"] == "lookup")
                else {
                    return Err(format!("taken: {got}"));
                };
                let is_address =
                    host.contains(':') || host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
                let ok = !is_address || refused(&call(json!({"fn": "addresses", "ips": [host]})));
                return match ok {
                    true => Ok(()),
                    false => Err(format!("an address that is not refused: {got}")),
                };
            }
            let same = flag(case, "freeWords")
                || expect["stage"] == "lookup"
                || got.get("refusal") == Some(why);
            return match same {
                true => Ok(()),
                false => Err(format!("other words: {got}")),
            };
        }
        if refused(&got) {
            return match flag(case, "mayRefuse") {
                true => Ok(()),
                false => Err(format!("refused: {got}")),
            };
        }
        let request_text = unb64(&got, "request");
        let same = got["url"] == expect["url"]
            && got["host"] == expect["host"]
            && got["port"] == expect["port"]
            && got["accept"] == expect["accept"]
            && got["maxBytes"] == expect["maxBytes"]
            && expect["request"].as_str() == Some(request_text.as_str());
        match same {
            true => Ok(()),
            false => Err(format!("{got} (request {request_text:?})")),
        }
    });
}

#[test]
fn the_shared_answer_cases() {
    let file = vector("safe-fetch/answers.json");
    run(cases(&file, "answers"), |case| {
        let kind = case["kind"].as_str().unwrap();
        let raw = bytes_of(&case["parts"]);
        let got = answer(kind, &raw, true);
        let expect = &case["expect"];
        let framed = match expect["status"].as_u64() {
            // A whole answer of 200: the core also judges the body by its
            // kind, as `fetched` does.
            Some(200) => {
                let body = match expect.get("bodyB64") {
                    Some(b64) => STANDARD.decode(b64.as_str().unwrap()).unwrap(),
                    None => Vec::new(),
                };
                match got.get("text").and_then(Value::as_str) {
                    Some(text) => same_text(text.as_bytes(), expect, "body"),
                    None if expect.get("bodyB64").is_some() => {
                        refused(&got) && got.get("refusal") == fetched(kind, &body).get("refusal")
                    }
                    // A long body is given by its length and hash: find it at
                    // the end of the answer, or before the last empty chunk.
                    None => match long_body(&raw, expect) {
                        Some(body) => {
                            refused(&got)
                                && got.get("refusal") == fetched(kind, body).get("refusal")
                        }
                        None => refused(&got) && flag(case, "mayRefuse"),
                    },
                }
            }
            Some(status) => refused(&got) && got["status"].as_u64() == Some(status),
            None => {
                refused(&got)
                    && (flag(case, "freeWords") || got.get("refusal") == expect.get("refusal"))
            }
        };
        let framed = framed || flag(case, "mayRefuse") && refused(&got);
        if !framed {
            return Err(format!("{got}"));
        }
        // Before the connection ends: the same answer, or a call for more.
        let early = answer(kind, &raw, false);
        match case["beforeEnd"].as_str().unwrap() {
            "same" if early == got => Ok(()),
            "more" if early.get("more").is_some() => Ok(()),
            // The core may know sooner that the answer is no good.
            _ if refused(&early) && refused(&got) => Ok(()),
            said => Err(format!("before the end ({said}): {early}")),
        }
    });
}

#[test]
fn the_shared_body_cases() {
    let file = vector("safe-fetch/answers.json");
    run(cases(&file, "bodies"), |case| {
        let kind = case["kind"].as_str().unwrap();
        let got = fetched(kind, &bytes_of(&case["parts"]));
        let expect = &case["expect"];
        let ok = match (
            expect.get("refusal"),
            got.get("text").and_then(Value::as_str),
        ) {
            (Some(why), None) => flag(case, "freeWords") || got.get("refusal") == Some(why),
            (None, Some(text)) => same_text(text.as_bytes(), expect, "text"),
            (None, None) => flag(case, "mayRefuse") && refused(&got),
            (Some(_), Some(_)) => false,
        };
        match ok {
            true => Ok(()),
            false => Err(format!("{got}")),
        }
    });
}

#[test]
fn the_shared_sidecar_requests() {
    let file = vector("sidecar-client/requests.json");
    run(cases(&file, "cases"), |case| {
        let got = call(json!({
            "fn": "sidecarRequest",
            "url": case["url"],
            "token": case["token"],
            "savedToken": flag(case, "tokenSaved"),
            "method": case["method"],
            "path": case["path"],
            "body": case["body"],
        }));
        let expect = &case["expect"];
        if expect.get("refusal").is_some() {
            return match got["refusal"] == expect["refusal"] {
                true => Ok(()),
                false => Err(format!("not Python's words: {got}")),
            };
        }
        if refused(&got) {
            return match flag(case, "mayRefuse") {
                true => Ok(()),
                false => Err(format!("refused: {got}")),
            };
        }
        let sent = STANDARD.decode(got["bytesB64"].as_str().unwrap()).unwrap();
        let carries_token = sent.windows(15).any(|w| w == b"\r\nAuthorization");
        let same = got["host"] == expect["host"]
            && got["port"] == expect["port"]
            && got["tls"] == expect["tls"]
            && got["bytesB64"] == expect["bytesB64"]
            && got["privateOnly"] == expect["privateOnly"]
            && got["tokenSent"].as_bool() == Some(carries_token);
        match same {
            true => Ok(()),
            false => Err(format!("{got} (sent {:?})", String::from_utf8_lossy(&sent))),
        }
    });
}

#[test]
fn a_token_to_a_one_word_name_over_http_goes_only_to_a_private_address() {
    let ask = |url: &str, token: Option<&str>| {
        call(json!({"fn": "sidecarRequest", "url": url, "token": token,
                    "method": "GET", "path": "/health", "body": null}))
    };
    // The caller looks the name up and keeps only nearby addresses.
    let named = ask("http://vouch-sidecar:8877", Some("tok"));
    assert_eq!(named["tokenSent"], true);
    assert_eq!(named["addresses"], Value::Null);
    assert_eq!(named["privateOnly"], true);
    // Over https, with no token, or to an address given as numbers or as
    // localhost, there is nothing to keep out.
    for (url, token) in [
        ("https://vouch-sidecar:8877", Some("tok")),
        ("http://vouch-sidecar:8877", None),
        ("http://10.0.0.5:8877", Some("tok")),
        ("http://[fd00::5]:8877", Some("tok")),
        ("http://localhost:8877", Some("tok")),
        ("http://127.0.0.1:8877", Some("tok")),
    ] {
        let got = ask(url, token);
        assert!(!refused(&got), "{url}: {got}");
        assert!(got.get("privateOnly").is_none(), "{url}: {got}");
    }
}

#[test]
fn the_shared_sidecar_token_hosts() {
    let file = vector("sidecar-token-hosts/vector.json");
    let failed: Vec<String> = cases(&file, "cases")
        .iter()
        .filter_map(|case| {
            let url = case["url"].as_str().unwrap();
            let here = case["thisMachine"].as_bool().unwrap();
            let nearby = case["nearby"].as_bool().unwrap();
            let ask = |scheme_url: String, saved: bool| {
                call(
                    json!({"fn": "sidecarRequest", "url": scheme_url, "token": "tok",
                            "savedToken": saved, "method": "GET", "path": "/health", "body": null}),
                )
            };
            let https = url.replacen("http://", "https://", 1);
            // A token given in code: over plain http only to a nearby
            // sidecar, and over https to every address here that the core
            // takes as an address at all (it refuses odd spellings such as
            // 127.1 or 0x7f000001 outright, so nothing is sent to them).
            let given = ask(url.to_string(), false);
            let over_https = ask(https.clone(), false);
            let given_ok = match nearby {
                true => given["tokenSent"] == true,
                false => refused(&given),
            } && (over_https["tokenSent"] == true || refused(&over_https));
            // The saved token: only to this machine, over http or https.
            let saved_ok = [url.to_string(), https].into_iter().all(|at| {
                let saved = ask(at, true);
                match here {
                    true => saved["tokenSent"] == true,
                    false => refused(&saved) || saved["tokenSent"] == false,
                }
            });
            match given_ok && saved_ok {
                true => None,
                false => Some(format!("{url}: given {given}")),
            }
        })
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
