//! What a request body's processor may extract (`SecArgumentsLimit`,
//! `SecRequestBodyJsonDepthLimit`, as in ModSecurity v3), a body that never
//! arrived, and the multipart boundary read from a Content-Type the RFCs
//! allow.
//!
//! The limits were constants, 4096 arguments and 64 levels: a verification
//! request carrying a thousand pointer samples of six fields each passed
//! neither, and CRS's 200002 refused it as a body it could not parse.

use zentinel_modsec::ModSecurity;

/// 200002 as ModSecurity's recommended configuration writes it.
const REQBODY_RULE: &str = "SecRule REQBODY_ERROR \"!@eq 0\" \
    \"id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body'\"\n";

fn engine(directives: &str) -> ModSecurity {
    let rules = format!("SecRuleEngine On\nSecRequestBodyAccess On\n{directives}{REQBODY_RULE}");
    ModSecurity::from_string(&rules).expect("rules should load")
}

/// One POST through its own transaction: whether 200002 denied it, and the
/// body processor's error.
fn post(msc: &ModSecurity, content_type: &str, body: &[u8]) -> (bool, Option<String>) {
    let mut tx = msc.new_transaction();
    tx.process_uri("/post", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.add_request_header("Content-Type", content_type).unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    (
        tx.matched_rules().contains(&"200002".to_string()),
        tx.request_body_error().map(str::to_string),
    )
}

/// A JSON array of `n` numbers: `n` arguments.
fn json_of(n: usize) -> Vec<u8> {
    let items: Vec<String> = (0..n).map(|i| i.to_string()).collect();
    format!("{{\"a\":[{}]}}", items.join(",")).into_bytes()
}

/// A form of `n` fields.
fn form_of(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| format!("f{i}=v"))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

#[test]
fn without_the_directive_the_limit_is_4096_arguments() {
    let msc = engine("");
    assert!(!post(&msc, "application/json", &json_of(4096)).0);
    let (denied, why) = post(&msc, "application/json", &json_of(4097));
    assert!(denied);
    assert!(why.unwrap().contains("4096 arguments"));
}

#[test]
fn sec_arguments_limit_sets_it_for_json_form_and_multipart_bodies() {
    let msc = engine("SecArgumentsLimit 8192\n");
    assert!(!post(&msc, "application/json", &json_of(6000)).0);
    let (denied, why) = post(&msc, "application/json", &json_of(8193));
    assert!(denied);
    assert!(why.unwrap().contains("8192 arguments"));

    let msc = engine("SecArgumentsLimit 3\n");
    assert!(!post(&msc, "application/x-www-form-urlencoded", &form_of(3)).0);
    assert!(post(&msc, "application/x-www-form-urlencoded", &form_of(4)).0);

    let part = |name: &str| {
        format!("--b1\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\nv\r\n")
    };
    let multipart = |n: usize| {
        let mut body: String = (0..n).map(|i| part(&format!("f{i}"))).collect();
        body.push_str("--b1--\r\n");
        body.into_bytes()
    };
    assert!(!post(&msc, "multipart/form-data; boundary=b1", &multipart(3)).0);
    let (denied, why) = post(&msc, "multipart/form-data; boundary=b1", &multipart(4));
    assert!(denied);
    assert!(why.unwrap().contains("3 arguments"));
}

/// A body no processor parses is read as a form would carry it, within the
/// limit, and a body cut short by it is no processor's error.
#[test]
fn a_body_no_processor_parses_is_not_an_error_past_the_limit() {
    let msc = engine("SecArgumentsLimit 3\n");
    assert_eq!(
        post(&msc, "application/octet-stream", &form_of(10)),
        (false, None)
    );
}

#[test]
fn sec_request_body_json_depth_limit_sets_the_nesting() {
    let msc = engine("SecRequestBodyJsonDepthLimit 3\n");
    assert!(!post(&msc, "application/json", br#"{"a":{"b":{"c":1}}}"#).0);
    assert!(post(&msc, "application/json", br#"{"a":{"b":{"c":{"d":1}}}}"#).0);
}

#[test]
fn a_limit_must_be_a_count() {
    for bad in ["SecArgumentsLimit 0\n", "SecArgumentsLimit many\n"] {
        assert!(ModSecurity::from_string(bad).is_err(), "{bad}");
    }
}

/// A request whose body never arrived (the client went, or it was answered
/// without it) runs phase 2 on its head: no processor runs on an empty
/// body, so a multipart upload given up on is not a body that failed to
/// parse.
#[test]
fn a_body_that_never_arrived_is_not_a_body_error() {
    let msc = engine("SecRule REQUEST_URI \"@contains attack\" \"id:5,phase:2,deny,status:403\"\n");
    let unread = |uri: &str| {
        let mut tx = msc.new_transaction();
        tx.process_uri(uri, "POST", "HTTP/2.0").unwrap();
        tx.add_request_header("Host", "example.com").unwrap();
        tx.add_request_header("Content-Type", "multipart/form-data; boundary=b1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body_unread().unwrap();
        (
            tx.matched_rules().to_vec(),
            tx.request_body_error().map(str::to_string),
        )
    };
    assert_eq!(unread("/api.php"), (Vec::<String>::new(), None));
    // Phase 2's rules still read the head
    assert_eq!(unread("/api.php?q=attack").0, vec!["5".to_string()]);
}

/// The boundary where the RFCs put it: among other parameters, after a
/// WebKit boundary, its name in capitals. v3's checks refused each.
#[test]
fn a_multipart_body_under_any_rfc_content_type_parses() {
    let msc = engine("");
    let body = b"------WebKitFormBoundaryq8XyZ3pL\r\n\
        Content-Disposition: form-data; name=\"operation\"\r\n\r\n\
        font-inspect\r\n\
        ------WebKitFormBoundaryq8XyZ3pL--\r\n";
    for ct in [
        "multipart/form-data; boundary=----WebKitFormBoundaryq8XyZ3pL",
        "multipart/form-data; charset=UTF-8; boundary=----WebKitFormBoundaryq8XyZ3pL",
        "multipart/form-data; boundary=----WebKitFormBoundaryq8XyZ3pL; charset=utf-8",
        "multipart/form-data; BOUNDARY=----WebKitFormBoundaryq8XyZ3pL",
    ] {
        assert_eq!(post(&msc, ct, body), (false, None), "{ct}");
    }
    // Read two ways, still refused
    let (denied, why) = post(
        &msc,
        "multipart/form-data; xboundary=----WebKitFormBoundaryq8XyZ3pL; boundary=other",
        body,
    );
    assert!(denied);
    assert!(why.unwrap().contains("read two ways"));
}
