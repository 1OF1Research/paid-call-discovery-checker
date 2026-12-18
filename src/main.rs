// Paid endpoint discovery card checker, discovery-only tier. Local only.
// Field names follow the x402 Foundation core specification v2, sections
// 5.1, 5.3, 8.3 and 11.1 (page crawled 2026-12-16 15:35 UTC):
// a discovered resource is resource, type, x402Version, accepts, lastUpdated,
// optional extensions; one accepts entry is scheme, network (CAIP-2), amount
// (string, atomic token units), asset, payTo, maxTimeoutSeconds, optional
// extra. That core page names no discovery TTL, no quote expiry, and no
// quote receipt. maxTimeoutSeconds is the maximum time allowed for payment
// completion, never a listing lifetime. Settlement names, when a card
// declares them at all, are only the section 5.3 set.
// Local bars, labelled as such and not part of the spec: description of 80 or more
// characters, a dated source, social proof as none or a dated https URL.
// Caller claims only: no live read, no signature check, no payment proof.
// Port pass 2026-12-17 (P559 renewal): six soundness groups separated from
// the group-89 candidate and adopted onto this discovery-only base — real-
// calendar dates, ISO offset bounds, URL label shape, port range,
// description substance, and the social-proof orphan refusal — plus token
// shapes for scheme, asset, and payTo, and a non-empty serviceName. The
// candidate's record_kind machinery stays refused: this base deliberately
// carries no record_kind, recorded_at, or source_record key, so those keys
// refuse as unknown. Future-dating policy (local policy, not spec): a lastUpdated
// date may run at most one day ahead of the check date — the widest span a
// timezone offset can explain (offsets reach +/-14 hours, so a source just
// past its local midnight can date its card one calendar day ahead); any
// further ahead is future-dated and refuses.
use std::collections::{BTreeMap, BTreeSet};
use std::process::exit;

fn parse(s: &str) -> Result<BTreeMap<String, String>, String> {
    let mut m = BTreeMap::new();
    for line in s.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') { continue; }
        let (k, v) = l.split_once('=').ok_or_else(|| format!("bad line: {l}"))?;
        if m.insert(k.trim().to_string(), v.trim().to_string()).is_some() {
            return Err(format!("duplicate key: {}", k.trim()));
        }
    }
    Ok(m)
}
fn https_url(u: &str) -> bool { // shape only, never a live read
    let Some(rest) = u.strip_prefix("https://") else { return false };
    if u.chars().any(|c| c.is_whitespace() || c.is_control()) || rest.contains('#') { return false; }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let (host, port_ok) = match authority.split_once(':') {
        Some((h, p)) => (h, !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().map(|n| (1..=65535).contains(&n)).unwrap_or(false)),
        None => (authority, true),
    };
    port_ok && host.contains('.') && !host.contains('@')
        && host.split('.').all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}
fn atomic_positive(v: &str) -> bool { // canonical digits: no sign, decimal, exponent, leading zero
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && !v.starts_with('0')
}
fn caip2(v: &str) -> bool { // namespace:reference, one colon, no spaces
    let mut it = v.split(':');
    match (it.next(), it.next(), it.next()) {
        (Some(ns), Some(r), None) => !ns.is_empty() && !r.is_empty()
            && ns.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && r.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)),
        _ => false,
    }
}
fn date_days(v: &str) -> Option<i64> { // YYYY-MM-DD, real calendar date, days since 1970-01-01 (civil algorithm)
    let b = v.as_bytes();
    if v.len() != 10 || b[4] != b'-' || b[7] != b'-' { return None; }
    let n = |a: usize, k: usize| { let x = v.get(a..a+k)?; if x.bytes().all(|c| c.is_ascii_digit()) { x.parse::<i64>().ok() } else { None } };
    let (y, m, d) = (n(0,4)?, n(5,2)?, n(8,2)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [31, if leap {29} else {28}, 31,30,31,30,31,31,30,31,30,31];
    if !(1..=12).contains(&m) || d < 1 || d > days[(m-1) as usize] { return None; }
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    Some(era * 146097 + yoe * 365 + yoe/4 - yoe/100 + (153*mp+2)/5 + d - 1 - 719468)
}
fn iso8601(v: &str) -> bool { // YYYY-MM-DDTHH:MM:SS(.digits)?(Z|+HH:MM|-HH:MM)
    let b = v.as_bytes();
    if b.len() < 20 { return false; }
    let num = |a: usize, n: usize| -> Option<u32> {
        let s = v.get(a..a + n)?;
        if s.bytes().all(|c| c.is_ascii_digit()) { s.parse().ok() } else { None }
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' { return false; }
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) =
        (num(0,4), num(5,2), num(8,2), num(11,2), num(14,2), num(17,2)) else { return false };
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [31, if leap {29} else {28}, 31,30,31,30,31,31,30,31,30,31];
    if !(1..=12).contains(&mo) || d == 0 || d > days[(mo-1) as usize] || h > 23 || mi > 59 || se > 60 { return false; }
    let mut rest = &v[19..];
    if let Some(r) = rest.strip_prefix('.') {
        let n = r.bytes().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 { return false; }
        rest = &r[n..];
    }
    if rest == "Z" { return true; }
    let rb = rest.as_bytes();
    rest.len() == 6 && (rb[0] == b'+' || rb[0] == b'-') && rb[3] == b':'
        && rest[1..3].parse::<u32>().map(|h| h <= 23).unwrap_or(false)
        && rest[4..6].parse::<u32>().map(|m| m <= 59).unwrap_or(false)
}
fn check(m: &BTreeMap<String, String>, today: &str) -> Result<Vec<String>, String> {
    const KNOWN: &[&str] = &["tier","card_status","serviceName","description","resource","type",
        "x402Version","scheme","network","amount","asset","payTo","maxTimeoutSeconds",
        "lastUpdated","settlement_fields","social_proof","social_proof_checked","source_url","source_checked"];
    for k in m.keys() { if !KNOWN.contains(&k.as_str()) { return Err(format!("unknown key: {k}")); } }
    let Some(today_days) = date_days(today) else { return Err("today must be a real YYYY-MM-DD date".into()) };
    // One day of timezone slack (local policy, see header); beyond that a
    // dated field is future-dated.
    let not_future = |v: &str| date_days(&v[..10]).map(|d| d <= today_days + 1).unwrap_or(false);
    let required = ["tier","card_status","description","resource","type","x402Version","scheme",
        "network","amount","asset","payTo","maxTimeoutSeconds","lastUpdated","source_url","source_checked"];
    let missing: Vec<&str> = required.iter().cloned()
        .filter(|k| m.get(*k).map(|v| v.is_empty()).unwrap_or(true)).collect();
    if !missing.is_empty() { return Err(format!("missing {}", missing.join(", "))); }
    if m["tier"] != "discovery-only" { return Err("tier must be discovery-only; no wider tier is checked".into()); }
    if !["sample","recorded"].contains(&m["card_status"].as_str()) { return Err("card_status must be sample or recorded".into()); }
    if m["type"] != "http" { return Err("type must be http, the discovery type the core spec names".into()); }
    if m["x402Version"] != "2" { return Err("x402Version must be 2 for these field names".into()); }
    if !https_url(&m["resource"]) { return Err("resource must be an https URL without userinfo or fragment".into()); }
    if !https_url(&m["source_url"]) { return Err("source_url must be an https URL without userinfo or fragment".into()); }
    if m["description"].chars().count() < 80 || m["description"].chars().filter(|c| !c.is_whitespace()).count() < 40
        || m["description"].chars().any(|c| c.is_control()) { return Err("description under 80 characters, mostly padding, or carrying control characters (local bar)".into()); }
    if let Some(n) = m.get("serviceName") {
        if n.is_empty() || n.chars().count() > 32 || !n.chars().all(|c| (' '..='~').contains(&c)) {
            return Err("serviceName must be printable ASCII, 32 characters at most".into());
        }
    }
    if !m["scheme"].chars().next().map(|c| c.is_ascii_lowercase()).unwrap_or(false)
        || !m["scheme"].chars().last().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        || !m["scheme"].chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err("scheme must be one lowercase token".into());
    }
    if !caip2(&m["network"]) { return Err("network must be CAIP-2 namespace:reference, for example eip155:8453".into()); }
    if !atomic_positive(&m["amount"]) { return Err("amount must be a positive whole string in atomic token units, never a decimal price".into()); }
    for k in ["asset","payTo"] {
        if m[k].chars().count() < 3 || !m[k].chars().all(|c| c.is_ascii_alphanumeric() || "-._:".contains(c)) { return Err(format!("{k} must be a plain address-shaped token (shape only, never checked against a chain)")); }
    }
    if !atomic_positive(&m["maxTimeoutSeconds"]) || m["maxTimeoutSeconds"].parse::<u64>().is_err() {
        return Err("maxTimeoutSeconds must be a positive whole number; the core spec names no range".into());
    }
    if !iso8601(&m["lastUpdated"]) || !not_future(&m["lastUpdated"]) { return Err("lastUpdated must be an ISO 8601 timestamp, not future-dated beyond one day of timezone slack (local policy)".into()); }
    if m["source_checked"] != today { return Err("source is not dated today (local bar; a source date is not availability)".into()); }
    let mut notes = vec![
        "maxTimeoutSeconds is payment-completion time, not a discovery TTL; the core spec names no discovery TTL".to_string(),
        "caller claims only; no live read, signature, payment, or buyer is proved".to_string(),
    ];
    if m["card_status"] == "sample" { notes.push("sample card; not a live quote".into()); }
    if !["exact","upto","batch-settlement","auth-capture"].contains(&m["scheme"].as_str()) {
        notes.push(format!("scheme {} is not one the core page names", m["scheme"]));
    }
    match m.get("settlement_fields") {
        None => notes.push("no settlement fields declared; claim none".into()),
        Some(v) => {
            let fields: Vec<&str> = v.split(',').map(|x| x.trim()).collect();
            if fields.iter().any(|x| x.is_empty()) { return Err("empty settlement field".into()); }
            let mut seen = BTreeSet::new();
            for x in &fields { if !seen.insert(*x) { return Err(format!("duplicate settlement field: {x}")); } }
            const SPEC: &[&str] = &["success","errorReason","errorMessage","payer","transaction","network","amount","extensions"];
            for x in &fields { if !SPEC.contains(x) { return Err(format!("settlement field {x} is not in the core spec set")); } }
            for k in ["success","transaction","network"] {
                if !fields.contains(&k) { return Err(format!("settlement declaration missing required {k}")); }
            }
            notes.push("settlement field names declared only; a declared name proves no settlement".into());
        }
    }
    if m.contains_key("social_proof_checked") && !m.get("social_proof").map(|u| https_url(u)).unwrap_or(false) {
        return Err("social_proof_checked without a social proof URL".into());
    }
    match m.get("social_proof").map(|v| v.as_str()) {
        None | Some("") | Some("none") => notes.push("no social proof named; claim none".into()),
        Some(u) if https_url(u) => {
            if m.get("social_proof_checked").map(|v| v.as_str()) != Some(today) {
                return Err("social proof URL is not dated today".into());
            }
        }
        Some(_) => return Err("social_proof must be none or an https URL, never free text".into()),
    }
    Ok(notes)
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 3 { eprintln!("use: checker PACKET TODAY"); exit(2); }
    let s = std::fs::read_to_string(&a[1]).unwrap_or_else(|e| { eprintln!("{e}"); exit(2); });
    match parse(&s).and_then(|m| check(&m, &a[2])) {
        Ok(n) => { println!("PASS"); for x in n { println!("NOTE {x}"); } }
        Err(e) => { eprintln!("REFUSED {e}"); exit(1); }
    }
}
#[cfg(test)] mod tests { use super::*;
    fn good() -> BTreeMap<String,String> { parse("tier=discovery-only\ncard_status=sample\nserviceName=Example\ndescription=A synthetic paid check that names its input, its output, and the terms a buyer reads before paying.\nresource=https://example.invalid/check\ntype=http\nx402Version=2\nscheme=exact\nnetwork=eip155:8453\namount=10000\nasset=0x0000000000000000000000000000000000000001\npayTo=0x0000000000000000000000000000000000000002\nmaxTimeoutSeconds=60\nlastUpdated=2026-12-16T00:00:00Z\nsource_url=https://example.invalid/record\nsource_checked=2026-12-16\nsocial_proof=none\n").unwrap() }
    fn bad(k:&str,v:&str)->bool{let mut m=good();m.insert(k.into(),v.into());check(&m,"2026-12-16").is_err()}
    #[test] fn clean_sample_notes(){let n=check(&good(),"2026-12-16").unwrap();assert_eq!(n.len(),5);}
    #[test] fn duplicate_key(){assert!(parse("a=1\na=2\n").is_err());}
    #[test] fn bad_line(){assert!(parse("nope\n").is_err());}
    #[test] fn missing_named_together(){let mut m=good();m.remove("network");m.remove("payTo");let e=check(&m,"2026-12-16").unwrap_err();assert!(e.contains("network")&&e.contains("payTo"));}
    #[test] fn old_invented_keys_refuse(){for k in ["quote_expiry_seconds","receipt_fields","price_amount","payee","endpoint_url","availability_checked"]{assert!(bad(k,"1"),"{k}");}}
    #[test] fn wider_tier_refuses(){assert!(bad("tier","full"));}
    #[test] fn version_one_refuses(){assert!(bad("x402Version","1"));}
    #[test] fn non_http_refuses(){assert!(bad("type","mcp"));}
    #[test] fn bare_network_refuses(){for v in ["base","eip155:","eip155:8453:extra","EIP155:8453","eip155:84 53"]{assert!(bad("network",v),"{v}");}}
    #[test] fn solana_caip2_passes(){let mut m=good();m.insert("network".into(),"solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".into());assert!(check(&m,"2026-12-16").is_ok());}
    #[test] fn decimal_and_shaped_amounts_refuse(){for v in ["0.001","0","010000","+10000","1e4","-1","10 000"]{assert!(bad("amount",v),"{v}");}}
    #[test] fn timeout_zero_or_decimal_refuses(){for v in ["0","60.5","-60"]{assert!(bad("maxTimeoutSeconds",v),"{v}");}}
    #[test] fn timeout_over_old_local_cap_passes(){let mut m=good();m.insert("maxTimeoutSeconds".into(),"7200".into());assert!(check(&m,"2026-12-16").is_ok());}
    #[test] fn bad_last_updated(){for v in ["2026-12-16","2026-02-30T00:00:00Z","2026-12-16T25:00:00Z","today"]{assert!(bad("lastUpdated",v),"{v}");}}
    #[test] fn offset_last_updated_passes(){let mut m=good();m.insert("lastUpdated".into(),"2026-12-16T00:00:00.500-06:00".into());assert!(check(&m,"2026-12-16").is_ok());}
    #[test] fn invented_settlement_field_refuses(){assert!(bad("settlement_fields","success,transaction,network,quote_id"));}
    #[test] fn settlement_missing_required_refuses(){assert!(bad("settlement_fields","success,payer"));}
    #[test] fn settlement_duplicate_refuses(){assert!(bad("settlement_fields","success,transaction,network,network"));}
    #[test] fn settlement_spec_set_passes(){let mut m=good();m.insert("settlement_fields".into(),"success,transaction,network,payer,amount".into());assert!(check(&m,"2026-12-16").is_ok());}
    #[test] fn short_description(){assert!(bad("description","short"));}
    #[test] fn bad_urls(){for u in ["http://example.invalid/x","https://user@example.invalid/x","https://example.invalid/x#f","https://localhost/x"]{assert!(bad("resource",u),"{u}");}}
    #[test] fn spaced_payto_refuses(){assert!(bad("payTo","0x12 34"));}
    #[test] fn stale_source_refuses(){assert!(check(&good(),"2026-12-17").is_err());}
    #[test] fn social_free_text_refuses(){assert!(bad("social_proof","lots of happy buyers"));}
    #[test] fn long_service_name_refuses(){assert!(bad("serviceName","123456789012345678901234567890123"));}
    #[test] fn unnamed_scheme_noted_not_refused(){let mut m=good();m.insert("scheme".into(),"custom-scheme".into());assert_eq!(check(&m,"2026-12-16").unwrap().len(),6);}
    // Port plants, one per adopted group (2026-12-17 renewal pass).
    #[test] fn port_today_must_be_real(){assert!(check(&good(),"banana").is_err());assert!(check(&good(),"2026-02-30").is_err());
        let mut m=good();m.insert("source_checked".into(),"2026-02-30".into());assert!(check(&m,"2026-02-30").is_err());}
    #[test] fn port_offset_bounds(){for v in ["2026-12-16T00:00:00+99:99","2026-12-16T00:00:00+00:60","2026-12-16T00:00:00+24:00"]{assert!(bad("lastUpdated",v),"{v}");}
        let mut m=good();m.insert("lastUpdated".into(),"2026-12-16T00:00:00+23:59".into());assert!(check(&m,"2026-12-16").is_ok());}
    #[test] fn port_future_slack_one_day(){assert!(bad("lastUpdated","9999-12-31T00:00:00Z"));assert!(bad("lastUpdated","2026-12-18T00:00:00Z"));
        let mut m=good();m.insert("lastUpdated".into(),"2026-12-17T00:00:00Z".into());assert!(check(&m,"2026-12-16").is_ok());}
    #[test] fn port_url_labels(){for u in ["https://example..invalid/x","https://-example.invalid/x","https://example.invalid-/x","https://.example.invalid/x"]{assert!(bad("resource",u),"{u}");}}
    #[test] fn port_url_port_range(){let mut m=good();m.insert("resource".into(),"https://example.invalid:8443/check".into());assert!(check(&m,"2026-12-16").is_ok());
        for u in ["https://example.invalid:0/x","https://example.invalid:99999/x","https://example.invalid:/x"]{assert!(bad("resource",u),"{u}");}}
    #[test] fn port_description_substance(){let mut m=good();m.insert("description".into(),format!("a{}b"," ".repeat(78)));assert!(check(&m,"2026-12-16").is_err());
        let mut m=good();m.insert("description".into(),"A synthetic paid check that names its input, its output, and the terms a buyer reads before paying.\u{1}".into());assert!(check(&m,"2026-12-16").is_err());}
    #[test] fn port_social_orphan_refuses(){let mut m=good();m.insert("social_proof_checked".into(),"2026-12-16".into());assert!(check(&m,"2026-12-16").is_err());
        let mut m=good();m.remove("social_proof");m.insert("social_proof_checked".into(),"2026-12-16".into());assert!(check(&m,"2026-12-16").is_err());
        let mut m=good();m.insert("social_proof".into(),"https://example.invalid/proof".into());m.insert("social_proof_checked".into(),"2026-12-16".into());assert!(check(&m,"2026-12-16").is_ok());}
    #[test] fn port_token_shapes(){for v in ["-","-exact","exact-",""]{assert!(bad("scheme",v),"{v}");}
        for (k,v) in [("asset","!"),("asset","???"),("asset","ab"),("payTo","!"),("payTo","0x12 34")]{assert!(bad(k,v),"{} {}",k,v);}
        assert!(bad("serviceName",""));}
    #[test] fn port_record_kind_stays_unknown(){for k in ["record_kind","recorded_at","source_record"]{assert!(bad(k,"x"),"{k}");}}
}
