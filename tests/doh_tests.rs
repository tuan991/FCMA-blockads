use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use http_body_util::BodyExt;
use tokio::net::UdpSocket;
use tower::ServiceExt;

use fcma_doh::blocklist::{Blocklist, MatchResult};
use fcma_doh::cache::{CacheKey, DnsCache};
use fcma_doh::config::BlockMode;
use fcma_doh::dns;
use fcma_doh::server::{build_router, AppState, DNS_MESSAGE_CONTENT_TYPE};
use fcma_doh::stats::ServerStats;
use fcma_doh::upstream::{UdpUpstreamResolver, UpstreamError, UpstreamFuture, UpstreamResolver};

fn make_query_wire(id: u16, domain: &str, rtype: RecordType) -> Vec<u8> {
    let mut msg = Message::new();
    msg.set_id(id);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    let name = Name::from_str(domain).expect("valid domain name");
    let mut query = Query::query(name, rtype);
    query.set_query_class(DNSClass::IN);
    msg.add_query(query);
    msg.to_vec().expect("serialize query")
}

fn make_a_response_wire(query_wire: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let req = Message::from_vec(query_wire).expect("parse query");
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(OpCode::Query);
    resp.set_recursion_desired(true);
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::NoError);
    if let Some(q) = req.queries().first() {
        resp.add_query(q.clone());
        resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(ip))));
    }
    resp.to_vec().expect("serialize response")
}

struct MockUpstream {
    calls: AtomicUsize,
    ip: Ipv4Addr,
    ttl: u32,
    fail: bool,
}

impl MockUpstream {
    fn ok(ip: Ipv4Addr, ttl: u32) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            ip,
            ttl,
            fail: false,
        }
    }

    fn failing() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            ip: Ipv4Addr::UNSPECIFIED,
            ttl: 0,
            fail: true,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl UpstreamResolver for MockUpstream {
    fn resolve<'a>(&'a self, query_wire: &'a [u8]) -> UpstreamFuture<'a> {
        let calls = &self.calls;
        let ip = self.ip;
        let ttl = self.ttl;
        let fail = self.fail;
        let wire = query_wire.to_vec();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            if fail {
                return Err(UpstreamError::AllFailed("mock upstream failure".into()));
            }
            Ok(make_a_response_wire(&wire, ip, ttl))
        })
    }
}

fn test_state(
    rules: &str,
    upstream: Arc<dyn UpstreamResolver>,
    block_mode: BlockMode,
) -> Arc<AppState> {
    let mut bl = Blocklist::new();
    bl.parse_str(rules);
    Arc::new(AppState {
        blocklist: Arc::new(bl),
        cache: Arc::new(DnsCache::new(128, 30, 3600)),
        upstream,
        stats: Arc::new(ServerStats::default()),
        block_mode,
        block_ttl: 300,
    })
}

#[test]
fn blocklist_parses_all_formats_and_honors_allowlist() {
    let mut bl = Blocklist::new();
    bl.parse_str(
        r#"
        # Comment line
        ! Adblock comment
        0.0.0.0 localhost
        0.0.0.0 tracker.example.com
        127.0.0.1 ads.example.org # inline comment
        ||doubleclick.net^
        @@||safe.doubleclick.net^
        plain-ad.test
        "#,
    );

    assert_eq!(bl.blocked_count(), 4);
    assert_eq!(bl.allowed_count(), 1);

    assert_eq!(
        bl.check("tracker.example.com"),
        MatchResult::Blocked("tracker.example.com".into())
    );
    assert_eq!(
        bl.check("sub.ads.example.org."),
        MatchResult::Blocked("ads.example.org".into())
    );
    assert_eq!(
        bl.check("PAGEAD.DOUBLECLICK.NET"),
        MatchResult::Blocked("doubleclick.net".into())
    );
    assert_eq!(
        bl.check("api.safe.doubleclick.net"),
        MatchResult::AllowedByRule("safe.doubleclick.net".into())
    );
    assert_eq!(bl.check("localhost"), MatchResult::Pass);
    assert_eq!(bl.check("example.com"), MatchResult::Pass);
}

#[test]
fn blocked_response_synthesizes_zero_ip_and_nxdomain() {
    let query_a = make_query_wire(0x1234, "ads.example.com.", RecordType::A);
    let parsed_a = dns::parse_query(&query_a).expect("parse A query");
    let resp_a_wire =
        dns::build_blocked_response(&parsed_a.message, BlockMode::ZeroIp, 120).expect("build A");
    let resp_a = Message::from_vec(&resp_a_wire).expect("parse resp A");
    assert_eq!(resp_a.id(), 0x1234);
    assert_eq!(resp_a.response_code(), ResponseCode::NoError);
    assert_eq!(resp_a.answers().len(), 1);
    assert_eq!(
        resp_a.answers()[0].data(),
        Some(&RData::A(A(Ipv4Addr::UNSPECIFIED)))
    );

    let query_aaaa = make_query_wire(0x5678, "ads.example.com.", RecordType::AAAA);
    let parsed_aaaa = dns::parse_query(&query_aaaa).expect("parse AAAA query");
    let resp_aaaa_wire = dns::build_blocked_response(&parsed_aaaa.message, BlockMode::ZeroIp, 120)
        .expect("build AAAA");
    let resp_aaaa = Message::from_vec(&resp_aaaa_wire).expect("parse resp AAAA");
    assert_eq!(
        resp_aaaa.answers()[0].data(),
        Some(&RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)))
    );

    let resp_nx_wire =
        dns::build_blocked_response(&parsed_a.message, BlockMode::Nxdomain, 120).expect("build NX");
    let resp_nx = Message::from_vec(&resp_nx_wire).expect("parse resp NX");
    assert_eq!(resp_nx.response_code(), ResponseCode::NXDomain);
    assert!(resp_nx.answers().is_empty());
}

#[test]
fn cache_rewrites_transaction_id_on_hit() {
    let cache = DnsCache::new(16, 10, 300);
    let query1 = make_query_wire(0x00AA, "example.com.", RecordType::A);
    let resp1 = make_a_response_wire(&query1, Ipv4Addr::new(93, 184, 216, 34), 60);
    let key = CacheKey {
        qname: "example.com".into(),
        qtype: RecordType::A,
        qclass: DNSClass::IN,
    };

    cache.insert(key.clone(), resp1, 60);
    let hit = cache.get(&key, 0xBEEF).expect("expected cache hit");
    let msg = Message::from_vec(&hit.wire_response).expect("valid cached DNS message");
    assert_eq!(msg.id(), 0xBEEF);
    assert!(hit.remaining_ttl >= 1);
}

#[tokio::test]
async fn doh_get_forwards_and_caches_responses() {
    let upstream = Arc::new(MockUpstream::ok(Ipv4Addr::new(1, 2, 3, 4), 120));
    let state = test_state("||doubleclick.net^", upstream.clone(), BlockMode::ZeroIp);
    let app = build_router(state);

    let q1 = make_query_wire(0x1111, "example.com.", RecordType::A);
    let encoded1 = URL_SAFE_NO_PAD.encode(&q1);
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/dns-query?dns={encoded1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(
        resp1.headers().get(header::CONTENT_TYPE).unwrap(),
        DNS_MESSAGE_CONTENT_TYPE
    );
    assert!(resp1
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("max-age="));
    let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
    let msg1 = Message::from_vec(&body1).unwrap();
    assert_eq!(msg1.id(), 0x1111);
    assert_eq!(
        msg1.answers()[0].data(),
        Some(&RData::A(A(Ipv4Addr::new(1, 2, 3, 4))))
    );
    assert_eq!(upstream.call_count(), 1);

    // Second query with a different txid should be served from cache.
    let q2 = make_query_wire(0x2222, "example.com.", RecordType::A);
    let encoded2 = URL_SAFE_NO_PAD.encode(&q2);
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/dns-query?dns={encoded2}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    let msg2 = Message::from_vec(&body2).unwrap();
    assert_eq!(msg2.id(), 0x2222);
    assert_eq!(upstream.call_count(), 1);
}

#[tokio::test]
async fn doh_post_blocks_ads_and_respects_allowlist() {
    let upstream = Arc::new(MockUpstream::ok(Ipv4Addr::new(9, 9, 9, 9), 60));
    let state = test_state(
        "||doubleclick.net^\n@@||ok.doubleclick.net^",
        upstream.clone(),
        BlockMode::ZeroIp,
    );
    let app = build_router(state);

    // Blocked subdomain -> 0.0.0.0 without touching upstream.
    let q_blocked = make_query_wire(0x3333, "ad.doubleclick.net.", RecordType::A);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/dns-query")
                .header(header::CONTENT_TYPE, DNS_MESSAGE_CONTENT_TYPE)
                .body(Body::from(q_blocked))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let msg = Message::from_vec(&body).unwrap();
    assert_eq!(msg.id(), 0x3333);
    assert_eq!(
        msg.answers()[0].data(),
        Some(&RData::A(A(Ipv4Addr::UNSPECIFIED)))
    );
    assert_eq!(upstream.call_count(), 0);

    // Allowlisted subdomain -> forwarded to upstream.
    let q_allowed = make_query_wire(0x4444, "ok.doubleclick.net.", RecordType::A);
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/dns-query")
                .header(header::CONTENT_TYPE, DNS_MESSAGE_CONTENT_TYPE)
                .body(Body::from(q_allowed))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    let msg2 = Message::from_vec(&body2).unwrap();
    assert_eq!(
        msg2.answers()[0].data(),
        Some(&RData::A(A(Ipv4Addr::new(9, 9, 9, 9))))
    );
    assert_eq!(upstream.call_count(), 1);
}

#[tokio::test]
async fn doh_validates_http_protocol_errors_and_upstream_failure() {
    let upstream = Arc::new(MockUpstream::failing());
    let state = test_state("", upstream, BlockMode::Nxdomain);
    let app = build_router(state);

    // Missing dns param -> 400
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/dns-query")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::BAD_REQUEST);

    // Invalid base64url -> 400
    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/dns-query?dns=!!!not-base64")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::BAD_REQUEST);

    // Wrong Content-Type on POST -> 415
    let r3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/dns-query")
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(make_query_wire(
                    1,
                    "example.com.",
                    RecordType::A,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Failing upstream -> 502
    let r4 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/dns-query")
                .header(header::CONTENT_TYPE, DNS_MESSAGE_CONTENT_TYPE)
                .body(Body::from(make_query_wire(
                    2,
                    "example.com.",
                    RecordType::A,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r4.status(), StatusCode::BAD_GATEWAY);

    // Health and stats endpoints
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let stats = app
        .oneshot(
            Request::builder()
                .uri("/stats")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stats.status(), StatusCode::OK);
    let stats_bytes = stats.into_body().collect().await.unwrap().to_bytes();
    let stats_json: serde_json::Value = serde_json::from_slice(&stats_bytes).unwrap();
    assert_eq!(stats_json["upstream_errors"], 1);
    assert_eq!(stats_json["invalid_queries"], 3);
}

#[tokio::test]
async fn udp_upstream_fails_over_to_second_server() {
    // Server 1: silent blackhole socket (will time out).
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr: SocketAddr = blackhole.local_addr().unwrap();

    // Server 2: valid local mock UDP DNS responder.
    let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let responder_addr: SocketAddr = responder.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let (n, peer) = responder.recv_from(&mut buf).await.unwrap();
        let resp = make_a_response_wire(&buf[..n], Ipv4Addr::new(8, 8, 4, 4), 90);
        responder.send_to(&resp, peer).await.unwrap();
    });

    let resolver = UdpUpstreamResolver::new(
        vec![blackhole_addr, responder_addr],
        Duration::from_millis(150),
    );
    let query = make_query_wire(0x9999, "rust-lang.org.", RecordType::A);
    let wire_resp = resolver.resolve(&query).await.expect("failover succeeded");

    let msg = Message::from_vec(&wire_resp).unwrap();
    assert_eq!(msg.id(), 0x9999);
    assert_eq!(
        msg.answers()[0].data(),
        Some(&RData::A(A(Ipv4Addr::new(8, 8, 4, 4))))
    );

    server_task.await.unwrap();
    drop(blackhole);
}
