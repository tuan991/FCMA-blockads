use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use thiserror::Error;

use crate::blocklist::normalize_domain;
use crate::cache::CacheKey;
use crate::config::BlockMode;

/// Maximum DNS wire message size accepted over DoH (64 KiB per RFC 1035/8484).
pub const MAX_DNS_MESSAGE_LEN: usize = 65_535;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("DNS message is empty or too short")]
    EmptyMessage,
    #[error("DNS message exceeds maximum size ({MAX_DNS_MESSAGE_LEN} bytes)")]
    MessageTooLarge,
    #[error("failed to parse DNS wire message: {0}")]
    Parse(String),
    #[error("failed to serialize DNS wire message: {0}")]
    Serialize(String),
    #[error("DNS message does not contain a question")]
    MissingQuestion,
}

/// Parsed metadata from an incoming DNS query.
#[derive(Debug, Clone)]
pub struct ParsedQuery {
    pub message: Message,
    pub qname: String,
    pub qtype: RecordType,
    pub cache_key: CacheKey,
}

/// Parse raw DNS wire bytes into a validated query.
pub fn parse_query(wire: &[u8]) -> Result<ParsedQuery, DnsError> {
    if wire.len() < 12 {
        return Err(DnsError::EmptyMessage);
    }
    if wire.len() > MAX_DNS_MESSAGE_LEN {
        return Err(DnsError::MessageTooLarge);
    }

    let message = Message::from_vec(wire).map_err(|e| DnsError::Parse(e.to_string()))?;
    let query = message.queries().first().ok_or(DnsError::MissingQuestion)?;
    let raw_name = query.name().to_utf8();
    let qname = normalize_domain(&raw_name).unwrap_or_else(|| raw_name.to_ascii_lowercase());
    let qtype = query.query_type();
    let qclass = query.query_class();

    let cache_key = CacheKey {
        qname: qname.clone(),
        qtype,
        qclass,
    };

    Ok(ParsedQuery {
        message,
        qname,
        qtype,
        cache_key,
    })
}

/// Build a synthetic blocked DNS response for a matched ad/tracker query.
pub fn build_blocked_response(
    query_msg: &Message,
    mode: BlockMode,
    ttl: u32,
) -> Result<Vec<u8>, DnsError> {
    let mut resp = Message::new();
    resp.set_id(query_msg.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(OpCode::Query);
    resp.set_recursion_desired(query_msg.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_authoritative(false);

    if let Some(q) = query_msg.queries().first() {
        resp.add_query(q.clone());

        match mode {
            BlockMode::Nxdomain => {
                resp.set_response_code(ResponseCode::NXDomain);
            }
            BlockMode::ZeroIp => {
                resp.set_response_code(ResponseCode::NoError);
                match q.query_type() {
                    RecordType::A => {
                        let rec = Record::from_rdata(
                            q.name().clone(),
                            ttl,
                            RData::A(A(Ipv4Addr::UNSPECIFIED)),
                        );
                        resp.add_answer(rec);
                    }
                    RecordType::AAAA => {
                        let rec = Record::from_rdata(
                            q.name().clone(),
                            ttl,
                            RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                        );
                        resp.add_answer(rec);
                    }
                    _ => {
                        // Return empty NOERROR for non-address queries (HTTPS, TXT, etc.)
                    }
                }
            }
        }
    } else {
        resp.set_response_code(ResponseCode::FormErr);
    }

    resp.to_vec()
        .map_err(|e| DnsError::Serialize(e.to_string()))
}

/// Extract the minimum TTL across answers (or authority records) in a DNS response.
/// Returns `None` if no TTL records are present or if the response cannot be parsed.
pub fn extract_min_ttl(wire_response: &[u8]) -> Option<u32> {
    let msg = Message::from_vec(wire_response).ok()?;

    // Only cache NOERROR and NXDOMAIN responses.
    if !matches!(
        msg.response_code(),
        ResponseCode::NoError | ResponseCode::NXDomain
    ) {
        return None;
    }

    let answer_min = msg.answers().iter().map(Record::ttl).min();
    if answer_min.is_some() {
        return answer_min;
    }

    msg.name_servers().iter().map(Record::ttl).min()
}
