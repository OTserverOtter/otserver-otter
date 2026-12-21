use super::{Finding, MelsecEndpoint, MelsecTransport, TIMEOUT, port};
use crate::contract::Source;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const REQUEST: [u8; 15] = [
    0x50, 0x00, // 3E binary request
    0x00, 0xff, 0xff, 0x03, 0x00, // routing
    0x06, 0x00, // data length
    0x08, 0x00, // monitoring timer (2s in 250ms units)
    0x01, 0x01, // Read Type Name
    0x00, 0x00, // subcommand
];
const RESPONSE_HEADER_SIZE: usize = 9;
const RESPONSE_ROUTE: [u8; 7] = [0xd0, 0x00, 0x00, 0xff, 0xff, 0x03, 0x00];
const END_CODE_SIZE: usize = 2;
const SUCCESS_DATA_LENGTH: u16 = 20;
const ERROR_DATA_LENGTH: u16 = 11;
const RESPONSE_BUFFER_SIZE: usize = RESPONSE_HEADER_SIZE + SUCCESS_DATA_LENGTH as usize + 1;

pub(super) async fn probe(
    target: Ipv4Addr,
    endpoint: MelsecEndpoint,
    cancelled: &AtomicBool,
    candidate: bool,
) -> Result<Option<Finding>, String> {
    let address = SocketAddr::new(target.into(), endpoint.port);
    crate::traffic::wait().await;
    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    let response = match endpoint.transport {
        MelsecTransport::Tcp => tcp(address, cancelled, candidate).await?,
        MelsecTransport::Udp => udp(address, cancelled).await?,
    };
    let Some(response) = response else {
        return Ok(None);
    };
    if candidate && !response.starts_with(&RESPONSE_ROUTE) {
        return Ok(None);
    }
    let parsed = parse(&response)?;
    let transport = endpoint.transport.as_str();
    let fields = BTreeMap::from([("protocols".into(), json!(["melsec"]))]);
    let warnings = if parsed.end_code == 0 {
        Vec::new()
    } else {
        vec![format!(
            "MELSEC SLMP Read Type Name returned end code {:04X}.",
            parsed.end_code
        )]
    };
    Ok(Some(Finding {
        source: Source::Melsec,
        fields,
        raw: json!({
            "protocol": "melsec",
            "framing": "slmp-3e-binary",
            "transport": transport,
            "routing": {
                "network": parsed.network,
                "station": parsed.station,
                "moduleIo": parsed.module_io,
                "multidropStation": parsed.multidrop_station,
            },
            "modelScope": "destination-module",
            "modelName": parsed.model,
            "modelCode": parsed.model_code.map(|code| format!("{code:04X}")),
            "vendor": parsed.family.map(|_| "Mitsubishi Electric"),
            "family": parsed.family,
            "endCode": format!("{:04X}", parsed.end_code),
            "command": "0101",
            "subcommand": "0000",
        }),
        ports: vec![port(
            transport,
            endpoint.port,
            Source::Melsec,
            json!({"state": "open"}),
        )],
        warnings,
    }))
}

async fn tcp(
    address: SocketAddr,
    cancelled: &AtomicBool,
    candidate: bool,
) -> Result<Option<Vec<u8>>, String> {
    let mut received = 0;
    let mut confirmed_route = false;
    match timeout(TIMEOUT, async {
        let mut stream = TcpStream::connect(address)
            .await
            .map_err(|error| connection_error(error.kind()))?;
        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        stream
            .write_all(&REQUEST)
            .await
            .map_err(|_| "MELSEC TCP request write failed".to_string())?;
        let mut response = [0; RESPONSE_BUFFER_SIZE];
        loop {
            let size = stream
                .read(&mut response[received..])
                .await
                .map_err(|error| {
                    if received == 0 || (candidate && !confirmed_route) {
                        connection_error(error.kind())
                    } else {
                        "MELSEC TCP response read failed after partial data".into()
                    }
                })?;
            if size == 0 {
                return if received == 0 || (candidate && !confirmed_route) {
                    Ok(None)
                } else {
                    Err("MELSEC TCP response was truncated".into())
                };
            }
            received += size;
            let prefix_len = received.min(RESPONSE_ROUTE.len());
            if candidate && response[..prefix_len] != RESPONSE_ROUTE[..prefix_len] {
                return Ok(None);
            }
            confirmed_route = received >= RESPONSE_ROUTE.len();
            if received < RESPONSE_HEADER_SIZE {
                continue;
            }
            let length = u16::from_le_bytes([response[7], response[8]]);
            if !matches!(length, ERROR_DATA_LENGTH | SUCCESS_DATA_LENGTH) {
                return Err("MELSEC TCP response length was invalid".into());
            }
            let expected = RESPONSE_HEADER_SIZE + usize::from(length);
            if received > expected {
                return Err("MELSEC TCP response contained unexpected trailing data".into());
            }
            if received == expected {
                return Ok(Some(response[..received].to_vec()));
            }
        }
    })
    .await
    {
        Ok(result) => result,
        Err(_) if received > 0 && (!candidate || confirmed_route) => {
            Err("MELSEC TCP response was incomplete at the deadline".into())
        }
        Err(_) => Err("MELSEC TCP request timed out".into()),
    }
}

async fn udp(address: SocketAddr, cancelled: &AtomicBool) -> Result<Option<Vec<u8>>, String> {
    match timeout(TIMEOUT, async {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .map_err(|_| "MELSEC UDP socket could not be opened".to_string())?;
        socket
            .connect(address)
            .await
            .map_err(|_| "MELSEC UDP target could not be reached".to_string())?;
        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        socket
            .send(&REQUEST)
            .await
            .map_err(|_| "MELSEC UDP request send failed".to_string())?;
        let mut response = [0; RESPONSE_BUFFER_SIZE];
        let length = socket
            .recv(&mut response)
            .await
            .map_err(|error| connection_error(error.kind()))?;
        Ok(Some(response[..length].to_vec()))
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Ok(None),
    }
}

fn connection_error(kind: ErrorKind) -> String {
    match kind {
        ErrorKind::ConnectionRefused => "MELSEC connection refused".into(),
        ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof => {
            "MELSEC peer closed connection".into()
        }
        ErrorKind::InvalidData => "MELSEC UDP response was oversized or rejected".into(),
        _ => "MELSEC connection failed".into(),
    }
}

struct Parsed {
    model: Option<String>,
    model_code: Option<u16>,
    end_code: u16,
    family: Option<&'static str>,
    network: u8,
    station: u8,
    module_io: u16,
    multidrop_station: u8,
}

fn parse(response: &[u8]) -> Result<Parsed, String> {
    if response.len() < RESPONSE_HEADER_SIZE + END_CODE_SIZE
        || !response.starts_with(&RESPONSE_ROUTE)
        || usize::from(u16::from_le_bytes([response[7], response[8]]))
            != response.len() - RESPONSE_HEADER_SIZE
    {
        return Err("MELSEC SLMP response header, routing, or length was invalid".into());
    }
    let end_code = u16::from_le_bytes([response[9], response[10]]);
    if end_code != 0 {
        if response.len() != RESPONSE_HEADER_SIZE + ERROR_DATA_LENGTH as usize {
            return Err("MELSEC SLMP error response length was invalid".into());
        }
        // The responding station's five routing bytes come before the echoed command.
        if response[16..20] != REQUEST[11..15] {
            return Err("MELSEC SLMP error response command or subcommand did not match".into());
        }
        return Ok(Parsed {
            model: None,
            model_code: None,
            end_code,
            family: None,
            network: response[2],
            station: response[3],
            module_io: u16::from_le_bytes([response[4], response[5]]),
            multidrop_station: response[6],
        });
    }
    if response.len() != RESPONSE_HEADER_SIZE + SUCCESS_DATA_LENGTH as usize {
        return Err("MELSEC SLMP successful response length was invalid".into());
    }
    let name = &response[11..27];
    if !name
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return Err("MELSEC SLMP model name was not valid ASCII".into());
    }
    let model = std::str::from_utf8(name)
        .expect("ASCII bytes are valid UTF-8")
        .trim()
        .to_owned();
    if model.is_empty() {
        return Err("MELSEC SLMP model name was empty".into());
    }
    let model_code = u16::from_le_bytes([response[27], response[28]]);
    // SLMP Reference Manual SH-080956ENG, Read Type Name model-code table.
    let family = match (model.as_str(), model_code) {
        ("Q02UCPU", 0x0263) | ("Q03UDVCPU", 0x0366) | ("Q06UDVCPU", 0x0368) => Some("MELSEC-Q"),
        ("L02CPU", 0x0541) | ("L06CPU", 0x0544) | ("L26CPU", 0x0545) => Some("MELSEC-L"),
        ("R04CPU", 0x4800) | ("R08CPU", 0x4801) | ("R16CPU", 0x4802) | ("R08ENCPU", 0x4806) => {
            Some("MELSEC iQ-R")
        }
        _ => None,
    };
    Ok(Parsed {
        model: Some(model),
        model_code: Some(model_code),
        end_code,
        family,
        network: response[2],
        station: response[3],
        module_io: u16::from_le_bytes([response[4], response[5]]),
        multidrop_station: response[6],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn response() -> Vec<u8> {
        let mut response = vec![0; RESPONSE_HEADER_SIZE + SUCCESS_DATA_LENGTH as usize];
        response[..2].copy_from_slice(&[0xd0, 0]);
        response[2..7].copy_from_slice(&REQUEST[2..7]);
        response[7..9].copy_from_slice(&SUCCESS_DATA_LENGTH.to_le_bytes());
        response[11..27].fill(b' ');
        response[11..19].copy_from_slice(b"Q02UCPU ");
        response[27..29].copy_from_slice(&0x1234_u16.to_le_bytes());
        response
    }

    #[test]
    fn parses_only_correlated_success_and_does_not_infer_for_end_codes() {
        let parsed = parse(&response()).unwrap();
        assert_eq!(parsed.model.as_deref(), Some("Q02UCPU"));
        assert_eq!(parsed.model_code, Some(0x1234));
        assert_eq!(parsed.family, None);

        let mut documented_q = response();
        documented_q[27..29].copy_from_slice(&0x0263_u16.to_le_bytes());
        assert_eq!(parse(&documented_q).unwrap().family, Some("MELSEC-Q"));
        let mut documented_r = response();
        documented_r[11..19].copy_from_slice(b"R08ENCPU");
        documented_r[27..29].copy_from_slice(&0x4806_u16.to_le_bytes());
        let parsed = parse(&documented_r).unwrap();
        assert_eq!(parsed.model.as_deref(), Some("R08ENCPU"));
        assert_eq!(parsed.family, Some("MELSEC iQ-R"));

        let mut invalid = response();
        invalid[4] ^= 1;
        assert!(parse(&invalid).is_err());
        invalid = response();
        invalid[7] = 0xff;
        assert!(parse(&invalid).is_err());
        invalid = response();
        invalid[11..27].fill(b' ');
        assert!(parse(&invalid).is_err());

        let mut rejected = response();
        rejected[9..11].copy_from_slice(&0xc051_u16.to_le_bytes());
        rejected[7..9].copy_from_slice(&ERROR_DATA_LENGTH.to_le_bytes());
        rejected.truncate(RESPONSE_HEADER_SIZE + ERROR_DATA_LENGTH as usize);
        rejected[11..20].copy_from_slice(&[0, 0xff, 0xff, 0x03, 0, 1, 1, 0, 0]);
        let parsed = parse(&rejected).unwrap();
        assert!(parsed.model.is_none());
        assert_eq!(parsed.model_code, None);
        assert_eq!(parsed.end_code, 0xc051);
        rejected[16] = 2;
        assert!(parse(&rejected).is_err());
    }

    #[tokio::test]
    async fn tcp_sends_one_type_name_read_and_accepts_local_response() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; REQUEST.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, REQUEST);
            let response = response();
            stream.write_all(&response[..5]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            stream.write_all(&response[5..]).await.unwrap();
        });
        let result = tcp(address, &AtomicBool::new(false), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse(&result).unwrap().model.as_deref(), Some("Q02UCPU"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_candidate_ignores_a_reply_from_an_unrelated_service() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read_exact(&mut [0; REQUEST.len()]).await.unwrap();
            stream.write_all(b"HTTP/1.1 400 Bad Request").await.unwrap();
        });
        assert!(
            tcp(address, &AtomicBool::new(false), true)
                .await
                .unwrap()
                .is_none()
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cancellation_prevents_the_probe_from_connecting() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let result = probe(
            Ipv4Addr::LOCALHOST,
            MelsecEndpoint {
                port: listener.local_addr().unwrap().port(),
                transport: MelsecTransport::Tcp,
            },
            &AtomicBool::new(true),
            false,
        )
        .await
        .unwrap();
        assert!(result.is_none());
        assert!(
            timeout(std::time::Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
}
