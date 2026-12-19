//! End-to-end SMB2/3 signing: an authenticated NTLMv2 session (with key
//! exchange, the NTLM MIC and the SPNEGO mechListMIC) driven through
//! `dispatch_frame` for every dialect, checking each response signature with
//! a key the test derives itself.
//!
//! The client side here is written from MS-NLMP / MS-SPNG / MS-SMB2 directly
//! (HMAC-MD5, RC4, SP800-108 via the KAT-pinned `smb2_kdf`) rather than via
//! the server's own NTLM acceptor, so a wrong key on either side shows up as
//! a signature mismatch.

use std::sync::Arc;

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rc4::Rc4;
use rc4::cipher::{KeyInit, StreamCipher};

use super::memfs::MemFsBackend;
use crate::conn::state::Connection;
use crate::dispatch::dispatch_frame;
use crate::ntstatus;
use crate::proto::auth::ntlm::{flags as nf, nt_hash, ntowf_v2, utf16le};
use crate::proto::auth::spnego::decode_resp_token;
use crate::proto::crypto::kdf::smb2_kdf;
use crate::proto::crypto::{PreauthIntegrity, SigningAlgo, sign, verify};
use crate::proto::header::{
    Command, HeaderTail, SMB2_FLAGS_RELATED_OPERATIONS, SMB2_FLAGS_SIGNED, Smb2Header,
};
use crate::proto::messages::{
    CloseRequest, CreateRequest, EchoRequest, FileId, NegotiateRequest, NegotiateResponse,
    SessionSetupRequest, SessionSetupResponse, TreeConnectRequest,
};
use crate::server::ServerState;
use crate::{Access, Share, SmbServer};

type HmacMd5 = Hmac<Md5>;

const OID_SPNEGO: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const OID_NTLMSSP: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
/// Arbitrary client-chosen ExportedSessionKey (sent RC4-wrapped).
const EXPORTED_KEY: [u8; 16] = [0x5a; 16];

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = HmacMd5::new_from_slice(key).unwrap();
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn rc4(key: &[u8], data: &mut [u8]) {
    let mut c = Rc4::new_from_slice(key).unwrap();
    c.apply_keystream(data);
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

/// NTLMSSP MAC (MS-NLMP §3.4.4.2, extended session security + key exchange),
/// first message on a fresh sealing handle.
fn ntlm_mac(sign_key: &[u8; 16], seal_key: &[u8; 16], seq: u32, msg: &[u8]) -> [u8; 16] {
    let digest = hmac_md5(sign_key, &[&seq.to_le_bytes(), msg]);
    let mut checksum = [0u8; 8];
    checksum.copy_from_slice(&digest[..8]);
    rc4(seal_key, &mut checksum);
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&1u32.to_le_bytes());
    out[4..12].copy_from_slice(&checksum);
    out[12..].copy_from_slice(&seq.to_le_bytes());
    out
}

fn sign_key(direction: &str) -> [u8; 16] {
    let magic = format!("session key to {direction} signing key magic constant\0");
    md5(&[&EXPORTED_KEY, magic.as_bytes()])
}

fn seal_key(direction: &str) -> [u8; 16] {
    let magic = format!("session key to {direction} sealing key magic constant\0");
    md5(&[&EXPORTED_KEY, magic.as_bytes()])
}

fn mech_types_der() -> Vec<u8> {
    tlv(0x30, &tlv(0x06, OID_NTLMSSP))
}

#[derive(Clone, Copy)]
struct Opts {
    dialect: u16,
    /// SESSION_SETUP SecurityMode (0x01 enabled, 0x02 required).
    security_mode: u8,
    send_mech_list_mic: bool,
    corrupt_mech_list_mic: bool,
    corrupt_ntlm_mic: bool,
}

impl Opts {
    fn new(dialect: u16) -> Self {
        Self {
            dialect,
            security_mode: 0x01,
            send_mech_list_mic: true,
            corrupt_mech_list_mic: false,
            corrupt_ntlm_mic: false,
        }
    }
}

struct Client {
    state: Arc<ServerState>,
    conn: Arc<Connection>,
    dialect: u16,
    mid: u64,
    sid: u64,
    tid: u32,
    key: [u8; 16],
    algo: SigningAlgo,
    preauth: PreauthIntegrity,
}

fn test_server() -> SmbServer {
    SmbServer::builder()
        .listen("127.0.0.1:0".parse().unwrap())
        .user("alice", "password")
        .share(
            Share::new("home", MemFsBackend::new().with_file("seed.txt", b"seed"))
                .user("alice", Access::ReadWrite),
        )
        .build()
        .expect("build")
}

fn header(cmd: Command, mid: u64, sid: u64, tid: u32) -> Smb2Header {
    Smb2Header {
        credit_charge: 1,
        command: cmd,
        credit_request_response: 64,
        message_id: mid,
        tail: HeaderTail::sync(tid),
        session_id: sid,
        ..Default::default()
    }
}

fn frame(hdr: &Smb2Header, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    hdr.write(&mut out).unwrap();
    out.extend_from_slice(body);
    out
}

fn status(resp: &[u8]) -> u32 {
    u32::from_le_bytes(resp[8..12].try_into().unwrap())
}

fn is_signed(resp: &[u8]) -> bool {
    u32::from_le_bytes(resp[16..20].try_into().unwrap()) & SMB2_FLAGS_SIGNED != 0
}

impl Client {
    async fn send(&self, bytes: &[u8]) -> Vec<u8> {
        dispatch_frame(&self.state, &self.conn, bytes)
            .await
            .expect("response")
    }

    async fn negotiate(server: &SmbServer, dialect: u16) -> Self {
        let state = server.state();
        let conn = Arc::new(Connection::new(
            state.config.server_guid,
            state.config.max_read_size,
            state.config.max_write_size,
        ));
        let mut body = Vec::new();
        let ctx_offset = (64 + 36 + 2 + 7) & !7u32;
        let mut req = NegotiateRequest {
            structure_size: 36,
            dialect_count: 1,
            security_mode: 0x01,
            reserved: 0,
            capabilities: 0,
            client_guid: [0x11; 16],
            negotiate_context_offset_or_client_start_time: 0,
            dialects: vec![dialect],
        };
        if dialect == 0x0311 {
            req.negotiate_context_offset_or_client_start_time =
                u64::from(ctx_offset) | (2u64 << 32);
        }
        req.write_to(&mut body).unwrap();
        if dialect == 0x0311 {
            body.resize(ctx_offset as usize - 64, 0);
            // PREAUTH_INTEGRITY_CAPABILITIES: SHA-512, 32-byte salt.
            let mut preauth = vec![1, 0, 32, 0, 1, 0];
            preauth.extend_from_slice(&[0x33; 32]);
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&(preauth.len() as u16).to_le_bytes());
            body.extend_from_slice(&[0; 4]);
            body.extend_from_slice(&preauth);
            while body.len() % 8 != 0 {
                body.push(0);
            }
            // SIGNING_CAPABILITIES: GMAC, CMAC, HMAC-SHA256 (smbclient's order).
            let signing = [3u8, 0, 2, 0, 1, 0, 0, 0];
            body.extend_from_slice(&8u16.to_le_bytes());
            body.extend_from_slice(&(signing.len() as u16).to_le_bytes());
            body.extend_from_slice(&[0; 4]);
            body.extend_from_slice(&signing);
        }
        let mut c = Client {
            state,
            conn,
            dialect,
            mid: 0,
            sid: 0,
            tid: 0,
            key: [0; 16],
            algo: if dialect < 0x0300 {
                SigningAlgo::HmacSha256
            } else {
                SigningAlgo::AesCmac
            },
            preauth: PreauthIntegrity::new(),
        };
        let req = frame(&header(Command::Negotiate, 0, 0, 0), &body);
        let resp = c.send(&req).await;
        c.mid = 1;
        assert_eq!(status(&resp), ntstatus::STATUS_SUCCESS);
        let neg = NegotiateResponse::parse(&resp[64..]).unwrap();
        assert_eq!(neg.dialect_revision, dialect);
        assert_eq!(neg.security_mode & 0x01, 0x01, "signing enabled");
        assert_eq!(neg.capabilities & 0x40, 0, "encryption not advertised");
        c.preauth.update(&req);
        c.preauth.update(&resp);
        c
    }

    fn session_setup_frame(&mut self, blob: Vec<u8>, security_mode: u8) -> Vec<u8> {
        let req = SessionSetupRequest {
            structure_size: 25,
            flags: 0,
            security_mode,
            capabilities: 0,
            channel: 0,
            security_buffer_offset: 88,
            security_buffer_length: blob.len() as u16,
            previous_session_id: 0,
            security_buffer: blob,
        };
        let mut body = Vec::new();
        req.write_to(&mut body).unwrap();
        let f = frame(&header(Command::SessionSetup, self.mid, self.sid, 0), &body);
        self.mid += 1;
        f
    }

    /// Full two-leg SPNEGO/NTLMv2 SESSION_SETUP. Returns the final response.
    async fn session_setup(&mut self, o: Opts) -> Vec<u8> {
        let ntlm_flags = nf::NTLMSSP_NEGOTIATE_UNICODE
            | nf::NTLMSSP_REQUEST_TARGET
            | nf::NTLMSSP_NEGOTIATE_SIGN
            | nf::NTLMSSP_NEGOTIATE_NTLM
            | nf::NTLMSSP_NEGOTIATE_ALWAYS_SIGN
            | nf::NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | nf::NTLMSSP_NEGOTIATE_TARGET_INFO
            | nf::NTLMSSP_NEGOTIATE_VERSION
            | nf::NTLMSSP_NEGOTIATE_128
            | nf::NTLMSSP_NEGOTIATE_KEY_EXCH
            | nf::NTLMSSP_NEGOTIATE_56;
        let mut negotiate = b"NTLMSSP\0".to_vec();
        negotiate.extend_from_slice(&1u32.to_le_bytes());
        negotiate.extend_from_slice(&ntlm_flags.to_le_bytes());
        negotiate.extend_from_slice(&[0; 16]);
        negotiate.extend_from_slice(&[6, 1, 0, 0, 0, 0, 0, 15]);

        let init_body = [
            tlv(0xa0, &mech_types_der()),
            tlv(0xa2, &tlv(0x04, &negotiate)),
        ]
        .concat();
        let init = tlv(
            0x60,
            &[tlv(0x06, OID_SPNEGO), tlv(0xa0, &tlv(0x30, &init_body))].concat(),
        );
        let req1 = self.session_setup_frame(init, o.security_mode);
        let resp1 = self.send(&req1).await;
        assert_eq!(status(&resp1), ntstatus::STATUS_MORE_PROCESSING_REQUIRED);
        assert!(!is_signed(&resp1));
        self.sid = u64::from_le_bytes(resp1[40..48].try_into().unwrap());
        self.preauth.update(&req1);
        self.preauth.update(&resp1);

        let ss1 = SessionSetupResponse::parse(&resp1[64..]).unwrap();
        let challenge = decode_resp_token(&ss1.security_buffer)
            .unwrap()
            .response_token
            .expect("challenge");
        let server_challenge = &challenge[24..32];
        let ti_len = u16::from_le_bytes([challenge[40], challenge[41]]) as usize;
        let ti_off = u32::from_le_bytes(challenge[44..48].try_into().unwrap()) as usize;
        let target_info = &challenge[ti_off..ti_off + ti_len];

        // NTLMv2 client blob: target info with MsvAvFlags = MIC present.
        let mut av = target_info[..target_info.len() - 4].to_vec();
        av.extend_from_slice(&[6, 0, 4, 0, 2, 0, 0, 0]);
        av.extend_from_slice(&[0; 4]);
        let mut blob = vec![1, 1, 0, 0, 0, 0, 0, 0];
        blob.extend_from_slice(&[0; 8]); // timestamp
        blob.extend_from_slice(&[0xaa; 8]); // client challenge
        blob.extend_from_slice(&[0; 4]);
        blob.extend_from_slice(&av);
        blob.extend_from_slice(&[0; 4]);

        let response_key = ntowf_v2(&nt_hash("password"), "alice", "");
        let proof = hmac_md5(&response_key, &[server_challenge, &blob]);
        let session_base_key = hmac_md5(&response_key, &[&proof]);
        let nt_response = [&proof[..], &blob].concat();
        let mut enc_key = EXPORTED_KEY;
        rc4(&session_base_key, &mut enc_key);

        let user = utf16le("alice");
        let ws = utf16le("CLIENT");
        let lm = [0u8; 24];
        let fields: [&[u8]; 6] = [&lm, &nt_response, &[], &user, &ws, &enc_key];
        let mut auth = b"NTLMSSP\0".to_vec();
        auth.extend_from_slice(&3u32.to_le_bytes());
        let mut off = 88u32;
        for f in fields {
            auth.extend_from_slice(&(f.len() as u16).to_le_bytes());
            auth.extend_from_slice(&(f.len() as u16).to_le_bytes());
            auth.extend_from_slice(&off.to_le_bytes());
            off += f.len() as u32;
        }
        auth.extend_from_slice(&ntlm_flags.to_le_bytes());
        auth.extend_from_slice(&[6, 1, 0, 0, 0, 0, 0, 15]);
        auth.extend_from_slice(&[0; 16]); // MIC placeholder
        for f in fields {
            auth.extend_from_slice(f);
        }
        let mut mic = hmac_md5(&EXPORTED_KEY, &[&negotiate, &challenge, &auth]);
        if o.corrupt_ntlm_mic {
            mic[0] ^= 1;
        }
        auth[72..88].copy_from_slice(&mic);

        let mut resp_seq = tlv(0xa2, &tlv(0x04, &auth));
        if o.send_mech_list_mic {
            let mut client_mic = ntlm_mac(
                &sign_key("client-to-server"),
                &seal_key("client-to-server"),
                0,
                &mech_types_der(),
            );
            if o.corrupt_mech_list_mic {
                client_mic[5] ^= 1;
            }
            resp_seq.extend_from_slice(&tlv(0xa3, &tlv(0x04, &client_mic)));
        }
        let resp_token = tlv(0xa1, &tlv(0x30, &resp_seq));
        let req2 = self.session_setup_frame(resp_token, o.security_mode);
        let resp2 = self.send(&req2).await;
        self.preauth.update(&req2);

        self.key = match self.dialect {
            0x0202 | 0x0210 => EXPORTED_KEY,
            0x0300 | 0x0302 => smb2_kdf(&EXPORTED_KEY, b"SMB2AESCMAC\0", b"SmbSign\0"),
            _ => smb2_kdf(&EXPORTED_KEY, b"SMBSigningKey\0", &self.preauth.snapshot()),
        };
        resp2
    }

    async fn login(server: &SmbServer, o: Opts) -> Self {
        let mut c = Self::negotiate(server, o.dialect).await;
        let resp = c.session_setup(o).await;
        assert_eq!(status(&resp), ntstatus::STATUS_SUCCESS);
        assert!(
            is_signed(&resp),
            "final SESSION_SETUP response must be signed"
        );
        verify(&resp, &c.key, c.algo).expect("final SESSION_SETUP signature");
        c
    }

    fn signed(&self, mut f: Vec<u8>) -> Vec<u8> {
        let flags = u32::from_le_bytes(f[16..20].try_into().unwrap()) | SMB2_FLAGS_SIGNED;
        f[16..20].copy_from_slice(&flags.to_le_bytes());
        sign(&mut f, &self.key, self.algo).unwrap();
        f
    }

    async fn tree_connect(&mut self, signed: bool) -> Vec<u8> {
        let path = utf16le("\\\\server\\home");
        let req = TreeConnectRequest {
            structure_size: 9,
            flags: 0,
            path_offset: 72,
            path_length: path.len() as u16,
            path,
        };
        let mut body = Vec::new();
        req.write_to(&mut body).unwrap();
        let mut f = frame(&header(Command::TreeConnect, self.mid, self.sid, 0), &body);
        self.mid += 1;
        if signed {
            f = self.signed(f);
        }
        let resp = self.send(&f).await;
        if status(&resp) == ntstatus::STATUS_SUCCESS {
            self.tid = u32::from_le_bytes(resp[36..40].try_into().unwrap());
        }
        resp
    }
}

fn create_body(name: &str) -> Vec<u8> {
    let name = utf16le(name);
    let req = CreateRequest {
        structure_size: 57,
        security_flags: 0,
        requested_oplock_level: 0,
        impersonation_level: 2,
        smb_create_flags: 0,
        reserved: 0,
        desired_access: 0x0012_0089,
        file_attributes: 0,
        share_access: 7,
        create_disposition: 1, // FILE_OPEN
        create_options: 0,
        name_offset: 0x78,
        name_length: name.len() as u16,
        create_contexts_offset: 0,
        create_contexts_length: 0,
        name,
        create_contexts: vec![],
    };
    let mut body = Vec::new();
    req.write_to(&mut body).unwrap();
    body
}

async fn signed_session_works(dialect: u16) {
    let server = test_server();
    let mut c = Client::login(&server, Opts::new(dialect)).await;
    let resp = c.tree_connect(true).await;
    assert_eq!(status(&resp), ntstatus::STATUS_SUCCESS);
    assert!(is_signed(&resp));
    verify(&resp, &c.key, c.algo).expect("TREE_CONNECT response signature");
}

#[tokio::test]
async fn signed_session_smb202() {
    signed_session_works(0x0202).await;
}

#[tokio::test]
async fn signed_session_smb210() {
    signed_session_works(0x0210).await;
}

#[tokio::test]
async fn signed_session_smb300() {
    signed_session_works(0x0300).await;
}

#[tokio::test]
async fn signed_session_smb302() {
    signed_session_works(0x0302).await;
}

#[tokio::test]
async fn signed_session_smb311() {
    signed_session_works(0x0311).await;
}

/// The server's accept-completed NegTokenResp carries a mechListMIC made
/// with the server-to-client NTLM keys over the client's mechTypes DER.
#[tokio::test]
async fn server_returns_mech_list_mic() {
    for dialect in [0x0210, 0x0311] {
        let server = test_server();
        let mut c = Client::negotiate(&server, dialect).await;
        let resp = c.session_setup(Opts::new(dialect)).await;
        assert_eq!(status(&resp), ntstatus::STATUS_SUCCESS);
        let ss = SessionSetupResponse::parse(&resp[64..]).unwrap();
        let tok = decode_resp_token(&ss.security_buffer).unwrap();
        let expected = ntlm_mac(
            &sign_key("server-to-client"),
            &seal_key("server-to-client"),
            0,
            &mech_types_der(),
        );
        assert_eq!(tok.mech_list_mic.as_deref(), Some(&expected[..]));
    }
}

#[tokio::test]
async fn bad_client_mech_list_mic_is_rejected() {
    let server = test_server();
    let mut c = Client::negotiate(&server, 0x0300).await;
    let o = Opts {
        corrupt_mech_list_mic: true,
        ..Opts::new(0x0300)
    };
    let resp = c.session_setup(o).await;
    assert_eq!(status(&resp), ntstatus::STATUS_LOGON_FAILURE);
}

#[tokio::test]
async fn bad_ntlm_mic_is_rejected() {
    let server = test_server();
    let mut c = Client::negotiate(&server, 0x0300).await;
    let o = Opts {
        corrupt_ntlm_mic: true,
        ..Opts::new(0x0300)
    };
    let resp = c.session_setup(o).await;
    assert_eq!(status(&resp), ntstatus::STATUS_LOGON_FAILURE);
}

/// Without a client mechListMIC the server sends none either.
#[tokio::test]
async fn no_mech_list_mic_without_client_mic() {
    let server = test_server();
    let o = Opts {
        send_mech_list_mic: false,
        ..Opts::new(0x0302)
    };
    let mut c = Client::negotiate(&server, 0x0302).await;
    let resp = c.session_setup(o).await;
    assert_eq!(status(&resp), ntstatus::STATUS_SUCCESS);
    let ss = SessionSetupResponse::parse(&resp[64..]).unwrap();
    let tok = decode_resp_token(&ss.security_buffer).unwrap();
    assert!(tok.mech_list_mic.is_none());
    verify(&resp, &c.key, c.algo).expect("final SESSION_SETUP signature");
}

#[tokio::test]
async fn unsigned_request_rejected_when_client_requires_signing() {
    for dialect in [0x0202, 0x0300, 0x0311] {
        let server = test_server();
        let o = Opts {
            security_mode: 0x02,
            ..Opts::new(dialect)
        };
        let mut c = Client::login(&server, o).await;
        let resp = c.tree_connect(false).await;
        assert_eq!(
            status(&resp),
            ntstatus::STATUS_ACCESS_DENIED,
            "{dialect:#x}"
        );

        // ECHO is exempt from the signing requirement.
        let mut body = Vec::new();
        EchoRequest::default().write_to(&mut body).unwrap();
        let f = frame(&header(Command::Echo, c.mid, c.sid, 0), &body);
        c.mid += 1;
        assert_eq!(status(&c.send(&f).await), ntstatus::STATUS_SUCCESS);

        let resp = c.tree_connect(true).await;
        assert_eq!(status(&resp), ntstatus::STATUS_SUCCESS);
        verify(&resp, &c.key, c.algo).unwrap();
    }
}

#[tokio::test]
async fn unsigned_request_allowed_when_signing_not_required() {
    let server = test_server();
    let mut c = Client::login(&server, Opts::new(0x0300)).await;
    let resp = c.tree_connect(false).await;
    assert_eq!(status(&resp), ntstatus::STATUS_SUCCESS);
}

#[tokio::test]
async fn tampered_request_is_rejected() {
    let server = test_server();
    let c = Client::login(&server, Opts::new(0x0210)).await;
    let path = utf16le("\\\\server\\home");
    let req = TreeConnectRequest {
        structure_size: 9,
        flags: 0,
        path_offset: 72,
        path_length: path.len() as u16,
        path,
    };
    let mut body = Vec::new();
    req.write_to(&mut body).unwrap();
    let mut f = c.signed(frame(&header(Command::TreeConnect, c.mid, c.sid, 0), &body));
    let last = f.len() - 1;
    f[last] ^= 1;
    assert_eq!(status(&c.send(&f).await), ntstatus::STATUS_ACCESS_DENIED);
}

/// Send a signed, related CREATE + CLOSE compound; each request element is
/// signed on its own (the non-final one over its 8-byte-padded length).
/// Returns the two response elements, split at NextCommand.
async fn signed_compound(c: &mut Client, name: &str) -> (Vec<u8>, Vec<u8>) {
    let create = create_body(name);
    let mut h1 = header(Command::Create, c.mid, c.sid, c.tid);
    let len1 = 64 + create.len();
    let padded1 = (len1 + 7) & !7;
    h1.next_command = padded1 as u32;
    let mut part1 = frame(&h1, &create);
    part1.resize(padded1, 0);
    let part1 = c.signed(part1);

    let close = CloseRequest {
        structure_size: 24,
        flags: 0,
        reserved: 0,
        file_id: FileId::new(u64::MAX, u64::MAX),
    };
    let mut close_body = Vec::new();
    close.write_to(&mut close_body).unwrap();
    let mut h2 = header(Command::Close, c.mid + 1, u64::MAX, u32::MAX);
    h2.flags = SMB2_FLAGS_RELATED_OPERATIONS;
    let part2 = c.signed(frame(&h2, &close_body));
    c.mid += 2;

    let resp = c.send(&[part1, part2].concat()).await;
    let next = u32::from_le_bytes(resp[20..24].try_into().unwrap()) as usize;
    assert!(next > 0 && next.is_multiple_of(8));
    let (r1, r2) = resp.split_at(next);
    (r1.to_vec(), r2.to_vec())
}

/// The server must verify each compound element as sent and sign each
/// response element the same way: the non-final one over its padded length.
#[tokio::test]
async fn signed_compound_create_close() {
    for dialect in [0x0210, 0x0300, 0x0311] {
        let server = test_server();
        let mut c = Client::login(&server, Opts::new(dialect)).await;
        assert_eq!(
            status(&c.tree_connect(true).await),
            ntstatus::STATUS_SUCCESS
        );

        let (r1, r2) = signed_compound(&mut c, "seed.txt").await;
        assert_eq!(status(&r1), ntstatus::STATUS_SUCCESS, "{dialect:#x} create");
        assert_eq!(status(&r2), ntstatus::STATUS_SUCCESS, "{dialect:#x} close");
        assert!(is_signed(&r1) && is_signed(&r2));
        verify(&r1, &c.key, c.algo).expect("compound CREATE response signature");
        verify(&r2, &c.key, c.algo).expect("compound CLOSE response signature");

        // A failed CREATE answers with a 73-byte error body: the element
        // is padded, and its signature must cover the padding.
        let (r1, r2) = signed_compound(&mut c, "missing.txt").await;
        assert_ne!(status(&r1), ntstatus::STATUS_SUCCESS);
        assert_ne!((64 + 9) % 8, 0);
        assert!(is_signed(&r1) && is_signed(&r2));
        verify(&r1, &c.key, c.algo).expect("padded compound element signature");
        verify(&r2, &c.key, c.algo).expect("final compound element signature");
    }
}
