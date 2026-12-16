//! A relay on a local port, with a host and guests speaking its wire format.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use eternal_friends_proto::relay::{CLOSE, DATA, Header, OPEN, Status};
use eternal_friends_proto::{RelayRole, RelayTicket, SignedTicket, sign};
use eternal_relay::{Config, Relay, write_hello};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const KEY: [u8; 32] = [5; 32];

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn ticket(room: &str, user: &str, role: RelayRole, key: &SigningKey) -> SignedTicket {
    sign::sign(
        key,
        RelayTicket {
            room_id: room.into(),
            user_uuid: user.into(),
            role,
            expires_at: now() + 60,
        },
    )
}

async fn start() -> String {
    let key = SigningKey::from_bytes(&KEY);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(Relay::new(Config::new(key.verifying_key())).serve(listener));
    addr
}

async fn hello(addr: &str, t: &SignedTicket) -> (TcpStream, Status) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let status = write_hello(&mut s, t).await.unwrap();
    (s, status)
}

async fn frame(host: &mut TcpStream) -> (Header, Vec<u8>) {
    let mut hb = [0u8; Header::SIZE];
    tokio::time::timeout(Duration::from_secs(5), host.read_exact(&mut hb))
        .await
        .unwrap()
        .unwrap();
    let h = Header::decode(hb);
    let mut data = vec![0u8; h.len as usize];
    host.read_exact(&mut data).await.unwrap();
    (h, data)
}

async fn send(host: &mut TcpStream, kind: u8, stream: u32, data: &[u8]) {
    host.write_all(
        &Header {
            kind,
            stream,
            len: data.len() as u32,
        }
        .encode(),
    )
    .await
    .unwrap();
    host.write_all(data).await.unwrap();
}

#[tokio::test]
async fn bytes_flow_both_ways_between_host_and_guest() {
    let addr = start().await;
    let key = SigningKey::from_bytes(&KEY);
    let (mut host, s) = hello(
        &addr,
        &ticket("room", "h", RelayRole::Host { max_guests: 2 }, &key),
    )
    .await;
    assert_eq!(s, Status::Ok);
    let (mut guest, s) = hello(&addr, &ticket("room", "g", RelayRole::Guest, &key)).await;
    assert_eq!(s, Status::Ok);

    let (h, _) = frame(&mut host).await;
    assert_eq!(h.kind, OPEN);
    let stream = h.stream;

    guest.write_all(b"handshake").await.unwrap();
    let (h, data) = frame(&mut host).await;
    assert_eq!(
        (h.kind, h.stream, data.as_slice()),
        (DATA, stream, &b"handshake"[..])
    );

    send(&mut host, DATA, stream, b"login ok").await;
    let mut buf = [0u8; 8];
    guest.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"login ok");

    // The guest leaving tells the host.
    drop(guest);
    let (h, _) = frame(&mut host).await;
    assert_eq!((h.kind, h.stream), (CLOSE, stream));
}

#[tokio::test]
async fn the_host_closing_a_guest_or_leaving_ends_it() {
    let addr = start().await;
    let key = SigningKey::from_bytes(&KEY);
    let (mut host, _) = hello(
        &addr,
        &ticket("r2", "h", RelayRole::Host { max_guests: 2 }, &key),
    )
    .await;
    let (mut g1, _) = hello(&addr, &ticket("r2", "a", RelayRole::Guest, &key)).await;
    let (h, _) = frame(&mut host).await;
    send(&mut host, CLOSE, h.stream, &[]).await;
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), g1.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);

    let (mut g2, _) = hello(&addr, &ticket("r2", "b", RelayRole::Guest, &key)).await;
    frame(&mut host).await;
    drop(host);
    let n = tokio::time::timeout(Duration::from_secs(5), g2.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn tickets_are_checked() {
    let addr = start().await;
    let key = SigningKey::from_bytes(&KEY);
    let forger = SigningKey::from_bytes(&[6; 32]);

    // Not the friends server's key.
    let (_, s) = hello(
        &addr,
        &ticket("r3", "h", RelayRole::Host { max_guests: 1 }, &forger),
    )
    .await;
    assert_eq!(s, Status::BadTicket);
    // Expired.
    let old = sign::sign(
        &key,
        RelayTicket {
            room_id: "r3".into(),
            user_uuid: "h".into(),
            role: RelayRole::Guest,
            expires_at: now() - 1,
        },
    );
    assert_eq!(hello(&addr, &old).await.1, Status::BadTicket);
    // A guest before the host.
    assert_eq!(
        hello(&addr, &ticket("r3", "g", RelayRole::Guest, &key))
            .await
            .1,
        Status::NoRoom
    );

    let host_ticket = ticket("r3", "h", RelayRole::Host { max_guests: 1 }, &key);
    let (_host, s) = hello(&addr, &host_ticket).await;
    assert_eq!(s, Status::Ok);
    // A ticket works once.
    assert_eq!(hello(&addr, &host_ticket).await.1, Status::BadTicket);
    // A second host for the room.
    let other = ticket("r3", "x", RelayRole::Host { max_guests: 1 }, &key);
    assert_eq!(hello(&addr, &other).await.1, Status::RoomTaken);
    // Full.
    let (_g, s) = hello(&addr, &ticket("r3", "g1", RelayRole::Guest, &key)).await;
    assert_eq!(s, Status::Ok);
    assert_eq!(
        hello(&addr, &ticket("r3", "g2", RelayRole::Guest, &key))
            .await
            .1,
        Status::RoomFull
    );
}
