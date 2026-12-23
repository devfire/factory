use super::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};

/// Reads until `marker` shows up; panics on EOF or a 5s stall.
async fn read_until(stream: &mut (impl tokio::io::AsyncRead + Unpin), marker: &str) {
    let mut seen = Vec::new();
    let mut buf = [0u8; 1024];
    while !String::from_utf8_lossy(&seen).contains(marker) {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("data in time")
            .expect("read");
        assert!(n > 0, "stream closed before {marker}");
        seen.extend_from_slice(buf.get(..n).expect("read length"));
    }
}

async fn send_chunk(upstream: &mut TcpStream, data: &str) {
    let chunk = format!("{:x}\r\n{data}\r\n", data.len());
    upstream.write_all(chunk.as_bytes()).await.expect("chunk");
}

/// Opens one streaming generation and returns (client, upstream) ends.
async fn open_stream(socket: &TaskSocket, listener: &TcpListener) -> (UnixStream, TcpStream) {
    let mut client = UnixStream::connect(socket.path()).await.expect("connect");
    let body = chat_body("gpt-5.2");
    let request = format!(
        "POST /openai/v1/responses HTTP/1.1\r\nhost: proxy\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    client.write_all(request.as_bytes()).await.expect("request");
    let (mut upstream, _) = listener.accept().await.expect("accept");
    read_until(&mut upstream, "gpt-5.2").await;
    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                transfer-encoding: chunked\r\n\r\n";
    upstream.write_all(head.as_bytes()).await.expect("head");
    send_chunk(&mut upstream, "data: OPEN\n\n").await;
    read_until(&mut client, "OPEN").await;
    (client, upstream)
}

/// Jumps tokio's clock, then resumes it so real socket I/O cannot race
/// paused-time auto-advance.
async fn skip(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

async fn assert_closed(client: &mut UnixStream) {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest));
    read.await
        .expect("stream must terminate")
        .expect("read rest");
}

#[tokio::test]
async fn streams_are_bounded_by_idle_and_grant_deadlines_not_total_time() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&format!("http://{}", listener.local_addr().expect("addr")))
            .expect("url"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy");
    let mut guard = proxy
        .mint(
            vec![config],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(300),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);

    let (mut idle, _upstream) = open_stream(&socket, &listener).await;
    skip(61).await;
    assert_closed(&mut idle).await;

    // Active for 200s, past the former 180s total timeout.
    let (mut active, mut upstream) = open_stream(&socket, &listener).await;
    for tick in 0..4 {
        skip(50).await;
        let marker = format!("TICK{tick}");
        send_chunk(&mut upstream, &marker).await;
        read_until(&mut active, &marker).await;
    }
    // 311s in total: only 50s idle, so the grant TTL is what ends it.
    skip(50).await;
    assert_closed(&mut active).await;
}
