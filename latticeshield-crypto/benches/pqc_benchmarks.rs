//! Protocol v2 benchmarks: the handshake of each suite (with and without client
//! authentication) and record seal + open at three payload sizes.

use criterion::{
    black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput,
};
use latticeshield_crypto::handshake_v2::{
    server_respond, ClientConfig, ClientHandshake, ServerConfig, ServerNext, Session,
};
use latticeshield_crypto::sig;
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::EncryptedChannel;
use rand_core::OsRng;
use std::io::Cursor;

/// Client and server configurations for `suite`. Long-term keys are generated
/// here, once, outside the measurement.
fn configs(suite: SuiteId, client_auth: bool) -> (ClientConfig, ServerConfig) {
    let alg = suite.params().signature;
    let (server_key, _) = sig::generate(alg, &mut OsRng);
    let (client_key, _) = sig::generate(alg, &mut OsRng);
    let accepted = client_auth.then(|| vec![client_key.verifying_key()]);
    let client = ClientConfig::new(vec![suite], server_key.verifying_key(), Some(client_key))
        .expect("client config");
    let server = ServerConfig::new(vec![suite], server_key, accepted).expect("server config");
    (client, server)
}

/// One complete handshake (M1, M2 and, with client authentication, M3) in memory.
fn handshake(client: &ClientConfig, server: &ServerConfig) -> (Session, Session) {
    let (hs, m1) = ClientHandshake::start(client, &mut OsRng).expect("M1");
    let resp = server_respond(server, &m1, &mut OsRng).expect("M2");
    let fin = hs
        .finish(&resp.server_hello, &mut OsRng)
        .expect("client finish");
    let server_session = match resp.next {
        ServerNext::Done(s) => s,
        ServerNext::AwaitClientAuth(st) => st
            .finish(&fin.client_auth.expect("M3"))
            .expect("server finish"),
    };
    (fin.session, server_session)
}

fn channel(session: Session, max_frame_size: usize) -> EncryptedChannel {
    let (suite, role) = (session.suite(), session.role());
    let (c2s, s2c) = session.into_traffic_keys();
    EncryptedChannel::new_v2(suite, role, c2s, s2c, max_frame_size).expect("channel")
}

/// Full v2 handshake per suite: key shares, signature, confirmation MAC and, in
/// the `client_auth` variant, the encrypted ClientAuth signature.
fn bench_handshake(c: &mut Criterion) {
    let mut group = c.benchmark_group("handshake_v2");
    for suite in SuiteId::ALL {
        for client_auth in [false, true] {
            let (client, server) = configs(suite, client_auth);
            let id = format!(
                "{}{}",
                suite.config_name(),
                if client_auth { "+client_auth" } else { "" }
            );
            group.bench_function(id, |b| {
                b.iter(|| black_box(handshake(&client, &server)));
            });
        }
    }
    group.finish();
}

/// AES-256-GCM record seal + open per suite at three payload sizes, on channels
/// built from a real handshake. Every sealed record is opened, so the sequence
/// numbers stay in step across iterations.
fn bench_record_layer(c: &mut Criterion) {
    const MAX_FRAME: usize = 2 * 1024 * 1024;
    // current_thread is enough: write_frame / read_frame spawn no tasks.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");

    let mut group = c.benchmark_group("record_layer_v2");
    for suite in SuiteId::ALL {
        let (client, server) = configs(suite, false);
        let (cs, ss) = handshake(&client, &server);
        let (mut writer, mut reader) = (channel(cs, MAX_FRAME), channel(ss, MAX_FRAME));
        for size in [1024usize, 64 * 1024, 1024 * 1024] {
            let payload = vec![0u8; size];
            group.throughput(Throughput::Bytes(size as u64));
            group.bench_function(BenchmarkId::new(suite.config_name(), size), |b| {
                b.iter_batched(
                    || Vec::with_capacity(size + 64),
                    |mut buf: Vec<u8>| {
                        runtime.block_on(async {
                            writer.write_frame(&mut buf, &payload).await.unwrap();
                            let frame = reader.read_frame(&mut Cursor::new(buf)).await.unwrap();
                            black_box(frame);
                        })
                    },
                    BatchSize::LargeInput,
                );
            });
        }
    }
    group.finish();
}

criterion_group!(benches, bench_handshake, bench_record_layer);
criterion_main!(benches);
