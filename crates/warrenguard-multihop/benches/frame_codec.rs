//! Per-frame cost of the multi-hop frame codec and of the full seal/open path
//! around it, at the payload sizes the datapath actually carries: a full-MTU
//! inner packet (1300 and 1200 bytes) and a bare ACK-sized one (64 bytes).
//!
//! The `codec_v1` and `codec_v2` groups isolate `encode`/`decode`, which run
//! once per datagram on both sides of every hop. The `path_v1` and `path_v2`
//! groups chain the calls the client and the exit pumps make per packet (seal
//! then encode, decode then open), so the codec share can be read against the
//! AEAD pass and the per-packet key derivation it sits between.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use std::hint::black_box;
use warrenguard_multihop::test_support::derive_exit_keypair;
use warrenguard_multihop::{
    ClientSession, ExitId, ExitSession, WARREN_HPKE_VERSION, WARREN_HPKE_VERSION_V2,
    WarrenMultihopFrame, WarrenMultihopFrameV2,
};

const SIZES: [usize; 3] = [64, 1200, 1300];
const EXIT_ID: ExitId = ExitId::from_bytes([0xa1; 16]);
// A seq past the one-byte varint range, as on any session after its first
// 128 packets.
const SEQ: u64 = 1_000_000;

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn frame_v1(len: usize) -> WarrenMultihopFrame {
    WarrenMultihopFrame {
        version: WARREN_HPKE_VERSION,
        exit_id: EXIT_ID,
        epoch: 3,
        seq: SEQ,
        encapsulated_key: [0x02; 32],
        aead_tag: [0x03; 16],
        ciphertext: payload(len),
    }
}

fn frame_v2(len: usize) -> WarrenMultihopFrameV2 {
    WarrenMultihopFrameV2 {
        version: WARREN_HPKE_VERSION_V2,
        exit_id: EXIT_ID,
        epoch: 3,
        seq: SEQ,
        encapsulated_key: [0x02; 32],
        pq_ct: Vec::new(),
        aead_tag: [0x03; 16],
        ciphertext: payload(len),
    }
}

fn codec_v1(c: &mut Criterion) {
    let mut g = c.benchmark_group("codec_v1");
    for len in SIZES {
        let frame = frame_v1(len);
        let bytes = frame.encode().expect("encode");
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_with_input(BenchmarkId::new("encode", len), &frame, |b, f| {
            b.iter(|| black_box(f.encode()));
        });
        g.bench_with_input(BenchmarkId::new("decode", len), &bytes, |b, w| {
            b.iter(|| black_box(WarrenMultihopFrame::decode(black_box(w))));
        });
    }
    g.finish();
}

fn codec_v2(c: &mut Criterion) {
    let mut g = c.benchmark_group("codec_v2");
    for len in SIZES {
        let frame = frame_v2(len);
        let bytes = frame.encode().expect("encode");
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_with_input(BenchmarkId::new("encode", len), &frame, |b, f| {
            b.iter(|| black_box(f.encode()));
        });
        g.bench_with_input(BenchmarkId::new("decode", len), &bytes, |b, w| {
            b.iter(|| black_box(WarrenMultihopFrameV2::decode(black_box(w))));
        });
    }
    g.finish();
}

fn v1_pair() -> (ClientSession, ExitSession) {
    let (sk, pk) = derive_exit_keypair(&[7u8; 32]);
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let client = ClientSession::new(&pk, EXIT_ID, &mut rng).expect("client");
    let exit = ExitSession::new(&sk, &client.encapsulated_key(), EXIT_ID).expect("exit");
    (client, exit)
}

fn path_v1(c: &mut Criterion) {
    let (client, exit) = v1_pair();
    let epoch = client.epoch();
    let mut g = c.benchmark_group("path_v1");
    for len in SIZES {
        let packet = payload(len);
        g.throughput(Throughput::Bytes(len as u64));
        // Client uplink: what `seal_next_forward_frame` does per packet.
        g.bench_with_input(
            BenchmarkId::new("client_seal_encode", len),
            &packet,
            |b, p| {
                b.iter(|| black_box(client.seal(p, epoch, SEQ).expect("seal").encode()));
            },
        );
        // Exit uplink: what the classical rx pump does per datagram.
        let up = client
            .seal(&packet, epoch, SEQ)
            .expect("seal")
            .encode()
            .expect("encode");
        g.bench_with_input(BenchmarkId::new("exit_decode_open", len), &up, |b, w| {
            b.iter(|| {
                let frame = WarrenMultihopFrame::decode(w).expect("decode");
                black_box(exit.open_owned(frame).expect("open"))
            });
        });
        // Exit downlink: the tx pump owns the TUN packet and seals it in place.
        g.bench_with_input(
            BenchmarkId::new("exit_seal_encode", len),
            &packet,
            |b, p| {
                b.iter_batched(
                    || p.clone(),
                    |owned| {
                        black_box(
                            exit.seal_response_owned(owned, epoch, SEQ)
                                .expect("seal")
                                .encode(),
                        )
                    },
                    criterion::BatchSize::SmallInput,
                );
            },
        );
        // Client downlink: `open_reply` on every received datagram.
        let down = exit
            .seal_response(&packet, epoch, SEQ)
            .expect("seal")
            .encode()
            .expect("encode");
        g.bench_with_input(
            BenchmarkId::new("client_decode_open", len),
            &down,
            |b, w| {
                b.iter(|| {
                    let frame = WarrenMultihopFrame::decode(w).expect("decode");
                    black_box(client.open_response_owned(frame).expect("open"))
                });
            },
        );
    }
    g.finish();
}

#[cfg(feature = "pq-hpke")]
mod pq {
    use super::*;
    use warrenguard_multihop::{PqClientSession, PqExitSession, XWingRecipientSecretKey};

    fn v2_pair() -> (PqClientSession, PqExitSession) {
        let (sk, pk) =
            XWingRecipientSecretKey::derive_deterministic(&[7u8; 32], &[9u8; 32], &[11u8; 32]);
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let client = PqClientSession::new(&pk, EXIT_ID, &mut rng).expect("client");
        let exit = PqExitSession::new(&sk, &client.encapsulated_key(), client.pq_ct(), EXIT_ID)
            .expect("exit");
        (client, exit)
    }

    pub(super) fn path_v2(c: &mut Criterion) {
        let (client, exit) = v2_pair();
        let epoch = client.epoch();
        let mut g = c.benchmark_group("path_v2");
        for len in SIZES {
            let packet = payload(len);
            g.throughput(Throughput::Bytes(len as u64));
            g.bench_with_input(
                BenchmarkId::new("client_seal_encode", len),
                &packet,
                |b, p| {
                    b.iter(|| black_box(client.seal(p, epoch, SEQ).expect("seal").encode()));
                },
            );
            let up = client
                .seal(&packet, epoch, SEQ)
                .expect("seal")
                .encode()
                .expect("encode");
            g.bench_with_input(BenchmarkId::new("exit_decode_open", len), &up, |b, w| {
                b.iter(|| {
                    let frame = WarrenMultihopFrameV2::decode(w).expect("decode");
                    black_box(exit.open(&frame).expect("open"))
                });
            });
            // The `/v2` exit seals a borrowed packet (`seal_response` copies it).
            g.bench_with_input(
                BenchmarkId::new("exit_seal_encode", len),
                &packet,
                |b, p| {
                    b.iter(|| black_box(exit.seal_response(p, epoch, SEQ).expect("seal").encode()));
                },
            );
            let down = exit
                .seal_response(&packet, epoch, SEQ)
                .expect("seal")
                .encode()
                .expect("encode");
            g.bench_with_input(
                BenchmarkId::new("client_decode_open", len),
                &down,
                |b, w| {
                    b.iter(|| {
                        let frame = WarrenMultihopFrameV2::decode(w).expect("decode");
                        black_box(client.open_response(&frame).expect("open"))
                    });
                },
            );
        }
        g.finish();
    }
}

#[cfg(feature = "pq-hpke")]
criterion_group!(benches, codec_v1, codec_v2, path_v1, pq::path_v2);
#[cfg(not(feature = "pq-hpke"))]
criterion_group!(benches, codec_v1, codec_v2, path_v1);
criterion_main!(benches);
