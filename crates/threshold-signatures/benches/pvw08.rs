use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use rand::SeedableRng;
use std::hint;
use threshold_signatures::{
    ecdsa::pvw08::{self, Crs, Masks, ReceiverSecrets},
    participants::Participant,
    test_utils::{MockCryptoRng, ot},
};

const SESSION: &str = "pvw08 benchmark session";

/// The derivation of the string, then each step of one batch of transfers.
fn bench_steps(c: &mut Criterion) {
    let mut group = c.benchmark_group("PVW08");
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let sender = Participant::from(0u32);
    let receiver = Participant::from(1u32);
    let sid = ot::pvw08_session_id(SESSION).expect("hashing should succeed");
    let crs = Crs::derive(&sid, sender, receiver).expect("derivation should succeed");

    let secrets = ReceiverSecrets::new(&ot::BitVector::random(&mut rng), &mut rng);
    let messages = ot::random_pvw08_messages(&mut rng);
    let public_keys = secrets.public_keys(&crs);
    let public_keys = public_keys
        .as_slice()
        .try_into()
        .expect("there should be one key per transfer");
    let masks = Masks::sample(&crs, public_keys, &mut rng);
    let ciphertexts = pvw08::mask_messages(&masks, &messages);
    let ciphertexts = ciphertexts
        .as_slice()
        .try_into()
        .expect("there should be one ciphertext per transfer");

    group.bench_function("crs_derive", |b| {
        b.iter(|| {
            hint::black_box(Crs::derive(&sid, sender, receiver).expect("derivation should succeed"))
        });
    });
    group.bench_function("receiver_public_keys", |b| {
        b.iter(|| hint::black_box(secrets.public_keys(&crs)));
    });
    group.bench_function("sender_randomize", |b| {
        b.iter(|| hint::black_box(Masks::sample(&crs, public_keys, &mut rng)));
    });
    group.bench_function("sender_mask_messages", |b| {
        b.iter(|| hint::black_box(pvw08::mask_messages(&masks, &messages)));
    });
    group.bench_function("receiver_decrypt", |b| {
        b.iter(|| hint::black_box(secrets.decrypt(ciphertexts)));
    });
    group.finish();
}

/// Both base OTs end to end, with both parties. The PVW08 run excludes the
/// derivation of the string and the sampling of its inputs.
fn bench_against_co15(c: &mut Criterion) {
    let mut group = c.benchmark_group("Base_OT_128");
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let sender = Participant::from(0u32);
    let receiver = Participant::from(1u32);
    let sid = ot::pvw08_session_id(SESSION).expect("hashing should succeed");
    let derive = || Crs::derive(&sid, sender, receiver).expect("derivation should succeed");
    let messages = ot::random_pvw08_messages(&mut rng);
    let choices = ot::BitVector::random(&mut rng);

    group.bench_function("pvw08", |b| {
        b.iter_batched(
            || (derive(), derive()),
            |(sender_crs, receiver_crs)| {
                hint::black_box(
                    ot::run_pvw08_batch_ot(sender_crs, receiver_crs, messages, choices)
                        .expect("protocol should succeed"),
                )
            },
            BatchSize::SmallInput,
        );
    });
    group.bench_function("co15", |b| {
        b.iter(|| {
            hint::black_box(ot::run_co15_batch_random_ot().expect("protocol should succeed"))
        });
    });
    group.finish();
}

criterion_group!(benches, bench_steps, bench_against_co15);

criterion_main!(benches);
