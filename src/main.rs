use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_serialize::CanonicalSerialize;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::rngs::OsRng;
use rayon::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

const BATCH_SIZE: u64 = 10_000;

/// Convert an arkworks G1Affine point to standard BLS compressed format (big-endian, ZCash-style).
/// This matches what Sui uses for validator protocol public keys.
///
/// Format: 48 bytes, big-endian x-coordinate, top 3 bits of byte 0:
///   bit 7: compression flag (always 1)
///   bit 6: infinity flag
///   bit 5: sort flag (1 if y is lexicographically larger than -y)
fn to_bls_compressed(affine: &G1Affine) -> [u8; 48] {
    if affine.is_zero() {
        let mut bytes = [0u8; 48];
        bytes[0] = 0xC0;
        return bytes;
    }

    let x = affine.x;
    let x_le = x.into_bigint().to_bytes_le();
    let mut bytes = [0u8; 48];
    for (i, &b) in x_le.iter().enumerate().take(48) {
        bytes[47 - i] = b;
    }

    // Compression flag
    bytes[0] |= 0x80;

    // Sign flag: set if y > (p - 1) / 2, i.e. y > -y in bigint representation
    let y = affine.y;
    let neg_y = -y;
    if y.into_bigint() > neg_y.into_bigint() {
        bytes[0] |= 0x20;
    }

    bytes
}

/// Count leading zero bytes (after masking out the flag bits in byte 0).
fn leading_zero_bytes(pk: &[u8; 48]) -> usize {
    let first = pk[0] & 0x1F; // mask out top 3 flag bits
    if first != 0 {
        return 0;
    }
    let mut count = 1;
    for &b in &pk[1..] {
        if b != 0 {
            break;
        }
        count += 1;
    }
    count
}

/// Compare two pubkeys lexicographically, ignoring the flag bits in byte 0.
fn pk_less_than(a: &[u8; 48], b: &[u8; 48]) -> bool {
    let a0 = a[0] & 0x1F;
    let b0 = b[0] & 0x1F;
    match a0.cmp(&b0) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => a[1..] < b[1..],
    }
}

struct Best {
    pk_bytes: [u8; 48],
    sk_bytes: Vec<u8>,
    improvements: u64,
}

fn main() {
    let num_threads = num_cpus::get();
    println!(
        "BLS12-381 vanity public key miner (G1 compressed, {} threads)",
        num_threads
    );
    println!("Mining for lexicographically lowest public key...");
    println!("Format: standard BLS compressed (big-endian, ZCash/Sui-compatible)\n");

    rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .build_global()
        .unwrap();

    let best = Mutex::new(Best {
        pk_bytes: [0xFF; 48],
        sk_bytes: vec![],
        improvements: 0,
    });
    let total_keys = AtomicU64::new(0);
    let start = Instant::now();
    let last_status = AtomicU64::new(0);

    loop {
        (0..num_threads).into_par_iter().for_each(|_| {
            let mut rng = OsRng;
            let mut local_best = best.lock().unwrap().pk_bytes;

            for _ in 0..BATCH_SIZE {
                let sk = Fr::rand(&mut rng);
                let pk = (G1Projective::generator() * sk).into_affine();
                let pk_bytes = to_bls_compressed(&pk);

                if pk_less_than(&pk_bytes, &local_best) {
                    local_best = pk_bytes;

                    let mut sk_buf = Vec::new();
                    sk.serialize_compressed(&mut sk_buf)
                        .expect("sk serialization failed");

                    let mut guard = best.lock().unwrap();
                    if pk_less_than(&pk_bytes, &guard.pk_bytes) {
                        guard.improvements += 1;
                        guard.pk_bytes = pk_bytes;
                        guard.sk_bytes = sk_buf.clone();
                        let count = guard.improvements;
                        drop(guard);

                        let elapsed = start.elapsed().as_secs_f64();
                        let zeros = leading_zero_bytes(&pk_bytes);
                        let pk_hex = hex::encode(pk_bytes);
                        let pk_b64 = B64.encode(pk_bytes);
                        println!(
                            "[#{count:>4}] {elapsed:>8.1}s  zeros:{zeros}  hex:{pk_hex}"
                        );
                        println!(
                            "        b64: {pk_b64}"
                        );
                        println!(
                            "        sk:  {}",
                            hex::encode(&sk_buf)
                        );
                    }
                }
            }
        });

        let counted = total_keys.fetch_add(
            num_threads as u64 * BATCH_SIZE,
            Ordering::Relaxed,
        ) + num_threads as u64 * BATCH_SIZE;

        let elapsed = start.elapsed().as_secs();
        let last = last_status.load(Ordering::Relaxed);
        if elapsed >= last + 10 {
            last_status.store(elapsed, Ordering::Relaxed);
            let rate = counted as f64 / elapsed.max(1) as f64;
            let guard = best.lock().unwrap();
            let zeros = leading_zero_bytes(&guard.pk_bytes);
            eprintln!(
                "[status] {elapsed}s  keys: {counted}  rate: {rate:.0}/s  best_zeros: {zeros}"
            );
        }
    }
}
