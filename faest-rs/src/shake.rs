#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, vec, vec::Vec};
#[cfg(feature = "std")]
use std::vec::Vec;

use generic_array::{GenericArray, typenum::Unsigned};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use crate::{
    fields::{Field as _, Square, SumPoly},
    internal_keys::PublicKey,
    parameter::{BaseParameters, OWFField, OWFParameters, QSProof},
    universal_hashing::{ZKHasherInit, ZKProofHasher, ZKVerifyHasher},
    utils::get_bit,
    zk_constraints::{
        CommittedBit, CstrntsVal, reshape_and_to_field, witness_bit_prover, witness_bit_verifier,
    },
};

const KECCAK_RATE_BYTES: usize = 136;
const KECCAK_STATE_BYTES: usize = 200;
const KECCAK_STATE_BITS: usize = KECCAK_STATE_BYTES * 8;
const KECCAK_ROUNDS: usize = 24;
const SHAKE256_DOMAIN: u8 = 0x1f;

const ROTATION_OFFSETS: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const ROUND_CONSTANTS: [u64; KECCAK_ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

fn lane_index(x: usize, y: usize) -> usize {
    x + 5 * y
}

/// Evaluate the SHAKE-based one-way function.
///
/// The public instance is `(input, output)` and the witness is `key`. The OWF
/// relation enforced by the proof is:
///
/// `output = SHAKE256(input || key)[..output.len()]`.
///
/// The byte order is exactly the absorb order used here: all public input bytes
/// are absorbed first, then the secret key bytes, and the XOF stream is copied
/// directly into `output`.
pub(crate) fn shake_evaluate_owf(key: &[u8], input: &[u8], output: &mut [u8]) {
    let mut hasher = Shake256::default();
    hasher.update(input);
    hasher.update(key);
    hasher.finalize_xof().read(output);
}

/// Build the SHAKE extended witness used by the Keccak constraint system.
///
/// The first `lambda` bytes are the secret key. The rest is the Keccak state
/// after each of the 24 permutation rounds for the single-rate block containing
/// `owf_input || owf_key || 0x1f || pad10*1`. The final stored state is what
/// `shake_evaluate_owf` squeezes from for these parameter sizes, so its first
/// `OutputSize` bytes must equal the public OWF output.
pub(crate) fn shake_extendedwitness<O>(
    owf_key: &GenericArray<u8, O::LambdaBytes>,
    owf_input: &GenericArray<u8, O::InputSize>,
) -> Box<GenericArray<u8, O::LBytes>>
where
    O: OWFParameters,
{
    let mut witness = GenericArray::default_boxed();
    shake_extendedwitness_into(owf_key.as_slice(), owf_input.as_slice(), &mut witness);
    witness
}

/// Write the SHAKE extended witness into an existing witness buffer.
///
/// This variant is used by composed relations, notably instance hiding, where
/// the secret absorbed by SHAKE is not necessarily the original FAEST key and
/// where the public input may be empty. `secret_input` may be longer than
/// `O::LambdaBytes` (e.g. 2λ bytes for the instance-hiding `t0 || t1` absorb);
/// the witness layout is `secret_input || keccak round states`.
pub(crate) fn shake_extendedwitness_into(
    secret_input: &[u8],
    public_input: &[u8],
    witness: &mut [u8],
) {
    debug_assert_eq!(
        witness.len(),
        secret_input.len() + KECCAK_ROUNDS * KECCAK_STATE_BYTES
    );

    witness[..secret_input.len()].copy_from_slice(secret_input);

    let mut states = [[0u8; KECCAK_STATE_BYTES]; KECCAK_ROUNDS];
    keccak_states_after_absorb(public_input, secret_input, &mut states);
    for (round, state) in states.iter().enumerate() {
        let start = secret_input.len() + round * KECCAK_STATE_BYTES;
        witness[start..start + KECCAK_STATE_BYTES].copy_from_slice(state);
    }
}

fn keccak_states_after_absorb(
    input: &[u8],
    key: &[u8],
    states: &mut [[u8; KECCAK_STATE_BYTES]; KECCAK_ROUNDS],
) {
    let mut block = [0u8; KECCAK_STATE_BYTES];
    block[..input.len()].copy_from_slice(input);
    block[input.len()..input.len() + key.len()].copy_from_slice(key);
    let input_len = input.len() + key.len();
    block[input_len] ^= SHAKE256_DOMAIN;
    block[KECCAK_RATE_BYTES - 1] ^= 0x80;

    let mut state = [0u64; 25];
    for (word, chunk) in state.iter_mut().zip(block.chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().unwrap());
    }

    for (round, out) in states.iter_mut().enumerate() {
        keccak_round(&mut state, round);
        for (word, chunk) in state.iter().zip(out.chunks_exact_mut(8)) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
    }
}

fn keccak_round(state: &mut [u64; 25], round: usize) {
    let mut c = [0u64; 5];
    for x in 0..5 {
        c[x] = state[lane_index(x, 0)]
            ^ state[lane_index(x, 1)]
            ^ state[lane_index(x, 2)]
            ^ state[lane_index(x, 3)]
            ^ state[lane_index(x, 4)];
    }

    for x in 0..5 {
        let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        for y in 0..5 {
            state[lane_index(x, y)] ^= d;
        }
    }

    let mut b = [0u64; 25];
    for x in 0..5 {
        for y in 0..5 {
            b[lane_index(y, (2 * x + 3 * y) % 5)] =
                state[lane_index(x, y)].rotate_left(ROTATION_OFFSETS[lane_index(x, y)]);
        }
    }

    for x in 0..5 {
        for y in 0..5 {
            state[lane_index(x, y)] = b[lane_index(x, y)]
                ^ ((!b[lane_index((x + 1) % 5, y)]) & b[lane_index((x + 2) % 5, y)]);
        }
    }

    state[0] ^= ROUND_CONSTANTS[round];
}

fn initial_state_prover<O>(
    w: &[u8],
    v: &[OWFField<O>],
    public_input: &[u8],
    secret_bits: usize,
) -> Vec<CommittedBit<OWFField<O>>>
where
    O: OWFParameters,
{
    let mut state: Vec<_> = (0..KECCAK_STATE_BITS)
        .map(|_| CommittedBit::constant(0))
        .collect();
    let mut offset = 0;
    for byte in public_input {
        for bit in 0..8 {
            state[offset] = CommittedBit::constant((byte >> bit) & 1);
            offset += 1;
        }
    }
    for bit in 0..secret_bits {
        state[offset] = witness_bit_prover::<O>(w, v, bit);
        offset += 1;
    }
    for bit in 0..8 {
        state[offset] = CommittedBit::constant((SHAKE256_DOMAIN >> bit) & 1);
        offset += 1;
    }
    for bit in 0..8 {
        state[(KECCAK_RATE_BYTES - 1) * 8 + bit] = CommittedBit::constant((0x80 >> bit) & 1);
    }
    state
}

fn initial_state_verifier<O>(
    q: &[OWFField<O>],
    public_input: &[u8],
    delta: &OWFField<O>,
    secret_bits: usize,
) -> Vec<OWFField<O>>
where
    O: OWFParameters,
{
    let mut state: Vec<_> = (0..KECCAK_STATE_BITS)
        .map(|_| OWFField::<O>::ZERO)
        .collect();
    let mut offset = 0;
    for byte in public_input {
        for bit in 0..8 {
            state[offset] = *delta * ((byte >> bit) & 1);
            offset += 1;
        }
    }
    for q_bit in q.iter().take(secret_bits) {
        state[offset] = *q_bit;
        offset += 1;
    }
    for bit in 0..8 {
        state[offset] = *delta * ((SHAKE256_DOMAIN >> bit) & 1);
        offset += 1;
    }
    for bit in 0..8 {
        state[(KECCAK_RATE_BYTES - 1) * 8 + bit] = *delta * ((0x80 >> bit) & 1);
    }
    state
}

fn round_state_bit_offset(secret_bits: usize, round: usize, state_bit: usize) -> usize {
    secret_bits + round * KECCAK_STATE_BITS + state_bit
}

fn round_state_prover<O>(
    w: &[u8],
    v: &[OWFField<O>],
    secret_bits: usize,
    round: usize,
) -> Vec<CommittedBit<OWFField<O>>>
where
    O: OWFParameters,
{
    (0..KECCAK_STATE_BITS)
        .map(|bit| witness_bit_prover::<O>(w, v, round_state_bit_offset(secret_bits, round, bit)))
        .collect()
}

fn round_state_verifier<O>(q: &[OWFField<O>], secret_bits: usize, round: usize) -> Vec<OWFField<O>>
where
    O: OWFParameters,
{
    (0..KECCAK_STATE_BITS)
        .map(|bit| witness_bit_verifier::<O>(q, round_state_bit_offset(secret_bits, round, bit)))
        .collect()
}

fn theta_rho_pi_prover<O>(state: &[CommittedBit<OWFField<O>>]) -> Vec<CommittedBit<OWFField<O>>>
where
    O: OWFParameters,
{
    let mut c = [[CommittedBit::constant(0); 64]; 5];
    for x in 0..5 {
        for z in 0..64 {
            let mut bit = state[(lane_index(x, 0) * 64) + z];
            for y in 1..5 {
                bit = bit.xor(state[(lane_index(x, y) * 64) + z]);
            }
            c[x][z] = bit;
        }
    }

    let mut d = [[CommittedBit::constant(0); 64]; 5];
    for x in 0..5 {
        for z in 0..64 {
            d[x][z] = c[(x + 4) % 5][z].xor(c[(x + 1) % 5][(z + 63) % 64]);
        }
    }

    let mut a: Vec<_> = (0..KECCAK_STATE_BITS)
        .map(|_| CommittedBit::constant(0))
        .collect();
    for x in 0..5 {
        for y in 0..5 {
            for z in 0..64 {
                a[(lane_index(x, y) * 64) + z] = state[(lane_index(x, y) * 64) + z].xor(d[x][z]);
            }
        }
    }

    let mut b: Vec<_> = (0..KECCAK_STATE_BITS)
        .map(|_| CommittedBit::constant(0))
        .collect();
    for x in 0..5 {
        for y in 0..5 {
            let dst = lane_index(y, (2 * x + 3 * y) % 5);
            let rot = ROTATION_OFFSETS[lane_index(x, y)] as usize;
            for z in 0..64 {
                b[dst * 64 + z] = a[lane_index(x, y) * 64 + ((z + 64 - rot) % 64)];
            }
        }
    }

    b
}

fn theta_rho_pi_verifier<O>(state: &[OWFField<O>]) -> Vec<OWFField<O>>
where
    O: OWFParameters,
{
    let mut c = [[OWFField::<O>::ZERO; 64]; 5];
    for x in 0..5 {
        for z in 0..64 {
            let mut bit = state[(lane_index(x, 0) * 64) + z];
            for y in 1..5 {
                bit += state[(lane_index(x, y) * 64) + z];
            }
            c[x][z] = bit;
        }
    }

    let mut d = [[OWFField::<O>::ZERO; 64]; 5];
    for x in 0..5 {
        for z in 0..64 {
            d[x][z] = c[(x + 4) % 5][z] + c[(x + 1) % 5][(z + 63) % 64];
        }
    }

    let mut a: Vec<_> = (0..KECCAK_STATE_BITS)
        .map(|_| OWFField::<O>::ZERO)
        .collect();
    for x in 0..5 {
        for y in 0..5 {
            for z in 0..64 {
                a[(lane_index(x, y) * 64) + z] = state[(lane_index(x, y) * 64) + z] + d[x][z];
            }
        }
    }

    let mut b: Vec<_> = (0..KECCAK_STATE_BITS)
        .map(|_| OWFField::<O>::ZERO)
        .collect();
    for x in 0..5 {
        for y in 0..5 {
            let dst = lane_index(y, (2 * x + 3 * y) % 5);
            let rot = ROTATION_OFFSETS[lane_index(x, y)] as usize;
            for z in 0..64 {
                b[dst * 64 + z] = a[lane_index(x, y) * 64 + ((z + 64 - rot) % 64)];
            }
        }
    }

    b
}

fn add_quadratic_constraint_prover<O>(
    zk_hasher: &mut ZKProofHasher<OWFField<O>>,
    a: CommittedBit<OWFField<O>>,
    b: CommittedBit<OWFField<O>>,
    linear: &[CommittedBit<OWFField<O>>],
) where
    O: OWFParameters,
{
    let a0 = a.tag * b.tag;
    let mut a1 = a.key * b.tag + a.tag * b.key;
    for item in linear {
        a1 += item.tag;
    }
    zk_hasher.update_quadratic_coefficients(&a0, &a1);
}

fn add_quadratic_constraint_verifier<O>(
    zk_hasher: &mut ZKVerifyHasher<OWFField<O>>,
    a: OWFField<O>,
    b: OWFField<O>,
    linear: &[OWFField<O>],
    constant: u8,
) where
    O: OWFParameters,
{
    let mut linear_sum = OWFField::<O>::ZERO;
    for item in linear {
        linear_sum += *item;
    }
    let mut eval = a * b + zk_hasher.delta * linear_sum;
    if constant != 0 {
        eval += zk_hasher.delta_squared;
    }
    zk_hasher.update_quadratic_evaluation(&eval);
}

/// The public OWF output is not an input here. Each constraint has the form
/// `a·b + Σ ℓᵢ + c = 0`, and QuickSilver splits the work asymmetrically:
/// the prover emits `a0 = a.tag·b.tag` and `a1 = a.key·b.tag + a.tag·b.key
/// + Σ ℓᵢ.tag`, while the verifier evaluates `a·b + δ·Σ ℓᵢ + c·δ²` at the
/// challenge. Public values — Keccak round constants and the output bits
/// of the final equality check `state_bit ⊕ output_bit = 0` — only appear
/// as the constant term `c`, which the prover's `(a0, a1)` are independent
/// of (it shows up solely in the verifier's `δ²` coefficient). For the
/// same reason every SHAKE constraint contributes zero to `a2`, hence the
/// trailing `advance_a2_by_zeros` rather than per-constraint updates.
pub(crate) fn shake_constraints_prover<O>(
    zk_hasher: &mut ZKProofHasher<OWFField<O>>,
    w: &[u8],
    v: &[OWFField<O>],
    public_input: &[u8],
    secret_bits: usize,
) where
    O: OWFParameters,
{
    debug_assert_eq!(secret_bits % 8, 0);
    debug_assert_eq!(
        w.len(),
        secret_bits / 8 + KECCAK_ROUNDS * KECCAK_STATE_BYTES
    );
    debug_assert_eq!(v.len(), secret_bits + KECCAK_ROUNDS * KECCAK_STATE_BITS);

    let mut state = initial_state_prover::<O>(w, v, public_input, secret_bits);
    for round in 0..KECCAK_ROUNDS {
        let b = theta_rho_pi_prover::<O>(&state);
        let next = round_state_prover::<O>(w, v, secret_bits, round);
        for x in 0..5 {
            for y in 0..5 {
                for z in 0..64 {
                    let linear = [
                        b[lane_index(x, y) * 64 + z],
                        b[lane_index((x + 2) % 5, y) * 64 + z],
                        next[lane_index(x, y) * 64 + z],
                    ];
                    add_quadratic_constraint_prover::<O>(
                        zk_hasher,
                        b[lane_index((x + 1) % 5, y) * 64 + z],
                        b[lane_index((x + 2) % 5, y) * 64 + z],
                        &linear,
                    );
                }
            }
        }
        state = next;
    }

    for state_bit in state.iter().copied().take(O::Lambda::USIZE) {
        add_quadratic_constraint_prover::<O>(
            zk_hasher,
            CommittedBit::constant(0),
            CommittedBit::constant(0),
            &[state_bit],
        );
    }

    let total_constraints = (KECCAK_ROUNDS * KECCAK_STATE_BITS + O::Lambda::USIZE) as u64;
    zk_hasher.advance_a2_by_zeros(total_constraints);
}

pub(crate) fn shake_constraints_verifier<O>(
    zk_hasher: &mut ZKVerifyHasher<OWFField<O>>,
    q: &[OWFField<O>],
    delta: &OWFField<O>,
    public_input: &[u8],
    output: &[u8],
    secret_bits: usize,
) where
    O: OWFParameters,
{
    debug_assert_eq!(q.len(), secret_bits + KECCAK_ROUNDS * KECCAK_STATE_BITS);

    let mut state = initial_state_verifier::<O>(q, public_input, delta, secret_bits);
    for (round, round_constant) in ROUND_CONSTANTS.iter().copied().enumerate() {
        let b = theta_rho_pi_verifier::<O>(&state);
        let next = round_state_verifier::<O>(q, secret_bits, round);
        for x in 0..5 {
            for y in 0..5 {
                for z in 0..64 {
                    let rc = if x == 0 && y == 0 {
                        ((round_constant >> z) & 1) as u8
                    } else {
                        0
                    };
                    let linear = [
                        b[lane_index(x, y) * 64 + z],
                        b[lane_index((x + 2) % 5, y) * 64 + z],
                        next[lane_index(x, y) * 64 + z],
                    ];
                    add_quadratic_constraint_verifier::<O>(
                        zk_hasher,
                        b[lane_index((x + 1) % 5, y) * 64 + z],
                        b[lane_index((x + 2) % 5, y) * 64 + z],
                        &linear,
                        rc,
                    );
                }
            }
        }
        state = next;
    }

    for (bit, state_bit) in state.iter().copied().enumerate().take(O::Lambda::USIZE) {
        let output_bit = (output[bit / 8] >> (bit % 8)) & 1;
        add_quadratic_constraint_verifier::<O>(
            zk_hasher,
            OWFField::<O>::ZERO,
            OWFField::<O>::ZERO,
            &[state_bit],
            output_bit,
        );
    }
}

/// Produce the QuickSilver proof terms for the standalone SHAKE OWF relation.
///
/// `w` is the extended witness from `shake_extendedwitness`; `gv` is the matrix
/// of VOLE tags for `w || extra_checks`, reshaped into field elements before
/// constraint evaluation. The constraint system proves that `pk.owf_output`
/// is the SHAKE256 output for public input `pk.owf_input` and the committed
/// secret key bits in `w`.
///
/// The final `(a0, a1, a2)` terms are the v2 QuickSilver polynomial openings:
/// the Keccak constraints contribute their quadratic coefficients to the ZK
/// hasher, and the trailing VOLE check terms are folded through `u0/u1` and
/// `v0/v1` exactly as in the AES path.
pub(crate) fn shake_prove<O>(
    w: &GenericArray<u8, O::LBytes>,
    u: &GenericArray<u8, O::LambdaBytesTimes2>,
    gv: CstrntsVal<O>,
    pk: &PublicKey<O>,
    chall: &GenericArray<u8, <<O as OWFParameters>::BaseParams as BaseParameters>::Chall>,
) -> QSProof<O>
where
    O: OWFParameters,
{
    let v = reshape_and_to_field::<O>(gv);
    let mut zk_hasher =
        <<O as OWFParameters>::BaseParams as BaseParameters>::ZKHasher::new_zk_proof_hasher(chall);

    shake_constraints_prover::<O>(
        &mut zk_hasher,
        w.as_slice(),
        &v[..O::L::USIZE],
        pk.owf_input.as_slice(),
        O::Lambda::USIZE,
    );

    let u0_star = OWFField::<O>::sum_poly_bits(&u[..O::LambdaBytes::USIZE]);
    let u1_star = OWFField::<O>::sum_poly_bits(&u[O::LambdaBytes::USIZE..]);
    let v0_star = OWFField::<O>::sum_poly(&v[O::L::USIZE..O::L::USIZE + O::Lambda::USIZE]);
    let v1_star = OWFField::<O>::sum_poly(&v[O::L::USIZE + O::Lambda::USIZE..]);

    zk_hasher.finalize(&v0_star, &(u0_star + v1_star), &u1_star)
}

/// Recompute the verifier-side QuickSilver value for the SHAKE OWF relation.
///
/// `q` is the reconstructed VOLE matrix and `d` is the masked witness from the
/// signature. The verifier first converts `q` into field elements and adds
/// `delta` to positions where `d` has a 1 bit, yielding commitments to the same
/// witness bits used by the prover. It then evaluates the same Keccak round
/// constraints against public `(pk.owf_input, pk.owf_output)`.
///
/// The return value is the reconstructed `a0` term after subtracting the
/// transcript-provided `a1_tilde` and `a2_tilde` contributions. The caller
/// hashes this value into challenge 3 and compares it with the signature.
pub(crate) fn shake_verify<O>(
    q: CstrntsVal<O>,
    d: &GenericArray<u8, O::LBytes>,
    pk: &PublicKey<O>,
    chall_2: &GenericArray<u8, <<O as OWFParameters>::BaseParams as BaseParameters>::Chall>,
    chall_3: &GenericArray<u8, O::LambdaBytes>,
    a1_tilde: &GenericArray<u8, O::LambdaBytes>,
    a2_tilde: &GenericArray<u8, O::LambdaBytes>,
) -> OWFField<O>
where
    O: OWFParameters,
{
    let delta = OWFField::<O>::from(chall_3.as_slice());
    let mut q = reshape_and_to_field::<O>(q);
    for (i, q_i) in q.iter_mut().take(O::L::USIZE).enumerate() {
        if get_bit(d, i) != 0 {
            *q_i += delta;
        }
    }

    let mut zk_hasher =
        <<O as OWFParameters>::BaseParams as BaseParameters>::ZKHasher::new_zk_verify_hasher(
            chall_2, delta,
        );

    shake_constraints_verifier::<O>(
        &mut zk_hasher,
        &q[..O::L::USIZE],
        &delta,
        pk.owf_input.as_slice(),
        pk.owf_output.as_slice(),
        O::Lambda::USIZE,
    );

    let q0_star = OWFField::<O>::sum_poly(&q[O::L::USIZE..O::L::USIZE + O::Lambda::USIZE]);
    let q1_star = OWFField::<O>::sum_poly(
        &q[O::L::USIZE + O::Lambda::USIZE..O::L::USIZE + O::Lambda::USIZE * 2],
    );
    let q_star = delta * q1_star + q0_star;
    let q_tilde = zk_hasher.finalize(&q_star);

    q_tilde
        - delta * OWFField::<O>::from(a1_tilde.as_slice())
        - delta.square() * OWFField::<O>::from(a2_tilde.as_slice())
}

#[cfg(test)]
mod test {
    use super::*;

    use crate::parameter::{OWFSHAKE128, OWFSHAKE192, OWFSHAKE256};

    fn check_eval<O: OWFParameters>() {
        let key = GenericArray::<u8, O::LambdaBytes>::from_iter(
            (0..O::LambdaBytes::USIZE).map(|i| i as u8),
        );
        let input = GenericArray::<u8, O::InputSize>::from_iter(
            (0..O::InputSize::USIZE).map(|i| (17 + i) as u8),
        );
        let mut output = GenericArray::<u8, O::OutputSize>::default();
        shake_evaluate_owf(&key, &input, &mut output);

        let mut hasher = Shake256::default();
        hasher.update(&input);
        hasher.update(&key);
        let mut expected = GenericArray::<u8, O::OutputSize>::default();
        hasher.finalize_xof().read(&mut expected);
        assert_eq!(output, expected);
    }

    fn check_witness<O: OWFParameters>() {
        let key = GenericArray::<u8, O::LambdaBytes>::from_iter(
            (0..O::LambdaBytes::USIZE).map(|i| (3 * i) as u8),
        );
        let input = GenericArray::<u8, O::InputSize>::from_iter(
            (0..O::InputSize::USIZE).map(|i| (91 + i) as u8),
        );
        let witness = shake_extendedwitness::<O>(&key, &input);
        assert_eq!(&witness[..O::LambdaBytes::USIZE], key.as_slice());

        let mut output = GenericArray::<u8, O::OutputSize>::default();
        shake_evaluate_owf(&key, &input, &mut output);
        let final_state = &witness
            [O::LambdaBytes::USIZE + (KECCAK_ROUNDS - 1) * KECCAK_STATE_BYTES..]
            [..KECCAK_STATE_BYTES];
        assert_eq!(&final_state[..O::OutputSize::USIZE], output.as_slice());
    }

    fn check_constraints<O: OWFParameters>() {
        let key = GenericArray::<u8, O::LambdaBytes>::from_iter(
            (0..O::LambdaBytes::USIZE).map(|i| (5 * i + 7) as u8),
        );
        let input = GenericArray::<u8, O::InputSize>::from_iter(
            (0..O::InputSize::USIZE).map(|i| (11 * i + 3) as u8),
        );
        let mut output = GenericArray::<u8, O::OutputSize>::default();
        shake_evaluate_owf(&key, &input, &mut output);
        let pk: PublicKey<O> = PublicKey {
            owf_input: input,
            owf_output: output,
        };
        let witness = shake_extendedwitness::<O>(&key, &pk.owf_input);

        let tags = Box::<GenericArray<OWFField<O>, O::L>>::from_iter(
            (0..O::L::USIZE).map(|_| OWFField::<O>::ZERO),
        );
        let chall = GenericArray::from_iter(
            (0..<<O as OWFParameters>::BaseParams as BaseParameters>::Chall::USIZE)
                .map(|i| (i * 19 + 9) as u8),
        );
        let chall3 = GenericArray::<u8, O::LambdaBytes>::from_iter(
            (0..O::LambdaBytes::USIZE).map(|i| (i * 17 + 5) as u8),
        );
        let delta = OWFField::<O>::from(chall3.as_slice());

        let mut prover = <O::BaseParams as BaseParameters>::ZKHasher::new_zk_proof_hasher(&chall);
        shake_constraints_prover::<O>(
            &mut prover,
            witness.as_slice(),
            tags.as_slice(),
            pk.owf_input.as_slice(),
            O::Lambda::USIZE,
        );
        let (a0_t, a1_t, a2_t) = prover.finalize(
            &OWFField::<O>::ZERO,
            &OWFField::<O>::ZERO,
            &OWFField::<O>::ZERO,
        );

        let q = Box::<GenericArray<_, O::L>>::from_iter(
            tags.iter()
                .zip((0..O::L::USIZE).map(|i| get_bit(witness.as_slice(), i)))
                .map(|(tag, bit)| *tag + delta * bit),
        );
        let mut verifier =
            <O::BaseParams as BaseParameters>::ZKHasher::new_zk_verify_hasher(&chall, delta);
        shake_constraints_verifier::<O>(
            &mut verifier,
            q.as_slice(),
            &delta,
            pk.owf_input.as_slice(),
            pk.owf_output.as_slice(),
            O::Lambda::USIZE,
        );
        let verified =
            verifier.finalize(&OWFField::<O>::ZERO) - a1_t * delta - delta.square() * a2_t;
        assert_eq!(verified.as_bytes(), a0_t.as_bytes());

        let mut bad_pk = pk.clone();
        bad_pk.owf_output[0] ^= 1;
        let mut verifier =
            <O::BaseParams as BaseParameters>::ZKHasher::new_zk_verify_hasher(&chall, delta);
        shake_constraints_verifier::<O>(
            &mut verifier,
            q.as_slice(),
            &delta,
            bad_pk.owf_input.as_slice(),
            bad_pk.owf_output.as_slice(),
            O::Lambda::USIZE,
        );
        let verified =
            verifier.finalize(&OWFField::<O>::ZERO) - a1_t * delta - delta.square() * a2_t;
        assert_ne!(verified.as_bytes(), a0_t.as_bytes());
    }

    #[test]
    fn shake_evaluate_owf_test() {
        check_eval::<OWFSHAKE128>();
        check_eval::<OWFSHAKE192>();
        check_eval::<OWFSHAKE256>();
    }

    #[test]
    fn shake_extended_witness_test() {
        check_witness::<OWFSHAKE128>();
        check_witness::<OWFSHAKE192>();
        check_witness::<OWFSHAKE256>();
    }

    #[test]
    fn shake_constraints_test() {
        check_constraints::<OWFSHAKE128>();
        check_constraints::<OWFSHAKE192>();
        check_constraints::<OWFSHAKE256>();
    }
}
