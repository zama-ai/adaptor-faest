#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

use generic_array::GenericArray;

use crate::{
    fields::{BigGaloisField, Field, Square},
    parameter::{OWFField, OWFParameters},
    universal_hashing::{ZKProofHasher, ZKVerifyHasher},
    zk_constraints::{CommittedBit, witness_bit_prover},
};

include!("rainhash_constants.rs");

const RAIN_ROUNDS: usize = 7;
const RAIN_LIMBS: usize = 4;
const RAIN_LIMB_BITS: usize = 128;
const RAIN_LIMB_BYTES: usize = 16;
const RAIN_STATE_BITS: usize = 512;
const RAIN_STATE_BYTES: usize = 64;
const RAIN_SECRET_BYTES: usize = 32;
const RAIN_SECRET_BITS: usize = RAIN_SECRET_BYTES * 8;
const RAIN_WITNESS_BYTES: usize = RAIN_SECRET_BYTES + RAIN_ROUNDS * RAIN_STATE_BYTES;
const RAIN_WITNESS_BITS: usize = RAIN_WITNESS_BYTES * 8;
const RAIN_POLY_DEG2_BIT: usize = 123;

#[derive(Clone, Copy)]
struct CommittedField<F>
where
    F: BigGaloisField,
{
    key: F,
    tag: F,
}

fn field_from_bit<O>(bit: usize) -> OWFField<O>
where
    O: OWFParameters,
{
    let mut bytes = GenericArray::<u8, O::LambdaBytes>::default();
    bytes[bit / 8] = 1 << (bit % 8);
    OWFField::<O>::from(bytes.as_slice())
}

fn field_from_limb_bytes<O>(bytes: &[u8]) -> OWFField<O>
where
    O: OWFParameters,
{
    debug_assert_eq!(bytes.len(), RAIN_LIMB_BYTES);
    OWFField::<O>::from(bytes)
}

fn field_to_limb_bytes<O>(value: OWFField<O>) -> [u8; RAIN_LIMB_BYTES]
where
    O: OWFParameters,
{
    let bytes = value.as_bytes();
    let mut out = [0u8; RAIN_LIMB_BYTES];
    out.copy_from_slice(bytes.as_slice());
    out
}

fn combine_bits_prover<O>(bits: &[CommittedBit<OWFField<O>>]) -> CommittedField<OWFField<O>>
where
    O: OWFParameters,
{
    debug_assert_eq!(bits.len(), RAIN_LIMB_BITS);
    let mut key = OWFField::<O>::ZERO;
    let mut tag = OWFField::<O>::ZERO;
    for (bit, value) in bits.iter().copied().enumerate() {
        let basis = field_from_bit::<O>(bit);
        key += basis * value.key;
        tag += basis * value.tag;
    }
    CommittedField { key, tag }
}

fn combine_bits_verifier<O>(bits: &[OWFField<O>]) -> OWFField<O>
where
    O: OWFParameters,
{
    debug_assert_eq!(bits.len(), RAIN_LIMB_BITS);
    let mut value = OWFField::<O>::ZERO;
    for (bit, bit_value) in bits.iter().copied().enumerate() {
        value += field_from_bit::<O>(bit) * bit_value;
    }
    value
}

fn limbs_from_bits_prover<O>(
    bits: &[CommittedBit<OWFField<O>>],
) -> [CommittedField<OWFField<O>>; RAIN_LIMBS]
where
    O: OWFParameters,
{
    core::array::from_fn(|idx| {
        combine_bits_prover::<O>(&bits[idx * RAIN_LIMB_BITS..(idx + 1) * RAIN_LIMB_BITS])
    })
}

fn limbs_from_bits_verifier<O>(bits: &[OWFField<O>]) -> [OWFField<O>; RAIN_LIMBS]
where
    O: OWFParameters,
{
    core::array::from_fn(|idx| {
        combine_bits_verifier::<O>(&bits[idx * RAIN_LIMB_BITS..(idx + 1) * RAIN_LIMB_BITS])
    })
}

fn witness_bits_prover<O>(
    w: &[u8],
    v: &[OWFField<O>],
    start_bit: usize,
    bit_len: usize,
) -> Vec<CommittedBit<OWFField<O>>>
where
    O: OWFParameters,
{
    (start_bit..start_bit + bit_len)
        .map(|bit| witness_bit_prover::<O>(w, v, bit))
        .collect()
}

fn witness_bits_verifier<O>(q: &[OWFField<O>], start_bit: usize, bit_len: usize) -> Vec<OWFField<O>>
where
    O: OWFParameters,
{
    q[start_bit..start_bit + bit_len].to_vec()
}

fn initial_state_prover<O>(w: &[u8], v: &[OWFField<O>]) -> Vec<CommittedBit<OWFField<O>>>
where
    O: OWFParameters,
{
    let mut state = witness_bits_prover::<O>(w, v, 0, RAIN_SECRET_BITS);
    state.extend((0..RAIN_STATE_BITS - RAIN_SECRET_BITS).map(|_| CommittedBit::constant(1)));
    state
}

fn initial_state_verifier<O>(q: &[OWFField<O>], delta: &OWFField<O>) -> Vec<OWFField<O>>
where
    O: OWFParameters,
{
    let mut state = witness_bits_verifier::<O>(q, 0, RAIN_SECRET_BITS);
    state.extend((0..RAIN_STATE_BITS - RAIN_SECRET_BITS).map(|_| *delta));
    state
}

fn round_witness_bit_offset(round: usize, bit: usize) -> usize {
    RAIN_SECRET_BITS + round * RAIN_STATE_BITS + bit
}

fn round_witness_bits_prover<O>(
    w: &[u8],
    v: &[OWFField<O>],
    round: usize,
) -> Vec<CommittedBit<OWFField<O>>>
where
    O: OWFParameters,
{
    witness_bits_prover::<O>(w, v, round_witness_bit_offset(round, 0), RAIN_STATE_BITS)
}

fn round_witness_bits_verifier<O>(q: &[OWFField<O>], round: usize) -> Vec<OWFField<O>>
where
    O: OWFParameters,
{
    witness_bits_verifier::<O>(q, round_witness_bit_offset(round, 0), RAIN_STATE_BITS)
}

fn round_constant_bit(round: usize, bit: usize) -> u8 {
    ((RAIN_ROUND_CONSTANTS[round][bit / 64] >> (bit % 64)) & 1) as u8
}

fn add_round_constant_prover<O>(
    state: &[CommittedBit<OWFField<O>>],
    round: usize,
) -> Vec<CommittedBit<OWFField<O>>>
where
    O: OWFParameters,
{
    state
        .iter()
        .copied()
        .enumerate()
        .map(|(bit, value)| value.xor(CommittedBit::constant(round_constant_bit(round, bit))))
        .collect()
}

fn add_round_constant_verifier<O>(
    state: &[OWFField<O>],
    round: usize,
    delta: &OWFField<O>,
) -> Vec<OWFField<O>>
where
    O: OWFParameters,
{
    state
        .iter()
        .copied()
        .enumerate()
        .map(|(bit, value)| value + *delta * round_constant_bit(round, bit))
        .collect()
}

fn matrix_bit(round: usize, column: usize, row: usize) -> bool {
    ((RAIN_MATRIX[round][column * 8 + row / 64] >> (row % 64)) & 1) != 0
}

fn matrix_multiply_prover<O>(
    round: usize,
    state: &[CommittedBit<OWFField<O>>],
) -> Vec<CommittedBit<OWFField<O>>>
where
    O: OWFParameters,
{
    (0..RAIN_STATE_BITS)
        .map(|column| {
            let mut bit = CommittedBit::constant(0);
            for (row, value) in state.iter().copied().enumerate() {
                if matrix_bit(round, column, row) {
                    bit = bit.xor(value);
                }
            }
            bit
        })
        .collect()
}

fn matrix_multiply_verifier<O>(round: usize, state: &[OWFField<O>]) -> Vec<OWFField<O>>
where
    O: OWFParameters,
{
    (0..RAIN_STATE_BITS)
        .map(|column| {
            let mut bit = OWFField::<O>::ZERO;
            for (row, value) in state.iter().copied().enumerate() {
                if matrix_bit(round, column, row) {
                    bit += value;
                }
            }
            bit
        })
        .collect()
}

fn add_product_prover<O>(
    a0: &mut OWFField<O>,
    a1: &mut OWFField<O>,
    lhs: CommittedField<OWFField<O>>,
    rhs: CommittedField<OWFField<O>>,
    coeff: OWFField<O>,
) where
    O: OWFParameters,
{
    *a0 += coeff * lhs.tag * rhs.tag;
    *a1 += coeff * (lhs.key * rhs.tag + lhs.tag * rhs.key);
}

fn add_product_verifier<O>(
    eval: &mut OWFField<O>,
    lhs: OWFField<O>,
    rhs: OWFField<O>,
    coeff: OWFField<O>,
) where
    O: OWFParameters,
{
    *eval += coeff * lhs * rhs;
}

fn update_constraint_prover<O>(
    zk_hasher: &mut ZKProofHasher<OWFField<O>>,
    products: &[(usize, usize, OWFField<O>)],
    lhs: &[CommittedField<OWFField<O>>; RAIN_LIMBS],
    rhs: &[CommittedField<OWFField<O>>; RAIN_LIMBS],
) where
    O: OWFParameters,
{
    let mut a0 = OWFField::<O>::ZERO;
    let mut a1 = OWFField::<O>::ZERO;
    for &(lhs_idx, rhs_idx, coeff) in products {
        add_product_prover::<O>(&mut a0, &mut a1, lhs[lhs_idx], rhs[rhs_idx], coeff);
    }
    zk_hasher.update_quadratic_coefficients(&a0, &a1);
}

fn update_constraint_verifier<O>(
    zk_hasher: &mut ZKVerifyHasher<OWFField<O>>,
    products: &[(usize, usize, OWFField<O>)],
    lhs: &[OWFField<O>; RAIN_LIMBS],
    rhs: &[OWFField<O>; RAIN_LIMBS],
    constant: OWFField<O>,
) where
    O: OWFParameters,
{
    let mut eval = OWFField::<O>::ZERO;
    for &(lhs_idx, rhs_idx, coeff) in products {
        add_product_verifier::<O>(&mut eval, lhs[lhs_idx], rhs[rhs_idx], coeff);
    }
    eval += zk_hasher.delta_squared * constant;
    zk_hasher.update_quadratic_evaluation(&eval);
}

fn inverse_products<O>() -> [Vec<(usize, usize, OWFField<O>)>; RAIN_LIMBS]
where
    O: OWFParameters,
{
    let one = OWFField::<O>::ONE;
    let p = field_from_bit::<O>(RAIN_POLY_DEG2_BIT);
    let p_squared = p.square();

    [
        vec![
            (3, 0, one),
            (0, 3, one),
            (2, 1, one),
            (1, 2, one),
            (3, 2, p),
            (2, 3, p),
            (3, 3, one),
        ],
        vec![
            (2, 0, one),
            (0, 2, one),
            (1, 1, one),
            (3, 1, p),
            (1, 3, p),
            (2, 2, p),
            (3, 2, one),
            (2, 3, one),
            (3, 3, one + p_squared),
        ],
        vec![
            (1, 0, one),
            (0, 1, one),
            (3, 1, one),
            (1, 3, one),
            (2, 2, one),
            (3, 2, one),
            (2, 3, one),
            (3, 3, p),
        ],
        vec![
            (0, 0, one),
            (3, 1, one),
            (1, 3, one),
            (2, 2, one),
            (3, 3, p),
        ],
    ]
}

fn add_inverse_constraints_prover<O>(
    zk_hasher: &mut ZKProofHasher<OWFField<O>>,
    input: &[CommittedField<OWFField<O>>; RAIN_LIMBS],
    inverse: &[CommittedField<OWFField<O>>; RAIN_LIMBS],
) where
    O: OWFParameters,
{
    let products = inverse_products::<O>();
    for product in products {
        update_constraint_prover::<O>(zk_hasher, product.as_slice(), input, inverse);
    }
}

fn add_inverse_constraints_verifier<O>(
    zk_hasher: &mut ZKVerifyHasher<OWFField<O>>,
    input: &[OWFField<O>; RAIN_LIMBS],
    inverse: &[OWFField<O>; RAIN_LIMBS],
) where
    O: OWFParameters,
{
    let products = inverse_products::<O>();
    let constants = [
        OWFField::<O>::ZERO,
        OWFField::<O>::ZERO,
        OWFField::<O>::ZERO,
        OWFField::<O>::ONE,
    ];
    for (product, constant) in products.into_iter().zip(constants) {
        update_constraint_verifier::<O>(zk_hasher, product.as_slice(), input, inverse, constant);
    }
}

fn add_output_constraint_prover<O>(
    zk_hasher: &mut ZKProofHasher<OWFField<O>>,
    output_limb: CommittedField<OWFField<O>>,
) where
    O: OWFParameters,
{
    zk_hasher.update_quadratic_coefficients(&OWFField::<O>::ZERO, &output_limb.tag);
}

fn add_output_constraint_verifier<O>(
    zk_hasher: &mut ZKVerifyHasher<OWFField<O>>,
    output_limb: OWFField<O>,
    public_output: &[u8],
) where
    O: OWFParameters,
{
    let expected = field_from_limb_bytes::<O>(public_output);
    let eval = zk_hasher.delta * output_limb + zk_hasher.delta_squared * expected;
    zk_hasher.update_quadratic_evaluation(&eval);
}

pub(crate) fn rainhash512_padded<O>(t0: &[u8], t1: &[u8], output: &mut [u8])
where
    O: OWFParameters,
{
    debug_assert_eq!(t0.len(), RAIN_LIMB_BYTES);
    debug_assert_eq!(t1.len(), RAIN_LIMB_BYTES);
    debug_assert_eq!(output.len(), RAIN_LIMB_BYTES);

    let mut input = [0xffu8; RAIN_STATE_BYTES];
    input[..RAIN_LIMB_BYTES].copy_from_slice(t0);
    input[RAIN_LIMB_BYTES..2 * RAIN_LIMB_BYTES].copy_from_slice(t1);

    let full_output = rainhash512_full::<O>(&input);
    output.copy_from_slice(&full_output[..RAIN_LIMB_BYTES]);
}

pub(crate) fn rainhash512_extendedwitness_into<O>(t0: &[u8], t1: &[u8], witness: &mut [u8])
where
    O: OWFParameters,
{
    debug_assert_eq!(t0.len(), RAIN_LIMB_BYTES);
    debug_assert_eq!(t1.len(), RAIN_LIMB_BYTES);
    debug_assert_eq!(witness.len(), RAIN_WITNESS_BYTES);

    witness[..RAIN_LIMB_BYTES].copy_from_slice(t0);
    witness[RAIN_LIMB_BYTES..2 * RAIN_LIMB_BYTES].copy_from_slice(t1);

    let mut state_bytes = [0xffu8; RAIN_STATE_BYTES];
    state_bytes[..RAIN_LIMB_BYTES].copy_from_slice(t0);
    state_bytes[RAIN_LIMB_BYTES..2 * RAIN_LIMB_BYTES].copy_from_slice(t1);
    let mut state = words_from_bytes(&state_bytes);

    for round in 0..RAIN_ROUNDS {
        xor_round_constant(&mut state, round);
        let inverse = gf512_inverse::<O>(limbs_from_words::<O>(state));
        let inverse_words = words_from_limbs::<O>(inverse);

        let witness_offset = RAIN_SECRET_BYTES + round * RAIN_STATE_BYTES;
        bytes_from_words(
            inverse_words,
            &mut witness[witness_offset..witness_offset + RAIN_STATE_BYTES],
        );

        state = matrix_multiply_words(round, inverse_words);
    }
}

pub(crate) fn rainhash_constraints_prover<O>(
    zk_hasher: &mut ZKProofHasher<OWFField<O>>,
    w: &[u8],
    v: &[OWFField<O>],
    _output: &[u8],
) where
    O: OWFParameters,
{
    debug_assert_eq!(w.len(), RAIN_WITNESS_BYTES);
    debug_assert_eq!(v.len(), RAIN_WITNESS_BITS);

    let initial_state = initial_state_prover::<O>(w, v);
    let mut state = initial_state.clone();
    for round in 0..RAIN_ROUNDS {
        let input = add_round_constant_prover::<O>(&state, round);
        let inverse = round_witness_bits_prover::<O>(w, v, round);
        add_inverse_constraints_prover::<O>(
            zk_hasher,
            &limbs_from_bits_prover::<O>(&input),
            &limbs_from_bits_prover::<O>(&inverse),
        );
        state = matrix_multiply_prover::<O>(round, &inverse);
    }

    let output_bits: Vec<_> = state[..RAIN_LIMB_BITS]
        .iter()
        .copied()
        .zip(initial_state[..RAIN_LIMB_BITS].iter().copied())
        .map(|(lhs, rhs)| lhs.xor(rhs))
        .collect();
    add_output_constraint_prover::<O>(zk_hasher, combine_bits_prover::<O>(&output_bits));

    zk_hasher.advance_a2_by_zeros((RAIN_ROUNDS * RAIN_LIMBS + 1) as u64);
}

pub(crate) fn rainhash_constraints_verifier<O>(
    zk_hasher: &mut ZKVerifyHasher<OWFField<O>>,
    q: &[OWFField<O>],
    delta: &OWFField<O>,
    output: &[u8],
) where
    O: OWFParameters,
{
    debug_assert_eq!(q.len(), RAIN_WITNESS_BITS);
    debug_assert_eq!(output.len(), RAIN_LIMB_BYTES);

    let initial_state = initial_state_verifier::<O>(q, delta);
    let mut state = initial_state.clone();
    for round in 0..RAIN_ROUNDS {
        let input = add_round_constant_verifier::<O>(&state, round, delta);
        let inverse = round_witness_bits_verifier::<O>(q, round);
        add_inverse_constraints_verifier::<O>(
            zk_hasher,
            &limbs_from_bits_verifier::<O>(&input),
            &limbs_from_bits_verifier::<O>(&inverse),
        );
        state = matrix_multiply_verifier::<O>(round, &inverse);
    }

    let output_bits: Vec<_> = state[..RAIN_LIMB_BITS]
        .iter()
        .copied()
        .zip(initial_state[..RAIN_LIMB_BITS].iter().copied())
        .map(|(lhs, rhs)| lhs + rhs)
        .collect();
    add_output_constraint_verifier::<O>(
        zk_hasher,
        combine_bits_verifier::<O>(&output_bits),
        output,
    );
}

fn rainhash512_full<O>(input: &[u8; RAIN_STATE_BYTES]) -> [u8; RAIN_STATE_BYTES]
where
    O: OWFParameters,
{
    let input_words = words_from_bytes(input);
    let mut state = input_words;

    for round in 0..RAIN_ROUNDS {
        xor_round_constant(&mut state, round);
        let inverse = gf512_inverse::<O>(limbs_from_words::<O>(state));
        state = matrix_multiply_words(round, words_from_limbs::<O>(inverse));
    }

    for (state_word, input_word) in state.iter_mut().zip(input_words) {
        *state_word ^= input_word;
    }

    let mut output = [0u8; RAIN_STATE_BYTES];
    bytes_from_words(state, &mut output);
    output
}

fn words_from_bytes(input: &[u8]) -> [u64; 8] {
    debug_assert_eq!(input.len(), RAIN_STATE_BYTES);
    core::array::from_fn(|idx| {
        let start = idx * 8;
        u64::from_le_bytes(input[start..start + 8].try_into().unwrap())
    })
}

fn bytes_from_words(words: [u64; 8], output: &mut [u8]) {
    debug_assert_eq!(output.len(), RAIN_STATE_BYTES);
    for (chunk, word) in output.chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
}

fn limbs_from_words<O>(words: [u64; 8]) -> [OWFField<O>; RAIN_LIMBS]
where
    O: OWFParameters,
{
    core::array::from_fn(|idx| {
        let mut bytes = [0u8; RAIN_LIMB_BYTES];
        bytes[..8].copy_from_slice(&words[2 * idx].to_le_bytes());
        bytes[8..].copy_from_slice(&words[2 * idx + 1].to_le_bytes());
        field_from_limb_bytes::<O>(&bytes)
    })
}

fn words_from_limbs<O>(limbs: [OWFField<O>; RAIN_LIMBS]) -> [u64; 8]
where
    O: OWFParameters,
{
    let mut words = [0u64; 8];
    for (idx, limb) in limbs.into_iter().enumerate() {
        let bytes = field_to_limb_bytes::<O>(limb);
        words[2 * idx] = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        words[2 * idx + 1] = u64::from_le_bytes(bytes[8..].try_into().unwrap());
    }
    words
}

fn xor_round_constant(state: &mut [u64; 8], round: usize) {
    for (lhs, rhs) in state.iter_mut().zip(RAIN_ROUND_CONSTANTS[round]) {
        *lhs ^= rhs;
    }
}

fn matrix_multiply_words(round: usize, state: [u64; 8]) -> [u64; 8] {
    let mut result = [0u64; 8];
    for column in 0..RAIN_STATE_BITS {
        let matrix_column = &RAIN_MATRIX[round][column * 8..(column + 1) * 8];
        let parity = state
            .iter()
            .zip(matrix_column)
            .fold(0u32, |acc, (lhs, rhs)| acc ^ (lhs & rhs).count_ones())
            & 1;
        result[column / 64] |= u64::from(parity) << (column % 64);
    }
    result
}

fn gf512_mul<O>(
    lhs: [OWFField<O>; RAIN_LIMBS],
    rhs: [OWFField<O>; RAIN_LIMBS],
) -> [OWFField<O>; RAIN_LIMBS]
where
    O: OWFParameters,
{
    let p = field_from_bit::<O>(RAIN_POLY_DEG2_BIT);
    let p_squared = p.square();

    let lhs3_rhs3 = lhs[3] * rhs[3];

    [
        lhs[0] * rhs[0] + lhs[3] * rhs[1] + lhs[1] * rhs[3] + lhs[2] * rhs[2] + lhs3_rhs3 * p,
        lhs[1] * rhs[0]
            + lhs[0] * rhs[1]
            + lhs[3] * rhs[1]
            + lhs[1] * rhs[3]
            + lhs[2] * rhs[2]
            + lhs[3] * rhs[2]
            + lhs[2] * rhs[3]
            + lhs3_rhs3 * p,
        lhs[2] * rhs[0]
            + lhs[0] * rhs[2]
            + lhs[1] * rhs[1]
            + (lhs[3] * rhs[1] + lhs[1] * rhs[3] + lhs[2] * rhs[2]) * p
            + lhs[3] * rhs[2]
            + lhs[2] * rhs[3]
            + lhs3_rhs3
            + lhs3_rhs3 * p_squared,
        lhs[3] * rhs[0]
            + lhs[0] * rhs[3]
            + lhs[2] * rhs[1]
            + lhs[1] * rhs[2]
            + (lhs[3] * rhs[2] + lhs[2] * rhs[3]) * p
            + lhs3_rhs3,
    ]
}

fn gf512_square<O>(value: [OWFField<O>; RAIN_LIMBS]) -> [OWFField<O>; RAIN_LIMBS]
where
    O: OWFParameters,
{
    gf512_mul::<O>(value, value)
}

fn gf512_inverse<O>(value: [OWFField<O>; RAIN_LIMBS]) -> [OWFField<O>; RAIN_LIMBS]
where
    O: OWFParameters,
{
    const U: [usize; 13] = [1, 2, 3, 4, 7, 14, 21, 42, 63, 126, 252, 259, 511];
    const Q_INDEX: [usize; 12] = [0, 0, 0, 2, 4, 4, 6, 6, 8, 9, 4, 10];

    let zero = [OWFField::<O>::ZERO; RAIN_LIMBS];
    let mut powers = [zero; 13];
    powers[0] = value;

    for idx in 1..U.len() {
        let q_idx = Q_INDEX[idx - 1];
        let mut b_p = powers[idx - 1];
        let b_q = powers[q_idx];
        for _ in 0..U[q_idx] {
            b_p = gf512_square::<O>(b_p);
        }
        powers[idx] = gf512_mul::<O>(b_p, b_q);
    }

    gf512_square::<O>(powers[U.len() - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        fields::GF128,
        instance_hiding::OWFInstanceHidingRainHash128,
        parameter::{BaseParameters, BaseParams128, OWFParameters},
        universal_hashing::ZKHasherInit,
        utils::get_bit,
    };
    use generic_array::typenum::Unsigned;

    type O = OWFInstanceHidingRainHash128;

    #[test]
    fn rainhash512_padded_known_answer() {
        let t0 = GenericArray::from_array([0u8; 16]);
        let t1 = GenericArray::from_array([0u8; 16]);
        let mut output = GenericArray::<u8, <O as OWFParameters>::OutputSize>::default();
        rainhash512_padded::<O>(&t0, &t1, &mut output);
        assert_eq!(
            output.as_slice(),
            &[
                0x38, 0xd7, 0x36, 0x05, 0x7b, 0x76, 0x95, 0x78, 0x01, 0xf4, 0x99, 0x46, 0x2e, 0x3a,
                0x0d, 0xc3,
            ]
        );
    }

    #[test]
    fn rainhash_extended_witness_matches_evaluation() {
        let t0 = GenericArray::<u8, <O as OWFParameters>::LambdaBytes>::from_iter(
            (0..16).map(|idx| (idx * 3 + 1) as u8),
        );
        let t1 = GenericArray::<u8, <O as OWFParameters>::LambdaBytes>::from_iter(
            (0..16).map(|idx| (idx * 5 + 7) as u8),
        );
        let mut output = GenericArray::<u8, <O as OWFParameters>::OutputSize>::default();
        rainhash512_padded::<O>(&t0, &t1, &mut output);

        let mut witness = [0u8; RAIN_WITNESS_BYTES];
        rainhash512_extendedwitness_into::<O>(&t0, &t1, &mut witness);
        assert_eq!(&witness[..16], t0.as_slice());
        assert_eq!(&witness[16..32], t1.as_slice());

        let mut input = [0xffu8; RAIN_STATE_BYTES];
        input[..16].copy_from_slice(t0.as_slice());
        input[16..32].copy_from_slice(t1.as_slice());
        let mut state = words_from_bytes(&input);
        for round in 0..RAIN_ROUNDS {
            let witness_offset = RAIN_SECRET_BYTES + round * RAIN_STATE_BYTES;
            xor_round_constant(&mut state, round);
            let expected_inverse = gf512_inverse::<O>(limbs_from_words::<O>(state));
            let actual_inverse =
                words_from_bytes(&witness[witness_offset..witness_offset + RAIN_STATE_BYTES]);
            assert_eq!(actual_inverse, words_from_limbs::<O>(expected_inverse));
            state = matrix_multiply_words(round, actual_inverse);
        }
    }

    #[test]
    fn rainhash_constraints_accept_and_reject() {
        let t0 = GenericArray::<u8, <O as OWFParameters>::LambdaBytes>::from_iter(
            (0..16).map(|idx| (idx * 7 + 11) as u8),
        );
        let t1 = GenericArray::<u8, <O as OWFParameters>::LambdaBytes>::from_iter(
            (0..16).map(|idx| (idx * 13 + 3) as u8),
        );
        let mut output = GenericArray::<u8, <O as OWFParameters>::OutputSize>::default();
        rainhash512_padded::<O>(&t0, &t1, &mut output);

        let mut witness = [0u8; RAIN_WITNESS_BYTES];
        rainhash512_extendedwitness_into::<O>(&t0, &t1, &mut witness);
        let tags = vec![OWFField::<O>::ZERO; RAIN_WITNESS_BITS];
        let chall = GenericArray::from_iter(
            (0..<<O as OWFParameters>::BaseParams as BaseParameters>::Chall::USIZE)
                .map(|idx| (idx * 19 + 9) as u8),
        );
        let chall3 = GenericArray::<u8, <O as OWFParameters>::LambdaBytes>::from_iter(
            (0..<O as OWFParameters>::LambdaBytes::USIZE).map(|idx| (idx * 17 + 5) as u8),
        );
        let delta = OWFField::<O>::from(chall3.as_slice());

        let mut prover =
            <BaseParams128<GF128> as BaseParameters>::ZKHasher::new_zk_proof_hasher(&chall);
        rainhash_constraints_prover::<O>(&mut prover, &witness, &tags, output.as_slice());
        let (a0_t, a1_t, a2_t) = prover.finalize(
            &OWFField::<O>::ZERO,
            &OWFField::<O>::ZERO,
            &OWFField::<O>::ZERO,
        );

        let q: Vec<_> = tags
            .iter()
            .zip((0..RAIN_WITNESS_BITS).map(|idx| get_bit(&witness, idx)))
            .map(|(tag, bit)| *tag + delta * bit)
            .collect();
        let mut verifier =
            <BaseParams128<GF128> as BaseParameters>::ZKHasher::new_zk_verify_hasher(&chall, delta);
        rainhash_constraints_verifier::<O>(&mut verifier, &q, &delta, output.as_slice());
        let verified =
            verifier.finalize(&OWFField::<O>::ZERO) - a1_t * delta - delta.square() * a2_t;
        assert_eq!(verified.as_bytes(), a0_t.as_bytes());

        let mut bad_witness = witness;
        bad_witness[0] ^= 1;
        let bad_q: Vec<_> = tags
            .iter()
            .zip((0..RAIN_WITNESS_BITS).map(|idx| get_bit(&bad_witness, idx)))
            .map(|(tag, bit)| *tag + delta * bit)
            .collect();
        let mut verifier =
            <BaseParams128<GF128> as BaseParameters>::ZKHasher::new_zk_verify_hasher(&chall, delta);
        rainhash_constraints_verifier::<O>(&mut verifier, &bad_q, &delta, output.as_slice());
        let verified =
            verifier.finalize(&OWFField::<O>::ZERO) - a1_t * delta - delta.square() * a2_t;
        assert_ne!(verified.as_bytes(), a0_t.as_bytes());

        let mut bad_witness = witness;
        bad_witness[16] ^= 1;
        let bad_q: Vec<_> = tags
            .iter()
            .zip((0..RAIN_WITNESS_BITS).map(|idx| get_bit(&bad_witness, idx)))
            .map(|(tag, bit)| *tag + delta * bit)
            .collect();
        let mut verifier =
            <BaseParams128<GF128> as BaseParameters>::ZKHasher::new_zk_verify_hasher(&chall, delta);
        rainhash_constraints_verifier::<O>(&mut verifier, &bad_q, &delta, output.as_slice());
        let verified =
            verifier.finalize(&OWFField::<O>::ZERO) - a1_t * delta - delta.square() * a2_t;
        assert_ne!(verified.as_bytes(), a0_t.as_bytes());

        let mut bad_output = output;
        bad_output[0] ^= 1;
        let mut verifier =
            <BaseParams128<GF128> as BaseParameters>::ZKHasher::new_zk_verify_hasher(&chall, delta);
        rainhash_constraints_verifier::<O>(&mut verifier, &q, &delta, bad_output.as_slice());
        let verified =
            verifier.finalize(&OWFField::<O>::ZERO) - a1_t * delta - delta.square() * a2_t;
        assert_ne!(verified.as_bytes(), a0_t.as_bytes());
    }
}
