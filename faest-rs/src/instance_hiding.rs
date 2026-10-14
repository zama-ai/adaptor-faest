#[cfg(not(feature = "std"))]
use alloc::boxed::Box;

use ::aes::{
    Aes128Enc,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray as GenericArray_AES},
};
use generic_array::{
    GenericArray,
    typenum::{Prod, Sum, U1, U2, U3, U7, U8, U16, U32, U128, U448, U512, Unsigned},
};
use rand_core::RngCore;

use crate::{
    fields::{GF128, Square, SumPoly},
    internal_keys::{PublicKey, SecretKey},
    parameter::{
        BaseParameters, BaseParams128, LHatBytes, OWF128, OWFField, OWFParameters, OWFSHAKE128,
        QSProof, Witness,
    },
    prover::owf_constraints::aes_secret_output_constraints as aes_secret_output_constraints_prover,
    rainhash::{
        rainhash_constraints_prover, rainhash_constraints_verifier,
        rainhash512_extendedwitness_into, rainhash512_padded,
    },
    shake::{
        shake_constraints_prover, shake_constraints_verifier, shake_evaluate_owf,
        shake_extendedwitness_into,
    },
    universal_hashing::{ZKHasherInit, ZKProofHasher, ZKVerifyHasher},
    verifier::{
        VoleCommitsRef,
        owf_constraints::aes_secret_output_constraints as aes_secret_output_constraints_verifier,
    },
    witness::aes_extendedwitness,
    zk_constraints::{CstrntsVal, reshape_and_to_field},
};

const AES_ZERO_INPUT: [u8; 16] = [0u8; 16];

/// SHAKE-backed OWF parameters for the 128-bit instance-hiding relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OWFInstanceHiding128;

/// RainHash-backed OWF parameters for the 128-bit instance-hiding relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OWFInstanceHidingRainHash128;

/// Hash backend used by the composed AES-plus-mask instance-hiding relation.
pub trait InstanceHidingOWF:
    OWFParameters<
        BaseParams = BaseParams128<GF128>,
        InputSize = U16,
        OutputSize = U16,
        B = U16,
        Lambda = U128,
        LambdaBytes = U16,
        LambdaBytesTimes2 = U32,
    > + Sized
{
    /// Compute the masking hash output for the hidden mask pair `(t0, t1)`.
    fn hash_masking_value(
        t0: &GenericArray<u8, Self::LambdaBytes>,
        t1: &GenericArray<u8, Self::LambdaBytes>,
        h: &mut GenericArray<u8, Self::OutputSize>,
    );

    /// Write the masking hash witness for `(t0, t1)` into `witness`.
    fn hash_extendedwitness_into(
        t0: &GenericArray<u8, Self::LambdaBytes>,
        t1: &GenericArray<u8, Self::LambdaBytes>,
        witness: &mut [u8],
    );
}

pub(crate) trait InstanceHidingConstraintBackend: InstanceHidingOWF {
    fn hash_constraints_prover(
        zk_hasher: &mut ZKProofHasher<OWFField<Self>>,
        w: &[u8],
        v: &[OWFField<Self>],
        output: &[u8],
    );

    fn hash_constraints_verifier(
        zk_hasher: &mut ZKVerifyHasher<OWFField<Self>>,
        q: &[OWFField<Self>],
        delta: &OWFField<Self>,
        output: &[u8],
    );
}

/// Compute `AES-128_y(0^128)`.
///
/// The zero AES input is fixed by this relation. The public FAEST OWF input is
/// not used as an AES plaintext; instead it masks the AES output below.
fn aes_y_zero(y: &[u8], output: &mut [u8; 16]) {
    let aes = Aes128Enc::new(GenericArray_AES::from_slice(y));
    aes.encrypt_block_b2b(
        GenericArray_AES::from_slice(&AES_ZERO_INPUT),
        GenericArray_AES::from_mut_slice(output),
    );
}

/// Compute the ordinary hidden instance `Y = AES-128_y(0^128)`.
pub fn instance_hiding_base_instance<O>(
    y: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
) -> GenericArray<u8, <O as OWFParameters>::InputSize>
where
    O: InstanceHidingOWF,
{
    let mut y_prime = [0u8; 16];
    aes_y_zero(y, &mut y_prime);
    GenericArray::from_array(y_prime)
}

/// Build the instance-hiding public key `pk = (Y xor t0, H(t0, t1))`.
pub fn instance_hiding_public_key<O>(
    y: &GenericArray<u8, <O as OWFParameters>::InputSize>,
    t0: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
    t1: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
) -> PublicKey<O>
where
    O: InstanceHidingOWF,
{
    let owf_input = GenericArray::from_iter(y.iter().zip(t0.iter()).map(|(lhs, rhs)| lhs ^ rhs));
    let mut owf_output = GenericArray::default();
    O::hash_masking_value(t0, t1, &mut owf_output);

    PublicKey {
        owf_input,
        owf_output,
    }
}

/// Public key plus precomputed witness for a caller-supplied `(y, t0, t1)`.
///
/// This bundle intentionally does not expose a `SecretKey<OWFInstanceHiding128>`:
/// normal FAEST keygen/signing is unsupported for this adaptor-only relation.
pub struct InstanceHidingProvingKey<O: InstanceHidingOWF = OWFInstanceHidingRainHash128> {
    /// Public key `Y_ex = (AES_y(0^128) xor t0, H(t0, t1))`.
    pub public_key: PublicKey<O>,
    /// Extended witness for `(y, t0, t1)`.
    pub witness: Witness<O>,
}

/// Materialize the QuickSilver extended witness for the instance-hiding
/// relation given `(y, t0, t1)`.
///
/// The layout is `AESWitness(y, 0^128) || HashWitness(t0, t1)`.
pub fn instance_hiding_extendwitness<O>(
    y: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
    t0: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
    t1: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
) -> Witness<O>
where
    O: InstanceHidingOWF,
{
    let aes_witness = aes_extendedwitness::<OWF128>(y, GenericArray::from_slice(&AES_ZERO_INPUT));

    let mut witness = GenericArray::default_boxed();
    let aes_witness_len = <OWF128 as OWFParameters>::LBytes::USIZE;
    witness[..aes_witness_len].copy_from_slice(&aes_witness);

    O::hash_extendedwitness_into(t0, t1, &mut witness[aes_witness_len..]);
    witness
}

/// Build an instance-hiding proving key for caller-supplied `(y, t0, t1)`.
///
/// The returned public key and witness must be used together by composed
/// protocols such as the adaptor signature. A normal FAEST
/// `SecretKey<OWFInstanceHiding128>` cannot represent an arbitrary `t1`,
/// so the standard FAEST keygen/signing path is intentionally unsupported.
pub fn instance_hiding_proving_key<O>(
    y: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
    t0: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
    t1: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
) -> Result<InstanceHidingProvingKey<O>, crate::Error>
where
    O: InstanceHidingOWF,
{
    // Match the global SecretKey invariant enforced by OWFParameters::keygen_with_rng
    // and SecretKey::try_from: FAEST rejects OWF keys whose low two bits are both set.
    if y[0] & 0b11 == 0b11 {
        return Err(crate::Error::new());
    }

    let base_instance = instance_hiding_base_instance::<O>(y);
    let public_key = instance_hiding_public_key::<O>(&base_instance, t0, t1);
    let witness = instance_hiding_extendwitness::<O>(y, t0, t1);

    Ok(InstanceHidingProvingKey {
        public_key,
        witness,
    })
}

/// Produce QuickSilver proof terms for the 128-bit instance-hiding relation.
///
/// Public instance:
///
/// `(public_y, h) = (pk.owf_input, pk.owf_output)`.
///
/// Witness:
///
/// `(y, t0, t1)`, encoded as the concatenation of an AES-128 extended witness
/// for secret key `y` and fixed plaintext `0^128`, followed by a SHAKE
/// extended witness for secret input `t0 || t1` and empty public input.
///
/// Enforced relation:
///
/// `AES-128_y(0^128) XOR t0 = public_y`
/// `SHAKE256(t0 || t1)[..16] = h`
///
/// The AES part uses the "secret output" constraint variant: the AES output is
/// not public directly, but is constrained to equal `public_y XOR t0`. The
/// SHAKE part constrains the committed `t0 || t1` bits to hash to `h`, while
/// the AES part binds its secret output to the first SHAKE block `t0`.
fn prove<O>(
    w: &GenericArray<u8, <O as OWFParameters>::LBytes>,
    u: &GenericArray<u8, <O as OWFParameters>::LambdaBytesTimes2>,
    gv: CstrntsVal<O>,
    pk: &PublicKey<O>,
    chall: &GenericArray<u8, <<O as OWFParameters>::BaseParams as BaseParameters>::Chall>,
) -> QSProof<O>
where
    O: InstanceHidingConstraintBackend,
{
    let v = reshape_and_to_field::<O>(gv);
    let mut zk_hasher =
        <<O as OWFParameters>::BaseParams as BaseParameters>::ZKHasher::new_zk_proof_hasher(chall);

    let aes_witness_len = <OWF128 as OWFParameters>::LBytes::USIZE;
    let aes_bits = <OWF128 as OWFParameters>::L::USIZE;
    let lambda_bytes = <O as OWFParameters>::LambdaBytes::USIZE;
    let lambda_bits = <O as OWFParameters>::Lambda::USIZE;
    let hash_bits = <O as OWFParameters>::L::USIZE - aes_bits;

    let aes_w = &w[..aes_witness_len];
    let hash_w = &w[aes_witness_len..];
    let aes_v = &v[..aes_bits];
    let hash_v = &v[aes_bits..aes_bits + hash_bits];

    let public_y = GenericArray::from_slice(pk.owf_input.as_slice());
    // The AES "secret output" is `t0`, the first λ bytes of the hash half.
    let t0 = GenericArray::from_slice(&hash_w[..lambda_bytes]);
    let t0_v = &hash_v[..lambda_bits];

    aes_secret_output_constraints_prover::<O>(
        &mut zk_hasher,
        aes_w,
        aes_v,
        GenericArray::from_slice(&AES_ZERO_INPUT),
        public_y,
        t0,
        t0_v,
    );
    O::hash_constraints_prover(&mut zk_hasher, hash_w, hash_v, pk.owf_output.as_slice());

    let u0_star = OWFField::<O>::sum_poly_bits(&u[..<O as OWFParameters>::LambdaBytes::USIZE]);
    let u1_star = OWFField::<O>::sum_poly_bits(&u[<O as OWFParameters>::LambdaBytes::USIZE..]);
    let v0_star = OWFField::<O>::sum_poly(
        &v[<O as OWFParameters>::L::USIZE
            ..<O as OWFParameters>::L::USIZE + <O as OWFParameters>::Lambda::USIZE],
    );
    let v1_star = OWFField::<O>::sum_poly(
        &v[<O as OWFParameters>::L::USIZE + <O as OWFParameters>::Lambda::USIZE..],
    );
    zk_hasher.finalize(&v0_star, &(u0_star + v1_star), &u1_star)
}

/// Recompute the verifier-side QuickSilver value for instance hiding.
///
/// The verifier reconstructs VOLE commitments from `q`, unmasks them with `d`
/// and `delta`, then splits the committed witness into the AES and SHAKE
/// sections. It verifies the two constraints against the same public instance:
///
/// `AES-128_y(0^128)` is checked as a secret output masked by `public_y`, using
/// the committed first `lambda` bits of the SHAKE witness as `t0`; and the
/// SHAKE constraints check that committed `t0 || t1`, with empty public input,
/// hashes to `pk.owf_output`.
///
/// The returned field element is the reconstructed `a0` term after subtracting
/// `a1_tilde * delta` and `a2_tilde * delta^2`, matching the v2 verifier flow.
fn verify<O>(
    q: CstrntsVal<O>,
    d: &GenericArray<u8, <O as OWFParameters>::LBytes>,
    pk: &PublicKey<O>,
    chall_2: &GenericArray<u8, <<O as OWFParameters>::BaseParams as BaseParameters>::Chall>,
    chall_3: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
    a1_tilde: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
    a2_tilde: &GenericArray<u8, <O as OWFParameters>::LambdaBytes>,
) -> OWFField<O>
where
    O: InstanceHidingConstraintBackend,
{
    let delta = OWFField::<O>::from(chall_3.as_slice());
    let mut q = reshape_and_to_field::<O>(q);
    for (i, q_i) in q
        .iter_mut()
        .take(<O as OWFParameters>::L::USIZE)
        .enumerate()
    {
        if crate::utils::get_bit(d, i) != 0 {
            *q_i += delta;
        }
    }

    let mut zk_hasher =
        <<O as OWFParameters>::BaseParams as BaseParameters>::ZKHasher::new_zk_verify_hasher(
            chall_2, delta,
        );

    let aes_bits = <OWF128 as OWFParameters>::L::USIZE;
    let lambda_bits = <O as OWFParameters>::Lambda::USIZE;
    let hash_bits = <O as OWFParameters>::L::USIZE - aes_bits;
    let hash_q = &q[aes_bits..aes_bits + hash_bits];
    // The AES "secret output" check binds the first λ committed SHAKE bits
    // (`t0`) to `Y_ex`. `t1` lives in the next λ committed bits but is not
    // referenced by the AES constraint.
    let t0_q = &hash_q[..lambda_bits];

    let public_y = GenericArray::from_slice(pk.owf_input.as_slice());
    aes_secret_output_constraints_verifier::<O>(
        &mut zk_hasher,
        VoleCommitsRef {
            scalars: GenericArray::from_slice(&q[..<O as OWFParameters>::L::USIZE]),
            delta: &delta,
        },
        GenericArray::from_slice(&AES_ZERO_INPUT),
        public_y,
        t0_q,
        &delta,
    );
    O::hash_constraints_verifier(&mut zk_hasher, hash_q, &delta, pk.owf_output.as_slice());

    let q0_star = OWFField::<O>::sum_poly(
        &q[<O as OWFParameters>::L::USIZE
            ..<O as OWFParameters>::L::USIZE + <O as OWFParameters>::Lambda::USIZE],
    );
    let q1_star = OWFField::<O>::sum_poly(
        &q[<O as OWFParameters>::L::USIZE + <O as OWFParameters>::Lambda::USIZE
            ..<O as OWFParameters>::L::USIZE + <O as OWFParameters>::Lambda::USIZE * 2],
    );
    let q_star = delta * q1_star + q0_star;
    let q_tilde = zk_hasher.finalize(&q_star);

    q_tilde
        - delta * OWFField::<O>::from(a1_tilde.as_slice())
        - delta.square() * OWFField::<O>::from(a2_tilde.as_slice())
}

impl InstanceHidingOWF for OWFInstanceHiding128 {
    fn hash_masking_value(
        t0: &GenericArray<u8, Self::LambdaBytes>,
        t1: &GenericArray<u8, Self::LambdaBytes>,
        h: &mut GenericArray<u8, Self::OutputSize>,
    ) {
        shake_evaluate_owf(t1.as_slice(), t0.as_slice(), h.as_mut_slice());
    }

    fn hash_extendedwitness_into(
        t0: &GenericArray<u8, Self::LambdaBytes>,
        t1: &GenericArray<u8, Self::LambdaBytes>,
        witness: &mut [u8],
    ) {
        let lambda_bytes = Self::LambdaBytes::USIZE;
        let mut secret = GenericArray::<u8, Self::LambdaBytesTimes2>::default();
        secret[..lambda_bytes].copy_from_slice(t0.as_slice());
        secret[lambda_bytes..].copy_from_slice(t1.as_slice());
        shake_extendedwitness_into(secret.as_slice(), &[], witness);
    }
}

impl InstanceHidingConstraintBackend for OWFInstanceHiding128 {
    fn hash_constraints_prover(
        zk_hasher: &mut ZKProofHasher<OWFField<Self>>,
        w: &[u8],
        v: &[OWFField<Self>],
        _output: &[u8],
    ) {
        shake_constraints_prover::<Self>(zk_hasher, w, v, &[], 2 * Self::Lambda::USIZE);
    }

    fn hash_constraints_verifier(
        zk_hasher: &mut ZKVerifyHasher<OWFField<Self>>,
        q: &[OWFField<Self>],
        delta: &OWFField<Self>,
        output: &[u8],
    ) {
        shake_constraints_verifier::<Self>(
            zk_hasher,
            q,
            delta,
            &[],
            output,
            2 * Self::Lambda::USIZE,
        );
    }
}

impl InstanceHidingOWF for OWFInstanceHidingRainHash128 {
    fn hash_masking_value(
        t0: &GenericArray<u8, Self::LambdaBytes>,
        t1: &GenericArray<u8, Self::LambdaBytes>,
        h: &mut GenericArray<u8, Self::OutputSize>,
    ) {
        rainhash512_padded::<Self>(t0.as_slice(), t1.as_slice(), h.as_mut_slice());
    }

    fn hash_extendedwitness_into(
        t0: &GenericArray<u8, Self::LambdaBytes>,
        t1: &GenericArray<u8, Self::LambdaBytes>,
        witness: &mut [u8],
    ) {
        rainhash512_extendedwitness_into::<Self>(t0.as_slice(), t1.as_slice(), witness);
    }
}

impl InstanceHidingConstraintBackend for OWFInstanceHidingRainHash128 {
    fn hash_constraints_prover(
        zk_hasher: &mut ZKProofHasher<OWFField<Self>>,
        w: &[u8],
        v: &[OWFField<Self>],
        output: &[u8],
    ) {
        rainhash_constraints_prover::<Self>(zk_hasher, w, v, output);
    }

    fn hash_constraints_verifier(
        zk_hasher: &mut ZKVerifyHasher<OWFField<Self>>,
        q: &[OWFField<Self>],
        delta: &OWFField<Self>,
        output: &[u8],
    ) {
        rainhash_constraints_verifier::<Self>(zk_hasher, q, delta, output);
    }
}

impl OWFParameters for OWFInstanceHiding128 {
    type BaseParams = BaseParams128<GF128>;
    type InputSize = U16;
    type OutputSize = U16;

    type B = U16;
    type Lambda = U128;
    type LambdaBytes = U16;
    type LambdaBytesTimes2 = Prod<Self::LambdaBytes, U2>;
    // SHAKE part now commits 2λ secret bits (`t0 || t1`) instead of one λ
    // block, so the witness gains an extra `LambdaBytes` between the AES
    // half and the keccak round states. `<OWFSHAKE128>::LBytes` already
    // accounts for the first λ secret bytes plus the round states, so we
    // add one more `LambdaBytes` for the `t1` slot.
    type LBytes = Sum<
        <OWF128 as OWFParameters>::LBytes,
        Sum<Self::LambdaBytes, <OWFSHAKE128 as OWFParameters>::LBytes>,
    >;
    type L =
        Sum<<OWF128 as OWFParameters>::L, Sum<Self::Lambda, <OWFSHAKE128 as OWFParameters>::L>>;
    type LHatBytes = LHatBytes<Self::LBytes, Self::LambdaBytes, Self::B>;
    type LProdLambdaBytes = Sum<Self::LambdaBytesTimes2, Self::LBytes>;

    type NK = <OWF128 as OWFParameters>::NK;
    type NSt = <OWF128 as OWFParameters>::NSt;
    type NStBytes = <OWF128 as OWFParameters>::NStBytes;
    type NStBits = <OWF128 as OWFParameters>::NStBits;
    type Beta = U1;
    type R = <OWF128 as OWFParameters>::R;
    type SKe = <OWF128 as OWFParameters>::SKe;
    type LKe = <OWF128 as OWFParameters>::LKe;
    type LKeBytes = <OWF128 as OWFParameters>::LKeBytes;
    type LEnc = <OWF128 as OWFParameters>::LEnc;
    type LEncBytes = <OWF128 as OWFParameters>::LEncBytes;
    type NLeafCommit = U3;

    type R1Times128 = <OWF128 as OWFParameters>::R1Times128;
    type R1Times128Bytes = <OWF128 as OWFParameters>::R1Times128Bytes;
    type LKeMinusLambda = <OWF128 as OWFParameters>::LKeMinusLambda;
    type LKeMinusLambdaBytes = <OWF128 as OWFParameters>::LKeMinusLambdaBytes;

    type SK = U32;
    type PK = U32;

    const IS_EM: bool = false;

    /// The instance-hiding relation is adaptor-only and requires caller-supplied
    /// `(y, t0, t1)` through `instance_hiding_proving_key`.
    fn keygen_with_rng(_rng: impl RngCore) -> SecretKey<Self> {
        panic!(
            "OWFInstanceHiding128 does not support standalone FAEST keygen; \
             use instance_hiding_proving_key with explicit y, t0, and t1"
        );
    }

    /// The instance-hiding relation is adaptor-only and requires caller-supplied
    /// `(t0, t1)` through `instance_hiding_proving_key`.
    fn evaluate_owf(_key: &[u8], _input: &[u8], _output: &mut [u8]) {
        panic!(
            "OWFInstanceHiding128 does not support standalone FAEST evaluate_owf; \
             use instance_hiding_proving_key with explicit t0 and t1"
        );
    }

    /// The instance-hiding relation is adaptor-only and cannot derive `t1`
    /// from a normal `SecretKey`; use `instance_hiding_extendwitness` with an
    /// explicit `(y, t0, t1)` instead.
    fn extendwitness(
        _owf_key: &GenericArray<u8, Self::LambdaBytes>,
        _owf_input: &GenericArray<u8, Self::InputSize>,
    ) -> Box<GenericArray<u8, Self::LBytes>> {
        panic!(
            "OWFInstanceHiding128 does not support standalone FAEST extendwitness; \
             use instance_hiding_extendwitness with explicit y, t0, and t1"
        );
    }

    fn witness(sk: &SecretKey<Self>) -> Box<GenericArray<u8, Self::LBytes>> {
        Self::extendwitness(&sk.owf_key, &sk.pk.owf_input)
    }

    fn prove(
        w: &GenericArray<u8, Self::LBytes>,
        u: &GenericArray<u8, Self::LambdaBytesTimes2>,
        v: CstrntsVal<Self>,
        pk: &PublicKey<Self>,
        chall: &GenericArray<u8, <Self::BaseParams as BaseParameters>::Chall>,
    ) -> QSProof<Self> {
        prove::<Self>(w, u, v, pk, chall)
    }

    fn verify(
        q: CstrntsVal<Self>,
        d: &GenericArray<u8, Self::LBytes>,
        pk: &PublicKey<Self>,
        chall_2: &GenericArray<u8, <Self::BaseParams as BaseParameters>::Chall>,
        chall_3: &GenericArray<u8, Self::LambdaBytes>,
        a1_tilde: &GenericArray<u8, Self::LambdaBytes>,
        a2_tilde: &GenericArray<u8, Self::LambdaBytes>,
    ) -> OWFField<Self> {
        verify::<Self>(q, d, pk, chall_2, chall_3, a1_tilde, a2_tilde)
    }
}

impl OWFParameters for OWFInstanceHidingRainHash128 {
    type BaseParams = BaseParams128<GF128>;
    type InputSize = U16;
    type OutputSize = U16;

    type B = U16;
    type Lambda = U128;
    type LambdaBytes = U16;
    type LambdaBytesTimes2 = Prod<Self::LambdaBytes, U2>;
    type LBytes = Sum<<OWF128 as OWFParameters>::LBytes, Sum<Self::LambdaBytesTimes2, U448>>;
    type L =
        Sum<<OWF128 as OWFParameters>::L, Sum<Prod<Self::LambdaBytesTimes2, U8>, Prod<U7, U512>>>;
    type LHatBytes = LHatBytes<Self::LBytes, Self::LambdaBytes, Self::B>;
    type LProdLambdaBytes = Sum<Self::LambdaBytesTimes2, Self::LBytes>;

    type NK = <OWF128 as OWFParameters>::NK;
    type NSt = <OWF128 as OWFParameters>::NSt;
    type NStBytes = <OWF128 as OWFParameters>::NStBytes;
    type NStBits = <OWF128 as OWFParameters>::NStBits;
    type Beta = U1;
    type R = <OWF128 as OWFParameters>::R;
    type SKe = <OWF128 as OWFParameters>::SKe;
    type LKe = <OWF128 as OWFParameters>::LKe;
    type LKeBytes = <OWF128 as OWFParameters>::LKeBytes;
    type LEnc = <OWF128 as OWFParameters>::LEnc;
    type LEncBytes = <OWF128 as OWFParameters>::LEncBytes;
    type NLeafCommit = U3;

    type R1Times128 = <OWF128 as OWFParameters>::R1Times128;
    type R1Times128Bytes = <OWF128 as OWFParameters>::R1Times128Bytes;
    type LKeMinusLambda = <OWF128 as OWFParameters>::LKeMinusLambda;
    type LKeMinusLambdaBytes = <OWF128 as OWFParameters>::LKeMinusLambdaBytes;

    type SK = U32;
    type PK = U32;

    const IS_EM: bool = false;

    fn keygen_with_rng(_rng: impl RngCore) -> SecretKey<Self> {
        panic!(
            "OWFInstanceHidingRainHash128 does not support standalone FAEST keygen; \
             use instance_hiding_proving_key with explicit y, t0, and t1"
        );
    }

    fn evaluate_owf(_key: &[u8], _input: &[u8], _output: &mut [u8]) {
        panic!(
            "OWFInstanceHidingRainHash128 does not support standalone FAEST evaluate_owf; \
             use instance_hiding_proving_key with explicit t0 and t1"
        );
    }

    fn extendwitness(
        _owf_key: &GenericArray<u8, Self::LambdaBytes>,
        _owf_input: &GenericArray<u8, Self::InputSize>,
    ) -> Box<GenericArray<u8, Self::LBytes>> {
        panic!(
            "OWFInstanceHidingRainHash128 does not support standalone FAEST extendwitness; \
             use instance_hiding_extendwitness with explicit y, t0, and t1"
        );
    }

    fn witness(sk: &SecretKey<Self>) -> Box<GenericArray<u8, Self::LBytes>> {
        Self::extendwitness(&sk.owf_key, &sk.pk.owf_input)
    }

    fn prove(
        w: &GenericArray<u8, Self::LBytes>,
        u: &GenericArray<u8, Self::LambdaBytesTimes2>,
        v: CstrntsVal<Self>,
        pk: &PublicKey<Self>,
        chall: &GenericArray<u8, <Self::BaseParams as BaseParameters>::Chall>,
    ) -> QSProof<Self> {
        prove::<Self>(w, u, v, pk, chall)
    }

    fn verify(
        q: CstrntsVal<Self>,
        d: &GenericArray<u8, Self::LBytes>,
        pk: &PublicKey<Self>,
        chall_2: &GenericArray<u8, <Self::BaseParams as BaseParameters>::Chall>,
        chall_3: &GenericArray<u8, Self::LambdaBytes>,
        a1_tilde: &GenericArray<u8, Self::LambdaBytes>,
        a2_tilde: &GenericArray<u8, Self::LambdaBytes>,
    ) -> OWFField<Self> {
        verify::<Self>(q, d, pk, chall_2, chall_3, a1_tilde, a2_tilde)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        faest::{faest_hash_mu, faest_sign_with_mu_and_r_and_witness, faest_verify_with_mu},
        parameter::{
            FAESTInstanceHiding128fParameters, FAESTInstanceHidingRainHash128fParameters,
            FAESTParameters, OWFParameters,
        },
        prg::IV,
    };

    #[test]
    fn evaluate_owf_is_not_supported_standalone() {
        let key = GenericArray::from_array([7u8; 16]);
        let input = GenericArray::from_array([19u8; 16]);
        let mut actual = GenericArray::<u8, U16>::default();

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            OWFInstanceHidingRainHash128::evaluate_owf(&key, &input, &mut actual);
        }));
        assert!(
            result.is_err(),
            "standalone instance-hiding evaluate_owf must be unsupported"
        );
    }

    fn proving_key_constructs_public_key_and_witness() {
        let y = GenericArray::from_array([5u8; 16]);
        let t0 = GenericArray::from_array([19u8; 16]);
        let t1 = GenericArray::from_array([23u8; 16]);
        let proving_key =
            instance_hiding_proving_key::<OWFInstanceHidingRainHash128>(&y, &t0, &t1).unwrap();
        let base_instance = instance_hiding_base_instance::<OWFInstanceHidingRainHash128>(&y);
        let expected_pk =
            instance_hiding_public_key::<OWFInstanceHidingRainHash128>(&base_instance, &t0, &t1);
        let expected_witness =
            instance_hiding_extendwitness::<OWFInstanceHidingRainHash128>(&y, &t0, &t1);

        assert_eq!(proving_key.public_key, expected_pk);
        assert_eq!(proving_key.witness.as_slice(), expected_witness.as_slice());
        assert!(
            instance_hiding_proving_key::<OWFInstanceHidingRainHash128>(
                &GenericArray::from_array([3u8; 16]),
                &t0,
                &t1
            )
            .is_err()
        );
    }

    #[test]
    fn proving_key_sign_and_verify_exercises_rainhash_constraints() {
        type P = FAESTInstanceHidingRainHash128fParameters;

        let y = GenericArray::from_array([5u8; 16]);
        let t0 = GenericArray::from_array([19u8; 16]);
        let t1 = GenericArray::from_array([23u8; 16]);
        let proving_key =
            instance_hiding_proving_key::<<P as FAESTParameters>::OWF>(&y, &t0, &t1).unwrap();
        let msg = b"instance hiding explicit witness";

        let mut mu = GenericArray::<
            u8,
            <<P as FAESTParameters>::OWF as OWFParameters>::LambdaBytesTimes2,
        >::default();
        faest_hash_mu::<P>(
            &mut mu,
            proving_key.public_key.owf_input.as_slice(),
            proving_key.public_key.owf_output.as_slice(),
            msg,
        );

        let r = GenericArray::from_iter(
            (0..<<P as FAESTParameters>::OWF as OWFParameters>::LambdaBytes::USIZE)
                .map(|idx| (idx as u8).wrapping_mul(7).wrapping_add(11)),
        );
        let iv_pre = IV::default();
        let mut signature = GenericArray::<u8, <P as FAESTParameters>::SignatureSize>::default();

        faest_sign_with_mu_and_r_and_witness::<P>(
            &mu,
            &r,
            &iv_pre,
            &proving_key.public_key,
            &proving_key.witness,
            &mut signature,
        )
        .unwrap();
        faest_verify_with_mu::<P>(&mu, &proving_key.public_key, &signature).unwrap();

        let mut bad_public_key = proving_key.public_key.clone();
        bad_public_key.owf_output[0] ^= 1;
        assert!(faest_verify_with_mu::<P>(&mu, &bad_public_key, &signature).is_err());
    }

    #[test]
    fn proving_key_sign_and_verify_exercises_shake_constraints() {
        type P = FAESTInstanceHiding128fParameters;

        let y = GenericArray::from_array([5u8; 16]);
        let t0 = GenericArray::from_array([19u8; 16]);
        let t1 = GenericArray::from_array([23u8; 16]);
        let proving_key =
            instance_hiding_proving_key::<<P as FAESTParameters>::OWF>(&y, &t0, &t1).unwrap();
        let msg = b"instance hiding shake compatibility";

        let mut mu = GenericArray::<
            u8,
            <<P as FAESTParameters>::OWF as OWFParameters>::LambdaBytesTimes2,
        >::default();
        faest_hash_mu::<P>(
            &mut mu,
            proving_key.public_key.owf_input.as_slice(),
            proving_key.public_key.owf_output.as_slice(),
            msg,
        );

        let r = GenericArray::from_iter(
            (0..<<P as FAESTParameters>::OWF as OWFParameters>::LambdaBytes::USIZE)
                .map(|idx| (idx as u8).wrapping_mul(5).wrapping_add(17)),
        );
        let iv_pre = IV::default();
        let mut signature = GenericArray::<u8, <P as FAESTParameters>::SignatureSize>::default();

        faest_sign_with_mu_and_r_and_witness::<P>(
            &mu,
            &r,
            &iv_pre,
            &proving_key.public_key,
            &proving_key.witness,
            &mut signature,
        )
        .unwrap();
        faest_verify_with_mu::<P>(&mu, &proving_key.public_key, &signature).unwrap();
    }

    #[test]
    fn proving_key_constructs_public_key_and_witness_test() {
        proving_key_constructs_public_key_and_witness();
    }
}
