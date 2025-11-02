use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger256, PrimeField};
use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
use num_bigint::BigUint;
use serde::Deserialize;
use std::{fs::File, io::Read};

#[derive(Deserialize)]
struct ProofJson {
    pi_a: Vec<String>,
    pi_b: Vec<Vec<Vec<String>>>,
    pi_c: Vec<String>,
}

#[derive(Deserialize)]
struct VKJson {
    vk_alpha_1: Vec<String>,
    vk_beta_2: Vec<Vec<String>>,
    vk_gamma_2: Vec<Vec<String>>,
    vk_delta_2: Vec<Vec<String>>,
    IC: Vec<Vec<String>>,
}

fn dec_to_fq(dec: &str) -> Fq {
    let n = BigUint::parse_bytes(dec.as_bytes(), 10).unwrap();
    let mut bytes = n.to_bytes_le();
    bytes.resize(32, 0);
    let mut limbs = [0u64; 4];
    for (i, chunk) in bytes.chunks(8).enumerate() {
        let mut arr = [0u8; 8];
        arr[..chunk.len()].copy_from_slice(chunk);
        limbs[i] = u64::from_le_bytes(arr);
    }
    Fq::from_bigint(BigInteger256::new(limbs)).unwrap()
}

fn dec_to_fr(dec: &str) -> Fr {
    let n = BigUint::parse_bytes(dec.as_bytes(), 10).unwrap();
    let mut bytes = n.to_bytes_le();
    bytes.resize(32, 0);
    let mut limbs = [0u64; 4];
    for (i, chunk) in bytes.chunks(8).enumerate() {
        let mut arr = [0u8; 8];
        arr[..chunk.len()].copy_from_slice(chunk);
        limbs[i] = u64::from_le_bytes(arr);
    }
    Fr::from_bigint(BigInteger256::new(limbs)).unwrap()
}

fn main() {
    let mut proof_str = String::new();
    File::open("../circuits/proof.json")
        .expect("proof.json not found")
        .read_to_string(&mut proof_str)
        .unwrap();
    let proof_json: ProofJson = serde_json::from_str(&proof_str).unwrap();

    let mut vk_str = String::new();
    File::open("../circuits/verification_key.json")
        .expect("verification_key.json not found")
        .read_to_string(&mut vk_str)
        .unwrap();
    let vk_json: VKJson =
        serde_json::from_str(&vk_str).expect("❌ could not parse verification_key.json");

    println!(
        "Parsed VK: alpha={} beta_rows={}",
        vk_json.vk_alpha_1.len(),
        vk_json.vk_beta_2.len()
    );

    let mut public_str = String::new();
    File::open("../circuits/public.json")
        .expect("public.json not found")
        .read_to_string(&mut public_str)
        .unwrap();
    let public_inputs: Vec<String> = serde_json::from_str(&public_str).unwrap();
    let inputs: Vec<Fr> = public_inputs.iter().map(|s| dec_to_fr(s)).collect();

    let proof = Proof::<Bn254> {
        a: G1Affine::new(
            dec_to_fq(&proof_json.pi_a[0]),
            dec_to_fq(&proof_json.pi_a[1]),
        ),
        b: G2Affine::new(
            Fq2::new(
                dec_to_fq(&proof_json.pi_b[0][0][0]),
                dec_to_fq(&proof_json.pi_b[0][0][1]),
            ),
            Fq2::new(
                dec_to_fq(&proof_json.pi_b[1][0][0]),
                dec_to_fq(&proof_json.pi_b[1][0][1]),
            ),
        ),
        c: G1Affine::new(
            dec_to_fq(&proof_json.pi_c[0]),
            dec_to_fq(&proof_json.pi_c[1]),
        ),
    };

    let vk = VerifyingKey::<Bn254> {
        alpha_g1: G1Affine::new(
            dec_to_fq(&vk_json.vk_alpha_1[0]),
            dec_to_fq(&vk_json.vk_alpha_1[1]),
        ),
        beta_g2: G2Affine::new(
            Fq2::new(
                dec_to_fq(&vk_json.vk_beta_2[0][0]),
                dec_to_fq(&vk_json.vk_beta_2[0][1]),
            ),
            Fq2::new(
                dec_to_fq(&vk_json.vk_beta_2[1][0]),
                dec_to_fq(&vk_json.vk_beta_2[1][1]),
            ),
        ),
        gamma_g2: G2Affine::new(
            Fq2::new(
                dec_to_fq(&vk_json.vk_gamma_2[0][0]),
                dec_to_fq(&vk_json.vk_gamma_2[0][1]),
            ),
            Fq2::new(
                dec_to_fq(&vk_json.vk_gamma_2[1][0]),
                dec_to_fq(&vk_json.vk_gamma_2[1][1]),
            ),
        ),
        delta_g2: G2Affine::new(
            Fq2::new(
                dec_to_fq(&vk_json.vk_delta_2[0][0]),
                dec_to_fq(&vk_json.vk_delta_2[0][1]),
            ),
            Fq2::new(
                dec_to_fq(&vk_json.vk_delta_2[1][0]),
                dec_to_fq(&vk_json.vk_delta_2[1][1]),
            ),
        ),
        gamma_abc_g1: vk_json
            .IC
            .iter()
            .map(|coords| G1Affine::new(dec_to_fq(&coords[0]), dec_to_fq(&coords[1])))
            .collect(),
    };

    let pvk = prepare_verifying_key(&vk);
    let result = Groth16::<Bn254>::verify_proof(&pvk, &proof, &inputs).unwrap();
    println!("Proof verified: {}", result);
}
