use crypto_protocols::schnorr::{ProverState, public_key, verify_equation};
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

fn main() {
    let witness = Scalar::random(&mut OsRng);
    let public_y = public_key(&witness);

    // The prover sends his commitment and keeps its state.
    let (prover, commitment) = ProverState::commit();

    // The verifier samples a challenge after receiving the commitment.
    let challenge = Scalar::random(&mut OsRng);

    // The prover sends his response.
    let response = prover.respond(challenge, &witness);

    assert!(verify_equation(
        &response,
        &commitment,
        &public_y,
        &challenge
    ));
    println!("Schnorr proof accepted.");
}
