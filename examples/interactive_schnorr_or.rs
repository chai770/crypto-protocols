use crypto_protocols::schnorr_or::{KnownWitness, ProverState, public_key, verify_equation};
use curve25519_dalek::scalar::Scalar;
use rand_core::{OsRng, RngCore};

fn main() {
    let witness1 = Scalar::random(&mut OsRng);
    let witness2 = Scalar::random(&mut OsRng);
    let y1 = public_key(&witness1);
    let y2 = public_key(&witness2);

    // Choose randomly whether witness 1 or 2 are known to the prover.

    let (known, witness) = if OsRng.next_u32() % 2 == 0 {
        (KnownWitness::First, &witness1)
    } else {
        (KnownWitness::Second, &witness2)
    };

    // The prover chooses a commitment given his known state.

    let (prover, a1, a2) = ProverState::commit(known, &y1, &y2);

    // The verifier samples a challenge after receiving the commitment.
    let challenge = Scalar::random(&mut OsRng);

    // The prover sends his response.
    let response = prover.respond(challenge, witness);

    assert!(verify_equation(&y1, &y2, (&a1, &a2), &challenge, &response));
    println!("Schnorr proof accepted.");
}
