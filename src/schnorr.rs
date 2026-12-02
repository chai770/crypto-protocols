use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT as G, ristretto::RistrettoPoint, scalar::Scalar,
};
use rand_core::OsRng;

pub fn public_key(x: &Scalar) -> RistrettoPoint {
    x * &G
}

pub struct ProverState {
    nonce: Scalar,
}

impl ProverState {
    pub fn commit() -> (Self, RistrettoPoint) {
        let nonce = Scalar::random(&mut OsRng);
        let point = public_key(&nonce);

        (Self { nonce }, point)
    }

    pub fn respond(self, challenge: Scalar, witness: &Scalar) -> Scalar {
        self.nonce + challenge * witness
    }
}

pub fn verify_equation(
    response: &Scalar,
    commitment: &RistrettoPoint,
    public_y: &RistrettoPoint,
    challenge: &Scalar,
) -> bool {
    response * G == commitment + &(challenge * public_y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn honest_transcript() -> (Scalar, RistrettoPoint, RistrettoPoint, Scalar) {
        let witness = Scalar::random(&mut OsRng);
        let public_y = public_key(&witness);
        let (prover, commitment) = ProverState::commit();

        let challenge = Scalar::random(&mut OsRng);
        let response = prover.respond(challenge, &witness);

        (response, commitment, public_y, challenge)
    }

    #[test]

    fn accepts_honest_response() {
        let (response, commitment, public_y, challenge) = honest_transcript();
        assert!(verify_equation(
            &response,
            &commitment,
            &public_y,
            &challenge
        ));
    }

    #[test]
    fn rejects_modified_response() {
        let (response, commitment, public_y, challenge) = honest_transcript();
        let modified_response = response + Scalar::ONE;

        assert!(!verify_equation(
            &modified_response,
            &commitment,
            &public_y,
            &challenge,
        ));
    }
}
