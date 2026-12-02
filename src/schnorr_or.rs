use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT as G, ristretto::RistrettoPoint, scalar::Scalar,
};
use rand_core::{OsRng, RngCore};

pub fn public_key(x: &Scalar) -> RistrettoPoint {
    x * &G
}

pub enum KnownWitness {
    First,
    Second,
}

pub struct ProverState {
    known: KnownWitness,
    nonce: Scalar,
    simulated_challenge: Scalar,
    simulated_response: Scalar,
}

pub struct OrResponse {
    pub e1: Scalar,
    pub e2: Scalar,
    pub z1: Scalar,
    pub z2: Scalar,
}

impl ProverState {
    pub fn commit(
        known: KnownWitness,
        y1: &RistrettoPoint,
        y2: &RistrettoPoint,
    ) -> (Self, RistrettoPoint, RistrettoPoint) {
        let nonce = Scalar::random(&mut OsRng);
        let simulated_challenge = Scalar::random(&mut OsRng);
        let simulated_response = Scalar::random(&mut OsRng);

        let honest_point = public_key(&nonce);

        let (a1, a2) = match &known {
            KnownWitness::First => {
                let simulated_point = public_key(&simulated_response) - simulated_challenge * y2;

                (honest_point, simulated_point)
            }

            KnownWitness::Second => {
                let simulated_point = public_key(&simulated_response) - simulated_challenge * y1;

                (simulated_point, honest_point)
            }
        };

        let state = Self {
            known,
            nonce,
            simulated_challenge,
            simulated_response,
        };

        (state, a1, a2)
    }

    pub fn respond(self, challenge: Scalar, witness: &Scalar) -> OrResponse {
        let e_honest = challenge - self.simulated_challenge;

        let honest_response = self.nonce + e_honest * witness;

        let reply = match self.known {
            KnownWitness::First => OrResponse {
                e1: e_honest,
                e2: self.simulated_challenge,
                z1: honest_response,
                z2: self.simulated_response,
            },

            KnownWitness::Second => OrResponse {
                e1: self.simulated_challenge,
                e2: e_honest,
                z1: self.simulated_response,
                z2: honest_response,
            },
        };

        reply
    }
}

pub fn verify_equation(
    y1: &RistrettoPoint,
    y2: &RistrettoPoint,
    commitment: (&RistrettoPoint, &RistrettoPoint),
    challenge: &Scalar,
    response: &OrResponse,
) -> bool {
    (response.z1 * G == commitment.0 + &(response.e1 * y1))
        && (response.z2 * G == commitment.1 + &(response.e2 * y2))
        && (response.e1 + response.e2 == *challenge)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn honest_transcript() -> (
        RistrettoPoint,
        RistrettoPoint,
        RistrettoPoint,
        RistrettoPoint,
        Scalar,
        OrResponse,
    ) {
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

        let (prover, a1, a2) = ProverState::commit(known, &y1, &y2);
        let challenge = Scalar::random(&mut OsRng);
        let response = prover.respond(challenge, witness);

        (y1, y2, a1, a2, challenge, response)
    }

    #[test]

    fn accepts_honest_response() {
        let (y1, y2, a1, a2, challenge, response) = honest_transcript();
        assert!(verify_equation(&y1, &y2, (&a1, &a2), &challenge, &response));
    }

    #[test]
    fn rejects_modified_response() {
        let (y1, y2, a1, a2, challenge, response) = honest_transcript();
        let modified_response = OrResponse {
            e1: response.e1 + Scalar::ONE,
            e2: response.e2 + Scalar::ONE,
            ..response
        };

        assert!(!verify_equation(
            &y1,
            &y2,
            (&a1, &a2),
            &challenge,
            &modified_response
        ));
    }
}
