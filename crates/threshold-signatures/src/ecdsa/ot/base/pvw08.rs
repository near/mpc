//! Batched OT from the DDH dual-mode cryptosystem of
//! \[[PVW08](https://eprint.iacr.org/2007/348)\], in messy mode.
//!
//! The protocol is specified in `docs/ecdsa/pvw08.md`.

mod crs;
mod receiver;
mod sender;

pub use crs::Crs;
pub use receiver::{ReceiverPublicKey, ReceiverSecrets};
pub use sender::{SenderCiphertext, SenderRandomness, encrypt};

use zeroize::Zeroizing;

use crate::{
    crypto::{constants::SECURITY_PARAMETER, session_id::SessionId},
    ecdsa::ProjectivePoint,
    errors::ProtocolError,
    participants::Participant,
    protocol::internal::PrivateChannel,
};

/// Runs the receiver `me` and returns the chosen message of every transfer.
///
/// Both parties must pass the same `sid`.
pub async fn batch_ot_receiver(
    mut chan: PrivateChannel,
    sid: &SessionId,
    me: Participant,
    secrets: &ReceiverSecrets,
) -> Result<Zeroizing<Vec<ProjectivePoint>>, ProtocolError> {
    let sender = chan.to;
    let crs = Crs::derive(sid, sender, me)?;
    // Step 1.3
    let wait0 = chan.next_waitpoint();
    chan.send(wait0, &secrets.public_keys(&crs))?;

    // Step 2.1
    let wait1 = chan.next_waitpoint();
    let ciphertexts: Vec<SenderCiphertext> = chan.recv(wait1).await?;
    secrets.decrypt(sender, &ciphertexts)
}

/// Runs the sender `me` on the two messages of every transfer.
///
/// Both parties must pass the same `sid`. `randomness` must be fresh.
pub async fn batch_ot_sender(
    mut chan: PrivateChannel,
    sid: &SessionId,
    me: Participant,
    messages: &[[ProjectivePoint; 2]; SECURITY_PARAMETER],
    randomness: &SenderRandomness,
) -> Result<(), ProtocolError> {
    let receiver = chan.to;
    let crs = Crs::derive(sid, me, receiver)?;
    // Step 1.4
    let wait0 = chan.next_waitpoint();
    let public_keys: Vec<ReceiverPublicKey> = chan.recv(wait0).await?;
    let ciphertexts = encrypt(&crs, receiver, &public_keys, messages, randomness)?;

    // Step 1.8
    let wait1 = chan.next_waitpoint();
    chan.send(wait1, &ciphertexts)?;
    Ok(())
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use std::array;

    use rand::SeedableRng;
    use rand_core::CryptoRngCore;
    use rstest::rstest;
    use subtle::ConditionallySelectable;

    use super::*;
    use crate::{
        crypto::hash,
        ecdsa::{
            CoefficientCommitment, Field, Secp256K1ScalarField,
            ot::{bits::BitVector, test},
        },
        test_utils::MockCryptoRng,
    };

    fn sender() -> Participant {
        Participant::from(0u32)
    }

    fn receiver() -> Participant {
        Participant::from(1u32)
    }

    fn session_id(label: &str) -> SessionId {
        hash::hash(&label).unwrap().into()
    }

    fn crs() -> Crs {
        Crs::derive(&session_id("session"), sender(), receiver()).unwrap()
    }

    fn random_secrets(rng: &mut impl CryptoRngCore) -> ReceiverSecrets {
        ReceiverSecrets::new(&BitVector::random(rng), rng)
    }

    fn random_messages(rng: &mut impl CryptoRngCore) -> [[ProjectivePoint; 2]; SECURITY_PARAMETER] {
        let mut point = || ProjectivePoint::GENERATOR * Secp256K1ScalarField::random(rng);
        array::from_fn(|_| [point(), point()])
    }

    #[test]
    fn batch_ot__should_output_the_chosen_messages() {
        // Given
        let sid = session_id("session");

        // When
        let (messages, (choices, output)) = test::run_pvw08_batch_ot(sid, sid).unwrap();

        // Then
        let expected: Vec<_> = messages
            .iter()
            .zip(choices.bits())
            .map(|([m0, m1], choice)| ProjectivePoint::conditional_select(m0, m1, choice))
            .collect();
        assert_eq!(*output, expected);
    }

    #[test]
    fn batch_ot__should_output_none_of_the_messages_when_the_sids_differ() {
        // Given
        let sender_sid = session_id("session");
        let receiver_sid = session_id("another session");

        // When
        let (messages, (_, output)) = test::run_pvw08_batch_ot(sender_sid, receiver_sid).unwrap();

        // Then
        let leaked: Vec<_> = output
            .iter()
            .zip(&messages)
            .filter(|(message, pair)| pair.contains(message))
            .collect();
        assert_eq!(leaked, vec![]);
    }

    #[test]
    fn pvw08__should_match_snapshot() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let secrets = random_secrets(&mut rng);
        let messages = random_messages(&mut rng);
        let randomness = SenderRandomness::random(&mut rng);

        // When
        let public_keys = secrets.public_keys(&crs);
        let ciphertexts = encrypt(&crs, receiver(), &public_keys, &messages, &randomness).unwrap();

        // Then
        // The digest covers both messages of the whole batch.
        let digest = hash::hash(&(public_keys, ciphertexts)).unwrap();
        insta::assert_snapshot!(hex::encode(digest));
    }

    #[test]
    fn encrypt__should_reject_a_batch_of_the_wrong_length() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let mut public_keys = random_secrets(&mut rng).public_keys(&crs);
        let messages = random_messages(&mut rng);
        let randomness = SenderRandomness::random(&mut rng);
        public_keys.pop();

        // When
        let result = encrypt(&crs, receiver(), &public_keys, &messages, &randomness);

        // Then
        assert_eq!(
            result.err(),
            Some(ProtocolError::UnexpectedLength {
                expected: SECURITY_PARAMETER,
                actual: SECURITY_PARAMETER - 1,
                participant: receiver(),
            })
        );
    }

    fn identity() -> CoefficientCommitment {
        CoefficientCommitment::new(ProjectivePoint::IDENTITY)
    }

    #[rstest]
    #[case::first_point(|key: &mut ReceiverPublicKey| key.P = identity())]
    #[case::second_point(|key: &mut ReceiverPublicKey| key.Q = identity())]
    fn encrypt__should_reject_a_public_key_with_an_identity_point(
        #[case] set_identity: fn(&mut ReceiverPublicKey),
    ) {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let mut public_keys = random_secrets(&mut rng).public_keys(&crs);
        let messages = random_messages(&mut rng);
        let randomness = SenderRandomness::random(&mut rng);
        set_identity(&mut public_keys[2]);

        // When
        let result = encrypt(&crs, receiver(), &public_keys, &messages, &randomness);

        // Then
        assert_eq!(result.err(), Some(ProtocolError::IdentityElement));
    }

    #[test]
    fn decrypt__should_reject_a_batch_of_the_wrong_length() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let secrets = random_secrets(&mut rng);
        let public_keys = secrets.public_keys(&crs);
        let messages = random_messages(&mut rng);
        let randomness = SenderRandomness::random(&mut rng);
        let mut ciphertexts =
            encrypt(&crs, receiver(), &public_keys, &messages, &randomness).unwrap();
        ciphertexts.pop();

        // When
        let result = secrets.decrypt(sender(), &ciphertexts);

        // Then
        assert_eq!(
            result.err(),
            Some(ProtocolError::UnexpectedLength {
                expected: SECURITY_PARAMETER,
                actual: SECURITY_PARAMETER - 1,
                participant: sender(),
            })
        );
    }
}
