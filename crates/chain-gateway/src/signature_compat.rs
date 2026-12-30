//! Converts between our `ed25519-dalek` signatures and [`near_crypto::Signature`] through their
//! bytes, so our `ed25519-dalek` version need not match the one nearcore uses.

pub(crate) fn to_near_crypto(signature: ed25519_dalek::Signature) -> near_crypto::Signature {
    near_crypto::Signature::from_parts(near_crypto::KeyType::ED25519, &signature.to_bytes())
        .expect("an ed25519 signature should be 64 bytes long")
}

/// Returns [`None`] for a signature that is not ed25519.
#[cfg(test)]
pub(crate) fn from_near_crypto(
    signature: &near_crypto::Signature,
) -> Option<ed25519_dalek::Signature> {
    match signature {
        near_crypto::Signature::ED25519(signature) => {
            Some(ed25519_dalek::Signature::from_bytes(&signature.to_bytes()))
        }
        _ => None,
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    const MESSAGE: &[u8] = b"message";

    #[test]
    fn to_near_crypto__should_produce_a_signature_near_crypto_verifies() {
        // Given
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let signature = signing_key.sign(MESSAGE);
        #[expect(clippy::disallowed_methods)]
        let public_key =
            near_crypto::ED25519PublicKey(signing_key.verifying_key().to_bytes()).into();

        // When
        let near_crypto_signature = to_near_crypto(signature);

        // Then
        assert!(near_crypto_signature.verify(MESSAGE, &public_key));
    }

    #[test]
    fn from_near_crypto__should_invert_to_near_crypto() {
        // Given
        let signature = SigningKey::from_bytes(&[1u8; 32]).sign(MESSAGE);

        // When
        let round_tripped = from_near_crypto(&to_near_crypto(signature));

        // Then
        assert_eq!(round_tripped, Some(signature));
    }
}
