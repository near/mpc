use std::{io, pin::Pin};

use near_contract_transport::{CallContract, FunctionCall, NearGas, NearToken};

use crate::client::MpcContractHandleError;

/// A call returned by a [`MpcContractHandle`](crate::client::MpcContractHandle) method.
/// `.await` sends it; the `override_*` methods change its parameters first, e.g. to test
/// that the contract rejects a call without the required deposit:
///
/// ```ignore
/// let outcome = handle.sign(request).override_deposit(NearToken::from_yoctonear(0)).await;
/// ```
pub struct ContractCall<'a, C: ?Sized> {
    call: Result<FunctionCall<'a, C>, EncodeArgsError>,
}

impl<'a, C: ?Sized> ContractCall<'a, C> {
    pub(super) fn new(call: Result<FunctionCall<'a, C>, EncodeArgsError>) -> Self {
        Self { call }
    }

    pub fn override_gas(self, gas: NearGas) -> Self {
        Self::new(self.call.map(|call| call.override_gas(gas)))
    }

    pub fn override_deposit(self, deposit: NearToken) -> Self {
        Self::new(self.call.map(|call| call.override_deposit(deposit)))
    }
}

impl<'a, C> IntoFuture for ContractCall<'a, C>
where
    C: CallContract + ?Sized,
{
    type Output = Result<C::Output, MpcContractHandleError<C::Error>>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        match self.call {
            Ok(call) => {
                let call = call.into_future();
                Box::pin(async move { call.await.map_err(MpcContractHandleError::Call) })
            }
            // Kept out of the awaited branch so that the future is `Send` for any `C::Error`.
            Err(error) => Box::pin(async move { Err(error.into()) }),
        }
    }
}

/// Failure to encode the arguments of a handle method, reported when the call is awaited.
pub(super) enum EncodeArgsError {
    Serialize(serde_json::Error),
    Encode(io::Error),
}

impl From<serde_json::Error> for EncodeArgsError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialize(error)
    }
}

impl From<io::Error> for EncodeArgsError {
    fn from(error: io::Error) -> Self {
        Self::Encode(error)
    }
}

impl<E> From<EncodeArgsError> for MpcContractHandleError<E> {
    fn from(error: EncodeArgsError) -> Self {
        match error {
            EncodeArgsError::Serialize(error) => Self::Serialize(error),
            EncodeArgsError::Encode(error) => Self::Encode(error),
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use near_contract_transport::{FunctionCallArgs, NearGas, NearToken};

    use crate::call_args::SignArgs;
    use crate::client::{MpcContractHandle, tests::RecordingCaller};
    use crate::method_names::SIGN;
    use crate::types::{AccountId, DomainId, Payload, SignRequestArgs};

    fn sign_request() -> SignRequestArgs {
        SignRequestArgs::new(
            "test".to_string(),
            Payload::Ecdsa([7u8; 32].into()),
            DomainId(0),
        )
    }

    #[tokio::test]
    async fn contract_call__should_send_the_overridden_gas_and_deposit() {
        // Given
        let caller = RecordingCaller::default();
        let contract_id: AccountId = "mpc.near".parse().unwrap();
        let handle = MpcContractHandle::new(&caller, contract_id.clone());
        let gas = NearGas::from_tgas(7);
        let deposit = NearToken::from_yoctonear(0);

        // When
        handle
            .sign(sign_request())
            .override_gas(gas)
            .override_deposit(deposit)
            .await
            .unwrap();

        // Then
        let args = serde_json::to_vec(&SignArgs::new(sign_request())).unwrap();
        assert_eq!(
            caller.calls.into_inner().unwrap(),
            vec![(contract_id, FunctionCallArgs::new(SIGN, args, gas, deposit))]
        );
    }
}
