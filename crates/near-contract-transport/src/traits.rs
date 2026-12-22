use std::future::Future;

use near_account_id::AccountId;

use crate::{FunctionCall, FunctionCallArgs};

pub trait CallContract {
    /// Backend-specific successful call outcome.
    type Output;
    type Error;

    /// Sends `call_args` to `contract_id` as given. Consumers go through
    /// [`CallContract::call_contract`], which allows overriding the gas or deposit first.
    fn submit_call(
        &self,
        contract_id: &AccountId,
        call_args: FunctionCallArgs,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send;

    /// Prepares a call of `call_args` on `contract_id`; `.await` it to send it.
    fn call_contract<'a>(
        &'a self,
        contract_id: &'a AccountId,
        call_args: FunctionCallArgs,
    ) -> FunctionCall<'a, Self> {
        FunctionCall::new(self, contract_id, call_args)
    }
}

impl<T: CallContract> CallContract for &T {
    type Output = T::Output;
    type Error = T::Error;

    fn submit_call(
        &self,
        contract_id: &AccountId,
        call_args: FunctionCallArgs,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send {
        T::submit_call(self, contract_id, call_args)
    }
}
