use std::pin::Pin;

use near_account_id::AccountId;

use crate::{CallContract, FunctionCallArgs, NearGas, NearToken};

/// A contract call returned by [`CallContract::call_contract`]. `.await` sends it; the
/// `override_*` methods change its parameters first, e.g. to test that a call with a
/// different deposit is rejected.
pub struct FunctionCall<'a, Caller: ?Sized> {
    caller: &'a Caller,
    contract_id: &'a AccountId,
    call_args: FunctionCallArgs,
}

impl<'a, Caller: ?Sized> FunctionCall<'a, Caller> {
    pub(crate) fn new(
        caller: &'a Caller,
        contract_id: &'a AccountId,
        call_args: FunctionCallArgs,
    ) -> Self {
        Self {
            caller,
            contract_id,
            call_args,
        }
    }

    pub fn override_gas(mut self, gas: NearGas) -> Self {
        self.call_args.gas = gas;
        self
    }

    pub fn override_deposit(mut self, deposit: NearToken) -> Self {
        self.call_args.deposit = deposit;
        self
    }
}

impl<'a, Caller> IntoFuture for FunctionCall<'a, Caller>
where
    Caller: CallContract + ?Sized,
{
    type Output = Result<Caller::Output, Caller::Error>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.caller.submit_call(self.contract_id, self.call_args))
    }
}
