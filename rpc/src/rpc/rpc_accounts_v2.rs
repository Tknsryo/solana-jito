//! Account RPC methods for reading state from an exact, in-memory bank slot.
//!
//! These methods intentionally live outside `rpc_accounts` to keep the custom
//! API isolated from upstream RPC changes. Only banks retained by `BankForks`
//! can be queried; ledger history alone cannot reconstruct account state.

use {
    super::*,
    serde::{Deserialize, Serialize},
};

/// Error returned when the requested slot is no longer retained by `BankForks`.
pub const JSON_RPC_SERVER_ERROR_SLOT_BANK_NOT_AVAILABLE: i64 = -32022;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcAccountInfoConfigV2 {
    pub slot: Slot,
    pub encoding: Option<UiAccountEncoding>,
    pub data_slice: Option<UiDataSliceConfig>,
}

fn slot_bank_not_available(slot: Slot) -> Error {
    Error {
        code: error::ErrorCode::ServerError(JSON_RPC_SERVER_ERROR_SLOT_BANK_NOT_AVAILABLE),
        message: format!("Bank for slot {slot} is not available on this node"),
        data: Some(serde_json::json!({ "slot": slot })),
    }
}

#[rpc]
pub trait AccountsDataV2 {
    type Metadata;

    #[rpc(meta, name = "getAccountInfoV2")]
    fn get_account_info_v2(
        &self,
        meta: Self::Metadata,
        pubkey_str: String,
        config: RpcAccountInfoConfigV2,
    ) -> BoxFuture<Result<RpcResponse<Option<UiAccount>>>>;

    #[rpc(meta, name = "getMultipleAccountsV2")]
    fn get_multiple_accounts_v2(
        &self,
        meta: Self::Metadata,
        pubkey_strs: Vec<String>,
        config: RpcAccountInfoConfigV2,
    ) -> BoxFuture<Result<RpcResponse<Vec<Option<UiAccount>>>>>;
}

pub struct AccountsDataV2Impl;

impl AccountsDataV2 for AccountsDataV2Impl {
    type Metadata = JsonRpcRequestProcessor;

    fn get_account_info_v2(
        &self,
        meta: Self::Metadata,
        pubkey_str: String,
        config: RpcAccountInfoConfigV2,
    ) -> BoxFuture<Result<RpcResponse<Option<UiAccount>>>> {
        debug!(
            "get_account_info_v2 rpc request received: {pubkey_str:?}, slot: {}",
            config.slot
        );
        async move {
            let pubkey = verify_pubkey(&pubkey_str)?;
            meta.get_account_info_at_slot(pubkey, config).await
        }
        .boxed()
    }

    fn get_multiple_accounts_v2(
        &self,
        meta: Self::Metadata,
        pubkey_strs: Vec<String>,
        config: RpcAccountInfoConfigV2,
    ) -> BoxFuture<Result<RpcResponse<Vec<Option<UiAccount>>>>> {
        debug!(
            "get_multiple_accounts_v2 rpc request received: {} pubkeys, slot: {}",
            pubkey_strs.len(),
            config.slot
        );
        async move {
            let max_multiple_accounts = meta
                .config
                .max_multiple_accounts
                .unwrap_or(MAX_MULTIPLE_ACCOUNTS);
            if pubkey_strs.len() > max_multiple_accounts {
                return Err(Error::invalid_params(format!(
                    "Too many inputs provided; max {max_multiple_accounts}"
                )));
            }
            let pubkeys = pubkey_strs
                .into_iter()
                .map(|pubkey_str| verify_pubkey(&pubkey_str))
                .collect::<Result<Vec<_>>>()?;
            meta.get_multiple_accounts_at_slot(pubkeys, config).await
        }
        .boxed()
    }
}

impl JsonRpcRequestProcessor {
    fn bank_from_slot(&self, slot: Slot) -> Option<Arc<Bank>> {
        debug!("bank_from_slot: {slot}");
        self.bank_forks.read().unwrap().get(slot)
    }

    async fn get_account_info_at_slot(
        &self,
        pubkey: Pubkey,
        config: RpcAccountInfoConfigV2,
    ) -> Result<RpcResponse<Option<UiAccount>>> {
        let RpcAccountInfoConfigV2 {
            slot,
            encoding,
            data_slice,
        } = config;
        let bank = self
            .bank_from_slot(slot)
            .ok_or_else(|| slot_bank_not_available(slot))?;
        let encoding = encoding.unwrap_or(UiAccountEncoding::Binary);

        let response = self
            .runtime
            .spawn_blocking({
                let bank = Arc::clone(&bank);
                move || get_encoded_account(&bank, &pubkey, encoding, data_slice, None)
            })
            .await
            .expect("rpc: get_account_info_at_slot panicked")?;
        Ok(new_response(&bank, response))
    }

    async fn get_multiple_accounts_at_slot(
        &self,
        pubkeys: Vec<Pubkey>,
        config: RpcAccountInfoConfigV2,
    ) -> Result<RpcResponse<Vec<Option<UiAccount>>>> {
        let RpcAccountInfoConfigV2 {
            slot,
            encoding,
            data_slice,
        } = config;
        let bank = self
            .bank_from_slot(slot)
            .ok_or_else(|| slot_bank_not_available(slot))?;
        let encoding = encoding.unwrap_or(UiAccountEncoding::Base64);

        // Encode the batch in one blocking task. Besides reducing scheduling
        // overhead, this keeps all results tied to the same retained Bank.
        let response = self
            .runtime
            .spawn_blocking({
                let bank = Arc::clone(&bank);
                move || {
                    pubkeys
                        .iter()
                        .map(|pubkey| {
                            get_encoded_account(&bank, pubkey, encoding, data_slice, None)
                        })
                        .collect::<Result<Vec<_>>>()
                }
            })
            .await
            .expect("rpc: get_multiple_accounts_at_slot panicked")?;
        Ok(new_response(&bank, response))
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        jsonrpc_core::{MetaIoHandler, Output, Response},
        solana_account::AccountSharedData,
        solana_ledger::genesis_utils::create_genesis_config,
        solana_net_utils::SocketAddrSpace,
        solana_runtime::bank::SlotLeader,
    };

    fn request(
        io: &MetaIoHandler<JsonRpcRequestProcessor>,
        meta: JsonRpcRequestProcessor,
        method: &str,
        params: serde_json::Value,
    ) -> Output {
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let response = io
            .handle_request_sync(&request.to_string(), meta)
            .expect("RPC request must produce a response");
        let Response::Single(output) = serde_json::from_str(&response).unwrap() else {
            panic!("expected a single RPC response");
        };
        output
    }

    fn setup() -> (
        MetaIoHandler<JsonRpcRequestProcessor>,
        JsonRpcRequestProcessor,
        Pubkey,
    ) {
        let genesis = create_genesis_config(1_000_000);
        let account_key = Pubkey::new_unique();
        let bank0 = Bank::new_for_tests(&genesis.genesis_config);
        bank0.store_account(
            &account_key,
            &AccountSharedData::new(10, 0, &Pubkey::default()),
        );
        let meta = JsonRpcRequestProcessor::new_from_bank(bank0, SocketAddrSpace::Unspecified);

        let bank0 = meta.bank_forks.read().unwrap().root_bank();
        let bank1 = Bank::new_from_parent(bank0, SlotLeader::default(), 1);
        bank1.store_account(
            &account_key,
            &AccountSharedData::new(20, 0, &Pubkey::default()),
        );
        meta.bank_forks.write().unwrap().insert(bank1);

        let mut io = MetaIoHandler::default();
        io.extend_with(AccountsDataV2Impl.to_delegate());
        (io, meta, account_key)
    }

    fn success_value(output: Output) -> serde_json::Value {
        let Output::Success(success) = output else {
            panic!("expected a successful RPC response: {output:?}");
        };
        success.result
    }

    #[test]
    fn test_get_account_info_v2_reads_exact_slot() {
        let (io, meta, account_key) = setup();

        let slot0 = success_value(request(
            &io,
            meta.clone(),
            "getAccountInfoV2",
            serde_json::json!([account_key.to_string(), {"slot": 0}]),
        ));
        assert_eq!(slot0["context"]["slot"], 0);
        assert_eq!(slot0["value"]["lamports"], 10);

        let slot1 = success_value(request(
            &io,
            meta,
            "getAccountInfoV2",
            serde_json::json!([account_key.to_string(), {"slot": 1}]),
        ));
        assert_eq!(slot1["context"]["slot"], 1);
        assert_eq!(slot1["value"]["lamports"], 20);
    }

    #[test]
    fn test_get_multiple_accounts_v2_and_missing_bank() {
        let (io, meta, account_key) = setup();
        let missing_key = Pubkey::new_unique();

        let result = success_value(request(
            &io,
            meta.clone(),
            "getMultipleAccountsV2",
            serde_json::json!([[account_key.to_string(), missing_key.to_string()], {
                "slot": 1,
                "encoding": "base64"
            }]),
        ));
        assert_eq!(result["context"]["slot"], 1);
        assert_eq!(result["value"][0]["lamports"], 20);
        assert!(result["value"][1].is_null());

        let Output::Failure(failure) = request(
            &io,
            meta,
            "getAccountInfoV2",
            serde_json::json!([account_key.to_string(), {"slot": 999}]),
        ) else {
            panic!("expected missing bank to fail");
        };
        assert_eq!(
            failure.error.code.code(),
            JSON_RPC_SERVER_ERROR_SLOT_BANK_NOT_AVAILABLE
        );
        assert_eq!(failure.error.data.unwrap()["slot"], 999);
    }
}
