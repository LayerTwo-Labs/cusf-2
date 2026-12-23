//! `WalletService` over the wallet.

use std::{collections::HashMap, str::FromStr};

use bdk_wallet::{IsDust, bip39::Mnemonic};
use bitcoin::{Address, Amount};
use buffa::{Inline, MessageField};
use buffa_types::google::protobuf::UInt32Value;
use connectrpc::{ConnectError, RequestContext, Response, ServiceRequest, ServiceResult};

use crate::{
    cli::WalletSyncSource,
    proto::{
        ToStatus,
        common::{ConsensusHex, Hex, ReverseHex},
        mainchain::{
            CompleteUnvaultRequest, CompleteUnvaultResponse, ConfigureVaultRequest,
            ConfigureVaultResponse, CreateNewAddressRequest, CreateNewAddressResponse,
            CreateP2qhAddressRequest, CreateP2qhAddressResponse, CreateTapscriptAddressRequest,
            CreateTapscriptAddressResponse, CreateWalletRequest, CreateWalletResponse,
            FullScanRequest, FullScanResponse, GetBalanceRequest, GetBalanceResponse,
            GetInfoRequest, GetInfoResponse, GetVaultInfoRequest, GetVaultInfoResponse,
            ListP2qhOutputsRequest, ListP2qhOutputsResponse, ListTapscriptOutputsRequest,
            ListTapscriptOutputsResponse, ListTransactionsRequest, ListTransactionsResponse,
            ListUnspentOutputsRequest, ListUnspentOutputsResponse, NewTapscriptKeyRequest,
            NewTapscriptKeyResponse, P2qhScheme, RecoverVaultRequest, RecoverVaultResponse,
            SendTransactionRequest, SendTransactionResponse, SpendP2qhRequest, SpendP2qhResponse,
            SpendTapscriptRequest, SpendTapscriptResponse, TapscriptOutput, TriggerUnvaultRequest,
            TriggerUnvaultResponse, UnlockWalletRequest, UnlockWalletResponse, VaultConfig,
            VaultOutput, WalletTransaction,
            get_info_response::{
                self,
                sync_source::{Kind, State},
            },
            list_p2qh_outputs_response, list_unspent_outputs_response,
            send_transaction_request::RequiredUtxo,
            vault_output,
        },
        mainchain_service::WalletService,
        wrap_timestamp,
    },
    server::missing_field,
    wallet::{
        CreateTransactionParams, WitnessItem, error::WalletInitialization, p2qh_store, vault_store,
    },
};

fn sync_source_kind(kind: WalletSyncSource) -> Kind {
    match kind {
        WalletSyncSource::Electrum => Kind::Electrum,
        WalletSyncSource::Esplora => Kind::Esplora,
        WalletSyncSource::Disabled => Kind::Disabled,
    }
}

/// A sync source that is configured but has no client is not an error in
/// itself: the backend is retried in the background, and the wallet keeps
/// following new blocks meanwhile. What distinguishes the states is whether a
/// client exists and whether the last interaction with the backend failed.
fn sync_source_state(info: &crate::wallet::SyncSourceInfo) -> State {
    if info.kind == WalletSyncSource::Disabled {
        return State::Disabled;
    }
    match (info.connected, info.last_error.is_some()) {
        (false, _) => State::Unavailable,
        (true, true) => State::Failing,
        (true, false) => State::Available,
    }
}

fn sync_source_message(info: &crate::wallet::SyncSourceInfo) -> get_info_response::SyncSource {
    get_info_response::SyncSource {
        kind: sync_source_kind(info.kind).into(),
        endpoint: info.endpoint.clone(),
        state: sync_source_state(info).into(),
        last_error: info.last_error.clone(),
        last_synced_at: info
            .last_synced_at
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or_else(MessageField::none, |elapsed| {
                wrap_timestamp(elapsed.as_secs() as i64)
            }),
    }
}

/// Default fee of the final vault withdrawal transaction, in sats.
const DEFAULT_WITHDRAWAL_FEE_SATS: u64 = 1_000;

fn map_scheme<M: buffa::MessageName>(
    scheme: buffa::EnumValue<P2qhScheme>,
) -> Result<p2qh_store::P2qhScheme, ConnectError> {
    match scheme.as_known() {
        Some(P2qhScheme::P2QH_SCHEME_MLDSA44) => Ok(p2qh_store::P2qhScheme::MlDsa44),
        Some(P2qhScheme::P2QH_SCHEME_MLDSA65) => Ok(p2qh_store::P2qhScheme::MlDsa65),
        Some(P2qhScheme::P2QH_SCHEME_SLH128S) => Ok(p2qh_store::P2qhScheme::SlhDsaSha2_128s),
        Some(P2qhScheme::P2QH_SCHEME_SLH192S) => Ok(p2qh_store::P2qhScheme::SlhDsaSha2_192s),
        Some(P2qhScheme::P2QH_SCHEME_MLDSA87) => Ok(p2qh_store::P2qhScheme::MlDsa87),
        Some(P2qhScheme::P2QH_SCHEME_SLH256S) => Ok(p2qh_store::P2qhScheme::SlhDsaShake256s),
        _ => Err(crate::server::invalid_field_value::<M, _>(
            "scheme",
            "unspecified",
            std::io::Error::other("P2QH scheme must be specified"),
        )),
    }
}

fn store_scheme_to_proto(scheme: p2qh_store::P2qhScheme) -> P2qhScheme {
    match scheme {
        p2qh_store::P2qhScheme::MlDsa44 => P2qhScheme::P2QH_SCHEME_MLDSA44,
        p2qh_store::P2qhScheme::MlDsa65 => P2qhScheme::P2QH_SCHEME_MLDSA65,
        p2qh_store::P2qhScheme::SlhDsaSha2_128s => P2qhScheme::P2QH_SCHEME_SLH128S,
        p2qh_store::P2qhScheme::SlhDsaSha2_192s => P2qhScheme::P2QH_SCHEME_SLH192S,
        p2qh_store::P2qhScheme::MlDsa87 => P2qhScheme::P2QH_SCHEME_MLDSA87,
        p2qh_store::P2qhScheme::SlhDsaShake256s => P2qhScheme::P2QH_SCHEME_SLH256S,
    }
}

fn index_field(value: u32) -> MessageField<UInt32Value, Inline<UInt32Value>> {
    MessageField::some(UInt32Value {
        value,
        ..Default::default()
    })
}

fn outpoint_from<M: buffa::MessageName>(
    txid: MessageField<ReverseHex, Inline<ReverseHex>>,
    vout: u32,
) -> Result<bitcoin::OutPoint, ConnectError> {
    let txid = txid
        .into_option()
        .ok_or_else(|| missing_field::<M>("txid"))?
        .decode_status::<M, _>("txid")?;
    Ok(bitcoin::OutPoint {
        txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array(txid)),
        vout,
    })
}

fn parse_address(address: &str, network: bitcoin::Network) -> Result<Address, ConnectError> {
    Address::from_str(address)
        .map_err(|err| ConnectError::invalid_argument(format!("invalid destination: {err:#}")))?
        .require_network(network)
        .map_err(|err| {
            ConnectError::invalid_argument(format!("destination on wrong network: {err:#}"))
        })
}

fn vault_config_to_proto(
    params: &vault_store::VaultParams,
    network: bitcoin::Network,
) -> Result<VaultConfig, ConnectError> {
    let to_addr = |spk: bitcoin::ScriptBuf| {
        Address::from_script(&spk, network)
            .map(|a| a.to_string())
            .map_err(|err| ConnectError::internal(format!("address: {err:#}")))
    };
    Ok(VaultConfig {
        trigger_pubkey: MessageField::some(Hex::encode(&params.trigger_pubkey)),
        recovery_key: params.recovery_key.clone(),
        recovery_address: to_addr(params.recovery_script_pubkey())?,
        spend_delay_blocks: params.spend_delay,
        vault_address: to_addr(
            params
                .vault_script_pubkey()
                .map_err(|err| err.builder().to_connect_error())?,
        )?,
    })
}

#[expect(refining_impl_trait_reachable)]
impl WalletService for crate::wallet::Wallet {
    async fn get_info(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetInfoRequest>,
    ) -> ServiceResult<GetInfoResponse> {
        let info = self
            .get_wallet_info()
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(GetInfoResponse {
            network: info.network.to_string(),
            transaction_count: info.transaction_count as u32,
            unspent_output_count: info.unspent_output_count as u32,
            descriptors: info
                .keychain_descriptors
                .iter()
                .map(|(kind, descriptor)| {
                    (
                        match kind {
                            bdk_wallet::KeychainKind::External => "external".to_string(),
                            bdk_wallet::KeychainKind::Internal => "internal".to_string(),
                        },
                        descriptor.to_string(),
                    )
                })
                .collect(),
            tip: MessageField::some(get_info_response::Tip {
                height: info.tip.1,
                hash: MessageField::some(ReverseHex::encode(&info.tip.0)),
            }),
            sync_source: MessageField::some(sync_source_message(&info.sync_source)),
        }))
    }

    async fn create_new_address(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, CreateNewAddressRequest>,
    ) -> ServiceResult<CreateNewAddressResponse> {
        let address = self
            .get_new_address()
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(CreateNewAddressResponse {
            address: address.to_string(),
        }))
    }

    async fn get_balance(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetBalanceRequest>,
    ) -> ServiceResult<GetBalanceResponse> {
        let (balance, has_synced) = self
            .get_wallet_balance()
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(GetBalanceResponse {
            confirmed_sats: balance.confirmed.to_sat(),
            pending_sats: (balance.total() - balance.confirmed).to_sat(),
            has_synced,
        }))
    }

    async fn list_unspent_outputs(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ListUnspentOutputsRequest>,
    ) -> ServiceResult<ListUnspentOutputsResponse> {
        let bdk_utxos = self
            .get_utxos()
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        let outputs = bdk_utxos
            .into_iter()
            .map(|utxo| {
                let chain_position = match utxo.chain_position {
                    bdk_wallet::chain::ChainPosition::Unconfirmed { .. } => None,
                    bdk_wallet::chain::ChainPosition::Confirmed {
                        anchor,
                        transitively,
                    } => Some((anchor, transitively)),
                };

                let unconfirmed_last_seen = match utxo.chain_position {
                    bdk_wallet::chain::ChainPosition::Unconfirmed {
                        last_seen,
                        first_seen: _,
                    } => last_seen
                        .map(|s| wrap_timestamp(s as i64))
                        .unwrap_or_default(),
                    bdk_wallet::chain::ChainPosition::Confirmed { .. } => MessageField::none(),
                };
                list_unspent_outputs_response::Output {
                    txid: MessageField::some(ReverseHex::encode(&utxo.outpoint.txid)),
                    vout: utxo.outpoint.vout,
                    value_sats: utxo.txout.value.to_sat(),
                    is_internal: utxo.keychain == bdk_wallet::KeychainKind::Internal,
                    is_confirmed: chain_position.is_some(),
                    confirmed_at_block: chain_position
                        .map(|(anchor, _)| anchor.block_id.height)
                        .unwrap_or_default(),
                    confirmed_at_time: chain_position
                        .map(|(anchor, _)| wrap_timestamp(anchor.confirmation_time as i64))
                        .unwrap_or_default(),
                    confirmed_transitively: chain_position
                        .and_then(|(_, t)| t)
                        .map(|t| MessageField::some(ReverseHex::encode(&t)))
                        .unwrap_or_default(),
                    unconfirmed_last_seen,
                    address: Address::from_script(
                        utxo.txout.script_pubkey.as_script(),
                        self.validator().network(),
                    )
                    .map(|addr| crate::proto::wrap_string(addr.to_string()))
                    .unwrap_or_default(),
                }
            })
            .collect();

        Ok(Response::new(ListUnspentOutputsResponse { outputs }))
    }

    async fn list_transactions(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ListTransactionsRequest>,
    ) -> ServiceResult<ListTransactionsResponse> {
        let transactions = self
            .list_wallet_transactions()
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(ListTransactionsResponse {
            transactions: transactions.iter().map(WalletTransaction::from).collect(),
        }))
    }

    async fn send_transaction(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, SendTransactionRequest>,
    ) -> ServiceResult<SendTransactionResponse> {
        let SendTransactionRequest {
            destinations,
            fee_rate,
            op_return_message,
            required_utxos,
            drain_wallet_to,
            ..
        } = request.to_owned_message();

        let required_utxos = required_utxos
            .into_iter()
            .map(|utxo| {
                let txid = utxo
                    .txid
                    .into_option()
                    .ok_or_else(|| missing_field::<RequiredUtxo>("txid"))?
                    .decode_status::<RequiredUtxo, _>("txid")?;
                Ok(bdk_wallet::bitcoin::OutPoint {
                    txid,
                    vout: utxo.vout,
                })
            })
            .collect::<Result<Vec<_>, ConnectError>>()?;

        // Parse and validate all destination addresses, but assume network valid
        let destinations_validated = destinations
            .iter()
            .map(|(address, amount)| {
                let address = self.parse_checked_address(address)?;

                let amount = Amount::from_sat(*amount);
                if amount.is_dust(&address.script_pubkey()) {
                    return Err(ConnectError::invalid_argument(format!(
                        "amount is below dust limit: {amount} to {address}"
                    )));
                }

                Ok((address, amount))
            })
            .collect::<Result<HashMap<bdk_wallet::bitcoin::Address, Amount>, ConnectError>>()?;

        if destinations_validated.is_empty()
            && !op_return_message.is_set()
            && drain_wallet_to.is_none()
        {
            return Err(ConnectError::invalid_argument(
                "no destinations or op_return_message provided",
            ));
        }

        let drain_wallet_to = drain_wallet_to
            .map(|s| self.parse_checked_address(&s))
            .transpose()?;

        if drain_wallet_to.is_some() && !required_utxos.is_empty() {
            return Err(ConnectError::invalid_argument(
                "cannot provide both drain_wallet_to and required_utxos",
            ));
        }

        let fee_policy = fee_rate
            .into_option()
            .map(|fee_rate| fee_rate.try_into())
            .transpose()?;

        let op_return_message = op_return_message
            .into_option()
            .map(|m| m.decode_status::<SendTransactionRequest, _>("op_return_message"))
            .transpose()?;

        let txid = self
            .send_wallet_transaction(
                destinations_validated,
                CreateTransactionParams {
                    fee_policy,
                    op_return_message,
                    required_utxos,
                    drain_wallet_to,
                },
            )
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(SendTransactionResponse {
            txid: MessageField::some(ReverseHex::encode(&txid)),
        }))
    }

    async fn unlock_wallet(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, UnlockWalletRequest>,
    ) -> ServiceResult<UnlockWalletResponse> {
        let UnlockWalletRequest { password, .. } = request.to_owned_message();
        self.unlock_existing_wallet(password.as_str())
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(UnlockWalletResponse::default()))
    }

    async fn create_wallet(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, CreateWalletRequest>,
    ) -> ServiceResult<CreateWalletResponse> {
        // TODO: needs a way of creating /multiple/ wallets. RPC for unloading/erasing a wallet?
        if self.is_initialized().await {
            let err = WalletInitialization::AlreadyExists;
            return Err(ConnectError::already_exists(format!("{err:#}")));
        }
        let CreateWalletRequest {
            mut mnemonic_words,
            mnemonic_path,
            password,
        } = request.to_owned_message();
        if !mnemonic_words.is_empty() && !mnemonic_path.is_empty() {
            return Err(ConnectError::invalid_argument(
                "cannot provide both mnemonic and mnemonic path",
            ));
        }
        if !mnemonic_path.is_empty() {
            let read = std::fs::read_to_string(&mnemonic_path).map_err(|err| {
                ConnectError::invalid_argument(format!(
                    "failed to read mnemonic from {mnemonic_path}: {err:#}"
                ))
            })?;
            mnemonic_words = read.split_whitespace().map(|s| s.to_string()).collect();
        }
        if !mnemonic_words.is_empty() && mnemonic_words.len() != 12 {
            return Err(ConnectError::invalid_argument("mnemonic must be 12 words"));
        }

        let parsed = if mnemonic_words.is_empty() {
            None
        } else {
            Some(
                Mnemonic::from_str(&mnemonic_words.join(" ")).map_err(|err| {
                    ConnectError::invalid_argument(format!("failed to parse mnemonic: {err:#}"))
                })?,
            )
        };

        let password = if password.is_empty() {
            None
        } else {
            Some(password.as_str())
        };

        self.create_wallet(&mut rand::rngs::SysRng, parsed, password)
            .await
            .map_err(|err| err.builder().to_connect_error())?;

        Ok(Response::new(CreateWalletResponse::default()))
    }

    async fn full_scan(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, FullScanRequest>,
    ) -> ServiceResult<FullScanResponse> {
        let tip_hash = self
            .full_scan()
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(FullScanResponse {
            tip_hash: MessageField::some(ReverseHex::encode(&tip_hash)),
        }))
    }

    async fn create_p2qh_address(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, CreateP2qhAddressRequest>,
    ) -> ServiceResult<CreateP2qhAddressResponse> {
        let CreateP2qhAddressRequest { scheme, .. } = request.to_owned_message();
        let store_scheme = map_scheme::<CreateP2qhAddressRequest>(scheme)?;
        let record = self
            .create_p2qh_address(store_scheme)
            .map_err(|err| err.builder().to_connect_error())?;
        let address = record
            .address(self.validator().network())
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(CreateP2qhAddressResponse {
            address: address.to_string(),
            script_pubkey: MessageField::some(ConsensusHex::encode(
                &record.script_pubkey().into_bytes(),
            )),
            scheme: store_scheme_to_proto(store_scheme).into(),
            index: index_field(record.index),
        }))
    }

    async fn list_p2qh_outputs(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ListP2qhOutputsRequest>,
    ) -> ServiceResult<ListP2qhOutputsResponse> {
        let network = self.validator().network();
        let outputs = self
            .list_p2qh_outputs()
            .map_err(|err| err.builder().to_connect_error())?
            .into_iter()
            .map(|o| {
                let address = o
                    .record
                    .address(network)
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                list_p2qh_outputs_response::Output {
                    txid: MessageField::some(ReverseHex::encode(&o.outpoint.txid)),
                    vout: o.outpoint.vout,
                    value_sats: o.txout.value.to_sat(),
                    script_pubkey: MessageField::some(ConsensusHex::encode(
                        &o.txout.script_pubkey.into_bytes(),
                    )),
                    scheme: store_scheme_to_proto(o.record.scheme).into(),
                    index: index_field(o.record.index),
                    address,
                }
            })
            .collect();
        Ok(Response::new(ListP2qhOutputsResponse { outputs }))
    }

    async fn spend_p2qh(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, SpendP2qhRequest>,
    ) -> ServiceResult<SpendP2qhResponse> {
        let SpendP2qhRequest {
            txid,
            vout,
            destination,
            amount_sats,
            fee_sats,
            ..
        } = request.to_owned_message();
        let outpoint = outpoint_from::<SpendP2qhRequest>(txid, vout)?;
        let destination = parse_address(&destination, self.validator().network())?;
        let fee = fee_sats.into_option().map(|v| Amount::from_sat(v.value));
        let outcome = self
            .spend_p2qh(outpoint, destination, Amount::from_sat(amount_sats), fee)
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(SpendP2qhResponse {
            txid: MessageField::some(ReverseHex::encode(&outcome.txid)),
            change_address: outcome.change_address.unwrap_or_default(),
            change_sats: outcome.change_sats,
        }))
    }

    async fn get_vault_info(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetVaultInfoRequest>,
    ) -> ServiceResult<GetVaultInfoResponse> {
        let network = self.validator().network();
        let info = self
            .vault_info()
            .map_err(|err| err.builder().to_connect_error())?;
        let mut vaulted_sats = 0;
        let mut unvaulting_sats = 0;
        let mut outputs = Vec::with_capacity(info.outputs.len());
        for o in &info.outputs {
            // `vault_info` lists confirmed outputs only.
            let confirmed_height = o.confirmed_height.unwrap_or_default();
            let (state, unlock_height, target_address, target_sats) = match &o.kind {
                vault_store::OutputKind::Vault => {
                    vaulted_sats += o.value_sats;
                    (vault_output::State::STATE_VAULTED, 0, String::new(), 0)
                }
                vault_store::OutputKind::Trigger {
                    target_spk,
                    target_sats,
                    ..
                } => {
                    unvaulting_sats += o.value_sats;
                    let unlock_height = confirmed_height + o.params.spend_delay;
                    let state = if info.tip_height + 1 >= unlock_height {
                        vault_output::State::STATE_UNVAULT_READY
                    } else {
                        vault_output::State::STATE_UNVAULTING
                    };
                    let target_address =
                        Address::from_script(bitcoin::Script::from_bytes(target_spk), network)
                            .map(|a| a.to_string())
                            .unwrap_or_default();
                    (state, unlock_height, target_address, *target_sats)
                }
            };
            outputs.push(VaultOutput {
                txid: MessageField::some(ReverseHex::encode(&o.txid)),
                vout: o.vout,
                value_sats: o.value_sats,
                state: state.into(),
                confirmed_height,
                unlock_height,
                target_address,
                target_sats,
                recovery_address: Address::from_script(&o.params.recovery_script_pubkey(), network)
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
            });
        }
        let config = info
            .config
            .as_ref()
            .map(|c| vault_config_to_proto(c, network))
            .transpose()?;
        Ok(Response::new(GetVaultInfoResponse {
            config: config.map_or_else(MessageField::none, MessageField::some),
            vaulted_sats,
            unvaulting_sats,
            outputs,
            tip_height: info.tip_height,
        }))
    }

    async fn configure_vault(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ConfigureVaultRequest>,
    ) -> ServiceResult<ConfigureVaultResponse> {
        let ConfigureVaultRequest {
            recovery_key,
            spend_delay_blocks,
            ..
        } = request.to_owned_message();
        let (params, discovered_outputs) = self
            .configure_vault(&recovery_key, spend_delay_blocks)
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(ConfigureVaultResponse {
            config: MessageField::some(vault_config_to_proto(&params, self.validator().network())?),
            discovered_outputs,
        }))
    }

    async fn trigger_unvault(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, TriggerUnvaultRequest>,
    ) -> ServiceResult<TriggerUnvaultResponse> {
        let TriggerUnvaultRequest {
            txid,
            vout,
            destination,
            amount_sats,
            withdrawal_fee_sats,
            ..
        } = request.to_owned_message();
        let outpoint = outpoint_from::<TriggerUnvaultRequest>(txid, vout)?;
        let destination = parse_address(&destination, self.validator().network())?;
        let withdrawal_fee = withdrawal_fee_sats
            .into_option()
            .map_or(DEFAULT_WITHDRAWAL_FEE_SATS, |v| v.value);
        let txid = self
            .trigger_unvault(
                outpoint,
                destination,
                Amount::from_sat(amount_sats),
                Amount::from_sat(withdrawal_fee),
            )
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(TriggerUnvaultResponse {
            txid: MessageField::some(ReverseHex::encode(&txid)),
            // `vault_store::trigger_outputs` puts the trigger output first.
            trigger_vout: 0,
        }))
    }

    async fn complete_unvault(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, CompleteUnvaultRequest>,
    ) -> ServiceResult<CompleteUnvaultResponse> {
        let CompleteUnvaultRequest { txid, vout, .. } = request.to_owned_message();
        let outpoint = outpoint_from::<CompleteUnvaultRequest>(txid, vout)?;
        let txid = self
            .complete_unvault(outpoint)
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(CompleteUnvaultResponse {
            txid: MessageField::some(ReverseHex::encode(&txid)),
        }))
    }

    async fn recover_vault(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, RecoverVaultRequest>,
    ) -> ServiceResult<RecoverVaultResponse> {
        let RecoverVaultRequest {
            txid,
            vout,
            funding_psbt,
            ..
        } = request.to_owned_message();
        let outpoint = outpoint_from::<RecoverVaultRequest>(txid, vout)?;
        let funding = (!funding_psbt.is_empty())
            .then(|| {
                bitcoin::Psbt::from_str(&funding_psbt).map_err(|err| {
                    crate::server::invalid_field_value::<RecoverVaultRequest, _>(
                        "funding_psbt",
                        &funding_psbt,
                        err,
                    )
                })
            })
            .transpose()?;
        let txid = self
            .recover_vault(outpoint, funding)
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(RecoverVaultResponse {
            txid: MessageField::some(ReverseHex::encode(&txid)),
        }))
    }

    async fn new_tapscript_key(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, NewTapscriptKeyRequest>,
    ) -> ServiceResult<NewTapscriptKeyResponse> {
        let key = self
            .new_tapscript_key()
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(NewTapscriptKeyResponse {
            key_index: key.index,
            xonly_pubkey: MessageField::some(Hex::encode(&key.xonly_pubkey.serialize())),
        }))
    }

    async fn create_tapscript_address(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, CreateTapscriptAddressRequest>,
    ) -> ServiceResult<CreateTapscriptAddressResponse> {
        let CreateTapscriptAddressRequest { leaf_scripts, .. } = request.to_owned_message();
        let leaves = leaf_scripts
            .into_iter()
            .map(|leaf| {
                leaf.decode_status::<CreateTapscriptAddressRequest, Vec<u8>>("leaf_scripts")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let created = self
            .create_tapscript_address(leaves)
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(CreateTapscriptAddressResponse {
            tree_id: created.tree.id,
            address: created.address.to_string(),
            script_pubkey: MessageField::some(ConsensusHex::encode(
                &created.tree.script_pubkey().into_bytes(),
            )),
            discovered_outputs: created.discovered_outputs,
        }))
    }

    async fn list_tapscript_outputs(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ListTapscriptOutputsRequest>,
    ) -> ServiceResult<ListTapscriptOutputsResponse> {
        let listed = self
            .list_tapscript_outputs()
            .map_err(|err| err.builder().to_connect_error())?;
        let outputs = listed
            .outputs
            .iter()
            .map(|o| TapscriptOutput {
                txid: MessageField::some(ReverseHex::encode(&o.txid)),
                vout: o.vout,
                value_sats: o.value_sats,
                tree_id: o.tree_id,
                confirmed_height: o.confirmed_height.unwrap_or(0),
                spent_by: o.spent_by.map_or_else(MessageField::none, |txid| {
                    MessageField::some(ReverseHex::encode(&txid))
                }),
            })
            .collect();
        Ok(Response::new(ListTapscriptOutputsResponse {
            outputs,
            tip_height: listed.tip_height,
        }))
    }

    async fn spend_tapscript(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, SpendTapscriptRequest>,
    ) -> ServiceResult<SpendTapscriptResponse> {
        let SpendTapscriptRequest {
            txid,
            vout,
            leaf_index,
            witness,
            outputs,
            lock_time,
            sequence,
            ..
        } = request.to_owned_message();
        let outpoint = outpoint_from::<SpendTapscriptRequest>(txid, vout)?;
        let network = self.validator().network();
        let mut items = Vec::with_capacity(witness.len());
        for (index, item) in witness.into_iter().enumerate() {
            let raw = item.raw.into_option();
            let key = item.wallet_signature_key.into_option();
            items.push(match (raw, key) {
                (Some(raw), None) => WitnessItem::Raw(
                    raw.decode_status::<SpendTapscriptRequest, Vec<u8>>("witness.raw")?,
                ),
                (None, Some(key)) => WitnessItem::WalletSignature {
                    key_index: key.value,
                },
                _ => {
                    return Err(crate::wallet::error::Tapscript::BadWitnessItem { index }
                        .builder()
                        .to_connect_error());
                }
            });
        }
        let outputs = outputs
            .into_iter()
            .map(|output| {
                Ok((
                    parse_address(&output.address, network)?,
                    Amount::from_sat(output.value_sats),
                ))
            })
            .collect::<Result<Vec<_>, ConnectError>>()?;
        let lock_time = lock_time
            .into_option()
            .map(|v| bitcoin::absolute::LockTime::from_consensus(v.value));
        let sequence = sequence.into_option().map(|v| bitcoin::Sequence(v.value));
        let (txid, fee) = self
            .spend_tapscript(outpoint, leaf_index, items, outputs, lock_time, sequence)
            .await
            .map_err(|err| err.builder().to_connect_error())?;
        Ok(Response::new(SpendTapscriptResponse {
            txid: MessageField::some(ReverseHex::encode(&txid)),
            fee_sats: fee.to_sat(),
        }))
    }
}
