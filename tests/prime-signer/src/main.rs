//! Signs a PSBT with the code that Foundation's Passport Prime uses, for the tests.
//!
//! Same steps as the Bitcoin app of KeyOS, with the same library at the same commit:
//! ngwallet checks the network and the transaction, then BDK signs once per address type.
//! This is NOT the Prime simulator: there is no screen, no QR code, no file transfer and
//! no account list. A pass says that Prime's checks and signatures work with our file,
//! not that the whole device does.
//!
//! stdin, three lines, so that nothing is ever in the process list:
//!   1. the mnemonic (public test words only)
//!   2. "strict": refuse a SegWit v0 coin that comes without its previous transaction, or
//!      "trust": what the app does after the user goes on past "Unable to verify inputs"
//!   3. the PSBT in base64
//! stdout, one JSON object: the signed PSBT and what the device would show, or, with exit
//! code 3, {"refused": reason}. Regtest and account 0 only.

use bdk_wallet::bitcoin::{Network, NetworkKind, Psbt, bip32::Xpriv, secp256k1::Secp256k1};
use bdk_wallet::keys::bip39::Mnemonic;
use bdk_wallet::template::{Bip44, Bip49, Bip84, Bip86};
use bdk_wallet::{KeychainKind, SignOptions, Wallet};
use ngwallet::psbt::{ValidationOptions, validate, validate_network};
use serde_json::{Value, json};
use std::error::Error;
use std::io::Read;

const NETWORK: Network = Network::Regtest;

fn sign(master: Xpriv, psbt: &mut Psbt, trust: bool) -> Result<Value, Box<dyn Error>> {
    if validate_network(psbt)? == Some(NetworkKind::Main) {
        return Err("a mainnet transaction".into());
    }
    let options = ValidationOptions { registered_multisig: None, trust_witness_utxo: trust };
    let shown = validate(&Secp256k1::new(), &master, psbt, NETWORK, options)?;

    macro_rules! sign_as {
        ($($template:ident),*) => {$(
            Wallet::create(
                $template(master, KeychainKind::External),
                $template(master, KeychainKind::Internal),
            )
            .network(NETWORK)
            .create_wallet_no_persist()?
            .sign(psbt, SignOptions { trust_witness_utxo: trust, ..Default::default() })?;
        )*};
    }
    sign_as!(Bip44, Bip49, Bip84, Bip86);

    Ok(json!({
        "psbt": psbt.to_string(),
        "own_inputs": shown.inputs.len(),
        "sent": shown.total().to_sat(),
        "self_send": shown.total_self_send.to_sat(),
        "fee": shown.fee.to_sat(),
    }))
}

/// Bad input to this program. The message never repeats what was read.
fn usage(what: &str) -> ! {
    eprintln!("prime-signer: {what}");
    std::process::exit(2)
}

fn main() {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        usage("stdin is not text");
    }
    let lines: Vec<&str> = input.lines().map(str::trim).collect();
    let [words, mode, psbt] = lines[..] else { usage("three lines expected on stdin") };
    let Ok(words) = Mnemonic::parse(words) else { usage("line 1 is not a mnemonic") };
    let trust = match mode {
        "trust" => true,
        "strict" => false,
        _ => usage("line 2 is neither trust nor strict"),
    };
    let Ok(mut psbt) = psbt.parse::<Psbt>() else { usage("line 3 is not a PSBT") };
    let Ok(master) = Xpriv::new_master(NETWORK, &words.to_seed("")) else { usage("no master key") };

    match sign(master, &mut psbt, trust) {
        Ok(result) => println!("{result}"),
        Err(reason) => {
            println!("{}", json!({ "refused": reason.to_string() }));
            std::process::exit(3)
        }
    }
}
