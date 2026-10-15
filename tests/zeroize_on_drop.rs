//! Every type holding secret key material zeroizes it on drop.

#![cfg(all(
    feature = "viewing-keys",
    feature = "fmd-experimental",
    feature = "stealth-experimental"
))]

use zeroize::ZeroizeOnDrop;

use cipher_clerk::crypto::SecretKey;
use cipher_clerk::fmd::compact::{CompactDetectionKey, CompactSecretKey};
use cipher_clerk::fmd::{DetectionKey, RootKey};
use cipher_clerk::stealth::DiversifierKey;
use cipher_clerk::viewing_keys::{
    FullViewingKey, IncomingViewingKey, OutgoingViewingKey, SecretMaterial, SpendKey,
};

fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn secret_key_types_zeroize_on_drop() {
    zeroizes_on_drop::<SecretKey>();
    zeroizes_on_drop::<SpendKey>();
    zeroizes_on_drop::<IncomingViewingKey>();
    zeroizes_on_drop::<OutgoingViewingKey>();
    zeroizes_on_drop::<FullViewingKey>();
    zeroizes_on_drop::<SecretMaterial>();
    zeroizes_on_drop::<DiversifierKey>();
    zeroizes_on_drop::<RootKey>();
    zeroizes_on_drop::<DetectionKey>();
    zeroizes_on_drop::<CompactSecretKey>();
    zeroizes_on_drop::<CompactDetectionKey>();
}
