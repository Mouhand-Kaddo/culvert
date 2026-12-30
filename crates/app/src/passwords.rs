//! Saves sign-in details in the desktop's keyring, never in Culvert's own files.

use std::collections::HashMap;

use gtk::glib;
use libsecret::{COLLECTION_DEFAULT, Schema, SchemaAttributeType, SchemaFlags};
use serde::{Deserialize, Serialize};

use crate::APP_ID;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignIn {
    pub username: String,
    pub password: String,
}

fn schema() -> Schema {
    let attributes = HashMap::from([
        ("vpn", SchemaAttributeType::String),
        ("realm", SchemaAttributeType::String),
    ]);
    Schema::new(APP_ID, SchemaFlags::NONE, attributes)
}

pub async fn load(vpn_id: &str, realm: &str) -> Option<SignIn> {
    let attributes = HashMap::from([("vpn", vpn_id), ("realm", realm)]);
    let saved = libsecret::password_lookup_future(Some(&schema()), attributes)
        .await
        .ok()??;
    serde_json::from_str(&saved).ok()
}

pub async fn save(
    vpn_id: &str,
    realm: &str,
    label: &str,
    sign_in: &SignIn,
) -> Result<(), glib::Error> {
    let attributes = HashMap::from([("vpn", vpn_id), ("realm", realm)]);
    let contents = serde_json::to_string(sign_in).unwrap_or_default();
    let label = format!("Culvert: {label}");
    libsecret::password_store_future(
        Some(&schema()),
        attributes,
        Some(COLLECTION_DEFAULT),
        &label,
        &contents,
    )
    .await
}

pub async fn forget(vpn_id: &str) {
    let _ =
        libsecret::password_clear_future(Some(&schema()), HashMap::from([("vpn", vpn_id)])).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs a keyring; run it with `make keyring`"]
    fn sign_ins_are_kept_and_forgotten() {
        glib::MainContext::default().block_on(async {
            let sign_in = SignIn {
                username: "sam".into(),
                password: "p\"ä".into(),
            };
            save("vpn", "Auth", "Test", &sign_in).await.unwrap();
            assert_eq!(load("vpn", "Auth").await.unwrap().password, "p\"ä");
            assert!(load("other", "Auth").await.is_none());
            forget("vpn").await;
            assert!(load("vpn", "Auth").await.is_none());
        });
    }
}
