//! ProvisionMessage tags match official Signal Android/iOS/desktop clients.
//! Both legacy string identifiers and current binary UUID fields are accepted.
use prost::Message;
use zeroize::Zeroize;

#[derive(Message)]
#[prost(skip_debug)]
pub(crate) struct ProvisionMessage {
    #[prost(bytes, optional, tag = "1")] pub aci_public: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "2")] pub aci_private: Option<Vec<u8>>,
    #[prost(string, optional, tag = "3")] pub number: Option<String>,
    #[prost(string, optional, tag = "4")] pub provisioning_code: Option<String>,
    #[prost(string, optional, tag = "5")] pub user_agent: Option<String>,
    #[prost(bytes, optional, tag = "6")] pub profile_key: Option<Vec<u8>>,
    #[prost(bool, optional, tag = "7")] pub read_receipts: Option<bool>,
    #[prost(string, optional, tag = "8")] pub aci: Option<String>,
    #[prost(uint32, optional, tag = "9")] pub provisioning_version: Option<u32>,
    #[prost(string, optional, tag = "10")] pub pni: Option<String>,
    #[prost(bytes, optional, tag = "11")] pub pni_public: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "12")] pub pni_private: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "13")] pub master_key: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "14")] pub ephemeral_backup_key: Option<Vec<u8>>,
    #[prost(string, optional, tag = "15")] pub account_entropy_pool: Option<String>,
    #[prost(bytes, optional, tag = "16")] pub media_root_backup_key: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "17")] pub aci_binary: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "18")] pub pni_binary: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "19")] pub auth_credential_salt: Option<Vec<u8>>,
}
impl Drop for ProvisionMessage {
    fn drop(&mut self) {
        self.aci_private.zeroize(); self.pni_private.zeroize(); self.provisioning_code.zeroize();
        self.profile_key.zeroize(); self.master_key.zeroize(); self.ephemeral_backup_key.zeroize();
        self.account_entropy_pool.zeroize(); self.media_root_backup_key.zeroize(); self.auth_credential_salt.zeroize();
        self.number.zeroize(); self.aci.zeroize(); self.pni.zeroize();
        self.aci_binary.zeroize(); self.pni_binary.zeroize();
    }
}

#[derive(Message)]
pub(crate) struct DeviceName {
    #[prost(bytes, tag = "1")] pub ephemeral_public: Vec<u8>,
    #[prost(bytes, tag = "2")] pub synthetic_iv: Vec<u8>,
    #[prost(bytes, tag = "3")] pub ciphertext: Vec<u8>,
}
