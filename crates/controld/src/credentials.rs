use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use uu_linux_hybrid::control::AccountCredential;

use crate::config::{self, CredentialBackend};

const MAX_ENCRYPTED_SIZE: usize = 64 * 1024;
// Keep the name bound into existing systemd credentials.
const NAME: &str = "uu-linux-hybrid-account";
const FILE_HEADER: &[u8; 8] = b"UUcred01";

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    key: Option<PathBuf>,
}

impl Store {
    pub fn for_user() -> Option<Self> {
        let settings = config::get().ok()?;
        let key = match settings.credential_backend {
            CredentialBackend::Systemd => None,
            CredentialBackend::File => settings.credential_key_path.clone(),
            CredentialBackend::Disabled => return None,
        };
        Some(Self {
            path: settings.credential_path.clone(),
            key,
        })
    }

    fn crypt(&self, operation: &str, bytes: &[u8]) -> io::Result<Vec<u8>> {
        let Some(path) = &self.key else {
            return systemd_crypt(operation, bytes);
        };
        let mut file = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.len() != 32
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(io::Error::other(
                "凭据密钥须为当前用户持有且仅本人可读写的 32 字节文件",
            ));
        }
        let mut key = [0; 32];
        file.read_exact(&mut key)?;
        let cipher = openssl::symm::Cipher::aes_256_gcm();
        let failed = |_| io::Error::other("本地凭据加密或验证失败");
        if operation == "encrypt" {
            let mut nonce = [0; 12];
            let mut tag = [0; 16];
            openssl::rand::rand_bytes(&mut nonce).map_err(failed)?;
            let ciphertext = openssl::symm::encrypt_aead(
                cipher,
                &key,
                Some(&nonce),
                FILE_HEADER,
                bytes,
                &mut tag,
            )
            .map_err(failed)?;
            Ok([FILE_HEADER.as_slice(), &nonce, &tag, &ciphertext].concat())
        } else {
            let encrypted = bytes
                .strip_prefix(FILE_HEADER)
                .ok_or_else(|| io::Error::other("文件凭据格式异常"))?;
            let (nonce, encrypted) = encrypted
                .split_at_checked(12)
                .ok_or_else(|| io::Error::other("文件凭据不完整"))?;
            let (tag, ciphertext) = encrypted
                .split_at_checked(16)
                .ok_or_else(|| io::Error::other("文件凭据不完整"))?;
            openssl::symm::decrypt_aead(cipher, &key, Some(nonce), FILE_HEADER, ciphertext, tag)
                .map_err(failed)
        }
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    pub fn load(&self) -> io::Result<AccountCredential> {
        let mut encrypted = Vec::new();
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&self.path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("账号凭据必须是普通文件"));
        }
        file.take((MAX_ENCRYPTED_SIZE + 1) as u64)
            .read_to_end(&mut encrypted)?;
        if encrypted.len() > MAX_ENCRYPTED_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "保存的账号凭证过大",
            ));
        }
        let plaintext = self.crypt("decrypt", &encrypted)?;
        serde_json::from_slice(&plaintext)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "保存的账号凭证格式异常"))
    }

    pub fn save(&self, credential: &AccountCredential) -> io::Result<()> {
        credential.validate()?;
        let plaintext = serde_json::to_vec(credential).map_err(io::Error::other)?;
        if plaintext.len() > MAX_ENCRYPTED_SIZE {
            return Err(io::Error::other("账号凭据过大"));
        }
        let encrypted = self.crypt("encrypt", &plaintext)?;
        if encrypted.len() > MAX_ENCRYPTED_SIZE {
            return Err(io::Error::other("加密后的账号凭据过大"));
        }
        let directory = self.path.parent().expect("credential path has a directory");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;

        publish(directory, &encrypted, |temp| fs::rename(temp, &self.path))
    }

    pub fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

fn publish(
    directory: &Path,
    bytes: &[u8],
    commit: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let mut suffix = [0_u8; 12];
    openssl::rand::rand_bytes(&mut suffix).map_err(io::Error::other)?;
    let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
    let temporary = directory.join(format!(".account-{suffix}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| commit(&temporary));
    let _ = fs::remove_file(&temporary);
    result?;
    File::open(directory)?.sync_all()
}

// Only a new container volume gets an automatic key. Never replace a key
// another process published, or generate one for existing ciphertext.
pub fn prepare_container(cfg: &config::Config) -> io::Result<()> {
    let Some(root) = &cfg.container_root else {
        return Ok(());
    };
    let directory = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)?;
    let meta = directory.metadata()?;
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::other("数据目录必须归当前用户所有。"));
    }
    if meta.mode() & 0o7777 != 0o700 {
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    if !matches!(cfg.credential_backend, CredentialBackend::File) {
        return Ok(());
    }
    let key = cfg
        .credential_key_path
        .as_ref()
        .expect("validated file backend");
    if key == &root.join("account.key") && !key.try_exists()? {
        match cfg.credential_path.symlink_metadata() {
            Ok(_) => return Err(io::Error::other("已有登录密文，请恢复原密钥后重启。")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut bytes = [0; 32];
        openssl::rand::rand_bytes(&mut bytes).map_err(io::Error::other)?;
        publish(root, &bytes, |temp| match fs::hard_link(temp, key) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        })?;
    }
    let meta = key.symlink_metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o600
        || meta.len() != 32
    {
        return Err(io::Error::other(
            "登录密钥须是当前用户持有的 0600 文件，长度为 32 字节。",
        ));
    }
    Ok(())
}

fn systemd_crypt(operation: &str, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut child = Command::new("systemd-creds")
        .args([
            "--user",
            "--no-ask-password",
            "--name",
            NAME,
            operation,
            "-",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .expect("piped credential input")
        .write_all(bytes);
    let output = child.wait_with_output()?;
    written?;
    if !output.status.success() || output.stdout.is_empty() {
        return Err(io::Error::other("系统凭据加密服务未完成操作"));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn portable_credentials_survive_reopen_and_require_the_original_key() {
        let root = crate::components::test_scratch("credentials");
        let source = root.0.join("account.cred");
        let key = root.0.join("key");
        let credential = serde_json::from_value(
            serde_json::json!({"phone":"10000000000", "token":"fixture-token"}),
        )
        .unwrap();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key)
            .unwrap();
        file.write_all(&[0x14; 32]).unwrap();
        drop(file);
        Store {
            path: source.clone(),
            key: Some(key.clone()),
        }
        .save(&credential)
        .unwrap();

        let migrated = crate::components::test_scratch("migrated-state");
        let migrated_secret = crate::components::test_scratch("migrated-secret");
        let path = migrated.0.join("account.cred");
        let copied_key = migrated_secret.0.join("key");
        fs::copy(&source, &path).unwrap();
        fs::copy(&key, &copied_key).unwrap();
        let reopened = Store {
            path: path.clone(),
            key: Some(copied_key.clone()),
        };
        let ciphertext = fs::read(&path).unwrap();
        // Plaintext fits the limit, but the encrypted envelope would exceed it.
        let oversized = serde_json::from_value(serde_json::json!({
            "phone":"10000000000", "token":"x".repeat(MAX_ENCRYPTED_SIZE - 50)
        }))
        .unwrap();
        assert!(reopened.save(&oversized).is_err());
        assert_eq!(fs::read(&path).unwrap(), ciphertext);
        assert!(
            !ciphertext
                .windows(13)
                .any(|value| value == b"fixture-token")
        );
        assert_eq!(
            serde_json::to_value(reopened.load().unwrap()).unwrap(),
            serde_json::to_value(&credential).unwrap()
        );
        fs::write(&copied_key, [0x41; 32]).unwrap();
        assert!(reopened.load().is_err());
        assert_eq!(fs::read(&path).unwrap(), ciphertext);
        fs::remove_file(&copied_key).unwrap();
        assert!(reopened.load().is_err());
        assert_eq!(fs::read(&path).unwrap(), ciphertext);
        fs::copy(&key, &copied_key).unwrap();
        assert_eq!(
            serde_json::to_value(reopened.load().unwrap()).unwrap(),
            serde_json::to_value(&credential).unwrap()
        );
    }

    #[test]
    #[ignore = "requires systemd-creds with user-scoped encryption"]
    fn credential_survives_reopen_without_plaintext_on_disk() {
        let test_state = std::env::temp_dir().join(format!(
            "uu-linux-hybrid-credential-test-{}",
            std::process::id()
        ));
        let path = test_state.join("account.cred");
        let store = Store {
            path: path.clone(),
            key: None,
        };
        let dummy = serde_json::json!({"phone":"10000000000", "token":"test-session-value"});
        let credential = serde_json::from_value(dummy.clone()).unwrap();
        store.save(&credential).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let contents = fs::read(&path).unwrap();
        assert!(!contents.windows(18).any(|w| w == b"test-session-value"));
        let reopened = Store { path, key: None };
        assert_eq!(
            serde_json::to_value(reopened.load().unwrap()).unwrap(),
            dummy
        );
        let mut modified = contents;
        let middle = modified.len() / 2;
        modified[middle] = if modified[middle] == b'A' { b'B' } else { b'A' };
        fs::write(&reopened.path, modified).unwrap();
        assert!(reopened.load().is_err());
        reopened.clear().unwrap();
        assert!(!reopened.exists());
        fs::remove_dir(test_state).unwrap();
    }
}
