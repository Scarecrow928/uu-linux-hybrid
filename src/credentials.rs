use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    process::{Command, Stdio},
};

use uu_linux_hybrid::control::AccountCredential;

const MAX_ENCRYPTED_SIZE: usize = 64 * 1024;
// Keep the name bound into existing systemd credentials.
const NAME: &str = "uulinux-account";

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn for_user() -> Option<Self> {
        let directory = env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
                    .map(|path| path.join(".local/state"))
            })?;
        Some(Self {
            path: directory.join("uulinux/account.cred"),
        })
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    pub fn load(&self) -> io::Result<AccountCredential> {
        let mut encrypted = Vec::new();
        File::open(&self.path)?
            .take((MAX_ENCRYPTED_SIZE + 1) as u64)
            .read_to_end(&mut encrypted)?;
        if encrypted.len() > MAX_ENCRYPTED_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "保存的账号凭证过大",
            ));
        }
        let plaintext = crypt("decrypt", &encrypted)?;
        serde_json::from_slice(&plaintext)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "保存的账号凭证格式异常"))
    }

    pub fn save(&self, credential: &AccountCredential) -> io::Result<()> {
        let plaintext = serde_json::to_vec(credential).map_err(io::Error::other)?;
        let encrypted = crypt("encrypt", &plaintext)?;
        let directory = self.path.parent().expect("credential path has a directory");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;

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
            .write_all(&encrypted)
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::rename(&temporary, &self.path));
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        File::open(directory)?.sync_all()
    }

    pub fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

fn crypt(operation: &str, bytes: &[u8]) -> io::Result<Vec<u8>> {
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
    #[ignore = "requires systemd-creds with user-scoped encryption"]
    fn credential_survives_reopen_without_plaintext_on_disk() {
        let test_state =
            env::temp_dir().join(format!("uulinux-credential-test-{}", std::process::id()));
        let path = test_state.join("account.cred");
        let store = Store { path: path.clone() };
        let dummy = serde_json::json!({"phone":"10000000000", "token":"test-session-value"});
        let credential = serde_json::from_value(dummy.clone()).unwrap();
        store.save(&credential).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let contents = fs::read(&path).unwrap();
        assert!(!contents.windows(18).any(|w| w == b"test-session-value"));
        let reopened = Store { path };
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
