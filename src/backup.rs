use amplify::s;
use chacha20poly1305::aead::{generic_array::GenericArray, stream};
use rand::{distr::Alphanumeric, RngExt};
use scrypt::password_hash::Salt;
use tempfile::TempDir;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;

use std::fs::{create_dir_all, read_to_string, remove_file, write, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::crypto::{aead_from_key, derive_key, KdfParams, KEY_LEN};
use crate::error::APIError;
use crate::utils::LOGS_DIR;

const BACKUP_BUFFER_LEN_ENCRYPT: usize = 239; // 255 max, leaving 16 for the checksum
const BACKUP_BUFFER_LEN_DECRYPT: usize = BACKUP_BUFFER_LEN_ENCRYPT + 16;
const BACKUP_SALT_LENGTH: usize = 32;
const BACKUP_NONCE_LENGTH: usize = 19;
const BACKUP_VERSION: u8 = 1;

struct BackupPaths {
    encrypted: PathBuf,
    nonce: PathBuf,
    salt: PathBuf,
    tempdir: TempDir,
    version: PathBuf,
    zip: PathBuf,
}

struct CypherSecrets {
    key: [u8; KEY_LEN],
    nonce: [u8; BACKUP_NONCE_LENGTH],
}

/// Create a backup of the wallet as a file with the provided name and encrypted with the
/// provided password.
///
/// Scrypt is used for hashing and xchacha20poly1305 is used for encryption. A random salt for
/// hashing and a random nonce for encrypting are randomly generated and included in the final
/// backup file, along with the backup version
pub(crate) fn do_backup(
    wallet_dir: &Path,
    backup_file: &Path,
    password: &str,
) -> Result<(), APIError> {
    // setup
    tracing::info!("starting backup...");
    if backup_file.exists() {
        Err(APIError::InvalidBackupPath)?;
    }
    let tmp_base_path = get_parent_path(backup_file)?;
    let files = get_backup_paths(&tmp_base_path)?;
    let salt: String = rand::rng()
        .sample_iter(&Alphanumeric)
        .take(BACKUP_SALT_LENGTH)
        .map(char::from)
        .collect();
    tracing::debug!("using generated salt: {}", &salt);
    let nonce: String = rand::rng()
        .sample_iter(&Alphanumeric)
        .take(BACKUP_NONCE_LENGTH)
        .map(char::from)
        .collect();
    tracing::debug!("using generated nonce: {}", &nonce);

    // create zip archive of wallet data
    tracing::debug!("\nzipping {:?} to {:?}", &wallet_dir, &files.zip);
    zip_dir(wallet_dir, &files.zip)?;

    // encrypt the backup file
    tracing::debug!("\nencrypting {:?} to {:?}", &files.zip, &files.encrypted);
    encrypt_file(&files.zip, &files.encrypted, password, &salt, &nonce)?;

    // add backup nonce + salt + version to final zip file
    write(files.nonce, nonce)?;
    write(files.salt, salt)?;
    write(files.version, BACKUP_VERSION.to_string())?;
    tracing::debug!("\nzipping {:?} to {:?}", &files.tempdir, &backup_file);
    zip_dir(files.tempdir.path(), backup_file)?;

    tracing::info!("backup completed");
    Ok(())
}

/// Restore a backup from the given file and password to the provided target directory.
pub(crate) fn restore_backup(
    backup_path: &Path,
    password: &str,
    target_dir: &Path,
) -> Result<(), APIError> {
    // setup
    tracing::info!("starting restore...");
    let backup_file = PathBuf::from(backup_path);
    let tmp_base_path = get_parent_path(&backup_file)?;
    let files = get_backup_paths(&tmp_base_path)?;
    let target_dir_path = PathBuf::from(&target_dir);

    // unpack given zip file and retrieve backup data
    tracing::info!("unzipping {:?}", backup_file);
    unzip(&backup_file, &PathBuf::from(files.tempdir.path()))?;
    let nonce = read_to_string(files.nonce)?;
    tracing::debug!("using retrieved nonce: {}", &nonce);
    let salt = read_to_string(files.salt)?;
    tracing::debug!("using retrieved salt: {}", &salt);
    let version = read_to_string(files.version)?
        .parse::<u8>()
        .map_err(|e| APIError::Unexpected(format!("Failed to get backup version: {e}")))?;
    tracing::debug!("retrieved version: {}", &version);
    if version != BACKUP_VERSION {
        return Err(APIError::UnsupportedBackupVersion {
            version: version.to_string(),
        });
    }

    // decrypt backup and restore files
    tracing::info!("decrypting {:?} to {:?}", files.encrypted, files.zip);
    decrypt_file(&files.encrypted, &files.zip, password, &salt, &nonce)?;
    tracing::info!("unzipping {:?} to {:?}", &files.zip, &target_dir_path);
    unzip(&files.zip, &target_dir_path)?;

    tracing::info!("restore completed");
    Ok(())
}

fn get_backup_paths(tmp_base_path: &Path) -> Result<BackupPaths, APIError> {
    create_dir_all(tmp_base_path)?;
    let tempdir = tempfile::tempdir_in(tmp_base_path)?;
    let encrypted = tempdir.path().join("backup.enc");
    let nonce = tempdir.path().join("backup.nonce");
    let salt = tempdir.path().join("backup.salt");
    let version = tempdir.path().join("backup.version");
    let zip = tempdir.path().join("backup.zip");
    Ok(BackupPaths {
        encrypted,
        nonce,
        salt,
        tempdir,
        version,
        zip,
    })
}

fn get_parent_path(file: &Path) -> Result<PathBuf, APIError> {
    if let Some(parent) = file.parent() {
        Ok(parent.to_path_buf())
    } else {
        Err(APIError::Unexpected(s!("Failed to get parent path")))
    }
}

fn zip_dir(path_in: &Path, path_out: &Path) -> Result<(), APIError> {
    // setup
    let writer = File::create(path_out)?;
    let mut zip = zip::ZipWriter::new(writer);
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Zstd);
    let mut buffer = [0u8; 4096];

    // archive
    let entry_iterator = WalkDir::new(path_in).into_iter().filter_map(|e| e.ok());
    for entry in entry_iterator {
        let path = entry.path();
        let name = path
            .strip_prefix(path_in)
            .map_err(|e| APIError::Unexpected(format!("Failed to get file name: {e}")))?;
        let name_str = name
            .to_str()
            .ok_or_else(|| APIError::Unexpected(s!("Failed to convert file name to string")))?;
        if path.is_file() {
            if path.ends_with("log") {
                continue;
            }
            tracing::debug!("adding file {path:?} as {name:?}");
            zip.start_file(name_str, options).map_err(|e| {
                APIError::Unexpected(format!("Failed creating file in the archive: {e}"))
            })?;
            let mut f = File::open(path)?;
            loop {
                let read_count = f.read(&mut buffer)?;
                if read_count != 0 {
                    zip.write_all(&buffer[..read_count])?;
                } else {
                    break;
                }
            }
        } else if !name.as_os_str().is_empty() {
            if name_str.ends_with(LOGS_DIR) {
                continue;
            }
            tracing::debug!("adding directory {path:?} as {name:?}");
            zip.add_directory(name_str, options).map_err(|e| {
                APIError::Unexpected(format!("Failed to add directory to zip: {e}"))
            })?;
        }
    }

    // finalize
    let mut file = zip
        .finish()
        .map_err(|e| APIError::Unexpected(format!("Failed to finalize zip: {e}")))?;
    file.flush()?;
    file.sync_all()?;

    Ok(())
}

fn unzip(zip_path: &PathBuf, path_out: &Path) -> Result<(), APIError> {
    // setup
    let file =
        File::open(zip_path).map_err(|e| APIError::Unexpected(format!("Failed to unzip: {e}")))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| APIError::Unexpected(format!("Failed to read zip archive: {e}")))?;

    // extract
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| APIError::Unexpected(format!("Failed to get file by index: {e}")))?;
        let outpath = match file.enclosed_name() {
            Some(path) => path_out.join(path),
            None => continue,
        };
        let is_dir = file
            .name()
            .map_err(|e| APIError::Unexpected(format!("Failed to get file name: {e}")))?
            .ends_with('/');
        if is_dir {
            tracing::debug!("creating directory {i} as {}", outpath.display());
            create_dir_all(&outpath)?;
        } else {
            tracing::debug!(
                "extracting file {i} to {} ({} bytes)",
                outpath.display(),
                file.size()
            );
            if let Some(p) = outpath.parent() {
                if !p.exists() {
                    tracing::debug!("creating parent dir {}", p.display());
                    create_dir_all(p)?;
                }
            }
            let mut outfile = File::create(&outpath)?;
            std::io::copy(&mut file, &mut outfile)?;
        }
    }

    Ok(())
}

fn get_cypher_secrets(
    password: &str,
    salt_str: &str,
    nonce_str: &str,
) -> Result<CypherSecrets, APIError> {
    // derive the key from the password, hashing it with scrypt and the provided salt
    let salt = Salt::from_b64(salt_str)
        .map_err(|e| APIError::Unexpected(format!("Failed to create salt: {e}")))?;
    let mut salt_buf = [0u8; Salt::MAX_LENGTH];
    let salt_bytes = salt
        .decode_b64(&mut salt_buf)
        .map_err(|e| APIError::Unexpected(format!("Failed to decode salt: {e}")))?;
    let key = derive_key(password, salt_bytes, KdfParams::BACKUP_V1)?;

    // get nonce from provided str
    let nonce_bytes = nonce_str.as_bytes();
    let nonce: [u8; BACKUP_NONCE_LENGTH] = nonce_bytes[0..BACKUP_NONCE_LENGTH]
        .try_into()
        .map_err(|e| APIError::Unexpected(format!("Failed to get nonce: {e}")))?;

    Ok(CypherSecrets { key, nonce })
}

fn encrypt_file(
    path_cleartext: &PathBuf,
    path_encrypted: &PathBuf,
    password: &str,
    salt_str: &str,
    nonce_str: &str,
) -> Result<(), APIError> {
    let cypher_secrets = get_cypher_secrets(password, salt_str, nonce_str)?;

    // - XChacha20Poly1305 is fast, requires no special hardware and supports stream operation
    // - stream mode required as files to encrypt may be big, so avoiding a memory buffer

    // setup
    let aead = aead_from_key(&cypher_secrets.key);
    let nonce = GenericArray::from_slice(&cypher_secrets.nonce);
    let mut stream_encryptor = stream::EncryptorBE32::from_aead(aead, nonce);
    let mut buffer = [0u8; BACKUP_BUFFER_LEN_ENCRYPT];
    let mut source_file = File::open(path_cleartext)?;
    let mut destination_file = File::create(path_encrypted)?;

    // encrypt file
    loop {
        let read_count = source_file.read(&mut buffer)?;
        if read_count == BACKUP_BUFFER_LEN_ENCRYPT {
            let ciphertext = stream_encryptor
                .encrypt_next(buffer.as_slice())
                .map_err(|e| APIError::Unexpected(format!("Failed to encrypt next chunk: {e}")))?;
            destination_file.write_all(&ciphertext)?;
        } else {
            let ciphertext = stream_encryptor
                .encrypt_last(&buffer[..read_count])
                .map_err(|e| APIError::Unexpected(format!("Failed to encrypt last chunk: {e}")))?;
            destination_file.write_all(&ciphertext)?;
            break;
        }
    }

    // remove cleartext source file
    remove_file(path_cleartext)?;

    Ok(())
}

fn decrypt_file(
    path_encrypted: &PathBuf,
    path_cleartext: &PathBuf,
    password: &str,
    salt_str: &str,
    nonce_str: &str,
) -> Result<(), APIError> {
    let cypher_secrets = get_cypher_secrets(password, salt_str, nonce_str)?;

    // setup
    let aead = aead_from_key(&cypher_secrets.key);
    let nonce = GenericArray::from_slice(&cypher_secrets.nonce);
    let mut stream_decryptor = stream::DecryptorBE32::from_aead(aead, nonce);
    let mut buffer = [0u8; BACKUP_BUFFER_LEN_DECRYPT];
    let mut source_file = File::open(path_encrypted)?;
    let mut destination_file = File::create(path_cleartext)?;

    // decrypt file
    loop {
        let read_count = source_file.read(&mut buffer)?;
        if read_count == BACKUP_BUFFER_LEN_DECRYPT {
            let cleartext = stream_decryptor
                .decrypt_next(buffer.as_slice())
                .map_err(|_e| APIError::WrongPassword)?;
            destination_file.write_all(&cleartext)?;
        } else if read_count == 0 {
            break;
        } else {
            let cleartext = stream_decryptor
                .decrypt_last(&buffer[..read_count])
                .map_err(|_e| APIError::WrongPassword)?;
            destination_file.write_all(&cleartext)?;
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::{sha256, Hash};

    use super::*;

    #[test]
    fn backup_encryption_format_is_stable() {
        // known answer computed with the format as first released: a change in the salt
        // decoding, the key derivation, the cipher or the stream construction would leave
        // existing backups unrestorable
        const CIPHERTEXT_SHA256: &str =
            "45b5c022de54685367144f034e1f4598a1f3d3e6e7e70d7c95414738c78925d4";
        const PASSWORD: &str = "password123";
        const SALT: &str = "abcdefghijklmnopqrstuvwxyzABCDEF";
        const NONCE: &str = "0123456789ABCDEFGHI";
        assert_eq!(SALT.len(), BACKUP_SALT_LENGTH);
        assert_eq!(NONCE.len(), BACKUP_NONCE_LENGTH);

        // two full chunks plus a partial last one
        let plaintext: Vec<u8> = (0..BACKUP_BUFFER_LEN_ENCRYPT * 2 + 10)
            .map(|i| (i % 251) as u8)
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let cleartext_path = dir.path().join("cleartext");
        let encrypted_path = dir.path().join("encrypted");
        let decrypted_path = dir.path().join("decrypted");
        write(&cleartext_path, &plaintext).unwrap();

        encrypt_file(&cleartext_path, &encrypted_path, PASSWORD, SALT, NONCE).unwrap();
        let ciphertext = std::fs::read(&encrypted_path).unwrap();
        assert_eq!(
            sha256::Hash::hash(&ciphertext).to_string(),
            CIPHERTEXT_SHA256
        );

        decrypt_file(&encrypted_path, &decrypted_path, PASSWORD, SALT, NONCE).unwrap();
        assert_eq!(std::fs::read(&decrypted_path).unwrap(), plaintext);
    }
}
