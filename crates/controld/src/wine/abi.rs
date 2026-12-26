//! Read-only checks on the exact bytes staged for Wine. Metadata alone never
//! authorizes calling a C++ entry point.
use object::{Architecture, Object, ObjectKind, read::pe::PeFile32};
use serde::Serialize;
use uu_linux_hybrid::acceleration::Engine;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Compatibility {
    pub required_imports: usize,
    pub required_exports: usize,
}

const CAPTURE: &[(&str, &str)] = &[
    ("uu_fp.dll", "uufp_close"),
    ("uu_fp.dll", "uufp_fad_e"),
    ("uu_fp.dll", "uufp_sp"),
    ("uu_fp.dll", "uufp_fad"),
    ("uu_fp.dll", "uufp_open"),
];
const ROUTE: &[(&str, &str)] = &[
    ("uu_fp.dll", "uufp_c"),
    ("uu_fp.dll", "uufp_snb"),
    ("uu_fp.dll", "uufp_getev"),
    ("uu_fp.dll", "uufp_n_e"),
    ("uu_fp.dll", "uufp_sf"),
    ("iphlpapi.dll", "InitializeUnicastIpAddressEntry"),
    ("iphlpapi.dll", "DeleteUnicastIpAddressEntry"),
    ("iphlpapi.dll", "CreateUnicastIpAddressEntry"),
    ("kernel32.dll", "OutputDebugStringA"),
];

fn check_pe(image: &[u8], exports: &[&str], imports: &[(&str, &str)]) -> Result<(), String> {
    let pe = PeFile32::parse(image).map_err(|_| "需要有效的 32 位 PE 文件")?;
    if pe.architecture() != Architecture::I386 || pe.kind() != ObjectKind::Dynamic {
        return Err("需要 x86 DLL".into());
    }
    let provided = pe.exports().map_err(|_| "PE 导出表损坏")?;
    for &name in exports {
        if !provided.iter().any(|item| {
            item.name() == name.as_bytes() && item.address() > pe.relative_address_base()
        }) {
            return Err(format!("缺少导出 {name}"));
        }
    }
    let used = pe.imports().map_err(|_| "PE 导入表损坏")?;
    for &(library, name) in imports {
        if !used.iter().any(|item| {
            item.library().eq_ignore_ascii_case(library.as_bytes())
                && item.name() == name.as_bytes()
        }) {
            return Err(format!("缺少导入 {library}!{name}"));
        }
    }
    Ok(())
}

pub(crate) fn inspect(engine: Engine, image: &[u8]) -> Result<Compatibility, String> {
    let exports: &[&str] = match engine {
        Engine::LocalProxy => &["start_local_proxy", "stop_local_proxy"],
        Engine::Tun2Proxy => &[
            "start_tun2proxy",
            "stop_tun2proxy",
            "tun2proxy_domain_hook_up",
            "tun2proxy_domain_hook_down",
        ],
    };
    let mut imports = CAPTURE.to_vec();
    if engine == Engine::Tun2Proxy {
        imports.extend_from_slice(ROUTE);
    }
    check_pe(image, exports, &imports).map_err(|reason| format!("{}：{reason}", engine.dll()))?;
    let expected = match engine {
        Engine::Tun2Proxy => ROUTE_ABI,
        Engine::LocalProxy => PROCESS_ABI,
    };
    if fingerprint(image).as_deref() != Some(expected) {
        return Err(format!(
            "{} 的内部 ABI 尚未适配，已停止加载。",
            engine.dll()
        ));
    }
    Ok(Compatibility {
        required_imports: imports.len(),
        required_exports: exports.len(),
    })
}

// Hash the entire file up to the trailing certificate, including section headers,
// imports, relocations and all data except the audited build metadata below.
// This is a layout identity check, not signature or file integrity verification.
const ROUTE_ABI: &str = "b805d95c771837c1acea2cebb6fc4f3cecb6c7ba284b714b53cbe6beae9e181d";

const PROCESS_ABI: &str = "38d395ef32b0bd7378b5bcfa4e97ccd1e602b360d9f67f42f5dd0825ce124349";

fn fingerprint(image: &[u8]) -> Option<String> {
    use object::{LittleEndian as LE, pe, pod};
    let file = PeFile32::parse(image).ok()?;
    let nt = file.dos_header().nt_headers_offset() as usize;
    let cert = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_SECURITY)?;
    let end = cert.virtual_address.get(LE) as usize; // file offset, not RVA
    let size = cert.size.get(LE) as usize;
    let tail = image.get(end..)?;
    if size != tail.len()
        || size < 8
        || tail[4..8] != [0,2,2,0] // WIN_CERT_REVISION_2_0, PKCS_SIGNED_DATA
        || (u32::from_le_bytes(tail[..4].try_into().ok()?) as usize).next_multiple_of(8) != size
    {
        return None;
    }
    let mut payload = image[..end].to_vec();
    // COFF timestamp, optional header checksum and certificate length (PE32).
    for offset in [
        nt + 8,
        nt + 24 + 64,
        nt + 24 + 96 + 8 * pe::IMAGE_DIRECTORY_ENTRY_SECURITY + 4,
    ] {
        payload.get_mut(offset..offset + 4)?.fill(0);
    }
    let debug = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_DEBUG)?;
    let sections = file.section_table();
    let (start, _) = sections.pe_file_range_at(debug.virtual_address.get(LE))?;
    let entries =
        pod::slice_from_all_bytes::<pe::ImageDebugDirectory>(debug.data(image, &sections).ok()?)
            .ok()?;
    for (index, entry) in entries.iter().enumerate() {
        let stamp = start as usize + index * size_of::<pe::ImageDebugDirectory>() + 4;
        payload.get_mut(stamp..stamp + 4)?.fill(0);
        if entry.typ.get(LE) == pe::IMAGE_DEBUG_TYPE_CODEVIEW {
            let cv = entry.pointer_to_raw_data.get(LE) as usize;
            if payload.get(cv..cv + 4)? != b"RSDS" {
                return None;
            }
            payload.get_mut(cv + 4..cv + 20)?.fill(0); // PDB GUID only
        }
    }
    Some(
        openssl::sha::sha256(&payload)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wine::{COMPAT, TUN_ADAPTER};

    #[test]
    #[ignore = "requires a Windows component directory in UU_ENGINE_DIR"]
    fn check_sample_abi() {
        let root =
            std::path::PathBuf::from(std::env::var_os("UU_ENGINE_DIR").expect("UU_ENGINE_DIR"));
        let mut passed = true;
        for engine in [Engine::Tun2Proxy, Engine::LocalProxy] {
            let name = engine.dll();
            let bytes = match std::fs::read(root.join(name)) {
                Ok(bytes) => bytes,
                Err(error) => {
                    println!("{name} {error}");
                    passed = false;
                    continue;
                }
            };
            let digest = fingerprint(&bytes).unwrap_or_else(|| "invalid".into());
            let result = inspect(engine, &bytes);
            println!("{name} {digest} {result:?}");
            passed &= result.is_ok();
        }
        assert!(
            passed,
            "check the interfaces and layouts before updating ABI fingerprints"
        );
    }

    #[test]
    fn rejects_damaged_headers_executables_and_wrong_machine() {
        for data in [&[][..], &TUN_ADAPTER[..64], COMPAT] {
            assert!(check_pe(data, &[], &[]).is_err());
        }
        let mut image = TUN_ADAPTER.to_vec();
        let nt = u32::from_le_bytes(image[60..64].try_into().unwrap()) as usize;
        image[nt + 4..nt + 6].copy_from_slice(&object::pe::IMAGE_FILE_MACHINE_ARMNT.to_le_bytes());
        assert!(check_pe(&image, &[], &[]).unwrap_err().contains("x86"));
    }

    #[test]
    fn checks_library_and_symbol_independently() {
        // Use the project's own MinGW DLL as a PE fixture, without loading it.
        let exports = &["UURouteReady"];
        check_pe(TUN_ADAPTER, exports, &[("kernel32.dll", "GetLastError")]).unwrap();
        for pair in [
            ("other.dll", "GetLastError"),
            ("kernel32.dll", "getlasterror"),
        ] {
            assert!(
                check_pe(TUN_ADAPTER, exports, &[pair])
                    .unwrap_err()
                    .contains("缺少导入")
            );
        }
        assert!(
            check_pe(TUN_ADAPTER, &["MissingExport"], &[])
                .unwrap_err()
                .contains("MissingExport")
        );
    }

    #[test]
    fn fingerprint_excludes_only_build_metadata() {
        use object::{LittleEndian as LE, pe};
        // Add synthetic debug and certificate records to our own, never-loaded DLL.
        let mut bytes = TUN_ADAPTER.to_vec();
        let file = PeFile32::parse(&bytes[..]).unwrap();
        let nt = file.dos_header().nt_headers_offset() as usize;
        let section = file.section_table().iter().next().unwrap();
        let rva = section.virtual_address.get(LE);
        let raw = section.pointer_to_raw_data.get(LE) as usize;
        let directory = nt + 24 + 96;
        let cert = bytes.len();
        let mut word =
            |at: usize, value: u32| bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        word(
            directory + 8 * pe::IMAGE_DIRECTORY_ENTRY_SECURITY,
            cert as u32,
        );
        word(directory + 8 * pe::IMAGE_DIRECTORY_ENTRY_SECURITY + 4, 16);
        word(directory + 8 * pe::IMAGE_DIRECTORY_ENTRY_DEBUG, rva);
        word(directory + 8 * pe::IMAGE_DIRECTORY_ENTRY_DEBUG + 4, 28);
        word(raw + 12, pe::IMAGE_DEBUG_TYPE_CODEVIEW);
        word(raw + 16, 24);
        word(raw + 20, rva + 28);
        word(raw + 24, (raw + 28) as u32);
        bytes[raw + 28..raw + 32].copy_from_slice(b"RSDS");
        bytes.extend_from_slice(&[16, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let expected = fingerprint(&bytes).unwrap();
        for pos in [nt + 8, nt + 88, raw + 4, raw + 32, cert + 8] {
            bytes[pos] ^= 1;
        }
        assert_eq!(fingerprint(&bytes).unwrap(), expected);
        for pos in [nt + 16, raw + 48, raw + 96] {
            bytes[pos] ^= 1;
            assert_ne!(fingerprint(&bytes).as_ref(), Some(&expected));
            bytes[pos] ^= 1;
        }
        bytes.push(0);
        assert!(fingerprint(&bytes).is_none());
        assert!(fingerprint(&bytes[..cert]).is_none());
    }

    #[test]
    fn fingerprints_are_engine_specific() {
        assert_ne!(ROUTE_ABI, PROCESS_ABI);
        assert!(inspect(Engine::LocalProxy, TUN_ADAPTER).is_err());
        assert!(inspect(Engine::Tun2Proxy, TUN_ADAPTER).is_err());
    }
}
