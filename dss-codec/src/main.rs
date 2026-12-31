use clap::Parser;
use dss_codec::output::OutputConfig;
use dss_codec::EncryptionInfo;
use std::env;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "dss-decode", about = "Decode DSS/DS2 audio files")]
struct Cli {
    /// Input file(s)
    #[arg(required = true)]
    input: Vec<PathBuf>,

    /// Output file (single input) or ignored (batch mode)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    /// Output format (only WAV is supported)
    #[arg(short = 'f', long, default_value = "wav", value_parser = ["wav"], ignore_case = true)]
    format: String,

    /// Output sample rate (default: native)
    #[arg(short = 'r', long)]
    rate: Option<u32>,

    /// Bit depth
    #[arg(short = 'b', long, default_value = "16")]
    bits: u16,

    /// Channels (1=mono, 2=stereo)
    #[arg(short = 'c', long, default_value = "1")]
    channels: u16,

    /// Batch output directory
    #[arg(short = 'o', long)]
    output_dir: Option<PathBuf>,

    /// Suppress output
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Print file metadata only
    #[arg(long)]
    info: bool,

    /// Save decrypted/plain container bytes instead of decoding to WAV
    #[arg(long)]
    decrypt: bool,

    /// Password for encrypted DS2 input (or set DSS_CODEC_PASSWORD)
    #[arg(long)]
    password: Option<String>,
}

fn main() {
    let cli = Cli::parse();

    if cli.info {
        for path in &cli.input {
            print_info(path, cli.quiet);
        }
        return;
    }

    let config = OutputConfig {
        sample_rate: cli.rate,
        bit_depth: cli.bits,
        channels: cli.channels,
    };
    let env_password = env::var("DSS_CODEC_PASSWORD").ok();
    let password = resolve_password(cli.password.as_deref(), env_password.as_deref());

    for input_path in &cli.input {
        let output_path = if cli.decrypt {
            if let Some(ref out) = cli.output_file {
                if cli.input.len() == 1 {
                    out.clone()
                } else {
                    make_decrypt_output_path(input_path, cli.output_dir.as_deref())
                }
            } else {
                make_decrypt_output_path(input_path, cli.output_dir.as_deref())
            }
        } else if let Some(ref out) = cli.output_file {
            if cli.input.len() == 1 {
                out.clone()
            } else {
                make_output_path(input_path, cli.output_dir.as_deref(), &cli.format)
            }
        } else {
            make_output_path(input_path, cli.output_dir.as_deref(), &cli.format)
        };

        if let Some(source) = overwritten_input(&output_path, &cli.input) {
            eprintln!(
                "Error: output {} would overwrite input {}",
                output_path.display(),
                source.display()
            );
            std::process::exit(1);
        }

        if !cli.quiet {
            eprintln!(
                "{}: {}",
                if cli.decrypt { "Decrypting" } else { "Decoding" },
                input_path.display()
            );
        }

        if cli.decrypt {
            match dss_codec::decrypt_file(input_path, password.as_deref()) {
                Ok(bytes) => {
                    if let Err(e) = std::fs::write(&output_path, &bytes) {
                        eprintln!("Error writing {}: {}", output_path.display(), e);
                        std::process::exit(1);
                    }
                    if !cli.quiet {
                        eprintln!(
                            "  {} -> {} ({} bytes)",
                            input_path.display(),
                            output_path.display(),
                            bytes.len(),
                        );
                    }
                }
                Err(e) => {
                    eprintln!("Error decrypting {}: {}", input_path.display(), e);
                    std::process::exit(1);
                }
            }
        } else {
            match dss_codec::decode_and_write_with_password(
                input_path,
                &output_path,
                &config,
                password.as_deref(),
            ) {
                Ok(buf) => {
                    if !cli.quiet {
                        let duration = buf.samples.len() as f64 / buf.native_rate as f64;
                        eprintln!(
                            "  {} -> {} ({:.1}s, {} Hz, {:?})",
                            input_path.display(),
                            output_path.display(),
                            duration,
                            buf.native_rate,
                            buf.format,
                        );
                    }
                }
                Err(e) => {
                    eprintln!("Error decoding {}: {}", input_path.display(), e);
                    std::process::exit(1);
                }
            }
        }
    }
}

fn resolve_password(cli_password: Option<&str>, env_password: Option<&str>) -> Option<Vec<u8>> {
    cli_password
        .or(env_password)
        .map(|password| password.as_bytes().to_vec())
}

/// Return the input file that writing to `output` would destroy, if any.
///
/// Paths are canonicalized so that relative paths and symlinks are caught. An
/// output that does not exist yet cannot be an input.
fn overwritten_input<'a>(output: &Path, inputs: &'a [PathBuf]) -> Option<&'a Path> {
    let output = output.canonicalize().ok()?;
    inputs
        .iter()
        .find(|input| input.canonicalize().is_ok_and(|input| input == output))
        .map(PathBuf::as_path)
}

fn make_output_path(input: &Path, output_dir: Option<&Path>, ext: &str) -> PathBuf {
    let stem = input.file_stem().unwrap_or_default();
    let filename = format!("{}.{}", stem.to_string_lossy(), ext);
    if let Some(dir) = output_dir {
        dir.join(filename)
    } else {
        input.with_file_name(filename)
    }
}

fn make_decrypt_output_path(input: &Path, output_dir: Option<&Path>) -> PathBuf {
    let stem = input.file_stem().unwrap_or_default();
    let ext = input.extension().and_then(|ext| ext.to_str()).unwrap_or("bin");
    let filename = format!("{}.decrypted.{}", stem.to_string_lossy(), ext);
    if let Some(dir) = output_dir {
        dir.join(filename)
    } else {
        input.with_file_name(filename)
    }
}

fn print_info(path: &Path, _quiet: bool) {
    match dss_codec::inspect_file(path) {
        Ok(info) => match info.encryption {
            EncryptionInfo::None => println!(
                "{}: {:?}, native rate {} Hz",
                path.display(),
                info.format,
                info.native_rate()
            ),
            EncryptionInfo::EncryptedDs2Aes128 => println!(
                "{}: encrypted DS2 (AES-128), native rate {} Hz, password required",
                path.display(),
                info.native_rate()
            ),
            EncryptionInfo::EncryptedDs2Aes256 => println!(
                "{}: encrypted DS2 (AES-256), native rate {} Hz, password required",
                path.display(),
                info.native_rate()
            ),
            EncryptionInfo::EncryptedUnknown(mode) => println!(
                "{}: encrypted container (mode 0x{:04x}), native rate {} Hz",
                path.display(),
                mode,
                info.native_rate()
            ),
        },
        Err(dss_codec::error::DecodeError::Io(e)) => {
            eprintln!("Error reading {}: {}", path.display(), e);
        }
        Err(e) => println!("{}: info unavailable ({})", path.display(), e),
    }
}

#[cfg(test)]
mod tests {
    use super::{make_decrypt_output_path, overwritten_input, resolve_password, Cli};
    use clap::Parser;
    use std::env;
    use std::path::PathBuf;

    #[test]
    fn resolve_password_prefers_cli_over_env() {
        assert_eq!(
            resolve_password(Some("cli-secret"), Some("env-secret")),
            Some(b"cli-secret".to_vec())
        );
    }

    #[test]
    fn resolve_password_falls_back_to_env() {
        assert_eq!(
            resolve_password(None, Some("env-secret")),
            Some(b"env-secret".to_vec())
        );
        assert_eq!(resolve_password(None, None), None);
    }

    #[test]
    fn format_only_accepts_wav() {
        assert!(Cli::try_parse_from(["dss-decode", "-f", "wav", "a.ds2"]).is_ok());
        assert!(Cli::try_parse_from(["dss-decode", "-f", "ds2", "a.ds2"]).is_err());
    }

    #[test]
    fn overwritten_input_detects_same_file_through_other_paths() {
        let dir = env::temp_dir().join(format!("dss_codec_overwrite_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let input = dir.join("a.ds2");
        std::fs::write(&input, b"source").unwrap();
        let inputs = [input.clone()];

        assert_eq!(overwritten_input(&input, &inputs), Some(input.as_path()));
        assert_eq!(
            overwritten_input(&dir.join("sub/../a.ds2"), &inputs),
            Some(input.as_path())
        );
        assert_eq!(overwritten_input(&dir.join("a.wav"), &inputs), None);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn make_decrypt_output_path_appends_decrypted_suffix() {
        let input = PathBuf::from("sample.ds2");
        assert_eq!(
            make_decrypt_output_path(&input, None),
            PathBuf::from("sample.decrypted.ds2")
        );
    }
}
