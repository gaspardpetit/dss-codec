use std::path::Path;

#[test]
fn test_detect_ds2_sp() {
    let path = Path::new("../test_files/sample_sp.DS2");
    if !path.exists() {
        eprintln!("Skipping: test file not found (place an SP-mode .DS2 file at test_files/sample_sp.DS2)");
        return;
    }
    let data = std::fs::read(path).unwrap();
    let fmt = dss_codec::demux::detect_format(&data).unwrap();
    assert_eq!(fmt, dss_codec::demux::AudioFormat::Ds2Sp);
}

#[test]
fn test_detect_ds2_qp() {
    let path = Path::new("../test_files/sample_qp.DS2");
    if !path.exists() {
        eprintln!("Skipping: test file not found (place a QP-mode .DS2 file at test_files/sample_qp.DS2)");
        return;
    }
    let data = std::fs::read(path).unwrap();
    let fmt = dss_codec::demux::detect_format(&data).unwrap();
    assert_eq!(fmt, dss_codec::demux::AudioFormat::Ds2Qp);
}

#[test]
fn test_decode_ds2_sp_basic() {
    let path = Path::new("../test_files/sample_sp.DS2");
    if !path.exists() {
        eprintln!("Skipping: test file not found");
        return;
    }
    let buf = dss_codec::decode_file(path).unwrap();
    assert_eq!(buf.native_rate, 12000);
    assert!(!buf.samples.is_empty());
    // SP mode: 288 samples per frame
    assert_eq!(buf.samples.len() % 288, 0);
}

#[test]
fn test_decode_ds2_qp_basic() {
    let path = Path::new("../test_files/sample_qp.DS2");
    if !path.exists() {
        eprintln!("Skipping: test file not found");
        return;
    }
    let buf = dss_codec::decode_file(path).unwrap();
    assert_eq!(buf.native_rate, 16000);
    assert!(!buf.samples.is_empty());
    // QP mode: 256 samples per frame
    assert_eq!(buf.samples.len() % 256, 0);
}

#[test]
fn test_decode_dss_sp_basic() {
    let path = Path::new("../test_files/sample.DSS");
    if !path.exists() {
        eprintln!("Skipping: test file not found (place a .DSS file at test_files/sample.DSS)");
        return;
    }
    let buf = dss_codec::decode_file(path).unwrap();
    assert_eq!(buf.native_rate, 11025);
    assert!(!buf.samples.is_empty());
}

#[test]
fn test_detect_grundig_sp() {
    let data = include_bytes!("fixtures/grundig_sample.dss");
    let fmt = dss_codec::demux::detect_format(data).unwrap();
    assert_eq!(fmt, dss_codec::demux::AudioFormat::GrundigSp);
    assert_eq!(fmt.native_sample_rate(), 16000);
}

#[test]
fn test_decode_grundig_sp_bit_exact() {
    use std::io::Write;

    // Decode the committed Grundig .dss sample to a 16 kHz WAV and compare it
    // byte-for-byte with the reference produced by the genuine Grundig decoder.
    let data = include_bytes!("fixtures/grundig_sample.dss");
    let reference = include_bytes!("fixtures/grundig_sample_16k.wav");

    let dir = std::env::temp_dir();
    let in_path = dir.join("dss_codec_grundig_in.dss");
    let out_path = dir.join("dss_codec_grundig_out.wav");
    {
        let mut f = std::fs::File::create(&in_path).unwrap();
        f.write_all(data).unwrap();
    }

    let buf = dss_codec::decode_and_write(
        &in_path,
        &out_path,
        &dss_codec::output::OutputConfig::default(),
    )
    .unwrap();

    assert_eq!(buf.format, dss_codec::demux::AudioFormat::GrundigSp);
    assert_eq!(buf.native_rate, 16000);
    assert!(!buf.samples.is_empty());
    // Grundig SP yields 384 samples per frame @ 16 kHz.
    assert_eq!(buf.samples.len() % 384, 0);

    let produced = std::fs::read(&out_path).unwrap();
    assert_eq!(
        produced.len(),
        reference.len(),
        "WAV length mismatch: {} vs reference {}",
        produced.len(),
        reference.len()
    );
    assert!(
        produced == reference,
        "decoded Grundig WAV is not byte-for-byte identical to the reference"
    );

    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&out_path);
}

fn assert_encrypted_ds2_matches_golden(input: &[u8], reference: &[u8], mode: &str) {
    let buf = dss_codec::decode_to_buffer_with_password(input, Some(b"1234")).unwrap();
    assert!(matches!(
        buf.format,
        dss_codec::demux::AudioFormat::Ds2Qp | dss_codec::demux::AudioFormat::Ds2Qp7
    ));
    assert_eq!(buf.native_rate, 16000);

    let out_path = std::env::temp_dir().join(format!(
        "dss_codec_encrypted_{mode}_{}_out.wav",
        std::process::id()
    ));
    dss_codec::output::wav::write_wav(&out_path, &buf.samples, buf.native_rate, 16, 1).unwrap();

    let produced = std::fs::read(&out_path).unwrap();
    assert_eq!(
        produced, reference,
        "encrypted DS2 {mode} output changed from the reviewed golden WAV"
    );

    let _ = std::fs::remove_file(out_path);
}

#[test]
fn test_decode_encrypted_ds2_aes128_matches_golden() {
    assert_encrypted_ds2_matches_golden(
        include_bytes!("fixtures/encrypted_aes128.ds2"),
        include_bytes!("fixtures/encrypted_aes128_reference.wav"),
        "aes128",
    );
}

#[test]
fn test_decode_encrypted_ds2_aes256_matches_golden() {
    assert_encrypted_ds2_matches_golden(
        include_bytes!("fixtures/encrypted_aes256.ds2"),
        include_bytes!("fixtures/encrypted_aes256_reference.wav"),
        "aes256",
    );
}

#[test]
fn test_decode_grundig_digta7_qp7_regression() {
    let data = include_bytes!("fixtures/grundig_digta7_qp7.ds2");
    let buf = dss_codec::decode_to_buffer(data).unwrap();

    assert_eq!(buf.format, dss_codec::demux::AudioFormat::Ds2Qp7);
    assert_eq!(buf.native_rate, 16000);
    assert_eq!(buf.samples.len(), 488_960);

    // FNV-1a over the little-endian 16-bit PCM emitted by the default WAV path.
    let mut hash = 0xcbf29ce484222325u64;
    for sample in buf.samples {
        let pcm = sample.clamp(-32768.0, 32767.0) as i16;
        for byte in pcm.to_le_bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    assert_eq!(hash, 0x0c0aa0026493baa9);
}

/// Decode through the public streaming API in chunks of `chunk_size` bytes.
fn decode_streamed(data: &[u8], chunk_size: usize) -> (dss_codec::demux::AudioFormat, Vec<f64>) {
    let mut decoder = dss_codec::streaming::StreamingDecoder::new();
    let mut samples = Vec::new();
    for chunk in data.chunks(chunk_size) {
        samples.extend(decoder.push(chunk).unwrap());
    }
    samples.extend(decoder.finish().unwrap());
    (decoder.format().unwrap(), samples)
}

#[test]
fn test_streaming_qp_matches_batch_for_any_chunk_size() {
    let qp7 = include_bytes!("fixtures/grundig_digta7_qp7.ds2").to_vec();
    let encrypted = include_bytes!("fixtures/encrypted_aes128.ds2");
    let qp = dss_codec::decrypt_to_bytes(encrypted, Some(b"1234")).unwrap();

    for data in [qp7, qp] {
        let expected = dss_codec::decode_to_buffer(&data).unwrap();
        for chunk_size in [100, 1000, 2000, 4096] {
            let (format, samples) = decode_streamed(&data, chunk_size);
            assert_eq!(format, expected.format, "chunk size {chunk_size}");
            assert!(samples == expected.samples, "chunk size {chunk_size}");
        }
    }
}

/// A DS2 SP file whose audio blocks start at `audio_start`. The region before
/// them is filled with non-zero bytes, like the index table in real files.
fn make_ds2_sp_file(magic: &[u8; 4], audio_start: usize) -> Vec<u8> {
    let mut data = vec![0x47u8; audio_start];
    data[..4].copy_from_slice(magic);
    for block in 0..6u32 {
        // 506 payload bytes hold just over 12 frames of 42/40 bytes.
        data.extend_from_slice(&[0x0f, 0x03, 12, 0xff, 0x00, 0xff]);
        data.extend((0..506u32).map(|i| ((i + 506 * block).wrapping_mul(2_654_435_761) >> 24) as u8));
    }
    data
}

#[test]
fn test_ds2_sp_audio_start_after_index_table() {
    let plain = dss_codec::decode_to_buffer(&make_ds2_sp_file(b"\x03ds2", 0x600)).unwrap();
    assert_eq!(plain.samples.len(), 6 * 12 * 288);

    let shifted = make_ds2_sp_file(b"\x07ds2", 0xe00);
    let buf = dss_codec::decode_to_buffer(&shifted).unwrap();
    assert_eq!(buf.format, dss_codec::demux::AudioFormat::Ds2Sp);
    assert!(buf.samples == plain.samples);

    let (_, streamed) = decode_streamed(&shifted, 1000);
    assert!(streamed == plain.samples);
}
