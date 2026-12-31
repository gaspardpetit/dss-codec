use crate::error::Result;
use hound::{SampleFormat, WavSpec, WavWriter};
use std::path::Path;

/// Write f64 samples to a WAV file with given parameters.
///
/// Samples are on the 16-bit scale (full scale is 32768) whatever the output
/// bit depth.
pub fn write_wav(
    path: &Path,
    samples: &[f64],
    sample_rate: u32,
    bit_depth: u16,
    channels: u16,
) -> Result<()> {
    let spec = WavSpec {
        channels,
        sample_rate,
        bits_per_sample: bit_depth,
        sample_format: if bit_depth == 32 {
            SampleFormat::Float
        } else {
            SampleFormat::Int
        },
    };

    let mut writer = WavWriter::create(path, spec)?;

    for &sample in samples {
        // Duplicate mono to stereo if needed
        for _ in 0..channels {
            match bit_depth {
                16 => {
                    let s = sample.clamp(-32768.0, 32767.0) as i16;
                    writer.write_sample(s)?;
                }
                24 => {
                    let s = (sample * 256.0).clamp(-8388608.0, 8388607.0) as i32;
                    writer.write_sample(s)?;
                }
                32 => {
                    let s = (sample / 32768.0) as f32;
                    writer.write_sample(s)?;
                }
                _ => {
                    let s = sample.clamp(-32768.0, 32767.0) as i16;
                    writer.write_sample(s)?;
                }
            }
        }
    }

    writer.finalize()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_depths_share_the_same_level() {
        let samples = [0.0, 16384.0, -16384.0, 0.5, 40000.0, -40000.0];
        let path = std::env::temp_dir().join(format!("dss_codec_levels_{}.wav", std::process::id()));

        write_wav(&path, &samples, 16000, 16, 1).unwrap();
        let mut reader = hound::WavReader::open(&path).unwrap();
        let pcm16: Vec<i32> = reader.samples().map(|s| s.unwrap()).collect();
        assert_eq!(pcm16, [0, 16384, -16384, 0, 32767, -32768]);

        write_wav(&path, &samples, 16000, 24, 1).unwrap();
        let mut reader = hound::WavReader::open(&path).unwrap();
        let pcm24: Vec<i32> = reader.samples().map(|s| s.unwrap()).collect();
        assert_eq!(pcm24, [0, 1 << 22, -(1 << 22), 128, 8388607, -8388608]);

        std::fs::remove_file(path).unwrap();
    }
}
