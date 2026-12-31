/// DSS block-aware demuxer with byte-swap frame extraction.
///
/// Handles empty blocks (frame_count=0) by only including continuation bytes
/// from empty block payloads, and resetting swap state at block group boundaries.
use crate::error::{DecodeError, Result};
use std::collections::BTreeMap;

const DSS_BLOCK_SIZE: usize = 512;
const DSS_BLOCK_HEADER_SIZE: usize = 6;
const DSS_BLOCK_PAYLOAD: usize = DSS_BLOCK_SIZE - DSS_BLOCK_HEADER_SIZE;
const DSS_SP_FRAME_SIZE: usize = 42;

struct BlockInfo {
    frame_count: usize,
    swap: usize,
    cont_size: usize,
    payload: Vec<u8>,
}

impl BlockInfo {
    fn parse(block: &[u8]) -> Self {
        let swap = ((block[0] >> 7) & 1) as usize;
        Self {
            frame_count: block[2] as usize,
            swap,
            cont_size: (2 * block[1] as usize + 2 * swap).saturating_sub(DSS_BLOCK_HEADER_SIZE),
            payload: block[DSS_BLOCK_HEADER_SIZE..DSS_BLOCK_SIZE].to_vec(),
        }
    }

    /// Whether all declared frames fit in the payload (see `demux_dss`).
    fn is_compact(&self) -> bool {
        self.frame_count > 0
            && self.frame_count * DSS_SP_FRAME_SIZE + self.cont_size <= DSS_BLOCK_PAYLOAD
    }

    /// Stream bytes used by the frames that start in this block.
    fn frame_bytes(&self) -> usize {
        (0..self.frame_count)
            .map(|i| packet_read_size(self.swap ^ (i & 1)))
            .sum()
    }
}

/// Stream bytes consumed by one packet in the given swap state.
fn packet_read_size(swap: usize) -> usize {
    if swap != 0 {
        DSS_SP_FRAME_SIZE - 2
    } else {
        DSS_SP_FRAME_SIZE
    }
}

pub fn demux_dss(data: &[u8]) -> Result<(Vec<Vec<u8>>, usize)> {
    if data.len() < 4 || data[1..4] != *b"dss" || (data[0] != 2 && data[0] != 3) {
        return Err(DecodeError::NotDss(std::path::PathBuf::from("<bytes>")));
    }

    let version = data[0] as usize;
    let header_size = version * DSS_BLOCK_SIZE;
    let num_blocks = data.len().saturating_sub(header_size) / DSS_BLOCK_SIZE;
    if num_blocks == 0 {
        return Err(DecodeError::Truncated("DSS audio block".to_string()));
    }

    let mut blocks = Vec::with_capacity(num_blocks);
    let mut total_frames: usize = 0;

    for bi in 0..num_blocks {
        let bstart = header_size + bi * DSS_BLOCK_SIZE;
        let block = BlockInfo::parse(&data[bstart..bstart + DSS_BLOCK_SIZE]);
        total_frames += block.frame_count;
        blocks.push(block);
    }

    // Build stream: for empty blocks, only include continuation bytes.
    // Track positions where swap state needs resetting.
    //
    // A "compact" (short) block declares frames that fit entirely within its
    // payload (fc*42 + poff <= payload) leaving 0xFF padding after them. This
    // marks a recording pause/segment boundary: the demuxer must stop at the
    // declared frames, skip the padding, and restart framing on the next block
    // (whose leading continuation offset is then spurious and skipped). Full
    // blocks spill their last frame into the next block, so they are simply
    // concatenated. A trailing compact block (last block in the file) is just
    // a normal partial end and is treated as full (padding never reached
    // because the frame walk stops at total_frames). See libavformat/dss.c
    // dss_block_payload_fits / dss_align_after_compact_block.
    //
    // Each reset position carries (new_swap, reset_swap_byte). Empty-block
    // boundaries clear the carried swap byte (matching the DLL's empty-block
    // path); compact-block realignments preserve it, or the first swap=1 frame
    // of the resumed segment loses its high byte and pops.
    let mut stream = Vec::new();
    let mut swap_reset_positions: std::collections::HashMap<usize, (usize, bool)> =
        std::collections::HashMap::new();
    let mut pos: usize = 0;
    let mut skip_next_poff = false;

    for bi in 0..blocks.len() {
        let poff = blocks[bi].cont_size;
        let payload = blocks[bi].payload.clone();
        if blocks[bi].frame_count == 0 {
            let cs = poff.min(payload.len());
            stream.extend_from_slice(&payload[..cs]);
            pos += cs;
            // Find next non-empty block and record its swap state
            if let Some(next) = blocks[bi + 1..].iter().find(|b| b.frame_count > 0) {
                swap_reset_positions.insert(pos, (next.swap, true));
            }
            skip_next_poff = false;
        } else if blocks[bi].is_compact() && bi + 1 < blocks.len() {
            // Mid-stream compact block: real frames then padding.
            let own = blocks[bi].frame_bytes();
            if skip_next_poff {
                // Previous block ended clean: leading poff bytes are spurious.
                let start = poff.min(payload.len());
                let end = (poff + own).min(payload.len());
                stream.extend_from_slice(&payload[start..end]);
                swap_reset_positions.insert(pos, (blocks[bi].swap, false));
                pos += end - start;
            } else {
                // Leading poff bytes complete the previous spanning frame.
                let end = (poff + own).min(payload.len());
                stream.extend_from_slice(&payload[..end]);
                swap_reset_positions.insert(pos + poff, (blocks[bi].swap, false));
                pos += end;
            }
            // Restart framing on the next block (resumed segment): preserve
            // the carried swap byte.
            swap_reset_positions.insert(pos, (blocks[bi + 1].swap, false));
            skip_next_poff = true;
        } else if skip_next_poff {
            // Full block immediately after a compact boundary: skip its
            // spurious continuation offset and restart framing here.
            let start = poff.min(payload.len());
            stream.extend_from_slice(&payload[start..]);
            swap_reset_positions.insert(pos, (blocks[bi].swap, false));
            pos += payload.len() - start;
            skip_next_poff = false;
        } else {
            stream.extend_from_slice(&payload);
            pos += payload.len();
        }
    }

    // Byte-swap demuxing
    let mut swap = blocks[0].swap;
    let mut swap_byte: u8 = 0;
    let mut spos: usize = 0;
    let mut frame_packets = Vec::with_capacity(total_frames);

    for _fi in 0..total_frames {
        if let Some(&(new_swap, reset_swap_byte)) = swap_reset_positions.get(&spos) {
            swap = new_swap;
            if reset_swap_byte {
                swap_byte = 0;
            }
        }

        // total_frames counts every declared frame, but the assembled stream
        // drops compact/empty-block padding, so the walk can run past the end
        // of the stream near EOF; clamp both ends and emit zero-padded
        // packets instead of slicing out of range.
        let mut pkt = [0u8; DSS_SP_FRAME_SIZE + 1];
        if swap != 0 {
            let read_size = 40;
            let end = (spos + read_size).min(stream.len());
            let start = spos.min(end);
            let count = end - start;
            pkt[3..3 + count].copy_from_slice(&stream[start..end]);
            spos += read_size;
            for i in (0..DSS_SP_FRAME_SIZE - 2).step_by(2) {
                pkt[i] = pkt[i + 4];
            }
            pkt[DSS_SP_FRAME_SIZE] = 0;
            pkt[1] = swap_byte;
        } else {
            let end = (spos + DSS_SP_FRAME_SIZE).min(stream.len());
            let start = spos.min(end);
            let count = end - start;
            pkt[..count].copy_from_slice(&stream[start..end]);
            spos += DSS_SP_FRAME_SIZE;
            swap_byte = pkt[DSS_SP_FRAME_SIZE - 2];
        }
        pkt[DSS_SP_FRAME_SIZE - 2] = 0;
        swap ^= 1;
        frame_packets.push(pkt[..DSS_SP_FRAME_SIZE].to_vec());
    }

    Ok((frame_packets, total_frames))
}

/// Incremental counterpart of `demux_dss`; yields the same frames.
///
/// Whether a block is a mid-stream compact block depends on another block
/// following it, so such blocks are held back until the next one arrives.
/// Stream positions are absolute; `stream_buf` starts at `stream_base`.
pub(crate) struct DssSpStreamDemuxer {
    header_size: usize,
    header_complete: bool,
    block_buf: Vec<u8>,
    held_block: Option<BlockInfo>,
    stream_buf: Vec<u8>,
    stream_base: usize,
    stream_pos: usize,
    pending_frames: usize,
    swap: usize,
    swap_byte: u8,
    have_initial_swap: bool,
    skip_next_poff: bool,
    /// Ends of empty blocks, waiting for the swap state of the next block with
    /// frames.
    unresolved_resets: Vec<usize>,
    /// Position -> (new swap state, whether to clear the carried swap byte).
    swap_resets: BTreeMap<usize, (usize, bool)>,
}

impl DssSpStreamDemuxer {
    pub(crate) fn new(version: u8) -> Self {
        Self {
            header_size: version as usize * DSS_BLOCK_SIZE,
            header_complete: false,
            block_buf: Vec::new(),
            held_block: None,
            stream_buf: Vec::new(),
            stream_base: 0,
            stream_pos: 0,
            pending_frames: 0,
            swap: 0,
            swap_byte: 0,
            have_initial_swap: false,
            skip_next_poff: false,
            unresolved_resets: Vec::new(),
            swap_resets: BTreeMap::new(),
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut frames = Vec::new();
        let mut offset = 0;

        if !self.header_complete {
            let needed = self.header_size.saturating_sub(self.block_buf.len());
            let take = needed.min(data.len());
            self.block_buf.extend_from_slice(&data[..take]);
            offset += take;
            if self.block_buf.len() < self.header_size {
                return Ok(frames);
            }
            self.header_complete = true;
            self.block_buf.clear();
        }

        self.block_buf.extend_from_slice(&data[offset..]);
        while self.block_buf.len() >= DSS_BLOCK_SIZE {
            let block = BlockInfo::parse(&self.block_buf[..DSS_BLOCK_SIZE]);
            self.block_buf.drain(..DSS_BLOCK_SIZE);
            self.process_block(block, &mut frames);
        }

        Ok(frames)
    }

    pub(crate) fn finish(&mut self) -> Result<Vec<Vec<u8>>> {
        if !self.header_complete {
            if self.block_buf.is_empty() {
                return Ok(Vec::new());
            }
            return Err(DecodeError::Truncated("DSS header".to_string()));
        }
        if !self.block_buf.is_empty() {
            return Err(DecodeError::Truncated("DSS block".to_string()));
        }
        let mut frames = Vec::new();
        self.release_held_block(None);
        self.emit_frames(&mut frames, false);
        if self.pending_frames > 0 {
            return Err(DecodeError::Truncated("DSS SP frame".to_string()));
        }
        Ok(frames)
    }

    pub(crate) fn finish_lenient(&mut self) -> Result<Vec<Vec<u8>>> {
        if !self.header_complete {
            if self.block_buf.is_empty() {
                return Ok(Vec::new());
            }
            return Err(DecodeError::Truncated("DSS header".to_string()));
        }

        self.block_buf.clear();

        let mut frames = Vec::new();
        self.release_held_block(None);
        self.emit_frames(&mut frames, true);
        Ok(frames)
    }

    fn process_block(&mut self, block: BlockInfo, frames: &mut Vec<Vec<u8>>) {
        if !self.have_initial_swap {
            self.swap = block.swap;
            self.have_initial_swap = true;
        }

        self.release_held_block(Some(block.swap));
        if block.is_compact() {
            self.held_block = Some(block);
        } else {
            self.append_block(block, None);
        }
        self.emit_frames(frames, false);
    }

    /// Append the held block, if any. `next_swap` is the swap state of the block
    /// that follows it, or `None` when it is the last block.
    fn release_held_block(&mut self, next_swap: Option<usize>) {
        if let Some(block) = self.held_block.take() {
            self.append_block(block, next_swap);
        }
    }

    /// Append a block to the stream. `compact_next_swap` is set for mid-stream
    /// compact blocks. The cases mirror those in `demux_dss`.
    fn append_block(&mut self, block: BlockInfo, compact_next_swap: Option<usize>) {
        let pos = self.stream_end();
        let poff = block.cont_size.min(block.payload.len());

        if block.frame_count == 0 {
            self.stream_buf.extend_from_slice(&block.payload[..poff]);
            self.unresolved_resets.push(self.stream_end());
            self.skip_next_poff = false;
            return;
        }

        for reset_pos in self.unresolved_resets.drain(..) {
            self.swap_resets.insert(reset_pos, (block.swap, true));
        }
        self.pending_frames += block.frame_count;

        let end = match compact_next_swap {
            Some(_) => (poff + block.frame_bytes()).min(block.payload.len()),
            None => block.payload.len(),
        };
        if self.skip_next_poff {
            self.stream_buf.extend_from_slice(&block.payload[poff..end]);
            self.swap_resets.insert(pos, (block.swap, false));
        } else {
            self.stream_buf.extend_from_slice(&block.payload[..end]);
            if compact_next_swap.is_some() {
                self.swap_resets.insert(pos + poff, (block.swap, false));
            }
        }
        if let Some(next_swap) = compact_next_swap {
            self.swap_resets
                .insert(self.stream_end(), (next_swap, false));
        }
        self.skip_next_poff = compact_next_swap.is_some();
    }

    /// Extract declared frames. At the end of the input (`pad`), frames running
    /// past the stream are zero-padded; before that they wait for more data.
    fn emit_frames(&mut self, frames: &mut Vec<Vec<u8>>, pad: bool) {
        while self.pending_frames > 0 {
            let reset = self.swap_resets.get(&self.stream_pos).copied();
            let read_size = packet_read_size(reset.map_or(self.swap, |(swap, _)| swap));

            // Resets are only ever added at or after the current stream end, so
            // they are final for any frame whose data is present, except where
            // an empty block still waits for the next swap state.
            let waiting_for_swap = self
                .unresolved_resets
                .first()
                .is_some_and(|&pos| pos <= self.stream_pos);
            if !pad && (waiting_for_swap || self.stream_pos + read_size > self.stream_end()) {
                break;
            }

            if let Some((swap, clear_swap_byte)) = reset {
                self.swap = swap;
                if clear_swap_byte {
                    self.swap_byte = 0;
                }
            }
            frames.push(self.extract_packet(read_size));
            self.pending_frames -= 1;
        }

        let consumed = self.stream_pos.min(self.stream_end()) - self.stream_base;
        self.stream_buf.drain(..consumed);
        self.stream_base += consumed;
        self.swap_resets = self.swap_resets.split_off(&self.stream_pos);
    }

    fn stream_end(&self) -> usize {
        self.stream_base + self.stream_buf.len()
    }

    fn extract_packet(&mut self, read_size: usize) -> Vec<u8> {
        let start = (self.stream_pos - self.stream_base).min(self.stream_buf.len());
        let end = (start + read_size).min(self.stream_buf.len());
        let chunk = &self.stream_buf[start..end];

        let mut pkt = [0u8; DSS_SP_FRAME_SIZE + 1];
        if self.swap != 0 {
            pkt[3..3 + chunk.len()].copy_from_slice(chunk);
            for i in (0..DSS_SP_FRAME_SIZE - 2).step_by(2) {
                pkt[i] = pkt[i + 4];
            }
            pkt[1] = self.swap_byte;
        } else {
            pkt[..chunk.len()].copy_from_slice(chunk);
            self.swap_byte = pkt[DSS_SP_FRAME_SIZE - 2];
        }
        pkt[DSS_SP_FRAME_SIZE - 2] = 0;
        self.swap ^= 1;
        self.stream_pos += read_size;
        pkt[..DSS_SP_FRAME_SIZE].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_dss_block(
        swap: u8,
        byte1: u8,
        frame_count: u8,
        payload_pattern: u8,
    ) -> [u8; DSS_BLOCK_SIZE] {
        let mut block = [0u8; DSS_BLOCK_SIZE];
        block[0] = swap << 7;
        block[1] = byte1;
        block[2] = frame_count;
        for (i, byte) in block[DSS_BLOCK_HEADER_SIZE..].iter_mut().enumerate() {
            *byte = payload_pattern.wrapping_add(i as u8);
        }
        block
    }

    fn collect_frames(
        demuxer: &mut DssSpStreamDemuxer,
        data: &[u8],
        chunk_size: usize,
    ) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for chunk in data.chunks(chunk_size) {
            frames.extend(demuxer.push(chunk).unwrap());
        }
        frames.extend(demuxer.finish().unwrap());
        frames
    }

    #[test]
    fn test_dss_stream_demux_matches_batch() {
        let mut data = vec![0u8; 2 * DSS_BLOCK_SIZE];
        data[0] = 2;
        data[1..4].copy_from_slice(b"dss");
        data.extend_from_slice(&make_dss_block(0, 0, 3, 0x20));

        let (expected, _) = demux_dss(&data).unwrap();
        let mut demuxer = DssSpStreamDemuxer::new(2);
        let actual = collect_frames(&mut demuxer, &data, 149);

        assert_eq!(actual, expected);
    }

    #[test]
    fn test_dss_stream_demux_empty_block_reset_matches_batch() {
        let mut data = vec![0u8; 2 * DSS_BLOCK_SIZE];
        data[0] = 2;
        data[1..4].copy_from_slice(b"dss");
        data.extend_from_slice(&make_dss_block(0, 0, 13, 0x10));
        data.extend_from_slice(&make_dss_block(1, 17, 0, 0x80));
        data.extend_from_slice(&make_dss_block(1, 0, 1, 0xC0));

        let (expected, _) = demux_dss(&data).unwrap();
        let mut demuxer = DssSpStreamDemuxer::new(2);
        let actual = collect_frames(&mut demuxer, &data, 127);

        assert_eq!(actual, expected);
    }

    #[test]
    fn test_dss_stream_demux_compact_block_matches_batch() {
        let mut data = vec![0u8; 2 * DSS_BLOCK_SIZE];
        data[0] = 2;
        data[1..4].copy_from_slice(b"dss");
        data.extend_from_slice(&make_dss_block(0, 0, 13, 0x10));
        data.extend_from_slice(&make_dss_block(1, 17, 5, 0x40)); // pause: padding follows
        data.extend_from_slice(&make_dss_block(0, 9, 12, 0x80));
        data.extend_from_slice(&make_dss_block(0, 9, 3, 0xC0));

        let (expected, _) = demux_dss(&data).unwrap();
        let mut demuxer = DssSpStreamDemuxer::new(2);
        let actual = collect_frames(&mut demuxer, &data, 127);

        assert_eq!(actual, expected);
    }

    #[test]
    fn test_dss_stream_demux_matches_batch_for_random_block_layouts() {
        let mut state = 1u32;
        let mut random = |limit: u32| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 16) % limit
        };

        for case in 0..2000 {
            let mut data = vec![0u8; 2 * DSS_BLOCK_SIZE];
            data[0] = 2;
            data[1..4].copy_from_slice(b"dss");
            for _ in 0..1 + random(12) {
                let frame_count = [0, 0, 1, 5, 11, 12, 12, 13, 14][random(9) as usize];
                // Mostly plausible offsets, sometimes any value.
                let byte1 = if random(8) == 0 { random(256) } else { random(25) };
                data.extend_from_slice(&make_dss_block(
                    random(2) as u8,
                    byte1 as u8,
                    frame_count,
                    random(256) as u8,
                ));
            }

            let (expected, _) = demux_dss(&data).unwrap();
            let mut demuxer = DssSpStreamDemuxer::new(2);
            let mut actual = Vec::new();
            for chunk in data.chunks(1 + random(1500) as usize) {
                actual.extend(demuxer.push(chunk).unwrap());
            }
            actual.extend(demuxer.finish_lenient().unwrap());
            assert_eq!(actual, expected, "case {case}");
        }
    }

    #[test]
    fn test_dss_demux_overdeclared_frames_no_panic() {
        // A block that declares more frames than its payload holds makes the
        // frame walk run past the end of the assembled stream; the trailing
        // packets must come back zero-padded instead of panicking.
        let mut data = vec![0u8; 2 * DSS_BLOCK_SIZE];
        data[0] = 2;
        data[1..4].copy_from_slice(b"dss");
        data.extend_from_slice(&make_dss_block(0, 3, 14, 0x20));

        let (frames, total) = demux_dss(&data).unwrap();
        assert_eq!(total, 14);
        assert_eq!(frames.len(), 14);
        assert!(frames.iter().all(|f| f.len() == DSS_SP_FRAME_SIZE));
    }

    #[test]
    fn test_dss_demux_without_complete_block_is_an_error() {
        let mut data = vec![0u8; 3 * DSS_BLOCK_SIZE - 1];
        data[0] = 2;
        data[1..4].copy_from_slice(b"dss");
        for len in [4, 100, 2 * DSS_BLOCK_SIZE, data.len()] {
            let err = demux_dss(&data[..len]).unwrap_err();
            assert!(matches!(err, DecodeError::Truncated(_)), "length {len}");
        }
    }

    #[test]
    fn test_dss_stream_demux_truncated_frame() {
        let mut data = vec![0u8; 2 * DSS_BLOCK_SIZE];
        data[0] = 2;
        data[1..4].copy_from_slice(b"dss");
        data.extend_from_slice(&make_dss_block(0, 0, 20, 0x30));

        let mut demuxer = DssSpStreamDemuxer::new(2);
        for chunk in data.chunks(211) {
            let _ = demuxer.push(chunk).unwrap();
        }

        let err = demuxer.finish().unwrap_err();
        assert!(matches!(err, DecodeError::Truncated(_)));
    }
}
