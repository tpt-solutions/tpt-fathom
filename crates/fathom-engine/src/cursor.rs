//! A bit-addressable read cursor over one protocol frame's raw bytes.
//!
//! Every read is bounds-checked against the frame length; nothing here indexes, slices, or
//! shifts in a way that can panic on attacker-controlled input.

use crate::error::EngineError;

pub struct BitCursor<'a> {
    data: &'a [u8],
    bit_pos: u64,
}

impl<'a> BitCursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn total_bits(&self) -> u64 {
        self.data.len() as u64 * 8
    }

    pub fn bit_pos(&self) -> u64 {
        self.bit_pos
    }

    pub fn remaining_bits(&self) -> u64 {
        self.total_bits().saturating_sub(self.bit_pos)
    }

    pub fn is_byte_aligned(&self) -> bool {
        self.bit_pos.is_multiple_of(8)
    }

    /// Seek to an absolute bit position within this frame (used by explicit `offset:`).
    pub fn seek_bits(&mut self, field: &str, bit_pos: u64) -> Result<(), EngineError> {
        if bit_pos > self.total_bits() {
            return Err(EngineError::Truncated {
                field: field.to_string(),
                needed_bits: bit_pos,
                available_bits: self.total_bits(),
            });
        }
        self.bit_pos = bit_pos;
        Ok(())
    }

    /// Read `n` bits (n <= 64) MSB-first, advancing the cursor. Returns the bits packed into
    /// an unsigned integer with the first bit read as the most significant.
    pub fn read_bits(&mut self, field: &str, n: u32) -> Result<u64, EngineError> {
        if n == 0 {
            return Ok(0);
        }
        if n > 64 {
            return Err(EngineError::InvalidLength {
                field: field.to_string(),
            });
        }
        let needed = self.bit_pos + n as u64;
        if needed > self.total_bits() {
            return Err(EngineError::Truncated {
                field: field.to_string(),
                needed_bits: needed,
                available_bits: self.total_bits(),
            });
        }
        let mut value: u64 = 0;
        for _ in 0..n {
            let byte_idx = (self.bit_pos / 8) as usize;
            let bit_in_byte = 7 - (self.bit_pos % 8) as u32;
            let bit = (self.data[byte_idx] >> bit_in_byte) & 1;
            value = (value << 1) | bit as u64;
            self.bit_pos += 1;
        }
        Ok(value)
    }

    /// Read `n` whole bytes. Requires the cursor to currently sit on a byte boundary.
    pub fn read_bytes(&mut self, field: &str, n: usize) -> Result<&'a [u8], EngineError> {
        if !self.is_byte_aligned() {
            return Err(EngineError::Misaligned {
                field: field.to_string(),
            });
        }
        let start = (self.bit_pos / 8) as usize;
        let needed_bits = self.bit_pos + (n as u64) * 8;
        if needed_bits > self.total_bits() {
            return Err(EngineError::Truncated {
                field: field.to_string(),
                needed_bits,
                available_bits: self.total_bits(),
            });
        }
        let end = start + n;
        self.bit_pos = needed_bits;
        Ok(&self.data[start..end])
    }
}
