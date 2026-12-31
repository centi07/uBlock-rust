/*******************************************************************************

    uBlock Origin - a comprehensive, efficient content blocker
    Copyright (C) 2014-present Raymond Hill

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see {http://www.gnu.org/licenses/}.

    Home: https://github.com/gorhill/uBlock
*/

//! LZ4 block decompression, for what older versions saved to cloud storage.
//!
//! https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md

/// Magic number, then size of the decompressed data.
const HEADER: usize = 8;
const MAGIC: [u8; 4] = [0x18, 0x4D, 0x22, 0x04];

/// Lengths which don't fit in the token are continued with the bytes after it.
fn length(input: &mut std::slice::Iter<u8>, nibble: u8) -> Option<usize> {
    let mut len = usize::from(nibble);
    if nibble == 15 {
        loop {
            let byte = *input.next()?;
            len += usize::from(byte);
            if byte != 255 {
                break;
            }
        }
    }
    Some(len)
}

/// `None` if this is not valid data.
pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    let (header, block) = data.split_at_checked(HEADER)?;
    let (magic, size) = header.split_at(4);
    if magic != MAGIC {
        return None;
    }
    let size = u32::from_le_bytes(size.try_into().ok()?) as usize;
    // A byte can't expand to more than 255
    if size > block.len().saturating_mul(255) {
        return None;
    }
    let mut out = Vec::with_capacity(size);
    let mut input = block.iter();
    while let Some(token) = input.next() {
        let count = length(&mut input, token >> 4)?;
        let (literals, rest) = input.as_slice().split_at_checked(count)?;
        out.extend_from_slice(literals);
        input = rest.iter();
        // The last sequence has no match
        if input.len() == 0 {
            break;
        }
        let offset = usize::from(u16::from_le_bytes([*input.next()?, *input.next()?]));
        let count = length(&mut input, token & 15)? + 4;
        let start = out.len().checked_sub(offset).filter(|_| offset != 0)?;
        if out.len() + count > size {
            return None;
        }
        // The match can overlap with what is being written
        for i in start..start + count {
            out.push(out[i]);
        }
    }
    (out.len() == size).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::decode;

    fn with_header(size: u8, block: &[u8]) -> Vec<u8> {
        [&[0x18, 0x4D, 0x22, 0x04, size, 0, 0, 0], block].concat()
    }

    #[test]
    fn blocks() {
        assert_eq!(decode(&with_header(3, b"\x30abc")).as_deref(), Some(&b"abc"[..]));
        // 2 literals, 8 bytes at offset 2, then 1 literal
        let block = b"\x24ab\x02\x00\x10c";
        assert_eq!(decode(&with_header(11, block)).as_deref(), Some(&b"abababababc"[..]));
        let long = [&[0xF0, 5][..], &[b'x'; 20]].concat();
        assert_eq!(decode(&with_header(20, &long)), Some(vec![b'x'; 20]));
    }

    #[test]
    fn invalid() {
        for (size, block) in [(4, &b"\x30abc"[..]), (3, b"\x40abc"), (10, b"\x24ab\x03\x00\x00"), (10, b"\x24ab\x00\x00\x00")] {
            assert_eq!(decode(&with_header(size, block)), None);
        }
        assert_eq!(decode(b"\x18\x4D\x22"), None);
        assert_eq!(decode(b"12345678"), None);
    }
}
