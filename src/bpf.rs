use std::{fmt, mem::MaybeUninit, slice};

#[cfg(libpcap_1_10_0)]
use libc::c_int;

#[cfg(libpcap_1_10_0)]
use crate::Error;
use crate::{packet::PacketHeader, raw};

/// One classic BPF instruction, in the field order printed by `tcpdump -ddd`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct BpfInstruction(raw::bpf_insn);

impl BpfInstruction {
    /// Constructs an instruction from its opcode, true and false jump offsets, and operand.
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self(raw::bpf_insn { code, jt, jf, k })
    }
}

impl fmt::Display for BpfInstruction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.0.code, self.0.jt, self.0.jf, self.0.k
        )
    }
}

// Capture::compile and Capture::filter pass pointers to a BpfProgram to libpcap as a
// bpf_program, which relies on this layout.
#[repr(transparent)]
pub struct BpfProgram(raw::bpf_program);

impl BpfProgram {
    /// checks whether a filter matches a packet
    pub fn filter(&self, buf: &[u8]) -> bool {
        filter_packet(&self.0, buf)
    }

    pub fn get_instructions(&self) -> &[BpfInstruction] {
        unsafe {
            slice::from_raw_parts(
                self.0.bf_insns as *const BpfInstruction,
                self.0.bf_len as usize,
            )
        }
    }
}

impl Drop for BpfProgram {
    fn drop(&mut self) {
        unsafe { raw::pcap_freecode(&mut self.0) }
    }
}

unsafe impl Send for BpfProgram {}

/// A classic BPF program that borrows its instructions for offline filtering.
///
/// Requires libpcap 1.10.0 or newer. The instructions are checked with libpcap's
/// `bpf_validate`.
#[cfg(libpcap_1_10_0)]
pub struct BpfProgramRef<'a>(&'a [BpfInstruction]);

#[cfg(libpcap_1_10_0)]
impl<'a> BpfProgramRef<'a> {
    /// Validates the instructions once so the filter can be applied to multiple packets.
    ///
    /// Returns [`Error::InvalidBpfProgram`] if libpcap's `bpf_validate` rejects them.
    pub fn new(instructions: &'a [BpfInstruction]) -> Result<Self, Error> {
        // Validation calls into libpcap, so load it first.
        raw::require_library()?;
        // Older Windows installations can load successfully but use an older BPF interpreter.
        #[cfg(windows)]
        if !raw::has_init() {
            return Err(Error::EntrypointNotFound("pcap_init"));
        }
        // A length that does not fit is passed as zero, which bpf_validate always rejects.
        let len = c_int::try_from(instructions.len()).unwrap_or(0);
        if unsafe { raw::bpf_validate(instructions.as_ptr().cast(), len) } == 0 {
            return Err(Error::InvalidBpfProgram);
        }
        Ok(Self(instructions))
    }

    /// Returns whether the program accepts the packet.
    pub fn filter(&self, packet: &[u8]) -> bool {
        // libpcap's bpf_program predates const pointers. Offline filtering only reads the
        // instructions, and the slice keeps them alive throughout the call.
        let program = raw::bpf_program {
            bf_len: self.0.len() as u32,
            bf_insns: self.0.as_ptr().cast::<raw::bpf_insn>().cast_mut(),
        };
        filter_packet(&program, packet)
    }
}

fn filter_packet(program: &raw::bpf_program, buf: &[u8]) -> bool {
    let header = PacketHeader {
        ts: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        caplen: buf.len() as u32,
        len: buf.len() as u32,
    };
    let mut converted = MaybeUninit::uninit();
    unsafe { raw::pcap_offline_filter(program, header.as_raw(&mut converted), buf.as_ptr()) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bpf_instruction_display() {
        assert_eq!(format!("{}", BpfInstruction::new(1, 2, 3, 4)), "1 2 3 4");
    }
}
