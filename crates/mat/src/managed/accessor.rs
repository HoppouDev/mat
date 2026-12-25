//! Tells from the code of a short function where it finds what it returns.
//!
//! Mono exports functions such as `mono_class_get_image`, whose code is little more than one load.
//! They give away how the build at hand lays out its structs.

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

use crate::code::{absolute_address, bitness, readable_from};
use crate::{Addr, Memory, Result, Width};

/// Bytes of code to look at, which covers the longest function that is of use.
const CODE_LEN: usize = 0x100;

/// Where a function's first argument is when it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Argument {
    /// Behind the return address, as in 32-bit code.
    Stack,
    /// In `rcx`, as on Windows.
    Rcx,
    /// In `rdi`, as everywhere else.
    Rdi,
}

/// Where a value starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    Argument,
    Global(Addr),
    /// The stack as the function finds it, with the return address first.
    Stack,
}

/// How a value comes about: from its start, pointers followed at some offsets, and an offset at the end.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Path {
    start: Start,
    /// The offset of each pointer or number that was loaded.
    loads: Vec<u64>,
    offset: u64,
}

impl Path {
    fn from(start: Start) -> Self {
        Path {
            start,
            loads: Vec::new(),
            offset: 0,
        }
    }

    fn plus(mut self, offset: u64) -> Self {
        self.offset = self.offset.wrapping_add(offset);
        self
    }

    /// Returns the number that was loaded as such, which 32-bit code writes like the address of a global.
    fn number(&self) -> Option<u64> {
        match self.start {
            Start::Global(at) if self.loads.is_empty() => Some(at.get().wrapping_add(self.offset)),
            _ => None,
        }
    }

    /// Returns what is loaded from this address, if that can be told.
    fn loaded(mut self) -> Option<Self> {
        if self.start == Start::Stack {
            // Only 32-bit code passes the argument this way, right behind the return address.
            let is_argument = self.loads.is_empty() && self.offset == 4;
            return is_argument.then(|| Path::from(Start::Argument));
        }
        self.loads.push(self.offset);
        self.offset = 0;
        Some(self)
    }
}

/// What the code of a function gives away.
#[derive(Clone, Debug, Default)]
pub(crate) struct Function {
    returned: Option<Path>,
    item: Option<(u64, u64)>,
    globals: Vec<Addr>,
}

impl Function {
    /// Reads the function at `at`.
    pub(crate) fn read(mem: &impl Memory, at: Addr, argument: Argument) -> Result<Self> {
        let code = readable_from(mem, at, CODE_LEN)?;
        let mut decoder = Decoder::with_ip(bitness(mem)?, &code, at.get(), DecoderOptions::NONE);
        let mut walk = Walk::new(mem.width(), argument);
        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                break;
            }
            walk.step(&insn);
        }
        Ok(walk.found)
    }

    /// Returns the offset of the member of its argument that it returns.
    pub(crate) fn member(&self) -> Option<u64> {
        let path = self.returned.as_ref()?;
        match (path.start, path.loads.as_slice(), path.offset) {
            (Start::Argument, &[at], 0) => Some(at),
            _ => None,
        }
    }

    /// Returns the offset of the member of its argument whose address it returns.
    pub(crate) fn member_address(&self) -> Option<u64> {
        let path = self.returned.as_ref()?;
        (path.start == Start::Argument && path.loads.is_empty()).then_some(path.offset)
    }

    /// Returns what it returns now, if that comes from a global.
    pub(crate) fn global(&self, mem: &impl Memory) -> Result<Option<Addr>> {
        let Some(path) = &self.returned else {
            return Ok(None);
        };
        let Start::Global(mut at) = path.start else {
            return Ok(None);
        };
        for &load in &path.loads {
            at = mem.read_ptr(at + load)?;
        }
        Ok(Some(at + path.offset))
    }

    /// Returns how it picks an item from a table at the end of its argument.
    ///
    /// The first number is where the struct its argument points at keeps the item's index, and the second where the table starts.
    pub(crate) fn item(&self) -> Option<(u64, u64)> {
        self.item
    }

    /// Returns the globals it loads pointers from, in order, and maybe some of the function after it.
    pub(crate) fn globals(&self) -> &[Addr] {
        &self.globals
    }
}

/// Follows code from top to bottom, without jumping anywhere.
struct Walk {
    width: Width,
    /// What the registers hold, as far as it is known.
    known: Vec<(Register, Path)>,
    has_returned: bool,
    found: Function,
}

impl Walk {
    fn new(width: Width, argument: Argument) -> Self {
        let first = match argument {
            Argument::Stack => (Register::RSP, Path::from(Start::Stack)),
            Argument::Rcx => (Register::RCX, Path::from(Start::Argument)),
            Argument::Rdi => (Register::RDI, Path::from(Start::Argument)),
        };
        Walk {
            width,
            known: vec![first],
            has_returned: false,
            found: Function::default(),
        }
    }

    fn get(&self, r: Register) -> Option<&Path> {
        let r = whole(r);
        self.known.iter().find(|(k, _)| *k == r).map(|(_, p)| p)
    }

    fn set(&mut self, r: Register, path: Option<Path>) {
        let r = whole(r);
        self.known.retain(|(k, _)| *k != r);
        self.known.extend(path.map(|p| (r, p)));
    }

    /// Returns the address of the instruction's memory operand, if it has no index register.
    fn address(&self, insn: &Instruction) -> Option<Path> {
        if insn.is_ip_rel_memory_operand() {
            let at = Addr::new(insn.ip_rel_memory_address());
            return Some(Path::from(Start::Global(at)));
        }
        if let Some(at) = absolute_address(insn) {
            return Some(Path::from(Start::Global(at)));
        }
        let base = self.get(insn.memory_base())?.clone();
        (insn.memory_index() == Register::None).then(|| base.plus(insn.memory_displacement64()))
    }

    /// Returns the value of the operand `i`.
    fn value(&self, insn: &Instruction, i: u32) -> Option<Path> {
        match insn.op_kind(i) {
            OpKind::Register => self.get(insn.op_register(i)).cloned(),
            OpKind::Memory => self.address(insn)?.loaded(),
            // 32-bit code can name a global by its address.
            OpKind::Immediate32 if self.width == Width::W32 => {
                let at = Addr::new(insn.immediate32().into());
                Some(Path::from(Start::Global(at)))
            }
            _ => None,
        }
    }

    fn step(&mut self, insn: &Instruction) {
        self.note(insn);
        let size = self.width.bytes() as u64;
        let stack = Register::RSP;
        let to = (insn.op_count() > 0 && insn.op0_kind() == OpKind::Register)
            .then(|| insn.op0_register());
        match insn.mnemonic() {
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                if let Some(to) = to {
                    self.set(to, self.value(insn, 1));
                }
            }
            Mnemonic::Lea => {
                if let Some(to) = to {
                    self.set(to, self.address(insn));
                }
            }
            Mnemonic::Add | Mnemonic::Sub => {
                let Some(to) = to else { return };
                let held = self.get(to).cloned();
                let sum = match insn.op1_kind() {
                    OpKind::Register | OpKind::Memory => {
                        // The compiler may load the offset first and add the pointer to it.
                        let offset = held.and_then(|p| p.number());
                        let by = offset.filter(|_| insn.mnemonic() == Mnemonic::Add);
                        by.and_then(|by| Some(self.value(insn, 1)?.plus(by)))
                    }
                    _ if insn.mnemonic() == Mnemonic::Sub => {
                        held.map(|p| p.plus(insn.immediate(1).wrapping_neg()))
                    }
                    _ => held.map(|p| p.plus(insn.immediate(1))),
                };
                self.set(to, sum);
            }
            Mnemonic::Push | Mnemonic::Pop => {
                let by = match insn.mnemonic() {
                    Mnemonic::Push => size.wrapping_neg(),
                    _ => size,
                };
                let moved = self.get(stack).map(|p| p.clone().plus(by));
                self.set(stack, moved);
                if let (Mnemonic::Pop, Some(to)) = (insn.mnemonic(), to) {
                    self.set(to, None);
                }
            }
            Mnemonic::Call => {
                // The function that is called may change these, and must leave the others as they are.
                for r in [
                    Register::RAX,
                    Register::RCX,
                    Register::RDX,
                    Register::RSI,
                    Register::RDI,
                ] {
                    let is_kept =
                        self.width == Width::W32 && matches!(r, Register::RSI | Register::RDI);
                    if !is_kept {
                        self.set(r, None);
                    }
                }
            }
            Mnemonic::Ret => {
                if !self.has_returned {
                    self.found.returned = self.get(Register::RAX).cloned();
                    self.has_returned = true;
                }
            }
            Mnemonic::Test | Mnemonic::Cmp => {}
            _ => {
                if let Some(to) = to {
                    self.set(to, None);
                }
            }
        }
    }

    /// Notes the globals and the table item that `insn` loads.
    fn note(&mut self, insn: &Instruction) {
        let loads = match insn.mnemonic() {
            Mnemonic::Mov => insn.op_kind(1) == OpKind::Memory,
            Mnemonic::Push => insn.op0_kind() == OpKind::Memory,
            _ => false,
        };
        if !loads {
            return;
        }
        if let Some(Path {
            start: Start::Global(at),
            ..
        }) = self.address(insn)
            && !self.found.globals.contains(&at)
        {
            self.found.globals.push(at);
        }
        let scale = insn.memory_index_scale() as usize;
        if self.found.item.is_some() || scale != self.width.bytes() {
            return;
        }
        let index = self.get(insn.memory_index());
        let base = self.get(insn.memory_base());
        if let (Some(base), Some(index)) = (base, index)
            && *base == Path::from(Start::Argument)
            && let (Start::Argument, &[0, at], 0) =
                (index.start, index.loads.as_slice(), index.offset)
        {
            self.found.item = Some((at, insn.memory_displacement64()));
        }
    }
}

/// Returns the 64-bit register that `r` is a part of, since a write to its lower half changes all of it.
fn whole(r: Register) -> Register {
    let groups = [
        (Register::AL, Register::BL),
        (Register::AH, Register::BH),
        (Register::SPL, Register::R15L),
        (Register::AX, Register::R15W),
        (Register::EAX, Register::R15D),
    ];
    let group = groups
        .iter()
        .find(|(first, last)| (*first..=*last).contains(&r));
    match group {
        // The lowest bytes of the first four registers have two names each, and the others follow them.
        Some(&(Register::SPL, _)) => Register::RSP + (r as u32 - Register::SPL as u32),
        Some(&(first, _)) => Register::RAX + (r as u32 - first as u32),
        None => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Backing;
    use crate::fixture::Fixture;

    const AT: u64 = 0x1000;

    fn function(width: Width, argument: Argument, code: &[u8]) -> (Fixture, Function) {
        let mut mem = Fixture::new()
            .region(AT, code, "r-x", Backing::Private)
            .width_of(width);
        // Code ends in padding that is no part of it.
        mem.put(AT + code.len() as u64, &[0xcc; 0x20]);
        let read = Function::read(&mem, Addr::new(AT), argument).unwrap();
        (mem, read)
    }

    #[test]
    fn accessors_give_away_a_members_offset() {
        let (narrow, wide) = (Width::W32, Width::W64);
        // Each is taken from a build of Mono: Unity for Windows, the desktop one for Linux, and Wine's.
        let members: [(Width, Argument, &[u8], u64); 6] = [
            (wide, Argument::Rcx, b"\x48\x8b\x41\x40\xc3", 0x40),
            (
                wide,
                Argument::Rcx,
                b"\x48\x8b\x81\xc0\x04\x00\x00\xc3",
                0x4c0,
            ),
            (
                wide,
                Argument::Rdi,
                b"\xf3\x0f\x1e\xfa\x48\x8b\x47\x38\xc3",
                0x38,
            ),
            (wide, Argument::Rcx, b"\x0f\xb6\x41\x1a\xc3", 0x1a),
            (
                narrow,
                Argument::Stack,
                b"\x55\x8b\xec\x8b\x45\x08\x8b\x40\x28\x5d\xc3",
                0x28,
            ),
            (
                narrow,
                Argument::Stack,
                b"\x8b\x44\x24\x04\x8b\x40\x28\xc3",
                0x28,
            ),
        ];
        for (width, argument, code, expected) in members {
            let (_, f) = function(width, argument, code);
            assert_eq!(
                (f.member(), f.member_address()),
                (Some(expected), None),
                "{code:x?}"
            );
        }
        let addresses: [(Width, Argument, &[u8], u64); 4] = [
            (
                narrow,
                Argument::Stack,
                b"\xb8\xa0\x00\x00\x00\x03\x44\x24\x04\xc3",
                0xa0,
            ),
            (
                wide,
                Argument::Rcx,
                b"\x48\x8d\x81\xb8\x00\x00\x00\xc3",
                0xb8,
            ),
            (
                narrow,
                Argument::Stack,
                b"\x55\x8b\xec\x8b\x45\x08\x83\xc0\x70\x5d\xc3",
                0x70,
            ),
            (
                narrow,
                Argument::Stack,
                b"\x8b\x44\x24\x04\x83\xc0\x70\xc3",
                0x70,
            ),
        ];
        for (width, argument, code, expected) in addresses {
            let (_, f) = function(width, argument, code);
            assert_eq!(
                (f.member(), f.member_address()),
                (None, Some(expected)),
                "{code:x?}"
            );
        }
        // A function that calls another one first keeps its argument in a register that survives this.
        let calls = b"\x53\x48\x83\xec\x20\x48\x8b\xd9\xe8\x00\x00\x00\x00\x8b\x43\x18\x48\x83\xc4\x20\x5b\xc3";
        assert_eq!(function(wide, Argument::Rcx, calls).1.member(), Some(0x18));
        let lost = b"\xe8\x00\x00\x00\x00\x8b\x41\x18\xc3";
        assert_eq!(function(wide, Argument::Rcx, lost).1.member(), None);
    }

    #[test]
    fn a_global_is_followed_as_far_as_the_code_does() {
        let mut code = b"\x48\x8b\x05\xf9\x0f\x00\x00\xc3".to_vec();
        let (mem, f) = function(Width::W64, Argument::Rcx, &code);
        let mut mem = mem.data(0x2000, &0x5000u64.to_le_bytes());
        assert_eq!(f.global(&mem).unwrap(), Some(Addr::new(0x5000)));
        assert_eq!(f.globals(), [Addr::new(0x2000)]);
        // Wine's build has one more pointer on the way.
        code.splice(7.., *b"\x48\x8b\x00\xc3");
        mem.put(AT, &code);
        mem = mem.data(0x5000, &0x7000u64.to_le_bytes());
        let f = Function::read(&mem, Addr::new(AT), Argument::Rcx).unwrap();
        assert_eq!(f.global(&mem).unwrap(), Some(Addr::new(0x7000)));
        assert_eq!(f.member(), None);
        // In 32-bit code, mov eax, [0x2000].
        let (mem, f) = function(Width::W32, Argument::Stack, b"\xa1\x00\x20\x00\x00\xc3");
        let mem = mem.data(0x2000, &0x5000u32.to_le_bytes());
        assert_eq!(f.global(&mem).unwrap(), Some(Addr::new(0x5000)));
    }

    #[test]
    fn a_table_item_is_told_by_its_index_and_its_start() {
        // From Unity for Windows: test byte [rcx+0x30], 4, then the item or null.
        let wide = b"\xf6\x41\x30\x04\x75\x03\x33\xc0\xc3\x48\x8b\x01\x48\x63\x40\x5c\x48\x8b\x44\xc1\x48\xc3";
        let (_, f) = function(Width::W64, Argument::Rcx, wide);
        assert_eq!((f.item(), f.member()), (Some((0x5c, 0x48)), None));
        // The same from its 32-bit build.
        let narrow = b"\x55\x8b\xec\x8b\x55\x08\xf6\x42\x1c\x04\x75\x04\x33\xc0\x5d\xc3\x8b\x0a\x8b\x41\x38\x8b\x44\x82\x2c\x5d\xc3";
        let (_, f) = function(Width::W32, Argument::Stack, narrow);
        assert_eq!(f.item(), Some((0x38, 0x2c)));
        // Unity's old Mono has a pointer of its own for this.
        let (_, f) = function(Width::W64, Argument::Rdi, b"\x48\x8b\x47\x18\xc3");
        assert_eq!((f.item(), f.member()), (None, Some(0x18)));
    }
}
