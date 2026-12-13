use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

use xprobe_core::python_layout::{PythonRuntime, layout};

use super::{Code, Discard, ReadError, RemoteMemory, Walker};

/// Sparse little-endian memory; unmapped reads fault.
#[derive(Default)]
struct Memory {
    bytes: RefCell<BTreeMap<u64, u8>>,
}

impl Memory {
    fn put(&self, address: u64, bytes: &[u8]) {
        let mut memory = self.bytes.borrow_mut();
        for (offset, byte) in bytes.iter().enumerate() {
            memory.insert(address + offset as u64, *byte);
        }
    }

    fn u64(&self, address: u64, value: u64) {
        self.put(address, &value.to_le_bytes());
    }

    /// A compact string object with CPython's narrowest kind.
    fn string(&self, address: u64, minor: u8, text: &str) {
        let layout = layout(minor).unwrap();
        let ascii = text.is_ascii();
        let widest = text.chars().map(u32::from).max().unwrap_or(0);
        let kind: u32 = match widest {
            0..=0xff => 1,
            0x100..=0xffff => 2,
            _ => 4,
        };
        let state = (kind << 2) | (1 << 5) | (u32::from(ascii) << 6);
        self.put(
            address,
            &vec![0; usize::try_from(layout.compact_size).unwrap()],
        );
        self.u64(address + layout.ascii_length, text.chars().count() as u64);
        self.put(address + layout.ascii_state, &state.to_le_bytes());
        let data = if ascii {
            layout.ascii_size
        } else {
            layout.compact_size
        };
        let encoded: Vec<u8> = match kind {
            1 => text
                .chars()
                .map(|c| u8::try_from(u32::from(c)).unwrap())
                .collect(),
            2 => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            _ => text
                .chars()
                .flat_map(|c| u32::from(c).to_le_bytes())
                .collect(),
        };
        self.put(address + data, &encoded);
    }

    /// A code object with zeroed fields up to its qualname.
    fn code(&self, address: u64, minor: u8, names: (u64, u64), first_line: i32, code_type: u64) {
        let layout = layout(minor).unwrap();
        self.put(address, &[0; 144]);
        self.u64(address + layout.object_type, code_type);
        self.u64(address + layout.code_filename, names.0);
        self.u64(address + layout.code_name, names.1);
        if let Some(qualname) = layout.code_qualname {
            self.u64(address + qualname, names.1);
        }
        self.put(address + layout.code_firstlineno, &first_line.to_le_bytes());
    }
}

impl RemoteMemory for Memory {
    fn read(&self, address: u64, out: &mut [u8]) -> Result<(), ReadError> {
        let memory = self.bytes.borrow();
        for (offset, byte) in out.iter_mut().enumerate() {
            *byte = *memory
                .get(&(address + offset as u64))
                .ok_or(ReadError::Fault)?;
        }
        Ok(())
    }
}

const CODE_TYPE: u64 = 0x9000;

fn runtime(minor: u8) -> PythonRuntime {
    PythonRuntime {
        binary: PathBuf::from("/usr/bin/python3"),
        minor,
        layout: layout(minor).unwrap(),
        runtime_address: 0x1000,
        code_type_address: CODE_TYPE,
    }
}

/// A 3.12 interpreter whose one thread holds the GIL and runs
/// `outer -> <shim> -> inner`.
fn python_312() -> Memory {
    let layout = layout(12).unwrap();
    let memory = Memory::default();
    memory.u64(0x1000 + layout.runtime_interpreters_head, 0x2000);
    memory.u64(0x2000 + layout.interp_threads_head, 0x3000);
    memory.u64(0x3000 + layout.tstate_next, 0);
    memory.u64(0x3000 + layout.tstate_native_thread_id.unwrap(), 4242);
    memory.u64(0x3000 + 56, 0x3100);
    memory.u64(0x3100, 0x4000);
    memory.u64(0x2000 + 384, 0x7000);
    memory.u64(0x7000 + 8, 0x3000);
    memory.put(0x7000 + 16, &[1, 0, 0, 0, 0, 0, 0, 0]);
    memory.u64(0x7000 + 24, 5);
    for (frame, code, back, owner) in [
        (0x4000, 0x5000, 0x4100, 0_u8),
        (0x4100, 0, 0x4200, 3),
        (0x4200, 0x5100, 0, 0),
    ] {
        memory.put(frame, &[0; 80]);
        memory.u64(frame + layout.frame_code, code);
        memory.u64(frame + layout.frame_back, back);
        memory.put(frame + layout.frame_owner.unwrap(), &[owner]);
    }
    memory.code(0x5000, 12, (0x6000, 0x6100), 10, CODE_TYPE);
    memory.code(0x5100, 12, (0x6000, 0x6200), 3, CODE_TYPE);
    memory.string(0x6000, 12, "app.py");
    memory.string(0x6100, 12, "inner");
    memory.string(0x6200, 12, "Model.forward");
    memory
}

#[test]
fn walks_a_312_stack_and_skips_shim_frames() {
    let memory = python_312();
    let mut walker = Walker::new(&memory, runtime(12), 64);
    let interpreter = walker.interpreter().unwrap();
    assert_eq!(walker.threads(interpreter).unwrap(), [0x3000]);
    assert_eq!(walker.gil_holder(interpreter).unwrap(), Some(0x3000));
    assert_eq!(walker.native_thread_id(0x3000).unwrap(), Some(4242));

    let stack = walker.stack(0x3000).unwrap();
    assert_eq!(stack.frames.len(), 2);
    assert!(!stack.truncated);
    // Reading again reuses the resolved code objects.
    assert_eq!(walker.stack(0x3000).unwrap(), stack);
    let codes = walker.into_codes();
    assert_eq!(
        codes,
        [
            Code {
                function: "inner".to_owned(),
                file: "app.py".to_owned(),
                first_line: 10
            },
            Code {
                function: "Model.forward".to_owned(),
                file: "app.py".to_owned(),
                first_line: 3
            },
        ]
    );
}

#[test]
fn reads_data_stack_frames_in_one_window() {
    // Frames grow upward on a thread's data stack: the innermost frame
    // is highest and its callers sit below it inside one window.
    let layout = layout(12).unwrap();
    let memory = python_312();
    memory.put(0x10000 - super::FRAME_WINDOW_BYTES, &vec![0; 0x4100]);
    memory.u64(0x3100, 0x10000);
    for (frame, code, back) in [(0x10000, 0x5000, 0xff00), (0xff00, 0x5100, 0)] {
        memory.u64(frame + layout.frame_code, code);
        memory.u64(frame + layout.frame_back, back);
    }
    let mut walker = Walker::new(&memory, runtime(12), 64);
    assert_eq!(walker.stack(0x3000).unwrap().frames, [0, 1]);
}

#[test]
fn a_released_gil_has_no_holder() {
    let memory = python_312();
    memory.put(0x7000 + 16, &0_u32.to_le_bytes());
    let walker = Walker::new(&memory, runtime(12), 64);
    assert_eq!(walker.gil_holder(0x2000).unwrap(), None);
}

fn run<'w, 'm>(walker: &'w mut Walker<'m, Memory>) -> super::Run<'w, 'm, Memory> {
    let interpreter = walker.interpreter().unwrap();
    super::Run {
        walker,
        pid: 1,
        interpreter,
        capture: xprobe_core::python_sampling::PythonCapture {
            samples: Vec::new(),
            stacks: Vec::new(),
            sweeps: Vec::new(),
            end_ns: 0,
            codes: Vec::new(),
            counters: xprobe_core::python_sampling::SamplerCounters::default(),
            read_times: super::ReadTimes::default(),
            elapsed: std::time::Duration::ZERO,
            tid_source: xprobe_core::python_sampling::TidSource::Native,
            threads: std::collections::BTreeSet::new(),
        },
        stack_ids: std::collections::HashMap::new(),
        pthread_offset: None,
    }
}

#[test]
fn identical_stacks_share_one_entry_and_sweeps_slow_with_many_threads() {
    let memory = python_312();
    let mut walker = Walker::new(&memory, runtime(12), 64);
    let mut run = run(&mut walker);
    run.read(0x3000, None, None).unwrap();
    run.read(0x3000, None, None).unwrap();
    assert_eq!(run.capture.samples.len(), 2);
    assert_eq!(run.capture.stacks.len(), 1);
    assert_eq!(run.capture.samples[1].stack, run.capture.samples[0].stack);

    let config = super::SamplerConfig {
        duration: std::time::Duration::from_secs(1),
        gil_period: None,
        threads_period: Some(std::time::Duration::from_millis(10)),
        sweep_reads_per_second: Some(6_400),
        max_depth: 64,
    };
    // 64 threads fit 100 sweeps a second; 640 take ten times as long.
    assert_eq!(
        config.sweep_period(64),
        Some(std::time::Duration::from_millis(10))
    );
    assert_eq!(
        config.sweep_period(640),
        Some(std::time::Duration::from_millis(100))
    );
    let off = super::SamplerConfig {
        threads_period: None,
        ..config
    };
    assert_eq!(off.sweep_period(64), None);
}

#[test]
fn a_gil_sample_needs_the_same_holder_throughout() {
    let memory = python_312();
    let mut walker = Walker::new(&memory, runtime(12), 64);
    let before = walker.gil_state(0x2000).unwrap();
    assert_eq!((before.holder, before.switches), (Some(0x3000), 5));
    let mut run = run(&mut walker);
    run.read(0x3000, Some(before), None).unwrap();
    assert_eq!(run.capture.samples.len(), 1);
    assert_eq!(run.capture.samples[0].tid, Some(4242));

    // The holder released the GIL during the read without a switch.
    memory.put(0x7000 + 16, &[0, 0, 0, 0, 0, 0, 0, 0]);
    run.read(0x3000, Some(before), None).unwrap();
    assert_eq!(run.capture.samples.len(), 2);

    // The GIL went to another thread and came back during the read.
    run.read(
        0x3000,
        Some(super::GilState {
            switches: 3,
            ..before
        }),
        None,
    )
    .unwrap();
    assert_eq!(run.capture.samples.len(), 2);
    assert_eq!(run.capture.counters.inconsistent, 1);
}

#[test]
fn torn_stacks_are_discarded() {
    // A frame whose code pointer no longer points at a code object.
    let memory = python_312();
    memory.u64(0x5100 + 8, 0xdead);
    let mut walker = Walker::new(&memory, runtime(12), 64);
    assert_eq!(walker.stack(0x3000), Err(Discard::Inconsistent));

    // A frame freed while it was read.
    let memory = python_312();
    memory.u64(0x4200 + layout(12).unwrap().frame_back, 0xbad0);
    let mut walker = Walker::new(&memory, runtime(12), 64);
    assert_eq!(walker.stack(0x3000), Err(Discard::Inconsistent));
}

#[test]
fn deep_stacks_are_truncated_at_the_depth_bound() {
    let memory = python_312();
    let mut walker = Walker::new(&memory, runtime(12), 1);
    let stack = walker.stack(0x3000).unwrap();
    assert_eq!(stack.frames.len(), 1);
    assert!(stack.truncated);
}

#[test]
fn decodes_every_string_kind() {
    // Latin-1 (one byte but not ASCII), UCS-2, and UCS-4.
    let memory = Memory::default();
    memory.string(0x6000, 10, "naïve_step");
    memory.string(0x7000, 12, "推理");
    memory.string(0x8000, 13, "step_🚀");
    for (address, minor, text) in [
        (0x6000, 10, "naïve_step"),
        (0x7000, 12, "推理"),
        (0x8000, 13, "step_🚀"),
    ] {
        let walker = Walker::new(&memory, runtime(minor), 1);
        assert_eq!(walker.string(address).unwrap(), text);
    }
}

#[test]
fn walks_a_310_frame_chain() {
    let layout = layout(10).unwrap();
    let memory = Memory::default();
    memory.u64(0x3000 + 24, 0x4000);
    for (frame, code, back) in [(0x4000, 0x5000, 0x4100), (0x4100, 0x5100, 0)] {
        memory.put(frame, &[0; 48]);
        memory.u64(frame + layout.frame_code, code);
        memory.u64(frame + layout.frame_back, back);
    }
    memory.code(0x5000, 10, (0x6000, 0x6100), 7, CODE_TYPE);
    memory.code(0x5100, 10, (0x6000, 0x6200), 1, CODE_TYPE);
    memory.string(0x6000, 10, "train.py");
    memory.string(0x6100, 10, "step");
    memory.string(0x6200, 10, "<module>");
    let mut walker = Walker::new(&memory, runtime(10), 64);
    assert_eq!(walker.stack(0x3000).unwrap().frames, [0, 1]);
    let codes = walker.into_codes();
    assert_eq!(codes[0].function, "step");
    assert_eq!(codes[1].function, "<module>");
}
