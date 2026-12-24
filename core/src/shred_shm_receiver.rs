//! Lock-free shared-memory ring buffer receiver for ingesting raw shreds directly
//! from a co-located producer (e.g., `shredstream-proxy`) without kernel loopback UDP.
//!
//! # Shared Memory Binary Layout (ABI v1)
//!
//! The producer creates and initializes a file (typically under `/dev/shm/...`) with:
//! - [`ShredShmHeader`] at offset `0` (`128` bytes, 64-byte aligned)
//! - `capacity` contiguous [`ShredShmSlot`] entries starting at offset `128`
//!   (`capacity` must be a power of two `>= MIN_SHRED_SHM_CAPACITY`; each slot is `1280` bytes,
//!   64-byte aligned)
//!
//! ## Producer Write Protocol (serialized overwrite + atomic per-slot SeqLock)
//! 1. Initialize all fields (`version = 1`, `slot_size = 1280`, `capacity`, zeroed slots,
//!    `write_seq = 0`), issue `fence(Ordering::Release)`, then publish
//!    `header.magic.store(SHRED_SHM_MAGIC, Ordering::Release)`.
//! 2. Atomically rename the temp file into `path` so readers never observe partial setup and
//!    restarts always create a new `(dev, ino)`.
//! 3. Under a producer serialization lock (no concurrent writers to the same ring slot):
//!    - `let s = next_seq; let slot = &slots[(s as usize) & mask];`
//!    - `slot.slot_seq.store(s.wrapping_mul(2).wrapping_add(1), Ordering::Relaxed);` // odd
//!    - `fence(Ordering::Release);`
//!    - Store packed `(len, src_port, src_ip)` into `slot.meta_word` and payload bytes into
//!      `slot.payload[..]` using `Ordering::Relaxed` atomic stores.
//!    - `slot.slot_seq.store(s.wrapping_mul(2).wrapping_add(2), Ordering::Release);` // even
//!    - After writing one or more slots, publish `header.write_seq.store(next_seq, Ordering::Release)`.

use {
    bytes::BytesMut,
    crossbeam_channel::TrySendError,
    solana_packet::PACKET_DATA_SIZE,
    solana_perf::packet::{BytesPacket, BytesPacketBatch, Meta, PACKETS_PER_BATCH, PacketBatch},
    solana_streamer::{
        evicting_sender::EvictingSender,
        streamer::{ChannelSend, StreamerReceiveStats},
    },
    std::{
        fs::File,
        io,
        mem::{offset_of, size_of},
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        os::unix::{fs::MetadataExt, io::AsRawFd},
        path::{Path, PathBuf},
        ptr,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering, fence},
        },
        thread::{self, Builder, JoinHandle},
        time::{Duration, Instant},
    },
};

pub const SHRED_SHM_MAGIC: u64 = 0x5348_5244_5249_4E47; // "SHRDRING"
pub const SHRED_SHM_VERSION: u32 = 1;
pub const SHRED_SHM_SLOT_PAYLOAD_MAX: usize = PACKET_DATA_SIZE;
pub const SHRED_SHM_SLOT_PAYLOAD_WORDS: usize = SHRED_SHM_SLOT_PAYLOAD_MAX / size_of::<u64>();
pub const MIN_SHRED_SHM_CAPACITY: u64 = 1_024;
const MAX_SHRED_SHM_FILE_LEN: usize = 512 * 1024 * 1024;

const IDLE_SPIN_ITERS: u32 = 2_048;
const IDLE_SLEEP: Duration = Duration::from_micros(20);
const WAIT_FILE_SLEEP: Duration = Duration::from_millis(50);
const STATS_REPORT_INTERVAL: Duration = Duration::from_secs(5);
const WRITER_WAIT_SPIN_ITERS: u32 = 128;
const STUCK_NOT_READY_SKIP_TIMEOUT: Duration = Duration::from_millis(50);

#[repr(C, align(64))]
pub struct ShredShmHeader {
    pub magic: AtomicU64,
    pub version: u32,
    pub slot_size: u32,
    pub capacity: u64,
    pub _pad0: [u8; 40],
    pub write_seq: AtomicU64,
    pub _pad1: [u8; 56],
}

/// Shared-memory slot with ABI v1 layout (`1280` bytes, 64-byte aligned).
///
/// All concurrently-mutated fields are represented as `AtomicU64` so cross-process SeqLock reads
/// and writes are free of Rust data-race UB while preserving the exact ABI v1 wire layout:
/// - offset `0..8`: `slot_seq`
/// - offset `8..16`: `meta_word` = `[len: u16, src_port: u16, src_ip: [u8; 4]]` in native bytes
/// - offset `16..32`: `_pad`
/// - offset `32..1264`: `payload` (`154 * 8 = 1232` bytes)
/// - offset `1264..1280`: `_tail`
#[repr(C, align(64))]
pub struct ShredShmSlot {
    pub slot_seq: AtomicU64,
    pub meta_word: AtomicU64,
    pub _pad: [u8; 16],
    pub payload: [AtomicU64; SHRED_SHM_SLOT_PAYLOAD_WORDS],
    pub _tail: [u8; 16],
}

const _: () = assert!(size_of::<ShredShmHeader>() == 128);
const _: () = assert!(size_of::<ShredShmSlot>() == 1280);
const _: () = assert!(SHRED_SHM_SLOT_PAYLOAD_MAX == 1232);
const _: () = assert!(SHRED_SHM_SLOT_PAYLOAD_MAX.is_multiple_of(size_of::<u64>()));
const _: () = assert!(offset_of!(ShredShmSlot, meta_word) == 8);
const _: () = assert!(offset_of!(ShredShmSlot, payload) == 32);

#[inline]
fn unpack_meta_word(word: u64) -> (usize, u16, [u8; 4]) {
    let bytes = word.to_ne_bytes();
    let len = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
    let src_port = u16::from_ne_bytes([bytes[2], bytes[3]]);
    let src_ip = [bytes[4], bytes[5], bytes[6], bytes[7]];
    (len, src_port, src_ip)
}

struct MmapGuard {
    ptr: *const u8,
    len: usize,
}

impl Drop for MmapGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: `self.ptr` and `self.len` were returned by `libc::mmap`.
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

struct ShmMapping {
    mmap: MmapGuard,
    capacity: u64,
    dev: u64,
    inode: u64,
}

// SAFETY: `ShmMapping` owns a read-only `MAP_SHARED` region whose lifetime is tied to `self`.
unsafe impl Send for ShmMapping {}

impl ShmMapping {
    fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shred shm path is not a regular file",
            ));
        }
        let file_len = usize::try_from(meta.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "shm file size overflow"))?;
        if file_len < size_of::<ShredShmHeader>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shm file smaller than header",
            ));
        }
        let dev = meta.dev();
        let inode = meta.ino();

        // Map only the header first to validate ABI fields before mapping the full ring.
        let header_mmap =
            Self::mmap_readonly(file.as_raw_fd(), size_of::<ShredShmHeader>(), false)?;
        // SAFETY: `header_mmap.ptr` is page-aligned (>= 64B) and maps at least `size_of::<ShredShmHeader>()`.
        let header = unsafe { &*(header_mmap.ptr as *const ShredShmHeader) };
        if header.magic.load(Ordering::Acquire) != SHRED_SHM_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shm magic not initialized",
            ));
        }
        if header.version != SHRED_SHM_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported shm version: {}", header.version),
            ));
        }
        if header.slot_size as usize != size_of::<ShredShmSlot>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected shm slot_size: {}", header.slot_size),
            ));
        }
        let capacity = header.capacity;
        if capacity < MIN_SHRED_SHM_CAPACITY || !capacity.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "shm capacity must be a power of two >= {MIN_SHRED_SHM_CAPACITY}, got \
                     {capacity}"
                ),
            ));
        }
        let expected_len = usize::try_from(capacity)
            .ok()
            .and_then(|cap| cap.checked_mul(size_of::<ShredShmSlot>()))
            .and_then(|slots_bytes| slots_bytes.checked_add(size_of::<ShredShmHeader>()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "shm size overflow"))?;
        if expected_len > MAX_SHRED_SHM_FILE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("shm ring size {expected_len} exceeds limit {MAX_SHRED_SHM_FILE_LEN}"),
            ));
        }
        if file_len < expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("shm file truncated: {file_len} < {expected_len}"),
            ));
        }
        drop(header_mmap);

        let full_mmap = Self::mmap_readonly(file.as_raw_fd(), expected_len, true)?;

        Ok(Self {
            mmap: full_mmap,
            capacity,
            dev,
            inode,
        })
    }

    fn mmap_readonly(
        fd: std::os::unix::io::RawFd,
        len: usize,
        populate: bool,
    ) -> io::Result<MmapGuard> {
        #[cfg(target_os = "linux")]
        let flags = if populate {
            libc::MAP_SHARED | libc::MAP_POPULATE
        } else {
            libc::MAP_SHARED
        };
        #[cfg(not(target_os = "linux"))]
        let flags = {
            let _ = populate;
            libc::MAP_SHARED
        };

        // SAFETY: read-only shared mapping of a validated open file descriptor and length.
        let ptr = unsafe { libc::mmap(ptr::null_mut(), len, libc::PROT_READ, flags, fd, 0) };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(MmapGuard {
            ptr: ptr as *const u8,
            len,
        })
    }

    #[inline]
    fn header(&self) -> &ShredShmHeader {
        // SAFETY: `self.mmap.ptr` is page-aligned (>= 64B) and maps `>= size_of::<ShredShmHeader>()`.
        unsafe { &*(self.mmap.ptr as *const ShredShmHeader) }
    }

    #[inline]
    fn slot(&self, seq: u64) -> &ShredShmSlot {
        let mask = self.capacity.saturating_sub(1);
        let idx = (seq & mask) as usize;
        // SAFETY:
        // - `idx < self.capacity`, and `self.mmap.len >= size_of::<Header>() + capacity * size_of::<Slot>()`.
        // - Every concurrently-mutated field in `ShredShmSlot` is an `AtomicU64` (`UnsafeCell`),
        //   so creating `&ShredShmSlot` is sound under Rust's aliasing rules.
        unsafe {
            let base = self.mmap.ptr.add(size_of::<ShredShmHeader>()) as *const ShredShmSlot;
            &*base.add(idx)
        }
    }
}

#[derive(Debug)]
enum ReadSlotResult {
    Ready(BytesPacket),
    NotReady,
    Overwritten,
    InvalidLen,
}

#[inline]
fn try_read_slot(slot: &ShredShmSlot, expected_seq: u64) -> ReadSlotResult {
    let ready_seq = expected_seq.wrapping_mul(2).wrapping_add(2);
    let writing_seq = expected_seq.wrapping_mul(2).wrapping_add(1);

    let mut s1 = slot.slot_seq.load(Ordering::Acquire);
    if s1 == writing_seq {
        for _ in 0..WRITER_WAIT_SPIN_ITERS {
            std::hint::spin_loop();
            s1 = slot.slot_seq.load(Ordering::Acquire);
            if s1 != writing_seq {
                break;
            }
        }
    }
    if s1 != ready_seq {
        if s1 > ready_seq {
            return ReadSlotResult::Overwritten;
        }
        return ReadSlotResult::NotReady;
    }

    let (len, src_port, src_ip) = unpack_meta_word(slot.meta_word.load(Ordering::Relaxed));
    if len == 0 || len > SHRED_SHM_SLOT_PAYLOAD_MAX {
        fence(Ordering::Acquire);
        let s2 = slot.slot_seq.load(Ordering::Relaxed);
        return if s2 != s1 {
            ReadSlotResult::Overwritten
        } else {
            ReadSlotResult::InvalidLen
        };
    }

    // Single-copy atomic read directly into `BytesMut` (avoids a second copy from a scratch buffer).
    let mut buf = BytesMut::with_capacity(len);
    let dst = buf.spare_capacity_mut();
    let full_words = len / size_of::<u64>();
    let rem = len % size_of::<u64>();
    for (i, word) in slot.payload[..full_words].iter().enumerate() {
        let bytes = word.load(Ordering::Relaxed).to_ne_bytes();
        // SAFETY: `i * 8 + 8 <= len <= dst.len()`; source is a stack array (non-overlapping).
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst.as_mut_ptr().add(i * 8) as *mut u8, 8);
        }
    }
    if rem > 0 {
        let tail = slot.payload[full_words]
            .load(Ordering::Relaxed)
            .to_ne_bytes();
        // SAFETY: `full_words * 8 + rem == len <= dst.len()`; source is a stack array.
        unsafe {
            ptr::copy_nonoverlapping(
                tail.as_ptr(),
                dst.as_mut_ptr().add(full_words * 8) as *mut u8,
                rem,
            );
        }
    }
    // SAFETY: every byte in `0..len` was initialized above.
    unsafe {
        buf.set_len(len);
    }

    // Acquire fence pairs with the producer's Release fence via the atomic relaxed loads above
    // (Boehm SeqLock protocol), ensuring `s2` observes any concurrent overwrite of this slot.
    fence(Ordering::Acquire);
    let s2 = slot.slot_seq.load(Ordering::Relaxed);
    if s2 != s1 {
        return ReadSlotResult::Overwritten;
    }

    let mut meta = Meta::default();
    meta.size = len;
    if src_ip != [0, 0, 0, 0] || src_port != 0 {
        meta.set_socket_addr(&SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(src_ip),
            src_port,
        )));
    }
    let packet = BytesPacket::new(buf.freeze(), meta);
    ReadSlotResult::Ready(packet)
}

pub fn spawn_shred_shm_receiver(
    path: PathBuf,
    packet_sender: EvictingSender<PacketBatch>,
    stats: Arc<StreamerReceiveStats>,
    exit: Arc<AtomicBool>,
) -> JoinHandle<()> {
    Builder::new()
        .name("solShredShmRx".to_string())
        .spawn(move || {
            info!(
                "Starting shred shared-memory receiver on {}",
                path.display()
            );
            run_shred_shm_receiver(&path, &packet_sender, &stats, &exit);
            info!("Shred shared-memory receiver exited");
        })
        .expect("failed to spawn solShredShmRx thread")
}

fn run_shred_shm_receiver(
    path: &Path,
    packet_sender: &EvictingSender<PacketBatch>,
    stats: &StreamerReceiveStats,
    exit: &AtomicBool,
) {
    let mut logged_waiting = false;

    while !exit.load(Ordering::Relaxed) {
        let mapping = match ShmMapping::open(path) {
            Ok(m) => {
                info!(
                    "Attached to shred shm ring {} (capacity={} slots, dev={}, inode={})",
                    path.display(),
                    m.capacity,
                    m.dev,
                    m.inode
                );
                logged_waiting = false;
                m
            }
            Err(err) => {
                if !logged_waiting {
                    info!("Waiting for shred shm ring at {} ({err})", path.display());
                    logged_waiting = true;
                }
                thread::sleep(WAIT_FILE_SLEEP);
                continue;
            }
        };

        let header = mapping.header();
        let mut read_seq = header.write_seq.load(Ordering::Acquire);
        let mut last_stats = Instant::now();
        let mut last_inode_check = Instant::now();
        let mut received_packets: u64 = 0;
        let mut overflow_dropped: u64 = 0;
        let mut torn_overwrites: u64 = 0;
        let mut invalid_packets: u64 = 0;
        let mut channel_dropped: u64 = 0;
        let mut idle_spins: u32 = 0;
        let mut not_ready_since: Option<Instant> = None;

        while !exit.load(Ordering::Relaxed) {
            // Periodically check if producer recreated/replaced the shm file (new dev/inode)
            if last_inode_check.elapsed() >= Duration::from_secs(1) {
                last_inode_check = Instant::now();
                if let Ok(meta) = std::fs::metadata(path)
                    && (meta.dev() != mapping.dev || meta.ino() != mapping.inode)
                {
                    info!(
                        "Detected replaced shred shm file {} (dev:inode {}:{} -> {}:{}), \
                         reattaching",
                        path.display(),
                        mapping.dev,
                        mapping.inode,
                        meta.dev(),
                        meta.ino()
                    );
                    break;
                }
            }

            let write_seq = header.write_seq.load(Ordering::Acquire);
            if write_seq < read_seq {
                // Producer restarted and reset write_seq in place
                warn!("Shred shm write_seq regressed ({write_seq} < {read_seq}); resyncing");
                read_seq = write_seq;
                not_ready_since = None;
                continue;
            }

            let available = write_seq.saturating_sub(read_seq);
            if available == 0 {
                not_ready_since = None;
                if idle_spins < IDLE_SPIN_ITERS {
                    idle_spins = idle_spins.saturating_add(1);
                    std::hint::spin_loop();
                } else {
                    thread::sleep(IDLE_SLEEP);
                }
                if last_stats.elapsed() >= STATS_REPORT_INTERVAL {
                    report_stats(
                        &mut last_stats,
                        &mut received_packets,
                        &mut overflow_dropped,
                        &mut torn_overwrites,
                        &mut invalid_packets,
                        &mut channel_dropped,
                    );
                }
                continue;
            }

            if available >= mapping.capacity {
                let jump_to = write_seq.saturating_sub(mapping.capacity / 4);
                overflow_dropped =
                    overflow_dropped.saturating_add(jump_to.saturating_sub(read_seq));
                read_seq = jump_to;
                not_ready_since = None;
            }

            let to_read = write_seq
                .saturating_sub(read_seq)
                .min(PACKETS_PER_BATCH as u64);
            let mut batch = BytesPacketBatch::with_capacity(to_read as usize);
            let mut made_progress = false;
            let mut hit_not_ready = false;

            for _ in 0..to_read {
                let slot = mapping.slot(read_seq);
                match try_read_slot(slot, read_seq) {
                    ReadSlotResult::Ready(packet) => {
                        batch.push(packet);
                        read_seq = read_seq.wrapping_add(1);
                        made_progress = true;
                    }
                    ReadSlotResult::NotReady => {
                        hit_not_ready = true;
                        break;
                    }
                    ReadSlotResult::Overwritten => {
                        let latest = header.write_seq.load(Ordering::Acquire);
                        torn_overwrites = torn_overwrites.saturating_add(1);
                        overflow_dropped =
                            overflow_dropped.saturating_add(latest.saturating_sub(read_seq));
                        read_seq = latest;
                        made_progress = true;
                        break;
                    }
                    ReadSlotResult::InvalidLen => {
                        invalid_packets = invalid_packets.saturating_add(1);
                        read_seq = read_seq.wrapping_add(1);
                        made_progress = true;
                    }
                }
            }

            if made_progress {
                idle_spins = 0;
                not_ready_since = None;
            } else if hit_not_ready {
                let since = *not_ready_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= STUCK_NOT_READY_SKIP_TIMEOUT
                    && header.write_seq.load(Ordering::Acquire) > read_seq.saturating_add(1)
                {
                    warn!(
                        "Shred shm slot seq {read_seq} remained NotReady for {:?}; skipping",
                        since.elapsed()
                    );
                    overflow_dropped = overflow_dropped.saturating_add(1);
                    read_seq = read_seq.wrapping_add(1);
                    not_ready_since = None;
                } else if idle_spins < IDLE_SPIN_ITERS {
                    idle_spins = idle_spins.saturating_add(1);
                    std::hint::spin_loop();
                } else {
                    thread::sleep(IDLE_SLEEP);
                }
            }

            if !batch.is_empty() {
                let len = batch.len();
                received_packets = received_packets.saturating_add(len as u64);
                stats.packets_count.fetch_add(len, Ordering::Relaxed);
                stats.packet_batches_count.fetch_add(1, Ordering::Relaxed);
                if len >= PACKETS_PER_BATCH {
                    stats
                        .full_packet_batches_count
                        .fetch_add(1, Ordering::Relaxed);
                }
                if let Err(err) = packet_sender.try_send(PacketBatch::from(batch)) {
                    let dropped = match err {
                        TrySendError::Full(evicted) => evicted.len(),
                        TrySendError::Disconnected(unsent) => unsent.len(),
                    };
                    channel_dropped = channel_dropped.saturating_add(dropped as u64);
                    stats
                        .num_packets_dropped
                        .fetch_add(dropped, Ordering::Relaxed);
                }
            }

            if last_stats.elapsed() >= STATS_REPORT_INTERVAL {
                report_stats(
                    &mut last_stats,
                    &mut received_packets,
                    &mut overflow_dropped,
                    &mut torn_overwrites,
                    &mut invalid_packets,
                    &mut channel_dropped,
                );
            }
        }
    }
}

fn report_stats(
    last_stats: &mut Instant,
    received_packets: &mut u64,
    overflow_dropped: &mut u64,
    torn_overwrites: &mut u64,
    invalid_packets: &mut u64,
    channel_dropped: &mut u64,
) {
    datapoint_info!(
        "shred_shm_receiver",
        ("received_packets", *received_packets, i64),
        ("overflow_dropped", *overflow_dropped, i64),
        ("torn_overwrites", *torn_overwrites, i64),
        ("invalid_packets", *invalid_packets, i64),
        ("channel_dropped", *channel_dropped, i64),
    );
    *received_packets = 0;
    *overflow_dropped = 0;
    *torn_overwrites = 0;
    *invalid_packets = 0;
    *channel_dropped = 0;
    *last_stats = Instant::now();
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        std::{
            fs::{self, OpenOptions},
            sync::atomic::AtomicU64,
        },
    };

    static TEST_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_ring_path(name: &str) -> PathBuf {
        let n = TEST_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "agave_shred_shm_test_{name}_{}_{n}",
            std::process::id()
        ))
    }

    fn pack_meta_word(len: u16, src_port: u16, src_ip: [u8; 4]) -> u64 {
        let mut bytes = [0u8; 8];
        bytes[0..2].copy_from_slice(&len.to_ne_bytes());
        bytes[2..4].copy_from_slice(&src_port.to_ne_bytes());
        bytes[4..8].copy_from_slice(&src_ip);
        u64::from_ne_bytes(bytes)
    }

    struct TestShmWriter {
        ptr: *mut u8,
        len: usize,
        capacity: u64,
        next_seq: u64,
    }

    impl TestShmWriter {
        fn create(path: &Path, capacity: u64) -> Self {
            let total_len =
                size_of::<ShredShmHeader>() + (capacity as usize) * size_of::<ShredShmSlot>();
            let tmp = path.with_file_name(format!(
                ".{}.tmp.{}",
                path.file_name().unwrap().to_str().unwrap(),
                TEST_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&tmp)
                .unwrap();
            file.set_len(total_len as u64).unwrap();
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    total_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED);
            unsafe {
                let hdr = ptr as *mut ShredShmHeader;
                ptr::write_volatile(&mut (*hdr).version, SHRED_SHM_VERSION);
                ptr::write_volatile(&mut (*hdr).slot_size, size_of::<ShredShmSlot>() as u32);
                ptr::write_volatile(&mut (*hdr).capacity, capacity);
                (*hdr).write_seq.store(0, Ordering::Relaxed);
                fence(Ordering::Release);
                (*hdr).magic.store(SHRED_SHM_MAGIC, Ordering::Release);
            }
            fs::rename(&tmp, path).unwrap();
            Self {
                ptr: ptr as *mut u8,
                len: total_len,
                capacity,
                next_seq: 0,
            }
        }

        fn header(&self) -> &ShredShmHeader {
            unsafe { &*(self.ptr as *const ShredShmHeader) }
        }

        fn slot(&self, seq: u64) -> &ShredShmSlot {
            let idx = (seq & (self.capacity - 1)) as usize;
            unsafe {
                let base = self.ptr.add(size_of::<ShredShmHeader>()) as *const ShredShmSlot;
                &*base.add(idx)
            }
        }

        fn write(&mut self, data: &[u8], src_ip: [u8; 4], src_port: u16) -> u64 {
            let seq = self.next_seq;
            let slot = self.slot(seq);
            let writing_seq = seq.wrapping_mul(2).wrapping_add(1);
            let ready_seq = seq.wrapping_mul(2).wrapping_add(2);
            slot.slot_seq.store(writing_seq, Ordering::Relaxed);
            fence(Ordering::Release);
            slot.meta_word.store(
                pack_meta_word(data.len() as u16, src_port, src_ip),
                Ordering::Relaxed,
            );
            let (chunks, rem) = data.as_chunks::<{ size_of::<u64>() }>();
            for (i, chunk) in chunks.iter().enumerate() {
                slot.payload[i].store(u64::from_ne_bytes(*chunk), Ordering::Relaxed);
            }
            if !rem.is_empty() {
                let mut tail = [0u8; size_of::<u64>()];
                tail[..rem.len()].copy_from_slice(rem);
                slot.payload[chunks.len()].store(u64::from_ne_bytes(tail), Ordering::Relaxed);
            }
            slot.slot_seq.store(ready_seq, Ordering::Release);
            self.next_seq = seq.wrapping_add(1);
            self.header()
                .write_seq
                .store(self.next_seq, Ordering::Release);
            seq
        }
    }

    impl Drop for TestShmWriter {
        fn drop(&mut self) {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }

    #[test]
    fn test_open_validation_rejects_bad_files_and_capacities() {
        // Directory is rejected.
        assert!(ShmMapping::open(&std::env::temp_dir()).is_err());

        // Truncated file is rejected.
        let trunc_path = temp_ring_path("truncated");
        fs::write(&trunc_path, [0u8; 16]).unwrap();
        assert!(ShmMapping::open(&trunc_path).is_err());
        let _ = fs::remove_file(&trunc_path);

        // Uninitialized magic is rejected.
        let zero_path = temp_ring_path("zero_magic");
        fs::write(&zero_path, [0u8; 256]).unwrap();
        assert!(ShmMapping::open(&zero_path).is_err());
        let _ = fs::remove_file(&zero_path);

        // Capacity smaller than MIN_SHRED_SHM_CAPACITY is rejected.
        let small_path = temp_ring_path("small_cap");
        let small_writer = TestShmWriter::create(&small_path, 64);
        assert!(ShmMapping::open(&small_path).is_err());
        drop(small_writer);
        let _ = fs::remove_file(&small_path);
    }

    #[test]
    fn test_try_read_slot_states_and_unaligned_lengths() {
        let path = temp_ring_path("states");
        let mut writer = TestShmWriter::create(&path, MIN_SHRED_SHM_CAPACITY);
        let mapping = ShmMapping::open(&path).unwrap();

        // Unwritten slot -> NotReady
        assert!(matches!(
            try_read_slot(mapping.slot(0), 0),
            ReadSlotResult::NotReady
        ));

        // Non-8-byte-multiple payload length + IPv4 metadata
        let payload: Vec<u8> = (0u8..131).collect();
        writer.write(&payload, [10, 20, 30, 40], 20_001);
        match try_read_slot(mapping.slot(0), 0) {
            ReadSlotResult::Ready(pkt) => {
                assert_eq!(pkt.data(..).unwrap(), payload.as_slice());
                assert_eq!(
                    pkt.meta().socket_addr(),
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 20, 30, 40), 20_001))
                );
            }
            other => panic!("expected Ready, got {other:?}"),
        }

        // Max payload size (1232 bytes)
        let max_payload = vec![0xABu8; SHRED_SHM_SLOT_PAYLOAD_MAX];
        writer.write(&max_payload, [1, 2, 3, 4], 9000);
        match try_read_slot(mapping.slot(1), 1) {
            ReadSlotResult::Ready(pkt) => {
                assert_eq!(pkt.data(..).unwrap(), max_payload.as_slice());
            }
            other => panic!("expected Ready for max payload, got {other:?}"),
        }

        // Simulate writer overwriting slot 0 on wrap-around -> Overwritten
        writer.slot(0).slot_seq.store(
            MIN_SHRED_SHM_CAPACITY.wrapping_mul(2).wrapping_add(2),
            Ordering::Release,
        );
        assert!(matches!(
            try_read_slot(mapping.slot(0), 0),
            ReadSlotResult::Overwritten
        ));

        // Simulate odd slot_seq left mid-write -> NotReady
        writer.slot(2).slot_seq.store(2 * 2 + 1, Ordering::Release);
        assert!(matches!(
            try_read_slot(mapping.slot(2), 2),
            ReadSlotResult::NotReady
        ));

        drop(mapping);
        drop(writer);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_receiver_roundtrip_overflow_and_inode_reattach() {
        let path = temp_ring_path("roundtrip");
        let mut writer = TestShmWriter::create(&path, MIN_SHRED_SHM_CAPACITY);

        let (sender, receiver) = EvictingSender::new_bounded(128);
        let stats = Arc::new(StreamerReceiveStats::new("test_shred_shm"));
        let exit = Arc::new(AtomicBool::new(false));
        let hdl = spawn_shred_shm_receiver(path.clone(), sender, stats.clone(), exit.clone());

        // Give receiver time to attach to initial ring.
        thread::sleep(Duration::from_millis(80));

        // Write 200 packets across multiple batches.
        for i in 0u32..200 {
            let mut data = vec![0u8; 64];
            data[..4].copy_from_slice(&i.to_le_bytes());
            writer.write(&data, [127, 0, 0, 1], 8001);
        }

        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while received.len() < 200 && Instant::now() < deadline {
            if let Ok(batch) = receiver.recv_timeout(Duration::from_millis(50)) {
                for pkt in batch.iter() {
                    let d = pkt.data(..).unwrap();
                    received.push(u32::from_le_bytes(d[..4].try_into().unwrap()));
                }
            }
        }
        assert_eq!(received, (0u32..200).collect::<Vec<_>>());

        // Atomically replace the ring file with a brand-new inode and verify reattach.
        let mut writer2 = TestShmWriter::create(&path, MIN_SHRED_SHM_CAPACITY);
        // Wait past the 1s inode check cadence so receiver reattaches.
        thread::sleep(Duration::from_millis(1_150));
        writer2.write(&[0xDE, 0xAD, 0xBE, 0xEF, 0x42], [192, 168, 1, 9], 20_000);

        let mut got_new = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while !got_new && Instant::now() < deadline {
            if let Ok(batch) = receiver.recv_timeout(Duration::from_millis(50)) {
                for pkt in batch.iter() {
                    if pkt.data(..) == Some(&[0xDE, 0xAD, 0xBE, 0xEF, 0x42][..]) {
                        got_new = true;
                        assert_eq!(
                            pkt.meta().socket_addr(),
                            SocketAddr::V4(SocketAddrV4::new(
                                Ipv4Addr::new(192, 168, 1, 9),
                                20_000
                            ))
                        );
                    }
                }
            }
        }
        assert!(
            got_new,
            "receiver failed to reattach after inode replacement"
        );

        exit.store(true, Ordering::Relaxed);
        hdl.join().unwrap();
        drop(writer2);
        drop(writer);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_evicting_sender_dropped_count_matches_evicted_batch() {
        let path = temp_ring_path("evict_stats");
        let mut writer = TestShmWriter::create(&path, MIN_SHRED_SHM_CAPACITY);

        // Channel holds only 1 batch; pre-fill it with a 5-packet batch.
        let (sender, receiver) = EvictingSender::new_bounded(1);
        let mut prefilled = BytesPacketBatch::with_capacity(5);
        for _ in 0..5 {
            prefilled.push(BytesPacket::new(
                bytes::Bytes::from_static(&[1, 2, 3]),
                Meta::default(),
            ));
        }
        sender.try_send(PacketBatch::from(prefilled)).unwrap();

        let stats = Arc::new(StreamerReceiveStats::new("test_shred_shm_evict"));
        let exit = Arc::new(AtomicBool::new(false));
        let hdl = spawn_shred_shm_receiver(path.clone(), sender, stats.clone(), exit.clone());
        thread::sleep(Duration::from_millis(80));

        // Write a single packet; sending it evicts the 5-packet prefilled batch.
        writer.write(&[9, 9, 9], [127, 0, 0, 1], 8001);

        let deadline = Instant::now() + Duration::from_secs(2);
        while stats.num_packets_dropped.load(Ordering::Relaxed) < 5 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(stats.num_packets_dropped.load(Ordering::Relaxed), 5);

        exit.store(true, Ordering::Relaxed);
        hdl.join().unwrap();
        drop(receiver);
        drop(writer);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_receiver_overflow_fast_forward() {
        let path = temp_ring_path("overflow");
        let mut writer = TestShmWriter::create(&path, MIN_SHRED_SHM_CAPACITY);

        let (sender, receiver) = EvictingSender::new_bounded(512);
        let stats = Arc::new(StreamerReceiveStats::new("test_shred_shm_overflow"));
        let exit = Arc::new(AtomicBool::new(false));
        let hdl = spawn_shred_shm_receiver(path.clone(), sender, stats, exit.clone());
        thread::sleep(Duration::from_millis(80));

        // Burst more than 2x capacity packets rapidly so receiver must handle wrap-around/overflow
        // and still deliver the tail packet cleanly.
        let total = (MIN_SHRED_SHM_CAPACITY * 2 + 17) as u32;
        for i in 0..total {
            let mut data = vec![0u8; 32];
            data[..4].copy_from_slice(&i.to_le_bytes());
            writer.write(&data, [127, 0, 0, 1], 8001);
        }

        let last_expected = total - 1;
        let mut saw_last = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while !saw_last && Instant::now() < deadline {
            if let Ok(batch) = receiver.recv_timeout(Duration::from_millis(50)) {
                for pkt in batch.iter() {
                    let id = u32::from_le_bytes(pkt.data(..).unwrap()[..4].try_into().unwrap());
                    if id == last_expected {
                        saw_last = true;
                    }
                }
            }
        }
        assert!(
            saw_last,
            "receiver did not deliver tail packet after overflow burst"
        );

        exit.store(true, Ordering::Relaxed);
        hdl.join().unwrap();
        drop(writer);
        let _ = fs::remove_file(&path);
    }
}
