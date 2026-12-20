//! Lock-free shared-memory ring buffer receiver for ingesting raw shreds directly
//! from a co-located producer (e.g., `shredstream-proxy`) without kernel loopback UDP.
//!
//! # Shared Memory Binary Layout (ABI v1)
//!
//! The producer creates and initializes a file (typically under `/dev/shm/...`) with:
//! - [`ShredShmHeader`] at offset `0` (`128` bytes, 64-byte aligned)
//! - `capacity` contiguous [`ShredShmSlot`] entries starting at offset `128`
//!   (`capacity` must be a power of two; each slot is `1280` bytes, 64-byte aligned)
//!
//! ## Producer Write Protocol (non-blocking overwrite + per-slot SeqLock)
//! 1. Initialize all fields (`version = 1`, `slot_size = 1280`, `capacity`, zeroed slots,
//!    `write_seq = 0`), then publish `header.magic.store(SHRED_SHM_MAGIC, Release)`.
//! 2. To publish a shred:
//!    a. `let s = header.write_seq.fetch_add(1, Ordering::Relaxed);`
//!       (or single-producer `let s = local_seq; local_seq += 1;`)
//!    b. `let slot = &slots[(s as usize) & mask];`
//!    c. `slot.slot_seq.store(s.wrapping_mul(2).wrapping_add(1), Ordering::Release);` // odd = writing
//!    d. Write `slot.len`, `slot.src_port`, `slot.src_ip`, `slot.payload[..len]`.
//!    e. `slot.slot_seq.store(s.wrapping_mul(2).wrapping_add(2), Ordering::Release);` // even = ready
//!    f. For single-producer, publish `header.write_seq.store(s.wrapping_add(1), Ordering::Release);`
//!       (for multi-producer, `fetch_add` in step (a) already advanced `write_seq`).

use {
    bytes::Bytes,
    solana_packet::PACKET_DATA_SIZE,
    solana_perf::packet::{BytesPacket, BytesPacketBatch, Meta, PACKETS_PER_BATCH, PacketBatch},
    solana_streamer::{
        evicting_sender::EvictingSender,
        streamer::{ChannelSend, StreamerReceiveStats},
    },
    std::{
        fs::File,
        io,
        mem::size_of,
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

const IDLE_SPIN_ITERS: u32 = 256;
const IDLE_SLEEP: Duration = Duration::from_micros(20);
const WAIT_FILE_SLEEP: Duration = Duration::from_millis(50);
const STATS_REPORT_INTERVAL: Duration = Duration::from_secs(5);
const WRITER_WAIT_SPIN_ITERS: u32 = 128;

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

#[repr(C, align(64))]
pub struct ShredShmSlot {
    pub slot_seq: AtomicU64,
    pub len: u16,
    pub src_port: u16,
    pub src_ip: [u8; 4],
    pub _pad: [u8; 16],
    pub payload: [u8; SHRED_SHM_SLOT_PAYLOAD_MAX],
    pub _tail: [u8; 16],
}

const _: () = assert!(size_of::<ShredShmHeader>() == 128);
const _: () = assert!(size_of::<ShredShmSlot>() == 1280);
const _: () = assert!(SHRED_SHM_SLOT_PAYLOAD_MAX == 1232);

struct ShmMapping {
    ptr: *const u8,
    len: usize,
    capacity: u64,
    inode: u64,
}

// SAFETY: `ShmMapping` points to a read-only `MAP_SHARED` region whose lifetime is tied to `self`.
unsafe impl Send for ShmMapping {}

impl Drop for ShmMapping {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: `self.ptr` and `self.len` were returned by `libc::mmap`.
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

impl ShmMapping {
    fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        let file_len = usize::try_from(meta.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "shm file size overflow"))?;
        if file_len < size_of::<ShredShmHeader>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shm file smaller than header",
            ));
        }
        let inode = meta.ino();

        // SAFETY: read-only shared mapping of an open file descriptor with validated length.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                file_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        let mapping = Self {
            ptr: ptr as *const u8,
            len: file_len,
            capacity: 0,
            inode,
        };

        let header = mapping.header();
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
        if capacity == 0 || !capacity.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("shm capacity must be a power of two, got {capacity}"),
            ));
        }
        let expected_len = usize::try_from(capacity)
            .ok()
            .and_then(|cap| cap.checked_mul(size_of::<ShredShmSlot>()))
            .and_then(|slots_bytes| slots_bytes.checked_add(size_of::<ShredShmHeader>()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "shm size overflow"))?;
        if file_len < expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("shm file truncated: {file_len} < {expected_len}"),
            ));
        }

        Ok(Self {
            capacity,
            ..mapping
        })
    }

    #[inline]
    fn header(&self) -> &ShredShmHeader {
        // SAFETY: `self.ptr` is page-aligned (>= 64B) and `self.len >= size_of::<ShredShmHeader>()`.
        unsafe { &*(self.ptr as *const ShredShmHeader) }
    }

    #[inline]
    fn slot(&self, seq: u64) -> &ShredShmSlot {
        let mask = self.capacity.saturating_sub(1);
        let idx = (seq & mask) as usize;
        // SAFETY: `idx < self.capacity`, and `self.len >= size_of::<Header>() + capacity * size_of::<Slot>()`.
        unsafe {
            let base = self.ptr.add(size_of::<ShredShmHeader>()) as *const ShredShmSlot;
            &*base.add(idx)
        }
    }
}

enum ReadSlotResult {
    Ready(BytesPacket),
    NotReady,
    Overwritten,
    InvalidLen,
}

#[inline]
fn try_read_slot(slot: &ShredShmSlot, expected_seq: u64, scratch: &mut [u8; SHRED_SHM_SLOT_PAYLOAD_MAX]) -> ReadSlotResult {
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

    // Volatile/raw reads avoid creating Rust references to concurrently-mutated non-atomic fields.
    // SAFETY: `slot` points to valid mapped shared memory; SeqLock check (`s1 == s2`) validates consistency.
    let (len, src_port, src_ip) = unsafe {
        let len = ptr::read_volatile(&slot.len) as usize;
        let src_port = ptr::read_volatile(&slot.src_port);
        let src_ip = ptr::read_volatile(&slot.src_ip);
        if len > SHRED_SHM_SLOT_PAYLOAD_MAX {
            fence(Ordering::Acquire);
            let s2 = slot.slot_seq.load(Ordering::Relaxed);
            return if s2 != s1 {
                ReadSlotResult::Overwritten
            } else {
                ReadSlotResult::InvalidLen
            };
        }
        ptr::copy_nonoverlapping(slot.payload.as_ptr(), scratch.as_mut_ptr(), len);
        (len, src_port, src_ip)
    };

    fence(Ordering::Acquire);
    let s2 = slot.slot_seq.load(Ordering::Relaxed);
    if s2 != s1 {
        return ReadSlotResult::Overwritten;
    }

    if len == 0 {
        return ReadSlotResult::InvalidLen;
    }

    let mut meta = Meta::default();
    meta.size = len;
    if src_ip != [0, 0, 0, 0] || src_port != 0 {
        meta.set_socket_addr(&SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(src_ip),
            src_port,
        )));
    }
    let packet = BytesPacket::new(Bytes::copy_from_slice(&scratch[..len]), meta);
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
    let mut scratch = [0u8; SHRED_SHM_SLOT_PAYLOAD_MAX];
    let mut logged_waiting = false;

    while !exit.load(Ordering::Relaxed) {
        let mapping = match ShmMapping::open(path) {
            Ok(m) => {
                info!(
                    "Attached to shred shm ring {} (capacity={} slots, inode={})",
                    path.display(),
                    m.capacity,
                    m.inode
                );
                logged_waiting = false;
                m
            }
            Err(err) => {
                if !logged_waiting {
                    info!(
                        "Waiting for shred shm ring at {} ({err})",
                        path.display()
                    );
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

        while !exit.load(Ordering::Relaxed) {
            // Periodically check if producer recreated/replaced the shm file (new inode)
            if last_inode_check.elapsed() >= Duration::from_secs(1) {
                last_inode_check = Instant::now();
                if let Ok(meta) = std::fs::metadata(path)
                    && meta.ino() != mapping.inode
                {
                    info!(
                        "Detected replaced shred shm file {} (inode {} -> {}), reattaching",
                        path.display(),
                        mapping.inode,
                        meta.ino()
                    );
                    break;
                }
            }

            let write_seq = header.write_seq.load(Ordering::Acquire);
            if write_seq < read_seq {
                // Producer restarted and reset write_seq in place
                warn!(
                    "Shred shm write_seq regressed ({write_seq} < {read_seq}); resyncing"
                );
                read_seq = write_seq;
                continue;
            }

            let available = write_seq.saturating_sub(read_seq);
            if available == 0 {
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

            idle_spins = 0;

            if available >= mapping.capacity {
                let jump_to = write_seq.saturating_sub(mapping.capacity / 4);
                overflow_dropped =
                    overflow_dropped.saturating_add(jump_to.saturating_sub(read_seq));
                read_seq = jump_to;
            }

            let to_read = write_seq
                .saturating_sub(read_seq)
                .min(PACKETS_PER_BATCH as u64);
            let mut batch = BytesPacketBatch::with_capacity(to_read as usize);

            for _ in 0..to_read {
                let slot = mapping.slot(read_seq);
                match try_read_slot(slot, read_seq, &mut scratch) {
                    ReadSlotResult::Ready(packet) => {
                        batch.push(packet);
                        read_seq = read_seq.wrapping_add(1);
                    }
                    ReadSlotResult::NotReady => {
                        // Multi-producer slot reserved via fetch_add but not yet finished writing
                        break;
                    }
                    ReadSlotResult::Overwritten => {
                        let latest = header.write_seq.load(Ordering::Acquire);
                        torn_overwrites = torn_overwrites.saturating_add(1);
                        overflow_dropped =
                            overflow_dropped.saturating_add(latest.saturating_sub(read_seq));
                        read_seq = latest;
                        break;
                    }
                    ReadSlotResult::InvalidLen => {
                        invalid_packets = invalid_packets.saturating_add(1);
                        read_seq = read_seq.wrapping_add(1);
                    }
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
                if packet_sender.try_send(PacketBatch::from(batch)).is_err() {
                    channel_dropped = channel_dropped.saturating_add(len as u64);
                    stats.num_packets_dropped.fetch_add(len, Ordering::Relaxed);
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
