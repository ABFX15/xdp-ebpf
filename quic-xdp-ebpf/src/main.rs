#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};

const ETH_HDR_LEN: usize = 14;
const IP_HDR_LEN: usize = 20;
const UDP_HDR_LEN: usize = 8;

const ETH_P_IP: u16 = 0x0800;
const IPPROTO_UDP: u8 = 17;
const QUIC_PORT: u16 = 4433;
const QUIC_LONG_HEADER_FLAG: u8 = 0x80;

// Default rate limit for unknown connections
const DEFAULT_RATE_LIMIT: u64 = 10;

// Stats keys
const STAT_TOTAL: u32 = 0;
const STAT_QUIC: u32 = 1;
const STAT_PASSED: u32 = 2;
const STAT_DROPPED: u32 = 3;
const STAT_HIGH_PRIORITY: u32 = 4;
const STAT_LOW_PRIORITY: u32 = 5;

#[map]
static PACKET_STATS: HashMap<u32, u64> = HashMap::with_max_entries(16, 0);

// Connection ID -> packet count (for rate limiting)
#[map]
static CONNECTION_COUNTS: HashMap<[u8; 8], u64> = HashMap::with_max_entries(65536, 0);

// Connection ID -> stake weight (higher = more packets allowed)
#[map]
static STAKE_WEIGHTS: HashMap<[u8; 8], u64> = HashMap::with_max_entries(4096, 0);

// Source IP -> packet count
#[map]
static IP_COUNTS: HashMap<u32, u64> = HashMap::with_max_entries(65536, 0);

#[xdp]
pub fn quic_xdp(ctx: XdpContext) -> u32 {
    match try_quic_xdp(&ctx) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn try_quic_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let data = ctx.data();
    let data_end = ctx.data_end();

    increment_stat(STAT_TOTAL);

    // Check minimum packet size
    let min_len = ETH_HDR_LEN + IP_HDR_LEN + UDP_HDR_LEN + 1;
    if data + min_len > data_end {
        return Ok(xdp_action::XDP_PASS);
    }

    // Check Ethernet type (IPv4)
    let eth_type = u16::from_be(unsafe { *((data + 12) as *const u16) });
    if eth_type != ETH_P_IP {
        return Ok(xdp_action::XDP_PASS);
    }

    // Extract source IP
    let src_ip = unsafe { *((data + ETH_HDR_LEN + 12) as *const u32) };

    // Check IP protocol (UDP)
    let ip_proto = unsafe { *((data + ETH_HDR_LEN + 9) as *const u8) };
    if ip_proto != IPPROTO_UDP {
        return Ok(xdp_action::XDP_PASS);
    }

    // Check UDP destination port
    let udp_dst_port = u16::from_be(unsafe { *((data + ETH_HDR_LEN + IP_HDR_LEN + 2) as *const u16) });
    if udp_dst_port != QUIC_PORT {
        return Ok(xdp_action::XDP_PASS);
    }

    increment_stat(STAT_QUIC);

    // Parse QUIC header to get Connection ID
    let quic_start = data + ETH_HDR_LEN + IP_HDR_LEN + UDP_HDR_LEN;
    
    if quic_start + 14 > data_end {
        return Ok(xdp_action::XDP_PASS);
    }

    let first_byte = unsafe { *(quic_start as *const u8) };
    
    // Extract Connection ID (first 8 bytes)
    let conn_id = extract_connection_id(quic_start, first_byte);

    // Look up stake weight for this connection
    let rate_limit = unsafe {
        match STAKE_WEIGHTS.get(&conn_id) {
            Some(weight) => {
                increment_stat(STAT_HIGH_PRIORITY);
                *weight
            }
            None => {
                increment_stat(STAT_LOW_PRIORITY);
                DEFAULT_RATE_LIMIT
            }
        }
    };

    // Count packets for this connection
    let conn_count = increment_connection(&conn_id);

    // Apply stake-weighted rate limiting
    if conn_count > rate_limit {
        increment_stat(STAT_DROPPED);
        return Ok(xdp_action::XDP_DROP);
    }

    // Also track by IP (secondary protection)
    let ip_count = increment_ip(&src_ip);
    
    // Hard cap per IP regardless of connection
    if ip_count > 50000 {
        increment_stat(STAT_DROPPED);
        return Ok(xdp_action::XDP_DROP);
    }

    increment_stat(STAT_PASSED);
    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
fn extract_connection_id(quic_start: usize, first_byte: u8) -> [u8; 8] {
    let mut conn_id: [u8; 8] = [0; 8];
    
    let offset = if first_byte & QUIC_LONG_HEADER_FLAG != 0 {
        6  // Long header
    } else {
        1  // Short header
    };
    
    let conn_id_start = (quic_start + offset) as *const u8;
    for i in 0..8usize {
        conn_id[i] = unsafe { *conn_id_start.add(i) };
    }
    conn_id
}

#[inline(always)]
fn increment_stat(key: u32) {
    if let Some(count) = unsafe { PACKET_STATS.get_ptr_mut(&key) } {
        unsafe { *count += 1 };
    } else {
        let _ = PACKET_STATS.insert(&key, &1, 0);
    }
}

#[inline(always)]
fn increment_connection(conn_id: &[u8; 8]) -> u64 {
    if let Some(count) = unsafe { CONNECTION_COUNTS.get_ptr_mut(conn_id) } {
        let new_count = unsafe { *count + 1 };
        unsafe { *count = new_count };
        new_count
    } else {
        let _ = CONNECTION_COUNTS.insert(conn_id, &1, 0);
        1
    }
}

#[inline(always)]
fn increment_ip(ip: &u32) -> u64 {
    if let Some(count) = unsafe { IP_COUNTS.get_ptr_mut(ip) } {
        let new_count = unsafe { *count + 1 };
        unsafe { *count = new_count };
        new_count
    } else {
        let _ = IP_COUNTS.insert(ip, &1, 0);
        1
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
