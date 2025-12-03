use anyhow::Context;
use aya::{
    include_bytes_aligned,
    maps::HashMap,
    programs::{Xdp, XdpFlags},
    Bpf,
};
use log::info;
use std::net::Ipv4Addr;
use tokio::signal;
use tokio::time::{interval, Duration};

const STAT_TOTAL: u32 = 0;
const STAT_QUIC: u32 = 1;
const STAT_PASSED: u32 = 2;
const STAT_DROPPED: u32 = 3;
const STAT_HIGH_PRIORITY: u32 = 4;
const STAT_LOW_PRIORITY: u32 = 5;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    env_logger::init();

    let args: Vec<String> = std::env::args().collect();
    let iface = args.get(1).map(|s| s.as_str()).unwrap_or("lo");

    info!("Loading eBPF program on interface: {}", iface);

    #[cfg(debug_assertions)]
    let mut bpf = Bpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/debug/quic-xdp-ebpf"
    ))?;

    #[cfg(not(debug_assertions))]
    let mut bpf = Bpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/release/quic-xdp-ebpf"
    ))?;

    // Populate some example stake weights
    populate_stake_weights(&mut bpf)?;

    let program: &mut Xdp = bpf.program_mut("quic_xdp").unwrap().try_into()?;
    program.load()?;
    program.attach(iface, XdpFlags::default())
        .context("Failed to attach XDP program")?;

    info!("XDP program attached to {}!", iface);
    info!("Stake-weighted QoS enabled");
    info!("Press Ctrl+C to stop");

    let mut stats_interval = interval(Duration::from_secs(2));

    loop {
        tokio::select! {
            _ = signal::ctrl_c() => {
                info!("Shutting down...");
                break;
            }
            _ = stats_interval.tick() => {
                print_stats(&bpf)?;
            }
        }
    }

    Ok(())
}

fn populate_stake_weights(bpf: &mut Bpf) -> Result<(), anyhow::Error> {
    let mut stake_map: HashMap<_, [u8; 8], u64> = HashMap::try_from(
        bpf.map_mut("STAKE_WEIGHTS").context("STAKE_WEIGHTS map not found")?
    )?;

    // Simulate some known validators with different stake levels
    // In production, this would come from the Solana stake registry
    
    // High-stake validator: 10,000 packets allowed
    let high_stake_conn: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    stake_map.insert(&high_stake_conn, &10000, 0)?;
    
    // Medium-stake validator: 1,000 packets allowed
    let med_stake_conn: [u8; 8] = [0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x00, 0x00];
    stake_map.insert(&med_stake_conn, &1000, 0)?;

    // Low-stake validator: 100 packets allowed
    let low_stake_conn: [u8; 8] = [0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00];
    stake_map.insert(&low_stake_conn, &100, 0)?;

    info!("Loaded 3 stake weight entries:");
    info!("  High stake (10000): 01020304...");
    info!("  Med stake  (1000):  AABBCCDD...");
    info!("  Low stake  (100):   FF00FF00...");
    info!("  Unknown connections: 10 packets default");

    Ok(())
}

fn print_stats(bpf: &Bpf) -> Result<(), anyhow::Error> {
    let stats: HashMap<_, u32, u64> = HashMap::try_from(
        bpf.map("PACKET_STATS").context("PACKET_STATS map not found")?
    )?;

    let total = stats.get(&STAT_TOTAL, 0).unwrap_or(0);
    let quic = stats.get(&STAT_QUIC, 0).unwrap_or(0);
    let passed = stats.get(&STAT_PASSED, 0).unwrap_or(0);
    let dropped = stats.get(&STAT_DROPPED, 0).unwrap_or(0);
    let high_pri = stats.get(&STAT_HIGH_PRIORITY, 0).unwrap_or(0);
    let low_pri = stats.get(&STAT_LOW_PRIORITY, 0).unwrap_or(0);

    let drop_rate = if quic > 0 {
        (dropped as f64 / quic as f64) * 100.0
    } else {
        0.0
    };

    println!("\n{}", "═".repeat(60));
    println!("STAKE-WEIGHTED QoS STATS");
    println!("{}", "─".repeat(60));
    println!("  Total packets:      {}", total);
    println!("  QUIC packets:       {}", quic);
    println!("{}", "─".repeat(60));
    println!("  \x1b[32m✓ Passed:            {}\x1b[0m", passed);
    println!("  \x1b[31m✗ Dropped:           {}\x1b[0m", dropped);
    println!("  Drop rate:          {:.1}%", drop_rate);
    println!("{}", "─".repeat(60));
    println!("  High priority:      {} (known validators)", high_pri);
    println!("  Low priority:       {} (unknown)", low_pri);

    // Show connection counts
    if let Some(map) = bpf.map("CONNECTION_COUNTS") {
        if let Ok(conn_map) = HashMap::<_, [u8; 8], u64>::try_from(map) {
            println!("{}", "─".repeat(60));
            println!("Top Connections:");
            
            let mut conns: Vec<([u8; 8], u64)> = conn_map
                .iter()
                .filter_map(|r| r.ok())
                .collect();
            conns.sort_by(|a, b| b.1.cmp(&a.1));

            for (conn_id, count) in conns.iter().take(5) {
                let stake_info = if conn_id[0] == 0x01 && conn_id[1] == 0x02 {
                    "\x1b[32m[HIGH STAKE]\x1b[0m"
                } else if conn_id[0] == 0xAA && conn_id[1] == 0xBB {
                    "\x1b[33m[MED STAKE]\x1b[0m"
                } else if conn_id[0] == 0xFF && conn_id[1] == 0x00 {
                    "\x1b[31m[LOW STAKE]\x1b[0m"
                } else {
                    "\x1b[90m[UNKNOWN]\x1b[0m"
                };
                
                println!("  {:02x}{:02x}{:02x}{:02x}... {} pkts {}",
                    conn_id[0], conn_id[1], conn_id[2], conn_id[3],
                    count, stake_info);
            }
        }
    }

    // Show IP counts
    if let Some(map) = bpf.map("IP_COUNTS") {
        if let Ok(ip_map) = HashMap::<_, u32, u64>::try_from(map) {
            println!("{}", "─".repeat(60));
            println!("Top Source IPs:");
            
            let mut ips: Vec<(Ipv4Addr, u64)> = ip_map
                .iter()
                .filter_map(|r| r.ok())
                .map(|(ip, count)| (Ipv4Addr::from(u32::from_be(ip)), count))
                .collect();
            ips.sort_by(|a, b| b.1.cmp(&a.1));

            for (ip, count) in ips.iter().take(5) {
                let status = if *count > 50000 { "\x1b[31m[BLOCKED]\x1b[0m" } else { "" };
                println!("  {} - {} pkts {}", ip, count, status);
            }
        }
    }

    println!("{}", "═".repeat(60));

    Ok(())
}
