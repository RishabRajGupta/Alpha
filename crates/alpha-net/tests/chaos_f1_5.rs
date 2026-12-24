//! F1-5 Chaos Scenario Skeletons (v1.1 §12.2), marked `#[ignore]` until Phase F3.

#[test]
#[ignore = "F3: un-ignore and implement full chaos verification in Phase F3"]
fn chaos_01_network_partition_split_brain() {
    todo!("F3: simulate asymmetric partition across authority + storage nodes")
}

#[test]
#[ignore = "F3: un-ignore and implement full chaos verification in Phase F3"]
fn chaos_02_storage_node_crash_mid_upload() {
    todo!("F3: crash storage node mid-ALP1 chunk upload and verify recovery")
}

#[test]
#[ignore = "F3: un-ignore and implement full chaos verification in Phase F3"]
fn chaos_03_authority_leader_failover() {
    todo!("F3: kill authority leader during RefUpdate quorum and verify continuity")
}

#[test]
#[ignore = "F3: un-ignore and implement full chaos verification in Phase F3"]
fn chaos_04_byzantine_corrupt_chunk_rejection() {
    todo!("F3: inject bit-flipped ALP1 chunk and verify hash/AEAD rejection")
}

#[test]
#[ignore = "F3: un-ignore and implement full chaos verification in Phase F3"]
fn chaos_05_clock_skew_beyond_tolerance() {
    todo!("F3: skew node clock > 5m and verify timestamp bounds rejection")
}

#[test]
#[ignore = "F3: un-ignore and implement full chaos verification in Phase F3"]
fn chaos_06_concurrent_multi_device_mls_epoch_race() {
    todo!("F3: race two device commits across MLS epoch rotation and verify StaleEpoch")
}

#[test]
#[ignore = "F3: un-ignore and implement full chaos verification in Phase F3"]
fn chaos_07_disk_write_drop_and_bitflip_recovery() {
    todo!("F3: inject FaultyDisk write drop & bitflip and verify durability")
}

#[test]
#[ignore = "F3: un-ignore and implement full chaos verification in Phase F3"]
fn chaos_08_packet_loss_and_reorder_storm() {
    todo!("F3: 30% packet loss + high reorder jitter across multi-peer sync")
}
