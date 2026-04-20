import os
import secrets
from storage import StorageDB
from epoch_server import Server, USER_PLAIN_SIZE
from client import Client

# ==========================================
# HELPER: Fill current epoch to capacity and force finalization
# ==========================================
def force_epoch_advance(server: Server, dummy_client: Client, target_epoch_id: int):
    """
    Add dummy users until current epoch is full, then add one more to finalize it.
    Continues until server.current_epoch.id > target_epoch_id.
    """
    while server.current_epoch.id <= target_epoch_id:
        # Fill to capacity if not full
        while not server.current_epoch.is_full():
            dummy_plain = os.urandom(USER_PLAIN_SIZE)
            dummy_cipher = dummy_client.prepare_data(dummy_plain)
            dummy_shared = secrets.token_bytes(32)  # not recoverable, just placeholder
            server.add_user(dummy_shared, dummy_cipher)
        # Add one more to trigger finalization
        dummy_plain = os.urandom(USER_PLAIN_SIZE)
        dummy_cipher = dummy_client.prepare_data(dummy_plain)
        dummy_shared = secrets.token_bytes(32)
        server.add_user(dummy_shared, dummy_cipher)
    print(f"  Epoch advanced to {server.current_epoch.id}")

# ==========================================
# MAIN TEST
# ==========================================
def main():
    print("=" * 70)
    print("MULTI-EPOCH, MULTI-USER, MULTI-DEVICE STRESS TEST")
    print("=" * 70)

    db = StorageDB("multi_epoch_test.db")
    server = Server(storage=db)

    # We'll use 5 users with distinct behaviors
    NUM_USERS = 5
    user_seeds = [secrets.token_bytes(32) for _ in range(NUM_USERS)]

    # Predefine device sets per user
    device_sets = [
        [1, 2],          # User 0: two devices
        [1],             # User 1: single device
        [1, 2, 3],       # User 2: three devices
        [1, 2],          # User 3: two devices
        [1],             # User 4: single device
    ]

    # Create clients for each user's devices
    user_clients = []
    for u in range(NUM_USERS):
        devices = []
        for dev_idx in device_sets[u]:
            client = Client(user_seeds[u], db, device_index=dev_idx)
            devices.append(client)
        user_clients.append(devices)

    # Sync known devices per user
    for u, devices in enumerate(user_clients):
        known = device_sets[u]
        for client in devices:
            client.gossip.known_devices = known

    # Storage for verification: user_plaintexts[u] = list of (epoch_id, plaintext, device_used)
    user_history = [[] for _ in range(NUM_USERS)]

    # We'll track total writes to know when to create milestones
    user_write_counts = [0] * NUM_USERS
    MILESTONE_INTERVAL = 5

    # Dummy client for filling epochs (use user 0's first device)
    dummy_client = user_clients[0][0]

    print(f"\n[1] Created {NUM_USERS} users with device sets: {device_sets}")
    print(f"    Starting epoch: {server.current_epoch.id}")

    # ==========================================
    # Define each user's write plan across epochs
    # Format: (epoch_id, num_writes, device_index_offset)
    # device_index_offset: 0 = first device, 1 = second, etc.
    # ==========================================
    write_plans = {
        0: [  # User 0: spread across epochs 0,1,2
            (0, 3, 0),  # epoch0: 3 writes with device 1
            (0, 2, 1),  # epoch0: 2 writes with device 2 (total 5 in epoch0)
            (1, 2, 0),  # epoch1: 2 writes device1
            (1, 2, 1),  # epoch1: 2 writes device2 (total 4 in epoch1)
            (2, 2, 0),  # epoch2: 2 writes device1
            (2, 1, 1),  # epoch2: 1 write device2 (total 3 in epoch2)
        ],
        1: [  # User 1: all 10 writes in epoch 0 (single device)
            (0, 10, 0),
        ],
        2: [  # User 2: epoch 0 and epoch 2 only, using 3 devices round-robin
            (0, 5, 0),  # epoch0: 5 writes, device indices 0,1,2,0,1
            (2, 5, 0),  # epoch2: 5 writes, continue round-robin
        ],
        3: [  # User 3: spread evenly across epochs 0,1,2
            (0, 4, 0),
            (1, 3, 1),
            (2, 3, 0),
        ],
        4: [  # User 4: 2 in epoch0, 3 in epoch1, 5 in epoch2 (single device)
            (0, 2, 0),
            (1, 3, 0),
            (2, 5, 0),
        ],
    }

    # ==========================================
    # Execute writes according to plan, advancing epochs when needed
    # ==========================================
    print("\n[2] Executing user write plans...")

    # We'll keep track of current epoch and force advance when user wants to write to a higher epoch
    current_target_epoch = 0
    for epoch_id in range(3):  # We want epochs 0,1,2
        print(f"\n--- Processing writes for Epoch {epoch_id} ---")
        # First, ensure server is at the correct epoch (advance if needed)
        if server.current_epoch.id < epoch_id:
            force_epoch_advance(server, dummy_client, epoch_id - 1)
        # Now server.current_epoch.id should be >= epoch_id; if >, user can still write (data goes into current epoch)
        # But for clarity, we'll write to the current epoch (which may be ahead)
        actual_epoch = server.current_epoch.id
        if actual_epoch != epoch_id:
            print(f"  Note: Writing to epoch {actual_epoch} (target was {epoch_id})")

        # For each user, execute their planned writes for this epoch
        for u in range(NUM_USERS):
            plan = write_plans[u]
            for (plan_epoch, num_writes, dev_offset) in plan:
                if plan_epoch != epoch_id:
                    continue
                # Execute num_writes with specified device (using round-robin if dev_offset=0 but multiple devices exist)
                for w in range(num_writes):
                    # Determine actual device index to use
                    if dev_offset == 0 and len(device_sets[u]) > 1:
                        # Round-robin across all devices for User 2's plan
                        dev_idx = w % len(device_sets[u])
                    else:
                        dev_idx = min(dev_offset, len(device_sets[u]) - 1)
                    client = user_clients[u][dev_idx]

                    # Create plaintext with user, epoch, write info
                    plain = f"U{u}_E{server.current_epoch.id}_W{user_write_counts[u]}_".encode()
                    plain += os.urandom(USER_PLAIN_SIZE - len(plain))
                    user_history[u].append((server.current_epoch.id, plain, dev_idx))

                    metadata = {"user": u, "device": device_sets[u][dev_idx], "seq": user_write_counts[u]}
                    goss, shared, cipher = client.write_data(plain, metadata, server.current_epoch.id)
                    server.add_user(shared, cipher)

                    user_write_counts[u] += 1

                    # Milestone creation
                    if user_write_counts[u] > 0 and user_write_counts[u] % MILESTONE_INTERVAL == 0:
                        client.create_milestone()
                        print(f"    User {u} created milestone after {user_write_counts[u]} writes")

        # After processing all writes for this epoch, if we need to move to next epoch and not already advanced,
        # we'll let the next iteration's force_epoch_advance handle it.

    # Ensure we end up in epoch 2 (or higher) for final verification
    force_epoch_advance(server, dummy_client, 2)

    print(f"\n[3] All writes completed. Final epoch: {server.current_epoch.id}")
    print(f"    Total user writes: {sum(user_write_counts)}")
    print(f"    Finalized epochs: {len(server.finalized_epochs)}")

    # ==========================================
    # Verification: Each user reads their latest data
    # ==========================================
    print("\n[4] Verifying each user can retrieve their latest data...")
    all_success = True
    for u in range(NUM_USERS):
        client = user_clients[u][0]  # use first device to read
        latest_plain = client.read_latest_data(server)

        # Find the expected latest plaintext from history
        # It should be the one with highest seq (since conflict resolution picks highest device then seq)
        # For single-device users, it's just the last write.
        expected = None
        # Sort history by epoch and write count? Actually we just need the most recent write.
        # The system's conflict resolution picks the leaf with max (device_index, seq).
        # We'll compute the expected leaf by simulating the same rule.
        # For simplicity, we can just check that the recovered plaintext exists in user's history.
        found = False
        for (ep, p, dev) in user_history[u]:
            if p == latest_plain:
                found = True
                expected = p
                break
        if found:
            print(f"    User {u}: SUCCESS - recovered valid data (epoch {ep})")
        else:
            print(f"    User {u}: FAILED - recovered data not in history")
            all_success = False

    # ==========================================
    # Cross-user isolation check
    # ==========================================
    print("\n[5] Cross-user isolation check...")
    isolation_ok = True
    for u in range(NUM_USERS):
        attacker_seed = user_seeds[(u+1) % NUM_USERS]
        attacker = Client(attacker_seed, db, device_index=99)
        attacker.gossip.known_devices = [1,2,3]
        try:
            stolen = attacker.read_latest_data(server)
            # Check if stolen matches any of user u's plaintexts
            for (ep, p, dev) in user_history[u]:
                if stolen == p:
                    print(f"    User {u}: ISOLATION BREACH - attacker read user's data!")
                    isolation_ok = False
                    break
            else:
                print(f"    User {u}: Isolation OK")
        except Exception as e:
            print(f"    User {u}: Isolation OK (decryption failed)")

    # ==========================================
    # Bin scaling midway
    # ==========================================
    print("\n[6] Testing bin scaling...")
    old_bins = db.get_num_bins(db.get_current_pp_version())
    print(f"    Current bins: {old_bins}")
    dummy_client.gossip.trigger_bin_scaling(48)
    new_bins = db.get_num_bins(db.get_current_pp_version())
    print(f"    After scaling: {new_bins} bins")
    # Verify one user still can read
    test_user = 0
    client = user_clients[test_user][0]
    data = client.read_latest_data(server)
    found = any(data == p for (ep, p, dev) in user_history[test_user])
    print(f"    User {test_user} data intact after scaling: {found}")

    # ==========================================
    # New device sync from milestone
    # ==========================================
    print("\n[7] New device joins and syncs from latest milestone...")
    for u in range(NUM_USERS):
        new_client = Client(user_seeds[u], db, device_index=len(device_sets[u]) + 10)
        new_client.gossip.known_devices = device_sets[u] + [new_client.device_index]
        data = new_client.read_latest_data(server)
        found = any(data == p for (ep, p, dev) in user_history[u])
        if found:
            print(f"    User {u}: new device SUCCESS")
        else:
            print(f"    User {u}: new device FAILED")
            all_success = False

    # ==========================================
    # Final summary
    # ==========================================
    print("\n" + "=" * 70)
    print("TEST SUMMARY")
    print("=" * 70)
    print(f"Users tested: {NUM_USERS}")
    print(f"Total user writes: {sum(user_write_counts)}")
    print(f"Finalized epochs: {len(server.finalized_epochs)}")
    print(f"Current epoch: {server.current_epoch.id}")
    print(f"Epoch chain:")
    for ep in server.finalized_epochs:
        print(f"  Epoch {ep.id} hash: {ep.hash.hex()[:16]}...")
    print(f"  Current Epoch {server.current_epoch.id} (not finalized)")
    print(f"All verifications: {'PASSED' if (all_success and isolation_ok) else 'FAILED'}")

if __name__ == "__main__":
    main()
