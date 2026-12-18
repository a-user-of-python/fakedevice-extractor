import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import apfs_manager as ap
import fswrite

FIXTURE = "135790"   # fixture only; never the real owner code

STOCK = """
===FDE:devices===
crw-r----- 1 root operator 0x0e000000 Jan  1 00:00 /dev/disk0
crw-r----- 1 root operator 0x0e000001 Jan  1 00:00 /dev/disk0s1
crw-r----- 1 root operator 0x0e000002 Jan  1 00:00 /dev/disk0s1s1
crw-r----- 1 root operator 0x0e000003 Jan  1 00:00 /dev/disk0s1s2
crw-r----- 1 root operator 0x0e000004 Jan  1 00:00 /dev/disk0s1s5
crw-r----- 1 root operator 0x0e000005 Jan  1 00:00 /dev/disk0s1s6
===FDE:mount===
/dev/disk0s1s1 on / (apfs, sealed, local, read-only, journaled)
/dev/disk0s1s6 on /private/preboot (apfs, local, journaled, nobrowse)
/dev/disk0s1s5 on /private/var (apfs, local, journaled, nobrowse)
===FDE:df===
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/disk0s1s1 31250000 6000000 25250000 20% /
/dev/disk0s1s5 31250000 20000000 11250000 65% /private/var
===FDE:nvram===
auto-boot\ttrue
===FDE:battery===
    "CurrentCapacity" = 87
    "ExternalConnected" = Yes
    "IsCharging" = Yes
===FDE:tools===
FDE_TOOL diskutil=absent
FDE_TOOL sgdisk=absent
FDE_TOOL gdisk=absent
FDE_TOOL apfs.util=absent
FDE_TOOL mount_apfs=/sbin/mount_apfs
apfs.util
mount_apfs
===FDE:gpt===
FDE_GPT_TOOL=absent
===FDE:diskutil===
FDE_DISKUTIL=absent
"""

# Dual-boot: iPadOS container + Android/Linux GPT partitions + mystery.
DUALBOOT = STOCK.replace(
    "/dev/disk0s1s6\n", "/dev/disk0s1s6\n"
    "crw-r----- 1 root operator 0x0e000006 Jan  1 00:00 /dev/disk0s2\n"
    "crw-r----- 1 root operator 0x0e000007 Jan  1 00:00 /dev/disk0s3\n"
    "crw-r----- 1 root operator 0x0e000008 Jan  1 00:00 /dev/disk0s4\n"
) + """
===FDE:gpt===
Disk /dev/disk0: 7812500 sectors, 29.8 GiB
Logical sector size: 4096 bytes
Number  Start (sector)    End (sector)  Size       Code  Name
   1         256         5000000   19.1 GiB   AF00  Container
   2     5000256         6500000   5.7 GiB    8300  android-userdata
   3     6500256         7000000   1.9 GiB    8305  linux-rootfs
   4     7000256         7500000   1.9 GiB    0700  mystery
"""

RAMDISK = DUALBOOT.replace("FDE_TOOL sgdisk=absent",
                           "FDE_TOOL sgdisk=/usr/bin/sgdisk") \
                  .replace("FDE_TOOL diskutil=absent",
                           "FDE_TOOL diskutil=/usr/sbin/diskutil")

DISKUTIL = """
/dev/disk0 (internal, physical):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      GUID_partition_scheme                        *32.0 GB    disk0
   1:                 Apple_APFS Container disk1         32.0 GB    disk0s1
/dev/disk1 (synthesized):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      APFS Container Scheme -                      +32.0 GB    disk1
                                 Physical Store disk0s1
   1:                APFS Volume System                  6.0 GB     disk1s1
   2:                APFS Volume Preboot                 500.0 MB   disk1s2
   3:                APFS Volume Data                    20.0 GB    disk1s5
   4:                APFS Volume Scratch                 100.0 MB   disk1s7
/dev/disk0s1s1 on / (apfs, sealed, local, read-only, journaled)
"""

def roles(inv):
    out = {}
    for b in ("partitions", "containers", "volumes"):
        for e in inv[b]:
            out[e["device"]] = e["role"]
    return out

class TestParseClassify(unittest.TestCase):
    def test_stock(self):
        inv = ap.parse_inventory(STOCK)
        r = roles(inv)
        self.assertEqual(r["/dev/disk0s1s1"], ap.ROLE_IOS_SYSTEM)
        self.assertEqual(r["/dev/disk0s1s5"], ap.ROLE_IOS_DATA)
        self.assertEqual(r["/dev/disk0s1s6"], ap.ROLE_IOS_PREBOOT)
        self.assertEqual(r["/dev/disk0s1"], ap.ROLE_IOS_CONTAINER)
        self.assertEqual(inv["booted_container"], "/dev/disk0s1")
        self.assertIsNone(inv["tools"]["diskutil"])   # stock iOS: none
        self.assertIsNone(inv["tools"]["sgdisk"])
        self.assertEqual(inv["battery"]["CurrentCapacity"], 87)
        self.assertTrue(inv["battery"]["ExternalConnected"])
        vol = [e for e in inv["volumes"]
               if e["device"] == "/dev/disk0s1s5"][0]
        self.assertEqual(vol["size_bytes"], 31250000 * 1024)

    def test_dualboot(self):
        inv = ap.parse_inventory(DUALBOOT)
        r = roles(inv)
        self.assertEqual(r["/dev/disk0s1"], ap.ROLE_IOS_CONTAINER)
        self.assertEqual(r["/dev/disk0s2"], ap.ROLE_FOREIGN_ANDROID)
        self.assertEqual(r["/dev/disk0s3"], ap.ROLE_FOREIGN_LINUX)
        # 0700 + unrecognised name: NOT positively foreign
        self.assertEqual(r["/dev/disk0s4"], ap.ROLE_UNKNOWN)
        p = [e for e in inv["partitions"]
             if e["device"] == "/dev/disk0s2"][0]
        self.assertEqual(p["start_sector"], 5000256)
        self.assertAlmostEqual(p["size_bytes"], 5.7 * 1024 ** 3,
                               delta=0.05 * 1024 ** 3)

    def test_unknown_and_garbage(self):
        inv = ap.parse_inventory("hello\n???\n")
        self.assertEqual(inv["partitions"], [])
        self.assertTrue(inv["warnings"])
        self.assertEqual(ap.classify_partition({}), ap.ROLE_UNKNOWN)
        self.assertEqual(ap.classify_partition(
            {"device": "/dev/disk0s9", "kind": "partition",
             "name": "System"}), ap.ROLE_AMBIGUOUS)

    def test_diskutil_fixture(self):
        inv = ap.parse_inventory(DISKUTIL)
        r = roles(inv)
        self.assertEqual(r.get("/dev/disk1s1"), ap.ROLE_IOS_SYSTEM)
        self.assertEqual(r.get("/dev/disk1s7"), ap.ROLE_APFS_VOLUME)

class TestSizeMath(unittest.TestCase):
    def test_parse_format(self):
        self.assertEqual(ap.parse_size("10.5 GB"), 10_500_000_000)
        self.assertEqual(ap.parse_size("512MiB"), 512 * 1024 ** 2)
        self.assertEqual(ap.parse_size("1073741824"), 1073741824)
        self.assertIsNone(ap.parse_size("lots"))
        self.assertIn("GB", ap.format_bytes(2_000_000_000))

    def test_align_and_growth(self):
        self.assertEqual(ap.align_up(4097), 8192)
        self.assertEqual(ap.align_down(8191), 4096)
        m = ap.growth_math(20_000_000_000, 5_000_000_000)
        self.assertLessEqual(m["usable_growth_bytes"], 5_000_000_000)
        self.assertEqual(m["new_size_bytes"],
                         20_000_000_000 + m["usable_growth_bytes"])
        self.assertEqual(m["usable_growth_bytes"] % 4096, 0)
        self.assertEqual(ap.growth_math(100, 0)["usable_growth_bytes"], 0)

class TestGatesAndRefusals(unittest.TestCase):
    def setUp(self):
        self.inv = ap.parse_inventory(DUALBOOT)

    def test_code_gate_reuses_fswrite(self):
        gate = ap.make_gate(verifier=fswrite._verifier_for(FIXTURE))
        ok, gate = ap.verify_code("000000", gate)
        self.assertFalse(ok)
        ok, gate = ap.verify_code(FIXTURE, gate)
        self.assertTrue(ok)
        self.assertNotIn(FIXTURE, str(gate.audit))
        # default (real) verifier rejects the fixture code
        ok, _ = ap.verify_code(FIXTURE)
        self.assertFalse(ok)

    def test_no_code_no_preview(self):
        plan = ap.delete_plan("/dev/disk0s2", self.inv)
        self.assertFalse(plan["ok"])
        self.assertEqual(plan["steps"], [])

    def test_no_backup_ack_refused(self):
        plan = ap.delete_plan("/dev/disk0s2", self.inv, code_ok=True)
        self.assertFalse(plan["ok"])
        self.assertIn("backup", plan["reason"])

    def test_protected_targets_refused(self):
        for dev in ("/dev/disk0s1", "/dev/disk0s1s1",
                    "/dev/disk0s1s5", "/dev/disk0s1s6",
                    "/dev/disk0s4"):       # unknown mystery partition
            plan = ap.delete_plan(dev, self.inv, code_ok=True,
                                  backup_ack=True)
            self.assertFalse(plan["ok"], dev)
            self.assertEqual(plan["steps"], [], dev)

    def test_fabricated_entry_refused(self):
        fake = {"device": "/dev/disk0s9", "kind": "partition",
                "name": "android-userdata", "type_code": "8300"}
        plan = ap.delete_plan(fake, self.inv, code_ok=True,
                              backup_ack=True)
        self.assertFalse(plan["ok"])

    def test_low_battery_refused(self):
        inv = ap.parse_inventory(DUALBOOT.replace(
            '"CurrentCapacity" = 87', '"CurrentCapacity" = 12')
            .replace('"ExternalConnected" = Yes',
                     '"ExternalConnected" = No'))
        plan = ap.delete_plan("/dev/disk0s2", inv, code_ok=True,
                              backup_ack=True)
        self.assertFalse(plan["ok"])
        self.assertIn("battery", plan["reason"])

class TestPlans(unittest.TestCase):
    def setUp(self):
        self.inv = ap.parse_inventory(DUALBOOT)

    def test_delete_foreign_guided_from_booted_ios(self):
        plan = ap.delete_plan("/dev/disk0s2", self.inv, code_ok=True,
                              backup_ack=True)
        self.assertTrue(plan["ok"])
        self.assertFalse(plan["executable"])       # guided only
        self.assertEqual(plan["route"], "guided-ramdisk")
        cmds = [" ".join(s["cmd"]) for s in plan["steps"] if s.get("cmd")]
        self.assertTrue(any("sgdisk -d 2 /dev/disk0" in c for c in cmds))
        self.assertTrue(any(s["kind"] == "verify" for s in plan["steps"]))
        self.assertTrue(any(s["kind"] == "backup" for s in plan["steps"]))
        self.assertEqual(plan["confirm_phrase"], "DELETE /dev/disk0s2")
        self.assertGreater(plan["size_math"]["freed_bytes"], 0)

    def test_delete_foreign_executable_in_ramdisk(self):
        inv = ap.parse_inventory(RAMDISK)
        plan = ap.delete_plan("/dev/disk0s3", inv, code_ok=True,
                              backup_ack=True, environment="ramdisk")
        self.assertTrue(plan["ok"] and plan["executable"])

    def test_resize_always_guided_no_fake_command(self):
        plan = ap.resize_plan(self.inv, freed_bytes=5_000_000_000,
                              code_ok=True, backup_ack=True)
        self.assertTrue(plan["ok"])
        self.assertFalse(plan["executable"])
        text = str(plan)
        self.assertNotIn("resizeContainer /dev", text)
        self.assertIn("Legacy iOS Kit", text)
        self.assertGreater(plan["size_math"]["new_size_bytes"],
                           plan["size_math"]["current_bytes"])
        # no write step carries a device command
        for s in plan["steps"]:
            if s["kind"] == "write":
                self.assertNotIn("cmd", s)

    def test_resize_refusals(self):
        self.assertFalse(ap.resize_plan(
            self.inv, freed_bytes=5_000_000_000)["ok"])  # no code
        self.assertFalse(ap.resize_plan(
            self.inv, code_ok=True, backup_ack=True)["ok"])  # no freed
        self.assertFalse(ap.resize_plan(
            ap.parse_inventory(""), freed_bytes=10 ** 9,
            code_ok=True, backup_ack=True)["ok"])  # no container

    def test_delete_volume(self):
        inv = ap.parse_inventory(DISKUTIL)
        # no diskutil proven in this fixture text -> guided
        plan = ap.delete_volume_plan("/dev/disk1s7", inv, code_ok=True,
                                     backup_ack=True)
        self.assertTrue(plan["ok"])
        self.assertFalse(plan["executable"])
        # system volume hard refusal
        self.assertFalse(ap.delete_volume_plan(
            "/dev/disk1s1", inv, code_ok=True, backup_ack=True)["ok"])
        self.assertFalse(ap.delete_volume_plan(
            "/dev/disk1s5", inv, code_ok=True, backup_ack=True)["ok"])

    def test_inventory_plan_is_read_only(self):
        plan = ap.inventory_plan()
        self.assertTrue(plan["executable"])
        for s in plan["steps"]:
            self.assertEqual(s["kind"], "check")
            cmd = " ".join(s["cmd"])
            for bad in ("sgdisk -d", "deleteVolume", "resizeContainer",
                        "rm ", "dd "):
                self.assertNotIn(bad, cmd)

class TestExecute(unittest.TestCase):
    def setUp(self):
        self.inv = ap.parse_inventory(RAMDISK)
        self.plan = ap.delete_plan("/dev/disk0s2", self.inv,
                                   code_ok=True, backup_ack=True,
                                   environment="ramdisk")
        self.calls = []
    def runner(self, cmd):
        self.calls.append(cmd)
        return 0, "ok"
    def allow(self, cmd):
        return True, "ok", "write"

    def test_dry_run_zero_writes(self):
        # Building plans/inventory touches no runner at all.
        ap.inventory_plan(); ap.parse_inventory(DUALBOOT)
        self.assertEqual(self.calls, [])

    def test_execute_happy_path_and_relock(self):
        gate = ap.make_gate(verifier=fswrite._verifier_for(FIXTURE))
        ok, gate = ap.verify_code(FIXTURE, gate)
        self.assertTrue(ok)
        self.assertTrue(ap.execute_plan(
            self.plan, self.runner, "DELETE /dev/disk0s2",
            backup_ack=True, guard=self.allow, gate=gate))
        self.assertFalse(gate.unlocked)            # re-locked
        self.assertTrue(any("sgdisk -d 2" in " ".join(c)
                            for c in self.calls))

    def test_execute_refusals_run_nothing(self):
        guided = ap.delete_plan("/dev/disk0s2",
                                ap.parse_inventory(DUALBOOT),
                                code_ok=True, backup_ack=True)
        for plan, confirm, ack in (
                (guided, "DELETE /dev/disk0s2", True),
                (self.plan, "delete it", True),          # wrong phrase
                (self.plan, "DELETE /dev/disk0s2", False)):  # no ack
            self.assertFalse(ap.execute_plan(
                plan, self.runner, confirm, backup_ack=ack,
                guard=self.allow))
        self.assertEqual(self.calls, [])

    def test_guard_refusal_blocks(self):
        deny = lambda cmd: (False, "blocked", "write")
        self.assertFalse(ap.execute_plan(
            self.plan, self.runner, "DELETE /dev/disk0s2",
            backup_ack=True, guard=deny))
        self.assertEqual(self.calls, [])

    def test_step_failure_stops(self):
        def fail(cmd):
            self.calls.append(cmd)
            return (1, "boom") if any("sgdisk -d" in c for c in cmd) \
                else (0, "ok")
        self.assertFalse(ap.execute_plan(
            self.plan, fail, "DELETE /dev/disk0s2", backup_ack=True,
            guard=self.allow))
        self.assertFalse(any("ls /dev/disk0s*" in " ".join(c)
                             for c in self.calls))  # verify not reached

if __name__ == "__main__":
    unittest.main()
