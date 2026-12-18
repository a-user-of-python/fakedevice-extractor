import plistlib, socket, struct, unittest
from unittest import mock
import detection, safety
import dfu_fix as d
import fakedevice_extractor as fx
import host_platform as hp

IOREG_DFU='''+-o AppleUSB20HubPort@01100000  <class AppleUSB20HubPort>
  +-o iPhone@01130000  <class IOUSBHostDevice, id 0x100001234>
    {
      "idProduct" = 4647
      "idVendor" = 1452
      "USB Product Name" = "Apple Mobile Device (DFU Mode)"
      "USB Serial Number" = "CPID:8010 CPRV:11 CPFM:03 SCEP:01 BDID:0C ECID:0001234567890ABC"
    }
+-o USB2.0 Hub@01200000  <class IOUSBHostDevice>
    { "idProduct" = 1547 "idVendor" = 8457 }
'''
IOREG_REC=IOREG_DFU.replace('4647','4737').replace('DFU Mode','Recovery Mode')
IOREG_NORM=IOREG_DFU.replace('4647','4776').replace('Apple Mobile Device (DFU Mode)','iPhone')
SP_HOST='''USB:
    USB 3.1 Bus:
      iPhone:
        Product ID: 0x1227
        Vendor ID: 0x05ac (Apple Inc.)
        Serial Number: ABC123
'''
SP_NEW='''USB:
      Apple Mobile Device (Recovery Mode):
        USB Product ID: 0x1281
        USB Vendor ID: 0x05ac
'''
class FakeSock:
    def __init__(self, incoming=b""): self.incoming=bytearray(incoming); self.sent=b""
    def sendall(self,b): self.sent+=b
    def recv(self,n):
        out=bytes(self.incoming[:n]); del self.incoming[:n]; return out
    def close(self): pass

class DetectionTests(unittest.TestCase):
    def test_pid_table(self):
        self.assertEqual(detection.mode_for_pid(0x1227),"DFU")
        self.assertEqual(detection.mode_for_pid(0x1222),"DFU")
        for p in range(0x1280,0x1284): self.assertEqual(detection.mode_for_pid(p),"recovery")
        for p in (0x12a8,0x12aa,0x12ab,0x1290,0x12af): self.assertEqual(detection.mode_for_pid(p),"normal")
        self.assertTrue(detection.mode_for_pid(0x9999).startswith("apple-other"))
    def test_ioreg_dfu_recovery_normal_none(self):
        self.assertEqual(detection.parse_ioreg_usb(IOREG_DFU)[0]["mode"],"DFU")
        self.assertEqual(detection.parse_ioreg_usb(IOREG_REC)[0]["mode"],"recovery")
        self.assertEqual(detection.parse_ioreg_usb(IOREG_NORM)[0]["mode"],"normal")
        self.assertEqual(detection.parse_ioreg_usb("nothing"),[])
        self.assertEqual(detection.parse_ioreg_usb(IOREG_DFU)[0]["pid"],"0x1227")
    def test_system_profiler_both_formats(self):
        self.assertEqual(detection.parse_system_profiler(SP_HOST)[0]["mode"],"DFU")
        self.assertEqual(detection.parse_system_profiler(SP_NEW)[0]["mode"],"recovery")
        self.assertEqual(detection.parse_system_profiler(""),[])
    def test_lsusb_and_pnp(self):
        self.assertEqual(detection.parse_lsusb("Bus 001 Device 004: ID 05ac:1281 Apple, Inc. Recovery")[0]["mode"],"recovery")
        self.assertEqual(detection.parse_windows_pnp(r"Instance ID: USB\VID_05AC&PID_1227\123")[0]["mode"],"DFU")
    def test_usbmux_parse_and_wire(self):
        resp={"DeviceList":[{"DeviceID":7,"Properties":{"SerialNumber":"UDID123","ConnectionType":"USB"}}]}
        devs=detection.parse_usbmux_devices(resp)
        self.assertEqual((devs[0]["mode"],devs[0]["udid"],devs[0]["device_id"]),("normal","UDID123",7))
        frame=detection.mux_encode(resp,tag=3)
        sock=FakeSock(frame); self.assertEqual(detection.mux_decode(sock),resp)
        # ListDevices over fake socket
        fake=FakeSock(frame)
        devs,err=detection.usbmux_list_devices(connect=lambda: fake)
        self.assertEqual(err,""); self.assertEqual(devs[0]["udid"],"UDID123")
        self.assertIn(b"ListDevices",fake.sent)
    def test_lockdown_get_values(self):
        incoming=detection.mux_encode({"Number":0})
        incoming+=detection.lockdown_encode({"Value":"iPhone9,3"})
        incoming+=detection.lockdown_encode({"Value":"15.8.5"})
        incoming+=detection.lockdown_encode({"Error":"InvalidKey"})
        incoming+=detection.lockdown_encode({"Value":True})
        fake=FakeSock(incoming)
        info,err=detection.lockdown_get_values(7,connect=lambda: fake)
        self.assertEqual(err,"")
        self.assertEqual(info,{"ProductType":"iPhone9,3","ProductVersion":"15.8.5","PasswordProtected":"true"})
        self.assertIn(b"Connect",fake.sent)
    def test_detect_layers_macos26_empty_legacy(self):
        calls=[]
        def runner(cmd):
            calls.append(cmd[0]+":"+cmd[1])
            if cmd[0]=="ioreg": return 0,IOREG_DFU
            return 0,""
        devs,notes=detection.detect_devices(runner,hp.detect("Darwin","x86_64"),mux=([],""))
        self.assertEqual(devs[0]["mode"],"DFU"); self.assertEqual(calls,["ioreg:-p"])
        # ioreg empty -> SPUSBHost -> legacy empty (macOS 26 symptom)
        def runner2(cmd):
            if cmd==["system_profiler","SPUSBHostDataType"]: return 0,SP_NEW
            return 0,""
        devs,notes=detection.detect_devices(runner2,hp.detect("Darwin","x86_64"),mux=([],""))
        self.assertEqual(devs[0]["mode"],"recovery")
    def test_merge_dfu_outranks_usbmux_normal(self):
        mux=detection.parse_usbmux_devices({"DeviceList":[{"DeviceID":1,"Properties":{"SerialNumber":"U"}}]})
        merged=detection.merge_devices(mux,detection.parse_ioreg_usb(IOREG_DFU))
        self.assertEqual(merged[0]["mode"],"DFU")
        self.assertEqual(fx.detect_state(merged,{}),"DFU")
    def test_missing_tools_message(self):
        lines="\n".join(detection.missing_tools_note({"irecovery":None,"ideviceinfo":None,"iproxy":None}))
        self.assertIn("Detection does NOT need it",lines)
        self.assertIn("palera1n",lines); self.assertIn("No Homebrew needed",lines)
    def test_safety_new_commands(self):
        self.assertEqual(safety.classify(["ioreg","-p","IOUSB","-l","-w","0"]),"read")
        self.assertEqual(safety.classify(["system_profiler","SPUSBHostDataType"]),"read")
        self.assertEqual(safety.classify(["lsusb"]),"read")
        self.assertEqual(safety.classify(["pnputil","/enum-devices","/connected"]),"read")
        self.assertEqual(safety.classify(["pnputil","/delete-driver","x.inf"]),"write")
    def test_version(self):
        self.assertEqual(fx.VERSION,"2.7"); self.assertEqual(d.VERSION,"2.7")
        self.assertIn("v2.7","\n".join(fx.render_menu("DFU")))
if __name__=="__main__": unittest.main()
