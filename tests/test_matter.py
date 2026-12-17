"""Matter over Thread, evaluated passively: DNS-SD records (SRP over the air, mDNS in the LAN)."""
import struct
import unittest

from test_ek_stats import handler, pkt
from test_live import lladdr
from thread_tree import behavior as B
from thread_tree import diagnose, matter, mdns
from thread_tree.engine import Engine

T = 10 * 86400.0
INSTANCE = "14C4F38E3D152575-926ED4AF7AD2C06B"


def srp(h, host, src, **extra):
    h.handle(pkt(0, udp_srcport="49152", udp_dstport="53540", dns_qry_name="default.service.arpa",
                 dns_resp_name=[f"{host}.default.service.arpa", f"{INSTANCE}._matter._tcp.default.service.arpa"],
                 dns_txt=["SII=2000", "SAI=1000", "SAT=4000", "="], **src, **extra))


class SrpTests(unittest.TestCase):
    def test_registration_on_any_openthread_srp_port(self):
        engine, h = handler()
        a = "aa:aa:aa:aa:aa:aa:aa:aa"
        srp(h, "aaaaaaaaaaaaaaaa", dict(wpan_src64=a, ipv6_src=lladdr(a)))
        self.assertEqual(h.recent[0]["proto"], "srp")
        b = engine.nodes["aa" * 8].behavior
        self.assertIn(INSTANCE, b["matter_sd"]["instances"])
        self.assertEqual(b["matter_sd"]["txt"], {"sii": 2000, "sai": 1000, "sat": 4000})
        self.assertEqual(b["srp"]["host"], "aaaaaaaaaaaaaaaa")

    def test_a_device_known_only_by_its_rloc16_is_merged_by_its_host_name(self):
        engine, h = handler()
        engine.node_for(T, ext="bb" * 8, rloc16=0x2C05)
        engine.node_for(T, rloc16=0x2C09)
        srp(h, "BBBBBBBBBBBBBBBB", dict(wpan_src16="0x2c09"))
        self.assertNotIn("rloc16:2c09", engine.nodes)
        node = engine.nodes["bb" * 8]
        self.assertEqual(node.rloc16, 0x2C09)
        self.assertIn(INSTANCE, node.behavior["matter_sd"]["instances"])
        self.assertEqual(node.behavior["srp"]["host"].lower(), "b" * 16)

    def test_an_unknown_host_name_does_not_become_an_address(self):
        engine, h = handler()
        engine.node_for(T, rloc16=0x2C09)
        srp(h, "CCCCCCCCCCCCCCCC", dict(wpan_src16="0x2c09"))
        self.assertNotIn("cc" * 8, engine.nodes)
        self.assertIn("matter_sd", engine.nodes["rloc16:2c09"].behavior)


def name(text):
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\x00"


def rr(owner, rtype, rdata):
    return owner + struct.pack("!HHIH", rtype, 1, 120, len(rdata)) + rdata


class MdnsTests(unittest.TestCase):
    def answer(self):
        inst = "0AE655D14D098B9E-00000000B579B38B._matter._tcp.local"
        host = "B216518D70D86B88.local"
        head = struct.pack("!HHHHHH", 0, 0x8400, 0, 4, 0, 0)
        ptr = rr(name("_matter._tcp.local"), 12, name(inst))
        inst_at = len(head) + len(name("_matter._tcp.local")) + 10  # the PTR's rdata starts with the instance name
        srv_pos = len(head) + len(ptr)
        srv = rr(b"\xc0" + bytes([inst_at]), 33, struct.pack("!HHH", 0, 0, 5540) + name(host))
        host_at = srv_pos + 2 + 10 + 6  # the SRV target name
        txt = rr(b"\xc0" + bytes([inst_at]), 16, b"\x08SII=2000")
        aaaa = rr(b"\xc0" + bytes([host_at]), 28, bytes.fromhex("fdc2f44c29d00001b724cf805478aa85"))
        return head + ptr + srv + txt + aaaa

    def test_answer_grouped_by_host(self):
        groups = mdns.group_by_host(mdns.parse_message(self.answer()))
        self.assertEqual(len(groups), 1)
        g = groups[0]
        self.assertEqual(g["host"], "B216518D70D86B88")
        self.assertIn("0AE655D14D098B9E-00000000B579B38B._matter._tcp.local.", g["names"])
        self.assertEqual(g["txt"], ["SII=2000"])
        self.assertEqual(g["addresses"], ["fdc2:f44c:29d0:1:b724:cf80:5478:aa85"])
        info = matter.summarize(g["names"], g["txt"])
        self.assertEqual((info["host"], info["instances"]), ("b216518d70d86b88", ["0AE655D14D098B9E-00000000B579B38B"]))

    def test_truncated_packet_is_ignored(self):
        self.assertEqual(mdns.parse_message(self.answer()[:20]), [])

    def test_compression_loop_is_ignored(self):
        loop = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 0, 0)
        self.assertEqual(mdns.parse_message(loop), [])


class FindingTests(unittest.TestCase):
    def finding_codes(self, sii):
        e = Engine()
        node = e.node_for(T, ext="aa" * 8, rloc16=0x2C09)
        node.polls = True
        node.behavior["intervals"] = [30.0] * B.INTERVALS_NEEDED
        node.behavior["matter_sd"] = {"host": "aa" * 8, "instances": {}, "txt": {"sii": sii}, "commissionable": None,
                                      "source": "mdns", "ts": T}
        return [f["code"] for f in diagnose._behavior_findings(e, node, T)]

    def test_slow_poll_against_announced_interval(self):
        self.assertIn("matter_slow_poll", self.finding_codes(2000))
        self.assertNotIn("matter_slow_poll", self.finding_codes(60000))


class FabricTests(unittest.TestCase):
    def test_stale_instances_do_not_count_and_a_fabric_counts_once(self):
        sd = {"instances": {"AAAA000000000001-0000000000000001": T - 8 * 86400,
                            "BBBB000000000002-0000000000000001": T - 100,
                            "BBBB000000000002-0000000000000002": T - 50}}
        self.assertEqual(matter.fabric_ids(sd, T), ["BBBB000000000002"])
        self.assertEqual(matter.fabric_ids(None, T), [])


if __name__ == "__main__":
    unittest.main()


class ReportTests(unittest.TestCase):
    def setUp(self):
        from thread_tree.diagnose import report
        from thread_tree.matterview import matter_report
        self.e = Engine()
        a = self.e.node_for(T, ext="aa" * 8, rloc16=0x2C09)
        b = self.e.node_for(T, ext="bb" * 8, rloc16=0x2C0A)
        self.e.node_for(T, ext="cc" * 8, rloc16=0x2C0B)   # no Matter data at all
        self.e.on_matter_sd(T, a, {"host": "aa" * 8, "commissionable": False, "txt": {"sii": 2000},
                                   "instances": ["14C4F38E3D152575-0000000000000001", "8F97DD9F0A5559AD-0000000000000012"]}, "srp")
        self.e.on_matter_sd(T, b, {"host": "bb" * 8, "commissionable": True, "txt": {},
                                   "instances": ["14C4F38E3D152575-0000000000000002"]}, "mdns")
        self.e.on_matter(T, b, a, 80)
        self.e.matter_lan.update(interval=300.0, ts=T, answers=3, others=[
            {"host": "68EC8A010C24", "instances": ["14C4F38E3D152575-0000000000000009"], "commissionable": False,
             "txt": {}, "addresses": []}])
        snap, analysis = report(self.e, T + 10)
        self.report = matter_report(self.e, snap, analysis, T + 10)

    def test_only_devices_with_matter_data_are_listed(self):
        self.assertEqual(sorted(d["id"] for d in self.report["devices"]), ["aa" * 8, "bb" * 8])

    def test_fabrics_group_devices_with_their_node_ids(self):
        shared = next(f for f in self.report["fabrics"] if f["id"] == "14C4F38E3D152575")
        self.assertEqual(shared["devices"], [{"id": "aa" * 8, "nodes": ["0000000000000001"]},
                                             {"id": "bb" * 8, "nodes": ["0000000000000002"]}])
        self.assertEqual(self.report["fabrics"][0]["id"], "14C4F38E3D152575")  # most devices first

    def test_summary_and_sources(self):
        s = self.report["summary"]
        self.assertEqual((s["devices"], s["fabrics"], s["with_traffic"], s["pairing_mode"], s["lan_hosts"]), (2, 2, 2, 1, 1))
        self.assertEqual((self.report["scan"]["mdns_interval"], self.report["scan"]["srp_last"]), (300.0, T))
        self.assertEqual(self.report["lan"][0]["fabrics"], ["14C4F38E3D152575"])
