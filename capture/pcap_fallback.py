"""
Packet capture for any system with libpcap or Npcap, live or from a file. Groups packets
into flows and publishes one record per flow to Kafka.

    python -m capture.pcap_fallback                    # live, needs administrator rights
    python -m capture.pcap_fallback --pcap file.pcap   # replay a capture file
"""
import argparse
import logging
import json
import os
import socket
import uuid
import struct
import hashlib
import time
import math
from collections import Counter
from scapy.all import sniff, DNSQR, IP, IPv6, TCP, UDP
from kafka import KafkaProducer
import dpkt
from cryptography import x509
from cryptography.x509.oid import ExtensionOID

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("PhantomFlow-Windows-Capture")

class FlowTable:
    """
    Groups packets into two-way flows. The detectors expect one record per connection,
    with duration, bytes and packet counts in both directions. Time comes from the
    packets, so a capture file gives the same flows as live traffic.
    """
    IDLE_S = 30        # no packets for this long: the flow is over
    CLOSED_S = 1       # after FIN from both sides or RST: room for the last ACKs
    ACTIVE_S = 120     # longer flows are reported in parts
    MAX_FLOWS = 50_000 # a flood of new flows pushes out the oldest
    MAX_PACKETS = 200  # packet times and sizes kept per flow
    SAMPLE = 16_384    # uploaded bytes kept for the entropy

    def __init__(self, emit):
        self.emit = emit
        self.flows = {}
        self.last_sweep = 0.0

    def add(self, now, src, dst, sport, dport, proto, size, payload=b"", flags="", extra=None):
        if abs(now - self.last_sweep) >= 1:
            self.last_sweep = now
            for key in [k for k, f in self.flows.items() if self._is_over(f, now)]:
                self._finish(key)

        key = (proto, *sorted([(src, sport), (dst, dport)]))
        flow = self.flows.get(key)
        if flow and "S" in flags and "A" not in flags and (flow["fins"] or flow["reset"]):
            self._finish(key)  # the same ports are used for a new connection
            flow = None
        if flow is None:
            if len(self.flows) >= self.MAX_FLOWS:
                self._finish(next(iter(self.flows)))
            # The sender of the first packet is the client, unless that packet is clearly a reply
            if ("S" in flags and "A" in flags) or ("S" not in flags and sport < 1024 <= dport):
                client, server = (dst, dport), (src, sport)
            else:
                client, server = (src, sport), (dst, dport)
            flow = self.flows[key] = {
                "client": client, "server": server, "proto": proto, "first": now, "last": now,
                "bytes": [0, 0], "pkts": [0, 0], "iats": [], "sizes": [], "sample": bytearray(),
                "fins": set(), "reset": False, "extra": {},
            }

        back = int((src, sport) != flow["client"])
        flow["bytes"][back] += size
        flow["pkts"][back] += 1
        if len(flow["sizes"]) < self.MAX_PACKETS:
            flow["iats"].append(max(0.0, now - flow["last"]) * 1000)
            flow["sizes"].append(size)
        flow["last"] = max(flow["last"], now)
        if not back:
            flow["sample"] += payload[:self.SAMPLE - len(flow["sample"])]
        if "F" in flags:
            flow["fins"].add(back)
        flow["reset"] = flow["reset"] or "R" in flags
        flow["extra"].update(extra or {})

    def _is_over(self, flow, now):
        closed = flow["reset"] or len(flow["fins"]) == 2
        return (now - flow["last"] > (self.CLOSED_S if closed else self.IDLE_S)
                or now - flow["first"] > self.ACTIVE_S)

    def _finish(self, key):
        f = self.flows.pop(key)
        duration = f["last"] - f["first"]
        self.emit({
            "uid": str(uuid.uuid4()),
            "src_ip": f["client"][0], "src_port": f["client"][1],
            "dst_ip": f["server"][0], "dst_port": f["server"][1],
            "proto": f["proto"], "timestamp": f["first"], "duration_s": duration,
            "bytes_out": f["bytes"][0], "orig_bytes": f["bytes"][0], "resp_bytes": f["bytes"][1],
            "orig_pkts": f["pkts"][0], "resp_pkts": f["pkts"][1],
            "bytes_per_sec": sum(f["bytes"]) / max(duration, 0.001),
            "pkts_per_sec": sum(f["pkts"]) / max(duration, 0.001),
            "pkt_iats": f["iats"], "pkt_sizes": f["sizes"],
            "payload_entropy": shannon_entropy(bytes(f["sample"])),
            **f["extra"],
        })

    def flush(self):
        for key in list(self.flows):
            self._finish(key)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    return round(-sum(c / len(data) * math.log2(c / len(data)) for c in Counter(data).values()), 4)


class FallbackCapture:
    def __init__(self, bootstrap_servers=None):
        self.topic = os.getenv("KAFKA_TOPIC", "network-flows")
        self.flows = FlowTable(lambda record: self.producer.send(self.topic, value=record))
        bootstrap_servers = bootstrap_servers or os.getenv("KAFKA_BOOTSTRAP_SERVERS", os.getenv("KAFKA_BROKER", "127.0.0.1:9092"))
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode('utf-8')
        )
        logger.info("Initialized Kafka producer for Windows fallback capture.")
        
        # TLS Handshake Reassembly Buffers
        self.handshake_buffers = {}       # (src_ip, src_port, dst_ip, dst_port) -> bytearray
        self.handshake_timestamps = {}     # (src_ip, src_port, dst_ip, dst_port) -> float
        self.session_states = {}           # (src_ip, src_port, dst_ip, dst_port) -> dict
        self.state_timestamps = {}         # (src_ip, src_port, dst_ip, dst_port) -> float
        self.packet_count = 0

    def _compute_ja3_ja4_from_ch(self, ch) -> tuple:
        try:
            version = ch.version
            ciphers = [c.code for c in ch.ciphersuites]
            ciphers = [c for c in ciphers if (c & 0x0F0F) != 0x0A0A] # Filter GREASE
            ciphers_str = "-".join(str(c) for c in ciphers)
            
            extensions_raw = ch.extensions
            ext_types = [t for t, d in extensions_raw]
            ext_types = [t for t in ext_types if (t & 0x0F0F) != 0x0A0A] # Filter GREASE
            ext_str = "-".join(str(t) for t in ext_types)
            
            curves_str = ""
            point_formats_str = ""
            sni = ""
            
            for ext_type, ext_data in extensions_raw:
                if ext_type == 0: # SNI
                    try:
                        list_len = struct.unpack("!H", ext_data[:2])[0]
                        name_type = ext_data[2]
                        name_len = struct.unpack("!H", ext_data[3:5])[0]
                        sni = ext_data[5:5+name_len].decode()
                    except Exception:
                        pass
                elif ext_type == 10: # Supported Groups
                    try:
                        length = struct.unpack("!H", ext_data[:2])[0]
                        curves = []
                        for i in range(2, length + 2, 2):
                            curve_id = struct.unpack("!H", ext_data[i:i+2])[0]
                            if (curve_id & 0x0F0F) != 0x0A0A:
                                curves.append(curve_id)
                        curves_str = "-".join(str(c) for c in curves)
                    except Exception:
                        pass
                elif ext_type == 11: # EC Point Formats
                    try:
                        length = ext_data[0]
                        formats = [ext_data[i] for i in range(1, length + 1)]
                        point_formats_str = "-".join(str(f) for f in formats)
                    except Exception:
                        pass
                        
            ja3_string = f"{version},{ciphers_str},{ext_str},{curves_str},{point_formats_str}"
            ja3_hash = hashlib.md5(ja3_string.encode()).hexdigest()
            
            # JA4 Part A
            version_str = "12" if version == 771 else "13" if version == 772 else "10"
            sni_flag = "d" if sni else "i"
            num_ciphers = f"{min(len(ciphers), 99):02d}"
            num_exts = f"{min(len(ext_types), 99):02d}"
            part_a = f"t{version_str}{sni_flag}{num_ciphers}{num_exts}"
            
            # JA4 Part B
            sorted_ciphers = ",".join(f"{c:04x}" for c in sorted(ciphers))
            part_b = hashlib.sha256(sorted_ciphers.encode()).hexdigest()[:12]
            
            # JA4 Part C
            sorted_exts = ",".join(str(t) for t in sorted(ext_types))
            part_c = hashlib.sha256(sorted_exts.encode()).hexdigest()[:12]
            
            ja4_hash = f"{part_a}_{part_b}_{part_c}"
            
            return ja3_hash, ja4_hash, sni
        except Exception as e:
            logger.warning(f"Error computing JA3/JA4: {e}")
            return "", "", ""

    def _parse_cert_chain(self, certificates) -> dict:
        if not certificates:
            return {}
        try:
            cert_der = certificates[0]
            cert = x509.load_der_x509_certificate(cert_der)
            
            subject = cert.subject.rfc4514_string()
            issuer = cert.issuer.rfc4514_string()
            
            try:
                not_before = cert.not_valid_before_utc
                not_after = cert.not_valid_after_utc
            except AttributeError:
                not_before = cert.not_valid_before
                not_after = cert.not_valid_after
                
            validity_days = float((not_after - not_before).days)
            self_signed = cert.issuer == cert.subject
            
            return {
                "cert_self_signed": self_signed,
                "cert_validity_days": validity_days,
                "cert_subject": subject,
                "cert_issuer": issuer
            }
        except Exception as e:
            logger.warning(f"Error parsing certificate chain: {e}")
            return {}

    def _cleanup_expired_sessions(self):
        now = time.time()
        expired_buffers = [k for k, t in self.handshake_timestamps.items() if now - t > 10.0]
        for k in expired_buffers:
            self.handshake_buffers.pop(k, None)
            self.handshake_timestamps.pop(k, None)
            
        expired_states = [k for k, t in self.state_timestamps.items() if now - t > 60.0]
        for k in expired_states:
            self.session_states.pop(k, None)
            self.state_timestamps.pop(k, None)

    def process_packet(self, packet):
        try:
            if IP in packet:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                proto = packet[IP].proto
                payload_len = len(packet[IP].payload)
            elif IPv6 in packet:
                src_ip = packet[IPv6].src
                dst_ip = packet[IPv6].dst
                proto = packet[IPv6].nh
                payload_len = len(packet[IPv6].payload)
            else:
                return

            # Ignore loopback interfaces
            if src_ip in ("127.0.0.1", "::1") or dst_ip in ("127.0.0.1", "::1"):
                return

            src_port, dst_port = 0, 0
            payload_bytes = b""
            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                payload_bytes = bytes(packet[TCP].payload)
            elif UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                payload_bytes = bytes(packet[UDP].payload)

            # Ignore internal management/pipeline ports
            ignored_ports = {9092, 6379, 5432, 5433, 8000, 8080}
            if src_port in ignored_ports or dst_port in ignored_ports:
                return

            session_key = (src_ip, src_port, dst_ip, dst_port)

            # TLS Handshake Reassembly and Parsing
            if TCP in packet and payload_bytes:
                # If handshake record starts
                is_handshake_start = len(payload_bytes) >= 3 and payload_bytes[0] == 0x16 and payload_bytes[1] == 0x03 and (0x01 <= payload_bytes[2] <= 0x03)
                
                if is_handshake_start or session_key in self.handshake_buffers:
                    if session_key not in self.handshake_buffers:
                        self.handshake_buffers[session_key] = bytearray(payload_bytes)
                        self.handshake_timestamps[session_key] = time.time()
                    else:
                        self.handshake_buffers[session_key].extend(payload_bytes)
                    
                    # Try parsing records from buffer
                    buf = self.handshake_buffers[session_key]
                    pointer = 0
                    try:
                        while pointer + 5 <= len(buf):
                            rec_type, version, rec_len = struct.unpack("!BHH", buf[pointer:pointer+5])
                            if pointer + 5 + rec_len > len(buf):
                                break
                            
                            record_bytes = bytes(buf[pointer : pointer + 5 + rec_len])
                            pointer += 5 + rec_len
                            
                            try:
                                record = dpkt.ssl.TLSRecord(record_bytes)
                                if record.type == 22: # Handshake
                                    handshake = dpkt.ssl.TLSHandshake(record.data)
                                    
                                    if isinstance(handshake.data, dpkt.ssl.TLSClientHello):
                                        ja3_hash, ja4_hash, sni = self._compute_ja3_ja4_from_ch(handshake.data)
                                        self.session_states[session_key] = {
                                            "ja3": ja3_hash,
                                            "ja4": ja4_hash,
                                            "sni": sni
                                        }
                                        self.state_timestamps[session_key] = time.time()
                                    elif isinstance(handshake.data, dpkt.ssl.TLSCertificate):
                                        cert_info = self._parse_cert_chain(handshake.data.certificates)
                                        if session_key not in self.session_states:
                                            self.session_states[session_key] = {}
                                        self.session_states[session_key].update(cert_info)
                                        self.state_timestamps[session_key] = time.time()
                            except Exception:
                                pass
                        
                        # Discard parsed data
                        if pointer > 0:
                            self.handshake_buffers[session_key] = buf[pointer:]
                    except Exception:
                        self.handshake_buffers.pop(session_key, None)
                        self.handshake_timestamps.pop(session_key, None)

            # Cleanup expired buffers
            self.packet_count += 1
            if self.packet_count % 100 == 0:
                self._cleanup_expired_sessions()

            extra = dict(self.session_states.get(session_key) or {})
            if DNSQR in packet:
                extra["dns_query"] = packet[DNSQR].qname.decode(errors="ignore").rstrip(".")
            self.flows.add(float(packet.time), src_ip, dst_ip, src_port, dst_port, proto, payload_len,
                           payload_bytes if TCP in packet else b"",
                           str(packet[TCP].flags) if TCP in packet else "", extra)
                
        except Exception as e:
            logger.error(f"Error processing packet: {e}")

    def start(self, interface=None, pcap=None):
        logger.info(f"Reading {pcap}" if pcap else f"Capturing on {interface or 'all interfaces'}...")
        source = {"offline": pcap} if pcap else {"iface": interface}
        try:
            sniff(prn=self.process_packet, store=False, **source)
        finally:
            self.flows.flush()
            self.producer.flush()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Publish network flows to Kafka")
    parser.add_argument("--pcap", help="read this capture file instead of live traffic")
    parser.add_argument("--interface", help="capture on this interface only")
    args = parser.parse_args()
    FallbackCapture().start(args.interface, args.pcap)
