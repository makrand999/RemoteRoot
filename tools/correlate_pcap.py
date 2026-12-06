"""Correlate and decrypt a .pcap capture using RemoteRoot traffic_read exports, NSS keylogs, and pluggable decoders.

Usage examples:
  # Decrypt TLS 1.2/1.3 & QUIC traffic using a RemoteRoot traffic_read JSON export:
  python correlate_pcap.py --pcap capture.pcap --traffic-json traffic_read.json

  # Or supply a standalone NSS keylog file + flow JSONL + custom Python decoder plugin:
  python correlate_pcap.py --pcap capture.pcap --keylog session.keylog --flows flows.jsonl --decoder ./my_decoder.py

Custom decoder plugin contract (--decoder path/to/plugin.py):
  def decode(packet: dict, custom_keys: list[dict]) -> dict | None:
      # packet contains: ts, protocol, src, dst, size, tcp_payload_hex, udp_payload_hex, tls_app_data, http_uri, ...
      # Return a JSON-serializable dict with decoded fields, or None if not applicable.
"""
import argparse
import csv
import importlib.util
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def load_decoder(path: Path):
    spec = importlib.util.spec_from_file_location("rr_custom_decoder", str(path))
    if spec is None or spec.loader is None:
        raise SystemExit(f"Could not load decoder module: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fn = getattr(module, "decode", None)
    if not callable(fn):
        raise SystemExit(f"Decoder module {path} must define a callable decode(packet, custom_keys)")
    return fn


def parse_endpoint_str(ep: str):
    if not ep:
        return None
    if ep.startswith("[") and "]:" in ep:
        host, port = ep[1:].rsplit("]:", 1)
        return (host, int(port))
    if ":" in ep:
        host, port = ep.rsplit(":", 1)
        return (host, int(port))
    return None


def load_inputs(args):
    flows = set()
    keylog_lines = []
    custom_keys = []

    if args.traffic_json:
        data = json.loads(args.traffic_json.read_text(encoding="utf-8"))
        # Support either raw traffic_read result or control-plane wrapper {result: {...}}
        payload = data.get("result", data) if isinstance(data, dict) else {}
        for line in payload.get("keylog_lines", []) or []:
            if isinstance(line, str) and line.strip():
                keylog_lines.append(line.strip())
        if not keylog_lines and isinstance(payload.get("keylog_text"), str):
            for line in payload["keylog_text"].splitlines():
                if line.strip():
                    keylog_lines.append(line.strip())
        custom_keys.extend(payload.get("custom_keys", []) or [])
        for sock in payload.get("sockets", []) or []:
            local = parse_endpoint_str(sock.get("local", ""))
            peer = parse_endpoint_str(sock.get("peer", ""))
            proto = sock.get("protocol", "")
            if proto and local and peer:
                flows.add((proto, local, peer))
        for ev in (payload.get("ssl_events", []) or []) + (payload.get("script_events", []) or []):
            local = parse_endpoint_str(ev.get("local", ""))
            peer = parse_endpoint_str(ev.get("peer", ""))
            if local and peer:
                flows.add(("tcp", local, peer))

    if args.flows:
        with args.flows.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                local = tuple(row["local"]) if isinstance(row.get("local"), list) else parse_endpoint_str(str(row.get("local", "")))
                peer = tuple(row["peer"]) if isinstance(row.get("peer"), list) else parse_endpoint_str(str(row.get("peer", "")))
                if row.get("protocol") and local and peer:
                    flows.add((row["protocol"], local, peer))

    if args.keylog:
        for line in args.keylog.read_text(encoding="utf-8").splitlines():
            if line.strip():
                keylog_lines.append(line.strip())

    return flows, list(dict.fromkeys(keylog_lines)), custom_keys


def format_cert_hex(raw_hex: str):
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
    except ImportError:
        return {"der_hex_len": len(raw_hex.replace(":", "")) // 2}
    cert = x509.load_der_x509_certificate(bytes.fromhex(raw_hex.replace(":", "")))
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pcap", type=Path, required=True, help="Path to .pcap or .pcapng capture")
    parser.add_argument("--traffic-json", type=Path, help="JSON output from RemoteRoot traffic_read")
    parser.add_argument("--keylog", type=Path, help="Standalone NSS SSLKEYLOGFILE path")
    parser.add_argument("--flows", type=Path, help="Optional JSONL flow inventory (monitor_ffmax_network format)")
    parser.add_argument("--decoder", type=Path, help="Optional Python plugin defining decode(packet, custom_keys)")
    parser.add_argument("--lua", type=Path, help="Optional Wireshark Lua dissector script passed to tshark -X lua_script")
    parser.add_argument("--tshark", default="", help="Override tshark binary path")
    parser.add_argument("--filter-flows", action="store_true", help="Only output packets matching recorded flows")
    args = parser.parse_args()

    tshark = args.tshark or shutil.which("tshark") or r"C:\Program Files\Wireshark\tshark.exe"
    flows, keylog_lines, custom_keys = load_inputs(args)
    decoder_fn = load_decoder(args.decoder) if args.decoder else None

    fields = [
        "frame.time_epoch",
        "ip.src", "ipv6.src",
        "ip.dst", "ipv6.dst",
        "tcp.srcport", "tcp.dstport",
        "udp.srcport", "udp.dstport",
        "frame.len",
        "_ws.col.Protocol",
        "tls.record.content_type",
        "tls.handshake.certificate",
        "http.request.method",
        "http.request.full_uri",
        "http.response.code",
        "http2.headers.method",
        "http2.headers.path",
        "http2.headers.status",
        "tcp.payload",
        "udp.payload",
    ]

    tmp_keylog = None
    try:
        cmd = [tshark, "-n", "-r", str(args.pcap), "-T", "fields"]
        if keylog_lines:
            tmp_keylog = tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".keylog", delete=False)
            tmp_keylog.write("\n".join(keylog_lines) + "\n")
            tmp_keylog.close()
            cmd += ["-o", f"tls.keylog_file:{tmp_keylog.name}"]
        if args.lua:
            cmd += ["-X", f"lua_script:{args.lua}"]
        for f in fields:
            cmd += ["-e", f]

        with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace") as proc:
            for row in csv.reader(proc.stdout, delimiter="\t"):
                if len(row) < len(fields):
                    row += [""] * (len(fields) - len(row))
                (ts, s4, s6, d4, d6, st, dt, su, du, size, col_proto, tls_ct, certs,
                 http_method, http_uri, http_code, h2_method, h2_path, h2_status,
                 tcp_payload, udp_payload) = row[:len(fields)]
                if not (st or su) or not (s4 or s6):
                    continue
                src = (s4 or s6, int((st or su).split(",")[0]))
                dst = (d4 or d6, int((dt or du).split(",")[0]))
                proto = "tcp" if st else "udp"
                if args.filter_flows and flows:
                    if (proto, src, dst) not in flows and (proto, dst, src) not in flows:
                        continue

                record = {
                    "ts": ts,
                    "protocol": proto,
                    "dissector": col_proto,
                    "src": list(src),
                    "dst": list(dst),
                    "size": int(size) if size.isdigit() else 0,
                }
                if "23" in tls_ct.split(","):
                    record["tls_app_data"] = True
                if http_method or http_uri or http_code:
                    record["http"] = {"method": http_method, "uri": http_uri, "status": http_code}
                if h2_method or h2_path or h2_status:
                    record["http2"] = {"method": h2_method, "path": h2_path, "status": h2_status}
                if certs:
                    record["certificates"] = [format_cert_hex(c) for c in filter(None, certs.split(","))]

                if decoder_fn is not None:
                    decoded = decoder_fn({
                        **record,
                        "tcp_payload_hex": tcp_payload.replace(":", ""),
                        "udp_payload_hex": udp_payload.replace(":", ""),
                    }, custom_keys)
                    if decoded is not None:
                        record["decoded"] = decoded

                print(json.dumps(record), flush=True)

            if proc.wait():
                raise SystemExit("tshark exited with non-zero status")
    finally:
        if tmp_keylog is not None:
            try:
                Path(tmp_keylog.name).unlink(missing_ok=True)
            except OSError:
                pass


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
