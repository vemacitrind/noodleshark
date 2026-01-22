from textual.app import App, ComposeResult # type: ignore 
from textual.widgets import Static, ListView, ListItem, Label, Tree # type: ignore 
from textual.binding import Binding # type: ignore 
from textual.widgets import Input # type: ignore
from scapy.all import rdpcap, sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP 
from scapy.layers.dns import DNS
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from datetime import datetime
import os
import sys
import urllib.parse
import threading


class PanelMixin:
    can_focus = True

    def __init__(self, title: str, *args, **kwargs):
        self.title = title
        self.status = ""
        super().__init__(*args, **kwargs)

    def set_status(self, text: str):
        self.status = text
        self.update_title(self.has_focus)

    def on_mount(self):
        self.update_title(False)

    def on_focus(self):
        self.update_title(True)

    def on_blur(self):
        self.update_title(False)

    def update_title(self, focused: bool):
        first = self.title[:2]
        rest = self.title[2:]

        if focused:
            left = f"[bold rgb(251, 43, 235)]{first}[/][white]{rest}[/]"
        else:
            left = f"[bold purple]{first}[/][white]{rest}[/]"

        if self.status:
            right = f"[dim]filter:[/] {self.status}"
            self.border_title = f"{left} ── {right}"
        else:
            self.border_title = left

class Panel(PanelMixin, Static) : pass

class PacketList(PanelMixin, ListView):
    can_focus = True
    PROTOCOL_COLORS = {
        "TCP":   ("rgb(0,0,128)", "white"),      
        "UDP":   ("rgb(0,128,0)", "white"),     
        "DNS":   ("rgb(255,0,255)", "black"),   
        "ICMP":  ("rgb(255,0,0)", "white"),     
        "HTTP":  ("rgb(0,255,255)", "black"),   
        "IP":    ("rgb(255,255,0)", "black"),   
        "DEFAULT": ("rgb(0,0,0)", "white"),
    }

    def __init__(self, title: str, **kwargs):
        super().__init__(title, **kwargs)
        self.packets = []
        self.all_packets = []
        self.filter_expr = ""
        self.filter_edit = False 
        self.filter_buffer = ""  
        self.set_status("")

    def start_filter(self):
        self.filter_edit = True
        self.filter_buffer = self.filter_expr
        self.set_status(self.filter_buffer or "…")

    def on_key(self, event):
        if not self.filter_edit:
            return
        if event.key == "escape":
            # cancel
            self.filter_edit = False
            self.set_status(self.filter_expr)
            event.stop()
            return
        if event.key == "enter":
            # apply
            self.filter_edit = False
            self.apply_filter(self.filter_buffer)
            event.stop()
            return
        if event.key == "backspace":
            self.filter_buffer = self.filter_buffer[:-1]
            self.set_status(self.filter_buffer or "…")
            event.stop()
            return
        if len(event.key) == 1 or event.key in(".","=", "Decimal", "Equal"):
            char = event.key
            if event.key == "Decimal":
                char = "."
            elif event.key == "Equal":
                char = "="
            self.filter_buffer += char
            print(self.filter_buffer)
            self.set_status(self.filter_buffer)
            event.stop()

    def _get_addresses(self, pkt):
        if pkt.haslayer(IP):
            ip = pkt[IP]
            return ip.src, ip.dst
        if pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            return ip6.src, ip6.dst
        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            return eth.src, eth.dst
        return "?", "?"

    def _header_row(self):
        return (
            f"{'No.':<4} "
            f"{'Time':<15} "
            f"{'Source':<17} "
            f"{'Destination':<17} "
            f"{'Proto':<8} "
            f"{'Len':<6} "
            f"Info"
        )

    def _get_packet_colors(self, pkt):
        proto = self._protocol_name(pkt)
        return self.PROTOCOL_COLORS.get(proto, self.PROTOCOL_COLORS["DEFAULT"])

    def load_pcap(self, filename):
        try:
            self.clear()
            self.filter_expr = ""
            self.set_status("")
            self.packets = rdpcap(filename)
            self.all_packets = list(self.packets)

            header = Label(self._header_row())
            header.styles.bold = True
            header.styles.color = "yellow"
            self.append(ListItem(header))

            for i, pkt in enumerate(self.packets):
                label = Label(self._packet_summary(i, pkt))
                bg_color, fg_color = self._get_packet_colors(pkt)
                label.styles.background = bg_color
                label.styles.color = fg_color
                self.append(ListItem(label))
        except Exception as e:
            self.clear()
            self.append(ListItem(Label(f"Error: {e}")))
    
    def start_live_capture(self, interface="lo"):
        self.clear()
        self.filter_expr = ""
        self.set_status(f"Live: {interface}")
        self.packets = []
        self.all_packets = []
        
        header = Label(self._header_row())
        header.styles.bold = True
        header.styles.color = "yellow"
        self.append(ListItem(header))
        
        def packet_handler(pkt):
            try:
                self.packets.append(pkt)
                self.all_packets.append(pkt)
                index = len(self.packets) - 1
                
                label = Label(self._packet_summary(index, pkt))
                bg_color, fg_color = self._get_packet_colors(pkt)
                label.styles.background = bg_color
                label.styles.color = fg_color
                
                self.call_from_thread(self.append, ListItem(label))
                
                if len(self.packets) > 1000:
                    self.packets = self.packets[-1000:]
                    self.all_packets = self.all_packets[-1000:]
            except Exception:
                pass
        
        def start_sniffing():
            try:
                sniff(iface=interface, prn=packet_handler, store=0, filter="ip")
            except PermissionError:
                self.call_from_thread(self.append, ListItem(Label("Permission denied - run as root")))
            except Exception as e:
                self.call_from_thread(self.append, ListItem(Label(f"Capture error: {e}")))
        
        threading.Thread(target=start_sniffing, daemon=True).start()
    def start_test_capture(self):
        self.clear()
        self.filter_expr = ""
        self.set_status("Test: Simulated")
        self.packets = []
        self.all_packets = []
        
        header = Label(self._header_row())
        header.styles.bold = True
        header.styles.color = "yellow"
        self.append(ListItem(header))
        
        def generate_test_packets():
            from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR
            import time
            import random
            
            counter = 0
            while True:
                # Generate random packet types
                packet_type = random.choice(['tcp', 'udp', 'icmp', 'dns'])
                
                if packet_type == 'tcp':
                    pkt = Ether()/IP(src=f"192.168.1.{random.randint(100,200)}", dst=f"8.8.{random.randint(1,8)}.{random.randint(1,8)}")/TCP(sport=random.randint(1024,65535), dport=random.choice([80,443,22,21]))
                elif packet_type == 'udp':
                    pkt = Ether()/IP(src=f"192.168.1.{random.randint(100,200)}", dst=f"8.8.{random.randint(1,8)}.{random.randint(1,8)}")/UDP(sport=random.randint(1024,65535), dport=random.choice([53,67,68]))
                elif packet_type == 'icmp':
                    pkt = Ether()/IP(src=f"192.168.1.{random.randint(100,200)}", dst=f"8.8.{random.randint(1,8)}.{random.randint(1,8)}")/ICMP()
                else:  # dns
                    domains = ['google.com', 'github.com', 'stackoverflow.com', 'example.com']
                    pkt = Ether()/IP(src=f"192.168.1.{random.randint(100,200)}", dst="8.8.8.8")/UDP(sport=random.randint(1024,65535), dport=53)/DNS(qd=DNSQR(qname=random.choice(domains)))
                
                pkt.time = time.time()
                
                self.packets.append(pkt)
                self.all_packets.append(pkt)
                index = len(self.packets) - 1
                
                label = Label(self._packet_summary(index, pkt))
                bg_color, fg_color = self._get_packet_colors(pkt)
                label.styles.background = bg_color
                label.styles.color = fg_color
                
                self.call_from_thread(self.append, ListItem(label))
                
                if len(self.packets) > 100:
                    self.packets = self.packets[-100:]
                    self.all_packets = self.all_packets[-100:]
                
                counter += 1
                time.sleep(random.uniform(0.1, 2.0))  # Random delay
        
        threading.Thread(target=generate_test_packets, daemon=True).start()


    def apply_filter(self, expr: str):
        self.filter_expr = expr
        self.clear()

        header = Label(self._header_row())
        header.styles.bold = True
        header.styles.color = "yellow"
        self.append(ListItem(header))

        if not expr:
            self.packets = list(self.all_packets)
        else:
            self.packets = [
                pkt for pkt in self.all_packets
                if self._match_filter(pkt, expr)
            ]

        for i, pkt in enumerate(self.packets):
            label = Label(self._packet_summary(i, pkt))
            bg_color, fg_color = self._get_packet_colors(pkt)
            label.styles.background = bg_color
            label.styles.color = fg_color
            self.append(ListItem(label))

        self.set_status(expr)


    def _match_filter(self, pkt, expr: str) -> bool:
        expr = expr.lower()

        if expr == "tcp":
            return pkt.haslayer(TCP)
        if expr == "udp":
            return pkt.haslayer(UDP)
        if expr == "dns":
            return pkt.haslayer(DNS)
        if expr == "icmp":
            return pkt.haslayer(ICMP)

        if expr.startswith("ip.addr=="):
            ip = expr.split("==")[1]
            return (
                pkt.haslayer(IP) and
                (pkt[IP].src == ip or pkt[IP].dst == ip)
            )

        if expr.startswith("tcp.port=="):
            port = int(expr.split("==")[1])
            return (
                pkt.haslayer(TCP) and
                (pkt[TCP].sport == port or pkt[TCP].dport == port)
            )

        return False


    def _packet_summary(self, index, pkt):
        timestamp = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]
        src, dst = self._get_addresses(pkt)
        proto = pkt.sprintf("%IP.proto%") if pkt.haslayer("IP") else pkt.__class__.__name__
        length = len(pkt)
        info = self._packet_info(pkt)

        row = (
            f"{index+1:<4} "
            f"{timestamp:<15} "
            f"{src:<17} "
            f"{dst:<17} "
            f"{proto:<8} "
            f"{length:<6} "
            f"{info}"
        )

        # Pad to 200 chars to ensure background color fills the row
        return row.ljust(200)

    def _protocol_name(self, pkt):
        if pkt.haslayer(HTTP):  # type: ignore
            return "HTTP"
        if pkt.haslayer(DNS):
            return "DNS"
        if pkt.haslayer(TCP):
            return "TCP"
        if pkt.haslayer(UDP):
            return "UDP"
        if pkt.haslayer(ICMP):
            return "ICMP"
        if pkt.haslayer(IP):
            return "IP"
        return pkt.__class__.__name__
    
    def _packet_info(self, pkt):
        if pkt.haslayer(HTTPRequest):
            http = pkt[HTTPRequest]
            return f"GET {http.Path.decode(errors='ignore')}"
        if pkt.haslayer(HTTPResponse):
            http = pkt[HTTPResponse]
            return f"HTTP {http.Status_Code.decode()}"
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 0 and dns.qd:
                return f"Standard query {dns.qd.qname.decode()}"
            if dns.qr == 1:
                return "Standard query response"
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flags = tcp.sprintf("%TCP.flags%")
            return (
                f"{tcp.sport} → {tcp.dport} "
                f"[{flags}] "
                f"Seq={tcp.seq} Ack={tcp.ack}"
            )
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            return f"{udp.sport} → {udp.dport}"
        if pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            return f"Type {icmp.type} Code {icmp.code}"
        return pkt.summary()

    def on_list_view_selected(self, event):
        index = event.index - 1  # subtract header
        if 0 <= index < len(self.packets):
            self.app.show_packet_details(self.packets[index])


class PacketDetails(Panel):
    def __init__(self, title: str, **kwargs):
        super().__init__(title, **kwargs)
        self._tree = None
        self._current_packet = None
    
    def compose(self):
        self._tree = Tree("Packet Details")
        self._tree.show_root = False
        self._tree.can_focus = True
        yield self._tree
    
    def on_key(self, event):
        if self._tree and self._tree.has_focus:
            if event.key == "up":
                self._tree.action_cursor_up()
                event.stop()
            elif event.key == "down":
                self._tree.action_cursor_down()
                event.stop()
            elif event.key == "enter":
                self._tree.action_toggle_node()
                event.stop()
    
    def on_tree_node_selected(self, event):
        if self._current_packet:
            self.app.show_layer_bytes(self._current_packet, event.node.label)
    
    def show_packet(self, pkt):
        if not self._tree:
            return
        self._current_packet = pkt
        self._tree.clear()
        
        # Frame info
        frame = self._tree.root.add(f"Frame {len(pkt)} bytes")
        frame.add_leaf(f"Arrival Time: {datetime.fromtimestamp(float(pkt.time))}")
        frame.add_leaf(f"Frame Length: {len(pkt)} bytes")
        
        # Ethernet
        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            ethernet = self._tree.root.add(f"Ethernet II, Src: {eth.src}, Dst: {eth.dst}")
            ethernet.add_leaf(f"Destination: {eth.dst}")
            ethernet.add_leaf(f"Source: {eth.src}")
            ethernet.add_leaf(f"Type: {eth.type:#06x}")
        
        # IP
        if pkt.haslayer(IP):
            ip = pkt[IP]
            ip_node = self._tree.root.add(f"Internet Protocol Version 4, Src: {ip.src}, Dst: {ip.dst}")
            ip_node.add_leaf(f"Version: {ip.version}")
            ip_node.add_leaf(f"Header Length: {ip.ihl * 4} bytes")
            ip_node.add_leaf(f"Total Length: {ip.len}")
            ip_node.add_leaf(f"Identification: {ip.id:#06x}")
            ip_node.add_leaf(f"Flags: {int(ip.flags):#04x}")
            ip_node.add_leaf(f"Fragment Offset: {ip.frag}")
            ip_node.add_leaf(f"Time to Live: {ip.ttl}")
            ip_node.add_leaf(f"Protocol: {ip.proto}")
            ip_node.add_leaf(f"Header Checksum: {ip.chksum:#06x}")
            ip_node.add_leaf(f"Source Address: {ip.src}")
            ip_node.add_leaf(f"Destination Address: {ip.dst}")
        
        # TCP
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            tcp_node = self._tree.root.add(f"Transmission Control Protocol, Src Port: {tcp.sport}, Dst Port: {tcp.dport}")
            tcp_node.add_leaf(f"Source Port: {tcp.sport}")
            tcp_node.add_leaf(f"Destination Port: {tcp.dport}")
            tcp_node.add_leaf(f"Sequence Number: {tcp.seq}")
            tcp_node.add_leaf(f"Acknowledgment Number: {tcp.ack}")
            tcp_node.add_leaf(f"Header Length: {tcp.dataofs * 4} bytes")
            flags_node = tcp_node.add(f"Flags: {int(tcp.flags):#04x}")
            if tcp.flags & 0x01: flags_node.add_leaf("FIN: Set")
            if tcp.flags & 0x02: flags_node.add_leaf("SYN: Set")
            if tcp.flags & 0x04: flags_node.add_leaf("RST: Set")
            if tcp.flags & 0x08: flags_node.add_leaf("PSH: Set")
            if tcp.flags & 0x10: flags_node.add_leaf("ACK: Set")
            if tcp.flags & 0x20: flags_node.add_leaf("URG: Set")
            tcp_node.add_leaf(f"Window Size: {tcp.window}")
            tcp_node.add_leaf(f"Checksum: {tcp.chksum:#06x}")
        
        # HTTP
        if pkt.haslayer(HTTPRequest) or pkt.haslayer(HTTPResponse):
            http_node = self._tree.root.add("Hypertext Transfer Protocol")
            
            if pkt.haslayer(HTTPRequest):
                http = pkt[HTTPRequest]
                http_node.add_leaf(f"Method: {http.Method.decode()}")
                http_node.add_leaf(f"Path: {http.Path.decode()}")
                http_node.add_leaf(f"Version: {http.Http_Version.decode()}")
                
                headers = http_node.add("Headers")
                if hasattr(http, 'Host') and http.Host:
                    headers.add_leaf(f"Host: {http.Host.decode()}")
                if hasattr(http, 'User_Agent') and http.User_Agent:
                    headers.add_leaf(f"User-Agent: {http.User_Agent.decode()}")
                if hasattr(http, 'Accept') and http.Accept:
                    headers.add_leaf(f"Accept: {http.Accept.decode()}")
                if hasattr(http, 'Content_Type') and http.Content_Type:
                    headers.add_leaf(f"Content-Type: {http.Content_Type.decode()}")
                if hasattr(http, 'Content_Length') and http.Content_Length:
                    headers.add_leaf(f"Content-Length: {http.Content_Length.decode()}")
                
                # URL encoded form data
                if hasattr(http, 'load') and http.load:
                    payload = http.load.decode(errors='ignore')
                    if 'application/x-www-form-urlencoded' in str(http).lower() or '=' in payload:
                        form_data = http_node.add("HTML Form URL Encoded")
                        try:
                            parsed = urllib.parse.parse_qs(payload)
                            for key, values in parsed.items():
                                for value in values:
                                    form_data.add_leaf(f"{key}: {value}")
                        except:
                            form_data.add_leaf(f"Raw: {payload[:100]}")
            
            if pkt.haslayer(HTTPResponse):
                http = pkt[HTTPResponse]
                http_node.add_leaf(f"Status Code: {http.Status_Code.decode()}")
                http_node.add_leaf(f"Reason Phrase: {http.Reason_Phrase.decode()}")
                http_node.add_leaf(f"Version: {http.Http_Version.decode()}")
                
                headers = http_node.add("Headers")
                if hasattr(http, 'Content_Type') and http.Content_Type:
                    headers.add_leaf(f"Content-Type: {http.Content_Type.decode()}")
                if hasattr(http, 'Content_Length') and http.Content_Length:
                    headers.add_leaf(f"Content-Length: {http.Content_Length.decode()}")
                if hasattr(http, 'Server') and http.Server:
                    headers.add_leaf(f"Server: {http.Server.decode()}")
        
        # UDP
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            udp_node = self._tree.root.add(f"User Datagram Protocol, Src Port: {udp.sport}, Dst Port: {udp.dport}")
            udp_node.add_leaf(f"Source Port: {udp.sport}")
            udp_node.add_leaf(f"Destination Port: {udp.dport}")
            udp_node.add_leaf(f"Length: {udp.len}")
            udp_node.add_leaf(f"Checksum: {udp.chksum:#06x}")
        
        # DNS
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            dns_node = self._tree.root.add(f"Domain Name System ({'Query' if dns.qr == 0 else 'Response'})")
            dns_node.add_leaf(f"Transaction ID: {dns.id:#06x}")
            
            # Build flags manually instead of using dns.flags
            flags_val = (dns.qr << 15) | (dns.opcode << 11) | (dns.aa << 10) | (dns.tc << 9) | (dns.rd << 8) | (dns.ra << 7) | (dns.z << 4) | dns.rcode
            flags_node = dns_node.add(f"Flags: {flags_val:#06x}")
            flags_node.add_leaf(f"Query/Response: {'Response' if dns.qr else 'Query'}")
            flags_node.add_leaf(f"Opcode: {dns.opcode}")
            flags_node.add_leaf(f"Authoritative: {'Yes' if dns.aa else 'No'}")
            flags_node.add_leaf(f"Truncated: {'Yes' if dns.tc else 'No'}")
            flags_node.add_leaf(f"Recursion Desired: {'Yes' if dns.rd else 'No'}")
            flags_node.add_leaf(f"Recursion Available: {'Yes' if dns.ra else 'No'}")
            dns_node.add_leaf(f"Questions: {dns.qdcount}")
            dns_node.add_leaf(f"Answer RRs: {dns.ancount}")
            dns_node.add_leaf(f"Authority RRs: {dns.nscount}")
            dns_node.add_leaf(f"Additional RRs: {dns.arcount}")
            
            if dns.qd:
                queries = dns_node.add("Queries")
                for q in dns.qd:
                    queries.add_leaf(f"{q.qname.decode()}: type {q.qtype}, class {q.qclass}")
        
        # ICMP
        if pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            icmp_node = self._tree.root.add(f"Internet Control Message Protocol")
            icmp_node.add_leaf(f"Type: {icmp.type}")
            icmp_node.add_leaf(f"Code: {icmp.code}")
            icmp_node.add_leaf(f"Checksum: {icmp.chksum:#06x}")
            if hasattr(icmp, 'id'):
                icmp_node.add_leaf(f"Identifier: {icmp.id}")
            if hasattr(icmp, 'seq'):
                icmp_node.add_leaf(f"Sequence Number: {icmp.seq}")

class PacketBytes(Panel):
    def _format_hex(self, data):
        hex_data = data.hex().upper()
        lines = []
        
        for i in range(0, len(hex_data), 32):  # 16 bytes per line
            offset = f"{i//2:04X}"
            hex_line = hex_data[i:i+32]
            
            # Format as pairs with spaces
            hex_pairs = [hex_line[j:j+2] for j in range(0, len(hex_line), 2)]
            formatted_hex = " ".join(hex_pairs)
            
            lines.append(f"{offset}  {formatted_hex}")
        
        return "\n".join(lines[:50])  # Limit to 50 lines
    
    def show_packet(self, pkt):
        formatted = self._format_hex(bytes(pkt))
        self.update(formatted)
    
    def show_layer_bytes(self, pkt, layer_name):
        layer_data = None
        if "Ethernet" in layer_name and pkt.haslayer(Ether):
            layer_data = bytes(pkt[Ether])
        elif "Internet Protocol" in layer_name and pkt.haslayer(IP):
            layer_data = bytes(pkt[IP])
        elif "Transmission Control" in layer_name and pkt.haslayer(TCP):
            layer_data = bytes(pkt[TCP])
        elif "User Datagram" in layer_name and pkt.haslayer(UDP):
            layer_data = bytes(pkt[UDP])
        elif "Hypertext Transfer" in layer_name and (pkt.haslayer(HTTPRequest) or pkt.haslayer(HTTPResponse)):
            if pkt.haslayer(HTTPRequest):
                layer_data = bytes(pkt[HTTPRequest])
            else:
                layer_data = bytes(pkt[HTTPResponse])
        elif "Domain Name" in layer_name and pkt.haslayer(DNS):
            layer_data = bytes(pkt[DNS])
        elif "Internet Control" in layer_name and pkt.haslayer(ICMP):
            layer_data = bytes(pkt[ICMP])
        
        if layer_data:
            formatted = self._format_hex(layer_data)
            self.update(formatted)
        else:
            self.show_packet(pkt)

class GridApp(App):
    CSS_PATH = "styles.tcss"

    BINDINGS = [
        Binding("tab", "focus_next", "Next Panel"),
        Binding("shift+tab", "focus_prev", "Previous Panel"),
        Binding("f", "filter", "Filter"),
        Binding("c", "capture", "Live Capture"),
        Binding("t", "test_capture", "Test Capture"),
        Binding("l,1", "toggle(0)", "Toggle Panel 1"),
        Binding("d,2", "toggle(1)", "Toggle Panel 2"),
        Binding("b,3", "toggle(2)", "Toggle Panel 3"),
        Binding("escape", "theme", "Themes"),
        Binding("q", "quit", "Quit"),
    ]

    def compose(self) -> ComposeResult:
        self.packet_list = PacketList("¹List", id="p1", classes="box full")
        self.packet_details = PacketDetails("²Details", id="p2", classes="box")
        self.packet_bytes = PacketBytes("³Bytes", id="p3", classes="box")
        self.panels = [self.packet_list, self.packet_details, self.packet_bytes]
        yield from self.panels
    
    def on_mount(self):
        if len(sys.argv) > 1:
            if sys.argv[1] == "--live":
                interface = sys.argv[2] if len(sys.argv) > 2 else "wlan0"
                self.packet_list.start_live_capture(interface)
            else:
                self.packet_list.load_pcap(sys.argv[1])
    
    def show_packet_details(self, pkt):
        self.packet_details.show_packet(pkt)
        self.packet_bytes.show_packet(pkt)
    
    def show_layer_bytes(self, pkt, layer_name):
        self.packet_bytes.show_layer_bytes(pkt, layer_name)

    def action_filter(self):
        if self.focused is self.packet_list:
            self.packet_list.start_filter()
    
    def action_capture(self):
        self.packet_list.start_live_capture("lo")
    
    def action_test_capture(self):
        self.packet_list.start_test_capture()

    def action_focus_next(self):
        self.set_focus(self._next_panel(1))

    def action_focus_prev(self):
        self.set_focus(self._next_panel(-1))

    def _next_panel(self, step: int):
        focused = self.focused
        index = self.panels.index(focused) if focused in self.panels else 0
        return self.panels[(index + step) % len(self.panels)]

    def action_toggle(self, index: int):
        panel = self.panels[index]
        panel.display = not panel.display

        if not self.panels[1].display:
            self.panels[2].add_class("full")
        else:
            self.panels[2].remove_class("full")

        if not self.panels[2].display:
            self.panels[1].add_class("full")
        else:
            self.panels[1].remove_class("full")

        # move focus if hidden
        if not panel.display and panel.has_focus:
            self.set_focus(self._next_panel(1))

if __name__ == "__main__":
    GridApp().run()
