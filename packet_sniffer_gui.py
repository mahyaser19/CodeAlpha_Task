import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from scapy.all import sniff, IP, TCP, UDP
import csv

class PacketSnifferGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Packet Sniffer")
        self.root.geometry("900x400")
        self.root.minsize(700, 300)
        self.is_paused = False
        self.packet_queue = []
        self.packet_count = 0
        self.all_packets = []  # Store all packets for filtering and details
        self.create_widgets()
        self.update_table()
        self.sniff_thread = threading.Thread(target=self.start_sniffing, daemon=True)
        self.sniff_thread.start()

    def create_widgets(self):
        # Frame for controls
        control_frame = tk.Frame(self.root)
        control_frame.pack(fill=tk.X, padx=5, pady=2)

        self.pause_btn = tk.Button(control_frame, text="Pause", width=10, command=self.toggle_pause)
        self.pause_btn.pack(side=tk.LEFT, padx=2)

        self.clear_btn = tk.Button(control_frame, text="Clear Table", width=12, command=self.clear_table)
        self.clear_btn.pack(side=tk.LEFT, padx=2)

        self.export_btn = tk.Button(control_frame, text="Export CSV", width=12, command=self.export_csv)
        self.export_btn.pack(side=tk.LEFT, padx=2)

        self.count_label = tk.Label(control_frame, text="Packets: 0")
        self.count_label.pack(side=tk.LEFT, padx=10)

        # Filtering controls
        tk.Label(control_frame, text="Protocol:").pack(side=tk.LEFT, padx=(20,2))
        self.protocol_var = tk.StringVar()
        self.protocol_entry = ttk.Combobox(control_frame, textvariable=self.protocol_var, width=7)
        self.protocol_entry['values'] = ("", "TCP", "UDP", "ICMP")
        self.protocol_entry.pack(side=tk.LEFT, padx=2)

        tk.Label(control_frame, text="Src IP:").pack(side=tk.LEFT, padx=(10,2))
        self.src_ip_var = tk.StringVar()
        self.src_ip_entry = tk.Entry(control_frame, textvariable=self.src_ip_var, width=12)
        self.src_ip_entry.pack(side=tk.LEFT, padx=2)

        tk.Label(control_frame, text="Dst IP:").pack(side=tk.LEFT, padx=(10,2))
        self.dst_ip_var = tk.StringVar()
        self.dst_ip_entry = tk.Entry(control_frame, textvariable=self.dst_ip_var, width=12)
        self.dst_ip_entry.pack(side=tk.LEFT, padx=2)

        tk.Label(control_frame, text="Port:").pack(side=tk.LEFT, padx=(10,2))
        self.port_var = tk.StringVar()
        self.port_entry = tk.Entry(control_frame, textvariable=self.port_var, width=7)
        self.port_entry.pack(side=tk.LEFT, padx=2)

        self.filter_btn = tk.Button(control_frame, text="Apply Filter", width=12, command=self.apply_filter)
        self.filter_btn.pack(side=tk.LEFT, padx=2)

        # Search bar
        search_frame = tk.Frame(self.root)
        search_frame.pack(fill=tk.X, padx=5, pady=2)
        tk.Label(search_frame, text="Search:").pack(side=tk.LEFT, padx=(2,2))
        self.search_var = tk.StringVar()
        self.search_entry = tk.Entry(search_frame, textvariable=self.search_var, width=30)
        self.search_entry.pack(side=tk.LEFT, padx=2)
        self.search_btn = tk.Button(search_frame, text="Find", width=8, command=self.search_table)
        self.search_btn.pack(side=tk.LEFT, padx=2)

        # Table with scrollbars
        table_frame = tk.Frame(self.root)
        table_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("Source IP", "Destination IP", "Protocol", "Ports", "Payload (hex)")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        for col, width in zip(columns, [150, 150, 80, 120, 350]):
            self.tree.heading(col, text=col)
            self.tree.column(col, width=width, anchor=tk.W, stretch=True)

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscroll=vsb.set, xscroll=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        # Color tags for protocols
        self.tree.tag_configure('TCP', background='#e6f7ff')
        self.tree.tag_configure('UDP', background='#eaffea')
        self.tree.tag_configure('ICMP', background='#fffbe6')
        self.tree.tag_configure('OTHER', background='#f5e6ff')

        # Bind double-click for details popup
        self.tree.bind('<Double-1>', self.show_details_popup)

        # Status bar
        self.status_var = tk.StringVar()
        self.status_var.set("Capturing packets...")
        status_bar = tk.Label(self.root, textvariable=self.status_var, bd=1, relief=tk.SUNKEN, anchor=tk.W)
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)

    def start_sniffing(self):
        sniff(prn=self.process_packet, store=0)

    def process_packet(self, packet):
        if self.is_paused:
            return
        if IP in packet:
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            proto = ip_layer.proto
            if proto == 6:
                protocol = "TCP"
            elif proto == 17:
                protocol = "UDP"
            elif proto == 1:
                protocol = "ICMP"
            else:
                protocol = str(proto)
            ports_info = ""
            port_match = None
            if TCP in packet:
                ports_info = f"{packet[TCP].sport} -> {packet[TCP].dport}"
                port_match = [str(packet[TCP].sport), str(packet[TCP].dport)]
            elif UDP in packet:
                ports_info = f"{packet[UDP].sport} -> {packet[UDP].dport}"
                port_match = [str(packet[UDP].sport), str(packet[UDP].dport)]
            payload = bytes(ip_layer.payload)
            payload_str = payload[:32].hex() if payload else "<No Payload>"
            full_payload_str = payload.hex() if payload else "<No Payload>"
            # Store the full payload and the scapy packet for details
            pkt_tuple = (src_ip, dst_ip, protocol, ports_info, payload_str, port_match, full_payload_str, packet)
            self.packet_queue.append(pkt_tuple)
            self.all_packets.append(pkt_tuple)

    def update_table(self):
        updated = False
        while self.packet_queue:
            src_ip, dst_ip, protocol, ports_info, payload_str, port_match, full_payload_str, packet = self.packet_queue.pop(0)
            if self.packet_matches_filter(src_ip, dst_ip, protocol, port_match):
                tag = protocol if protocol in ('TCP', 'UDP', 'ICMP') else 'OTHER'
                self.tree.insert("", tk.END, values=(src_ip, dst_ip, protocol, ports_info, payload_str), tags=(tag,))
                self.packet_count += 1
                updated = True
        if updated:
            self.count_label.config(text=f"Packets: {self.packet_count}")
        self.root.after(200, self.update_table)

    def packet_matches_filter(self, src_ip, dst_ip, protocol, port_match):
        proto_f = self.protocol_var.get().strip().upper()
        src_f = self.src_ip_var.get().strip()
        dst_f = self.dst_ip_var.get().strip()
        port_f = self.port_var.get().strip()
        if proto_f and protocol.upper() != proto_f:
            return False
        if src_f and src_f not in src_ip:
            return False
        if dst_f and dst_f not in dst_ip:
            return False
        if port_f and (not port_match or port_f not in port_match):
            return False
        return True

    def apply_filter(self):
        # Clear table and re-insert only matching packets
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.packet_count = 0
        for pkt in self.all_packets:
            src_ip, dst_ip, protocol, ports_info, payload_str, port_match, full_payload_str, packet = pkt
            if self.packet_matches_filter(src_ip, dst_ip, protocol, port_match):
                tag = protocol if protocol in ('TCP', 'UDP', 'ICMP') else 'OTHER'
                self.tree.insert("", tk.END, values=(src_ip, dst_ip, protocol, ports_info, payload_str), tags=(tag,))
                self.packet_count += 1
        self.count_label.config(text=f"Packets: {self.packet_count}")
        self.status_var.set("Filter applied.")

    def search_table(self):
        search_term = self.search_var.get().strip().lower()
        if not search_term:
            self.status_var.set("Enter a search term.")
            return
        # Remove previous selection
        for item in self.tree.selection():
            self.tree.selection_remove(item)
        # Search all rows
        for item in self.tree.get_children():
            values = self.tree.item(item, 'values')
            if any(search_term in str(val).lower() for val in values):
                self.tree.selection_set(item)
                self.tree.see(item)
                self.status_var.set(f"Found: {search_term}")
                return
        self.status_var.set(f"Not found: {search_term}")

    def export_csv(self):
        # Prompt for filename
        file_path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if not file_path:
            return
        # Get all currently displayed packets
        rows = [self.tree.item(item, 'values') for item in self.tree.get_children()]
        try:
            with open(file_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["Source IP", "Destination IP", "Protocol", "Ports", "Payload (hex)"])
                writer.writerows(rows)
            self.status_var.set(f"Exported {len(rows)} packets to {file_path}")
            messagebox.showinfo("Export Successful", f"Exported {len(rows)} packets to:\n{file_path}")
        except Exception as e:
            self.status_var.set("Export failed.")
            messagebox.showerror("Export Failed", str(e))

    def show_details_popup(self, event):
        selected = self.tree.focus()
        if not selected:
            return
        values = self.tree.item(selected, 'values')
        # Find the corresponding packet in all_packets (match by all visible columns)
        for pkt in self.all_packets:
            src_ip, dst_ip, protocol, ports_info, payload_str, port_match, full_payload_str, packet = pkt
            if (src_ip, dst_ip, protocol, ports_info, payload_str) == tuple(values):
                break
        else:
            return
        # Create popup window
        popup = tk.Toplevel(self.root)
        popup.title("Packet Details")
        popup.geometry("600x400")
        text = tk.Text(popup, wrap=tk.WORD)
        text.pack(fill=tk.BOTH, expand=True)
        # Show all columns
        text.insert(tk.END, f"Source IP: {src_ip}\n")
        text.insert(tk.END, f"Destination IP: {dst_ip}\n")
        text.insert(tk.END, f"Protocol: {protocol}\n")
        text.insert(tk.END, f"Ports: {ports_info}\n")
        text.insert(tk.END, f"Full Payload (hex):\n{full_payload_str}\n\n")
        # Show all headers using scapy's show() output
        text.insert(tk.END, "--- Packet Headers ---\n")
        try:
            text.insert(tk.END, packet.show(dump=True))
        except Exception as e:
            text.insert(tk.END, f"Error displaying headers: {e}\n")
        text.config(state=tk.DISABLED)

    def toggle_pause(self):
        self.is_paused = not self.is_paused
        if self.is_paused:
            self.status_var.set("Paused. Click Resume to continue capturing.")
            self.pause_btn.config(text="Resume")
        else:
            self.status_var.set("Capturing packets...")
            self.pause_btn.config(text="Pause")

    def clear_table(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.packet_count = 0
        self.count_label.config(text="Packets: 0")
        self.status_var.set("Table cleared.")
        # Optionally clear all_packets as well, or keep for filtering

if __name__ == "__main__":
    root = tk.Tk()
    app = PacketSnifferGUI(root)
    root.mainloop() 