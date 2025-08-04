# Network Packet Sniffer

A simple yet powerful network packet sniffer with both a command-line interface (CLI) and a graphical user interface (GUI), built using Python and Scapy. Ideal for cybersecurity learning, network troubleshooting, and real-time traffic analysis.

---

## Features

- **Real-time packet capture** (using Scapy)
- **Command-line tool** for quick inspection
- **Graphical User Interface (GUI)** for easy analysis and filtering
- View source/destination IP, protocol, ports, and payload (hex)
- **Filter** by protocol, IP, or port (GUI)
- **Search** packets (GUI)
- **Pause/Resume** capture (GUI)
- **Export** displayed packets to CSV (GUI)
- **Color-coded** protocol display (GUI)
- **Detailed packet view** on double-click (GUI)

---

## Screenshots

### GUI in Action
![GUI Screenshot](Screenshot%202025-08-04%20155557.png)

---

## Requirements

- Python 3.6+
- [Scapy](https://scapy.net/)
- (For GUI) Tkinter (usually included with Python)

Install dependencies with:
```bash
pip install scapy
```

---

## Usage

### 1. Command-Line Packet Sniffer

```bash
python packet_sniffer.py
```

- Captures and prints packet details to the terminal.
- Press `Ctrl+C` to stop.

---

### 2. GUI Packet Sniffer

```bash
python packet_sniffer_gui.py
```

- Launches a window for real-time packet capture and analysis.
- Use the controls to filter, search, pause, clear, or export packets.
- Double-click a row for detailed packet info.

---

## File Structure

```
python internship/
  ├── packet_sniffer.py         # Command-line sniffer
  └── packet_sniffer_gui.py     # GUI sniffer
```

---

## Notes

- **Administrator/root privileges** may be required to capture packets on some systems.
- For educational and authorized use only. Do not use on networks without permission.

---

## License

MIT License

---

## Acknowledgments

- Built with [Scapy](https://scapy.net/) and Python’s Tkinter.