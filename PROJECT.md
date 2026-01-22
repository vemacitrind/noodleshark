# Terminal Network Packet Analyzer – Project Roadmap

This project is a terminal-based network packet analyzer inspired by tools like tcpdump and Wireshark, but focused on simplicity and keyboard-driven TUI interaction.

The project is intentionally split into small, achievable milestones.

---

## Milestone 1: Terminal UI Layout (No Networking) [Done]

Goal  
Create the terminal user interface skeleton without any packet capture or parsing logic.

Scope  
- Build a 3-panel layout
- Implement keyboard-only navigation
- Implement collapsible panels
- Implement focus switching
- Implement theme menu placeholder

Keybindings  
- Tab: focus next panel (1 → 2 → 3 → 1)
- Shift+Tab: focus previous panel (1 → 3 → 2 → 1)
- 1 / 2 / 3: toggle collapse for panel 1 / 2 / 3
- Esc: open or close theme menu
- q: quit application

Technology  
- Python
- Textual

Success Criteria  
- Application launches correctly
- Panels render and resize with terminal
- Focus is visually clear
- Panels can be collapsed and expanded
- No packet logic exists yet

---

## Milestone 2: Packet Analysis (Offline PCAP) [Done]

Goal  
Load and analyze packets from a PCAP file and display them in the UI.

Scope  
- Open a PCAP file
- Parse packet headers
- Display packet summaries
- Display detailed packet information on selection

Packet Fields  
- Timestamp
- Source IP
- Destination IP
- Protocol (TCP, UDP, ICMP)
- Source port
- Destination port
- Packet length

Technology  
- scapy or dpkt
- Reuse the existing TUI

Architecture Rule  
Offline packet analysis must use the same internal data model that will later be used for live capture.

Success Criteria  
- PCAP file loads without errors
- Packet list populates correctly
- Selecting a packet updates the details panel
- UI remains responsive

---

## Milestone 3: Live Traffic Capture []

Goal  
Capture and analyze live network traffic from a network interface (e.g., tun0).

Scope  
- Open a live capture session
- Parse packets in real time
- Display packets as they arrive
- Limit memory usage with a ring buffer

Technology  
- scapy sniff or pcap-based capture
- Root or appropriate network capabilities required

Design Constraints  
- UI thread must never block
- Packet buffer size must be limited
- Live capture and offline parsing share the same packet model

Success Criteria  
- Live packets appear in the UI
- Application remains responsive under traffic
- tun0 traffic is visible and correctly parsed

---

## Milestone 4: Filtering and Themes []

Goal  
Improve usability with filtering and visual customization.

Filtering  
- Filter by protocol (tcp, udp, icmp)
- Filter by IP address
- Filter by port
- Filters apply instantly to packet list

Theme Support  
- Multiple color themes
- Theme menu accessible via Esc
- Theme switching without restarting

Technology  
- Textual CSS
- Custom filter logic

Success Criteria  
- Filters work correctly and efficiently
- Theme switching is stable
- UI remains readable and consistent

---

## Non-Goals

The following features are intentionally out of scope:
- Full TCP stream reassembly
- TLS decryption
- Deep protocol inspection
- GUI or mouse-based interaction

---

## Testing Strategy

- Layout tested via keyboard interaction
- PCAP files generated with tcpdump
- Live traffic tested using ping, curl, and browser traffic
- Filters tested with known protocols and ports

---

## Notes

This project prioritizes:
- Keyboard-only interaction
- Clear separation of concerns
- Simplicity over feature completeness
- Learning and maintainability