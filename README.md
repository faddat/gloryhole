# GloryHole - Trippy Network Visualizer

A psychedelic network visualization tool built with Rust that displays your network interfaces and domain names with real-time traffic volume visualization.

## Overview

The Trippy Network Visualizer creates an immersive, dynamic display of your network activity. It visualizes:

1. Your network interfaces as colorful, animated nodes
2. Connections between interfaces with psychedelic effects
3. Domain names from your network traffic as floating bubbles
4. Traffic volume with varying line thickness and animated pulses
5. A cosmic grid background with shifting colors

## Features

- Psychedelic visual effects with dynamic animations
- Live capture and display of domain names from DNS traffic
- Traffic volume visualization with dynamic, thickness-varying connections
- Animated data pulses showing traffic flow direction
- Domain size reflects traffic volume in KB
- Dynamic movement of network elements using noise algorithms
- Color-shifting and pulsing visual elements
- Cosmic grid background with wave effects
- Packet counter to track network activity

## Requirements

- Rust (latest stable version)
- Cargo
- libpcap development libraries (`libpcap-dev` on Ubuntu/Debian, `libpcap-devel` on Fedora/RHEL)

## Installation

1. Install libpcap development libraries:
   ```
   # Ubuntu/Debian
   sudo apt install libpcap-dev
   
   # Fedora/RHEL
   sudo dnf install libpcap-devel
   
   # macOS (with Homebrew)
   brew install libpcap
   ```

2. Clone the repository:
   ```
   git clone https://github.com/yourusername/gloryhole.git
   cd gloryhole
   ```

3. Build the project:
   ```
   cargo build --release
   ```

## Usage

Run the trippy network visualizer with root/admin privileges to allow packet capture:

### Linux:

```
sudo cargo run --release
```

Alternatively, you can set capabilities on the binary to avoid using sudo:
```
sudo setcap cap_net_raw,cap_net_admin=eip target/release/network_visualizer
./target/release/network_visualizer
```

### macOS:

```
sudo cargo run --release
```

### Windows:

Run Command Prompt or PowerShell as Administrator, then:
```
cargo run --release
```

### Troubleshooting

If you don't see any traffic:

1. Make sure you're running with sufficient permissions (sudo/admin)
2. Generate some network traffic in another application (browse websites, etc.)
3. The application will generate fake traffic for demonstration purposes if no real traffic is detected

A window will open showing an animated psychedelic visualization of your network interfaces and domain name traffic.

### Understanding the Visualization

- **Nodes**: Represent your network interfaces
- **Domain Bubbles**: Show domain names from DNS traffic
- **Connections**: Lines between nodes and domains that:
  - Get thicker with more traffic
  - Show animated pulses moving in the direction of data flow
  - Display traffic volume in KB
- **Bubble Size**: Domain bubbles grow larger with more traffic

## Project Structure

```
gloryhole/
├── network_visualizer/     # Main project directory
│   ├── src/                # Source code
│   │   └── main.rs         # Main application code
│   └── Cargo.toml          # Project dependencies
└── Cargo.toml              # Workspace configuration
```

## Dependencies

- [Nannou](https://nannou.cc/) - A creative coding framework for Rust
- [get_if_addrs](https://github.com/librespot-org/get-if-addrs) - Library for getting network interface addresses
- [pcap](https://github.com/ebfull/pcap) - Packet capture library
- [dns-parser](https://github.com/tailhook/dns-parser) - DNS packet parsing
- [rand](https://github.com/rust-random/rand) - Random number generation
- [noise](https://github.com/Razaekel/noise-rs) - Coherent noise generation

## License

[Add your license here]

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request. 