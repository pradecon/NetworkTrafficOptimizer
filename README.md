# Network Traffic Optimizer

Network Traffic Optimizer is a Linux desktop application for managing network traffic through a graphical Qt/C++ interface.

It provides profile-based traffic optimization for gaming, downloading, advanced traffic classification, application port detection, and application-level internet blocking.

## Features

- Gaming mode focused on reducing latency
- Download-oriented traffic management
- Advanced HTB traffic classes
- CAKE queue management
- Per-port TCP and UDP rules
- Automatic application and port detection
- Application-level internet blocking
- LAN-only application mode
- Persistent profiles and rules using SQLite
- Adaptive light and dark interface

## Components

### NetOptimizer

The main Qt/C++ graphical interface.

It allows users to:

- Create and manage network profiles
- Select Gaming, Download, or HTB Advanced modes
- Configure per-port HTB classes
- Import ports from running applications
- Block or unblock application network access
- View operation logs

### NetOpHelper

A privileged helper responsible for applying Linux networking operations.

It works with:

- `tc`
- CAKE
- HTB
- IFB interfaces
- nftables
- cgroup v2

Because these operations modify system networking configuration, elevated privileges are required.

### probePortService

Detects running applications and their network sockets.

It examines Linux `/proc` information to associate:

- Processes
- Executables
- TCP and UDP sockets
- Port numbers
- Application names

## Architecture

```text
NetOptimizer GUI
      |
      +---- SQLite database
      |
      +---- probePortService
      |         |
      |         +---- Process and port detection
      |
      +---- NetOpHelper
                |
                +---- tc / CAKE / HTB
                +---- nftables
                +---- cgroup v2
                |
                +---- Linux network stack
```

## Repository Structure

```text
NetworkTrafficOptimizer/
├── NetOptimizer/       # Qt graphical interface
├── NetOpHelper/        # Privileged networking helper
├── probePortService/   # Process and port detection
└── README.md
```

## Building with Qt Creator

1. Clone the repository:

```bash
git clone https://github.com/pradecon/NetworkTrafficOptimizer.git
cd NetworkTrafficOptimizer
```

2. Open the relevant `CMakeLists.txt` file in Qt Creator.

3. Select a compatible Desktop Qt kit.

4. Configure and build each component:

- `NetOptimizer`
- `NetOpHelper`
- `probePortService`

The executable paths used by the GUI may need to be adjusted for your local build directories.

## Requirements

- Linux
- C++ compiler
- CMake
- Qt
- SQLite
- `iproute2`
- `nftables`
- Kernel support for CAKE, HTB, IFB and cgroup v2
- PolicyKit or another method for elevated execution

## Warning

This software modifies Linux traffic-control, nftables, cgroup, and network-interface configuration.

It is currently an experimental project. Review the commands and source code before using it on an important system.

## Status

Functional prototype under active development.

## Author

Muhammet Furkan Çankaya
