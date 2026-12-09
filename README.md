# ft_malcolm
An introduction to Man in the Middle attacks

## Instructions

### Building

Simply run `make` to build the executable.

### Usage

Run `./ft_malcolm source_ip source_mac destination_ip destination_mac`

e.g. `sudo ./ft_malcolm 192.168.0.1 08:00:27:51:79:32 192.168.0.2 08:00:27:db:78:66`

### Testing

To see live ARP requests sent, use `sudo tcpdump -ni interface -e arp`

e.g. `sudo tcpdump -ni enp0s8 -e arp`

After the first matching ARP request, the program repeats its spoofed reply every two seconds until Ctrl+C. To check the target's neighbor entry, run on the target machine: `watch -n 1 'ip neigh show source_ip'`.
