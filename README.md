# ft_malcolm
An introduction to Man in the Middle attacks

## About

A Man in The Middle attack is a well known technique in cybersecurity which consists of intercepting the communication between e.g. Alice and Bob and make Alice think she taks to Bob while talking to me and Bob to alice.

Here we use ARP well known vulnerability: unauthentified mac address resolution, using this specific networking protocol we can achieve to reply to a asked mac address with another one.

One of the best case of usage is for example to tell everyone on the netork that the router's mac is mine, making every device on network sending me their data that I can redirect to the real router afterward.


## Instructions

### Building

Simply run `make` to build the executable.

### Usage

Run `./ft_malcolm [--verbose] [--repeat] source_ip source_mac target_ip target_mac`

e.g. `sudo ./ft_malcolm --verbose 192.168.0.1 08:00:27:51:79:32 192.168.0.2 08:00:27:db:78:66`

IPv4 arguments accept dotted addresses, 32 bit decimal integers (for example `3232235521`), or hostnames that resolve to IPv4. `--verbose` (`-v`) prints received and sent Ethernet and ARP frame details, with IP addresses highlighted. By default, one reply is sent and the program exits. `--repeat` (`-r`) repeats the reply every two seconds until Ctrl+C.

### Testing

To see live ARP requests sent, use `sudo tcpdump -eni interface arp`

e.g. `sudo tcpdump -eni enp0s8 arp`

After the first matching ARP request, the program repeats its spoofed reply every two seconds until Ctrl+C. To check the target's neighbor entry, run on the target machine: `watch -n 1 'ip neigh show source_ip'`.

## Bonuses

As additional features I have implemented:
- A way to show raw ethernet frames in ascii to view what is exactly going on. (`-v` or `--verbose` options)
- Decimal Notation of IPV4 addresses. (see [here to convert](https://dnschecker.org/ip-to-decimal.php))
- Hostname Resolution
- Looped ARP poisoning (`-r` or `--repeat` options)