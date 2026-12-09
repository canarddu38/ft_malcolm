#ifndef FT_MALCOLM_H
#define FT_MALCOLM_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <netpacket/packet.h>
#include <ifaddrs.h>

#define ETH_P_ARP 0x0806

typedef struct
{
	struct ether_header	eth;
	struct ether_arp	arp;
}	arp_frame;

int	parse_mac(const char *text, uint8_t mac[6]);

#endif
