#include "ft_malcolm.h"

static int	hex_value(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	
	return -1;
}

int	parse_mac(const char *text, uint8_t mac[6])
{
	int	i;
	int	hi;
	int	lo;

	if (!text || strlen(text) != 17)
		return (0);
	
	i = 0;
	while (i < 6)
	{
		hi = hex_value(text[i * 3]);
		lo = hex_value(text[i * 3 + 1]);
		if (hi < 0 || lo < 0 || (i < 5 && text[i * 3 + 2] != ':'))
			return 0;
		
		mac[i] = (uint8_t)(hi * 16 + lo);
		i++;
	}
	return (1);
}
