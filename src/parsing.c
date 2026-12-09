#include "ft_malcolm.h"
#include "libft.h"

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
	int	first_char;
	int	second_char;

	if (!text || ft_strlen(text) != 17)
		return 0;
	
	i = 0;
	while (i < 6)
	{
		first_char = hex_value(text[i * 3]);
		second_char = hex_value(text[i * 3 + 1]);
		if (first_char < 0 || second_char < 0 || (i < 5 && text[i * 3 + 2] != ':'))
			return 0;
		
		mac[i] = (uint8_t)(first_char * 16 + second_char);
		i++;
	}
	return 1;
}
