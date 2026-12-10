NAME = ft_malcolm
SRC = src/main.c src/parsing.c
OBJ = $(SRC:.c=.o)
CC = cc
CFLAGS = -Wall -Wextra -Werror -Isrc -Ilibft
LIBFT	= libft.a

all: $(NAME)

$(LIBFT):
	$(MAKE) -C libft NAME="../libft.a"

$(NAME): $(LIBFT) $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LIBFT)

src/%.o: src/%.c src/ft_malcolm.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	@make -C libft clean
	rm -f $(OBJ) $(LIBFT)

fclean: clean
	rm -f $(NAME)

re: fclean all

.PHONY: all clean fclean re
