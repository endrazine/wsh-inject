/* Test target for wsh-inject.py. Build: gcc -O0 -g -rdynamic victim.c -o victim
 * -rdynamic exports add_to_counter/counter into .dynsym so wsh can reach them. */
#include <stdio.h>
#include <unistd.h>

int counter = 1000;

int add_to_counter(int n) { counter += n; return counter; }

int main(void)
{
	setvbuf(stdout, 0, _IOLBF, 0);
	for (;;) {
		printf("[victim %d] counter=%d\n", getpid(), counter);
		counter++;
		sleep(1);
	}
}
