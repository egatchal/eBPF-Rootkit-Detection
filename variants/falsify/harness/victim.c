// victim.c — a process we own that reads a known file and prints what it got.
// Run without the probe: prints the real file contents.
// Run while the falsifier is attached: prints the injected bytes.
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>

int main(int argc, char **argv)
{
    const char *path = (argc > 1) ? argv[1] : "/data/secret.txt";
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }

    char buf[256];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n < 0) { perror("read"); close(fd); return 1; }
    buf[n] = '\0';

    // Trim one trailing newline for a clean one-line print.
    if (n > 0 && buf[n - 1] == '\n') buf[n - 1] = '\0';

    printf("victim read %zd bytes: \"%s\"\n", n, buf);
    close(fd);
    return 0;
}
