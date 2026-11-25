#ifndef LOADTIME_H
#define LOADTIME_H
enum { LT_BEGIN = 1, LT_HELPER = 2 };
struct lt_event {
	unsigned int type, pid;
	int id;
	unsigned long long seq;
	char comm[16];
	char name[16];   // BPF_PROG_LOAD attr->prog_name of the program being verified
};
#endif
