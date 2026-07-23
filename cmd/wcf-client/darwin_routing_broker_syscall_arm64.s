//go:build darwin && arm64

#include "textflag.h"

// darwinRoutingBrokerSyscall8 is the minimum pure-Go bridge needed for
// proc_info_extended_id. The standard Darwin/arm64 syscall.Syscall9 wrapper
// intentionally forwards only seven arguments.
TEXT ·darwinRoutingBrokerSyscall8(SB),NOSPLIT,$0-88
	BL	runtime·entersyscall(SB)
	MOVD	trap+0(FP), R16
	MOVD	argument1+8(FP), R0
	MOVD	argument2+16(FP), R1
	MOVD	argument3+24(FP), R2
	MOVD	argument4+32(FP), R3
	MOVD	argument5+40(FP), R4
	MOVD	argument6+48(FP), R5
	MOVD	argument7+56(FP), R6
	MOVD	argument8+64(FP), R7
	SVC	$0x80
	BCC	ok
	MOVD	$-1, R1
	MOVD	R1, result+72(FP)
	MOVD	R0, errno+80(FP)
	BL	runtime·exitsyscall(SB)
	RET
ok:
	MOVD	R0, result+72(FP)
	MOVD	ZR, errno+80(FP)
	BL	runtime·exitsyscall(SB)
	RET
