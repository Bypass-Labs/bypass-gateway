//go:build darwin && amd64

#include "textflag.h"

// darwinRoutingBrokerSyscall8 forwards the two arguments beyond Darwin's six
// syscall registers on the user stack, matching the kernel syscall ABI.
TEXT ·darwinRoutingBrokerSyscall8(SB),NOSPLIT,$0-88
	CALL	runtime·entersyscall(SB)
	MOVQ	argument1+8(FP), DI
	MOVQ	argument2+16(FP), SI
	MOVQ	argument3+24(FP), DX
	MOVQ	argument4+32(FP), R10
	MOVQ	argument5+40(FP), R8
	MOVQ	argument6+48(FP), R9
	MOVQ	argument7+56(FP), R11
	MOVQ	argument8+64(FP), R12
	SUBQ	$32, SP
	MOVQ	R11, 8(SP)
	MOVQ	R12, 16(SP)
	MOVQ	trap+0(FP), AX
	ADDQ	$0x2000000, AX
	SYSCALL
	JCC	ok
	ADDQ	$32, SP
	MOVQ	$-1, result+72(FP)
	MOVQ	AX, errno+80(FP)
	CALL	runtime·exitsyscall(SB)
	RET
ok:
	ADDQ	$32, SP
	MOVQ	AX, result+72(FP)
	MOVQ	$0, errno+80(FP)
	CALL	runtime·exitsyscall(SB)
	RET
