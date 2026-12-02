	.att_syntax
	.file	"increment_probe.5c2a5734cc631ddc-cgu.0"
	.section	.text.increment_16,"ax",@progbits
	.globl	increment_16
	.prefalign	4, .Lfunc_end0, nop
	.type	increment_16,@function
increment_16:
	.cfi_startproc
	movq	(%rdi), %rax
	movq	8(%rdi), %rcx
	movq	%rcx, %rdx
	bswapq	%rdx
	incq	%rdx
	xorl	%esi, %esi
	cmpq	$-1, %rcx
	bswapq	%rdx
	sete	%sil
	movq	%rdx, 8(%rdi)
	bswapq	%rax
	addq	%rsi, %rax
	bswapq	%rax
	movq	%rax, (%rdi)
	retq
.Lfunc_end0:
	.size	increment_16, .Lfunc_end0-increment_16
	.cfi_endproc

	.section	.text.increment_4,"ax",@progbits
	.globl	increment_4
	.prefalign	4, .Lfunc_end1, nop
	.type	increment_4,@function
increment_4:
	.cfi_startproc
	addb	$1, 3(%rdi)
	adcb	$0, 2(%rdi)
	adcb	$0, 1(%rdi)
	adcb	$0, (%rdi)
	retq
.Lfunc_end1:
	.size	increment_4, .Lfunc_end1-increment_4
	.cfi_endproc

	.section	.text.increment_55,"ax",@progbits
	.globl	increment_55
	.prefalign	4, .Lfunc_end2, nop
	.type	increment_55,@function
increment_55:
	.cfi_startproc
	movq	47(%rdi), %rax
	movq	%rax, %rcx
	bswapq	%rcx
	incq	%rcx
	xorl	%edx, %edx
	cmpq	$-1, %rax
	sete	%dl
	bswapq	%rcx
	movq	%rcx, 47(%rdi)
	movq	39(%rdi), %rax
	bswapq	%rax
	addq	%rax, %rdx
	bswapq	%rdx
	movq	%rdx, 39(%rdi)
	movq	31(%rdi), %rax
	bswapq	%rax
	adcq	$0, %rax
	bswapq	%rax
	movq	%rax, 31(%rdi)
	movq	23(%rdi), %rax
	bswapq	%rax
	adcq	$0, %rax
	bswapq	%rax
	movq	%rax, 23(%rdi)
	movq	7(%rdi), %rax
	movq	15(%rdi), %rcx
	bswapq	%rcx
	adcq	$0, %rcx
	bswapq	%rcx
	bswapq	%rax
	adcq	$0, %rax
	movq	%rcx, 15(%rdi)
	bswapq	%rax
	movq	%rax, 7(%rdi)
	adcb	$0, 6(%rdi)
	adcb	$0, 5(%rdi)
	adcb	$0, 4(%rdi)
	adcb	$0, 3(%rdi)
	adcb	$0, 2(%rdi)
	adcb	$0, 1(%rdi)
	adcb	$0, (%rdi)
	retq
.Lfunc_end2:
	.size	increment_55, .Lfunc_end2-increment_55
	.cfi_endproc

	.section	.text.increment_be,"ax",@progbits
	.globl	increment_be
	.prefalign	4, .Lfunc_end3, nop
	.type	increment_be,@function
increment_be:
	.cfi_startproc
	movl	%esi, %ecx
	andl	$7, %ecx
	leaq	(%rdi,%rcx), %rax
	movabsq	$9223372036854775800, %r8
	andq	%rsi, %r8
	je	.LBB3_1
	addq	$-8, %rsi
	movq	%rsi, %r9
	shrq	$3, %r9
	je	.LBB3_3
	incq	%r9
	andq	$-2, %r9
	addq	%rcx, %rdi
	addq	$-8, %rdi
	movb	$1, %dl
	.p2align	4
.LBB3_16:
	movq	(%rdi,%r8), %r10
	bswapq	%r10
	movzbl	%dl, %edx
	addq	%r10, %rdx
	bswapq	%rdx
	movq	-8(%rdi,%r8), %r10
	movq	%rdx, (%rdi,%r8)
	bswapq	%r10
	adcq	$0, %r10
	bswapq	%r10
	movq	%r10, -8(%rdi,%r8)
	leaq	-16(%r8), %r8
	setb	%dl
	addq	$-2, %r9
	jne	.LBB3_16
	testb	$8, %sil
	jne	.LBB3_6
	jmp	.LBB3_5
.LBB3_1:
	movb	$1, %dl
.LBB3_6:
	testq	%rcx, %rcx
	jne	.LBB3_7
.LBB3_14:
	retq
.LBB3_3:
	movb	$1, %dl
.LBB3_5:
	movq	-8(%rax,%r8), %rsi
	bswapq	%rsi
	movzbl	%dl, %edi
	addq	%rsi, %rdi
	setb	%dl
	bswapq	%rdi
	movq	%rdi, -8(%rax,%r8)
	testq	%rcx, %rcx
	je	.LBB3_14
.LBB3_7:
	movzbl	-1(%rax), %esi
	addb	%sil, %dl
	movb	%dl, -1(%rax)
	cmpl	$1, %ecx
	je	.LBB3_14
	cmpb	%sil, %dl
	movzbl	-2(%rax), %edx
	movl	%edx, %esi
	adcb	$0, %sil
	movb	%sil, -2(%rax)
	cmpl	$2, %ecx
	je	.LBB3_14
	cmpb	%dl, %sil
	movzbl	-3(%rax), %edx
	movl	%edx, %esi
	adcb	$0, %sil
	movb	%sil, -3(%rax)
	cmpl	$3, %ecx
	je	.LBB3_14
	cmpb	%dl, %sil
	movzbl	-4(%rax), %edx
	movl	%edx, %esi
	adcb	$0, %sil
	movb	%sil, -4(%rax)
	cmpl	$4, %ecx
	je	.LBB3_14
	cmpb	%dl, %sil
	movzbl	-5(%rax), %edx
	movl	%edx, %esi
	adcb	$0, %sil
	movb	%sil, -5(%rax)
	cmpl	$5, %ecx
	je	.LBB3_14
	cmpb	%dl, %sil
	movzbl	-6(%rax), %edx
	movl	%edx, %esi
	adcb	$0, %sil
	movb	%sil, -6(%rax)
	cmpl	$6, %ecx
	je	.LBB3_14
	cmpb	%dl, %sil
	adcb	$0, -7(%rax)
	retq
.Lfunc_end3:
	.size	increment_be, .Lfunc_end3-increment_be
	.cfi_endproc

	.ident	"rustc version 1.100.1 (20ddd0171 2026-11-25)"
	.section	".note.GNU-stack","",@progbits
