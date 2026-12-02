	.file	"increment_probe.5c2a5734cc631ddc-cgu.0"
	.section	.text.increment_16,"ax",@progbits
	.globl	increment_16
	.p2align	2
	.type	increment_16,@function
increment_16:
	.cfi_startproc
	mov	w8, #1
	ldr	x9, [x0, #8]
	ldr	q1, [x0]
	dup	v0.2d, x8
	cmn	x9, #1
	rev64	v1.16b, v1.16b
	cset	w8, eq
	mov	v0.d[0], x8
	add	v0.2d, v1.2d, v0.2d
	rev64	v0.16b, v0.16b
	str	q0, [x0]
	ret
.Lfunc_end0:
	.size	increment_16, .Lfunc_end0-increment_16
	.cfi_endproc

	.section	.text.increment_4,"ax",@progbits
	.globl	increment_4
	.p2align	2
	.type	increment_4,@function
increment_4:
	.cfi_startproc
	ldrb	w8, [x0, #3]
	ldrb	w9, [x0, #2]
	ldrb	w10, [x0, #1]
	ldrb	w11, [x0]
	add	w8, w8, #1
	add	w9, w9, w8, lsr #8
	strb	w8, [x0, #3]
	add	w10, w10, w9, lsr #8
	strb	w9, [x0, #2]
	add	w8, w11, w10, lsr #8
	strb	w10, [x0, #1]
	strb	w8, [x0]
	ret
.Lfunc_end1:
	.size	increment_4, .Lfunc_end1-increment_4
	.cfi_endproc

	.section	.text.increment_55,"ax",@progbits
	.globl	increment_55
	.p2align	2
	.type	increment_55,@function
increment_55:
	.cfi_startproc
	ldur	x8, [x0, #47]
	ldur	x9, [x0, #39]
	ldur	x10, [x0, #31]
	ldur	x11, [x0, #23]
	ldur	x13, [x0, #15]
	rev	x12, x8
	cmn	x8, #1
	rev	x8, x9
	add	x9, x12, #1
	cset	w12, eq
	rev	x10, x10
	rev	x9, x9
	adds	x8, x8, x12
	ldrb	w12, [x0, #6]
	stur	x9, [x0, #47]
	rev	x8, x8
	adcs	x9, x10, xzr
	rev	x10, x11
	ldur	x11, [x0, #7]
	stur	x8, [x0, #39]
	adcs	x8, x10, xzr
	rev	x10, x13
	rev	x9, x9
	adcs	x10, x10, xzr
	rev	x11, x11
	ldrb	w13, [x0, #5]
	adcs	x11, x11, xzr
	stur	x9, [x0, #31]
	rev	x8, x8
	cinc	w9, w12, hs
	stur	x8, [x0, #23]
	rev	x8, x10
	add	w12, w13, w9, lsr #8
	ldrb	w13, [x0, #4]
	stur	x8, [x0, #15]
	rev	x8, x11
	strb	w9, [x0, #6]
	ldrb	w9, [x0, #1]
	add	w10, w13, w12, lsr #8
	ldrb	w13, [x0, #3]
	stur	x8, [x0, #7]
	strb	w12, [x0, #5]
	add	w11, w13, w10, lsr #8
	ldrb	w13, [x0, #2]
	strb	w10, [x0, #4]
	ldrb	w10, [x0]
	add	w8, w13, w11, lsr #8
	strb	w11, [x0, #3]
	add	w9, w9, w8, lsr #8
	strb	w8, [x0, #2]
	add	w8, w10, w9, lsr #8
	strb	w9, [x0, #1]
	strb	w8, [x0]
	ret
.Lfunc_end2:
	.size	increment_55, .Lfunc_end2-increment_55
	.cfi_endproc

	.section	.text.increment_be,"ax",@progbits
	.globl	increment_be
	.p2align	2
	.type	increment_be,@function
increment_be:
	.cfi_startproc
	ands	x11, x1, #0x7ffffffffffffff8
	and	x8, x1, #0x7
	b.eq	.LBB3_5
	add	x9, x8, x0
	mov	w10, #1
	sub	x9, x9, #8
.LBB3_2:
	mov	x12, x11
	ldr	x11, [x9, x11]
	rev	x11, x11
	adds	x10, x11, w10, uxtb
	sub	x11, x12, #8
	rev	x10, x10
	str	x10, [x9, x12]
	cset	w10, hs
	cbnz	x11, .LBB3_2
	cbnz	x8, .LBB3_6
.LBB3_4:
	ret
.LBB3_5:
	mov	w10, #1
	cbz	x8, .LBB3_4
.LBB3_6:
	add	x9, x0, x8
	cmp	x8, #1
	ldurb	w11, [x9, #-1]
	add	w12, w11, w10
	sturb	w12, [x9, #-1]
	b.eq	.LBB3_4
	ldurb	w10, [x9, #-2]
	cmp	w11, w12, uxtb
	cinc	w12, w10, hi
	cmp	x8, #2
	sturb	w12, [x9, #-2]
	b.eq	.LBB3_4
	ldurb	w11, [x9, #-3]
	cmp	w10, w12, uxtb
	cinc	w12, w11, hi
	cmp	x8, #3
	sturb	w12, [x9, #-3]
	b.eq	.LBB3_4
	ldurb	w10, [x9, #-4]
	cmp	w11, w12, uxtb
	cinc	w12, w10, hi
	cmp	x8, #4
	sturb	w12, [x9, #-4]
	b.eq	.LBB3_4
	ldurb	w11, [x9, #-5]
	cmp	w10, w12, uxtb
	cinc	w12, w11, hi
	cmp	x8, #5
	sturb	w12, [x9, #-5]
	b.eq	.LBB3_4
	ldurb	w10, [x9, #-6]
	cmp	w11, w12, uxtb
	cinc	w11, w10, hi
	cmp	x8, #6
	sturb	w11, [x9, #-6]
	b.eq	.LBB3_4
	ldurb	w8, [x9, #-7]
	cmp	w10, w11, uxtb
	cinc	w8, w8, hi
	sturb	w8, [x9, #-7]
	ret
.Lfunc_end3:
	.size	increment_be, .Lfunc_end3-increment_be
	.cfi_endproc

	.ident	"rustc version 1.100.1 (20ddd0171 2026-11-25)"
	.section	".note.GNU-stack","",@progbits
