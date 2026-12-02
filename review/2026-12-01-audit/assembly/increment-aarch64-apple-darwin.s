	.build_version macos, 11, 0
	.section	__TEXT,__text,regular,pure_instructions
	.globl	_increment_16
	.p2align	2
_increment_16:
	.cfi_startproc
	ldr	x8, [x0, #8]
	ldr	q0, [x0]
	cmn	x8, #1
	cset	w8, eq
	mov	w9, #1
	dup.2d	v1, x9
	rev64.16b	v0, v0
	mov.d	v1[0], x8
	add.2d	v0, v0, v1
	rev64.16b	v0, v0
	str	q0, [x0]
	ret
	.cfi_endproc

	.globl	_increment_4
	.p2align	2
_increment_4:
	.cfi_startproc
	ldrb	w8, [x0, #3]
	add	w8, w8, #1
	strb	w8, [x0, #3]
	ldrb	w9, [x0, #2]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0, #2]
	ldrb	w9, [x0, #1]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0, #1]
	ldrb	w9, [x0]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0]
	ret
	.cfi_endproc

	.globl	_increment_55
	.p2align	2
_increment_55:
	.cfi_startproc
	ldur	x8, [x0, #47]
	rev	x9, x8
	add	x9, x9, #1
	cmn	x8, #1
	cset	w8, eq
	rev	x9, x9
	stur	x9, [x0, #47]
	ldur	x9, [x0, #39]
	rev	x9, x9
	adds	x8, x9, x8
	rev	x8, x8
	stur	x8, [x0, #39]
	ldur	x8, [x0, #31]
	rev	x8, x8
	adcs	x8, x8, xzr
	rev	x8, x8
	stur	x8, [x0, #31]
	ldur	x8, [x0, #23]
	rev	x8, x8
	adcs	x8, x8, xzr
	rev	x8, x8
	stur	x8, [x0, #23]
	ldur	x8, [x0, #15]
	rev	x8, x8
	adcs	x8, x8, xzr
	rev	x8, x8
	stur	x8, [x0, #15]
	ldur	x8, [x0, #7]
	rev	x8, x8
	adcs	x8, x8, xzr
	rev	x8, x8
	stur	x8, [x0, #7]
	ldrb	w8, [x0, #6]
	cinc	w8, w8, hs
	strb	w8, [x0, #6]
	ldrb	w9, [x0, #5]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0, #5]
	ldrb	w9, [x0, #4]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0, #4]
	ldrb	w9, [x0, #3]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0, #3]
	ldrb	w9, [x0, #2]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0, #2]
	ldrb	w9, [x0, #1]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0, #1]
	ldrb	w9, [x0]
	add	w8, w9, w8, lsr #8
	strb	w8, [x0]
	ret
	.cfi_endproc

	.globl	_increment_be
	.p2align	2
_increment_be:
	.cfi_startproc
	and	x8, x1, #0x7
	ands	x11, x1, #0x7ffffffffffffff8
	b.eq	LBB3_5
	add	x9, x8, x0
	sub	x9, x9, #8
	mov	w10, #1
LBB3_2:
	ldr	x12, [x9, x11]
	rev	x12, x12
	adds	x12, x12, w10, uxtb
	cset	w10, hs
	rev	x12, x12
	str	x12, [x9, x11]
	sub	x11, x11, #8
	cbnz	x11, LBB3_2
	cbnz	x8, LBB3_6
LBB3_4:
	ret
LBB3_5:
	mov	w10, #1
	cbz	x8, LBB3_4
LBB3_6:
	add	x9, x0, x8
	ldurb	w11, [x9, #-1]
	add	w10, w11, w10
	sturb	w10, [x9, #-1]
	cmp	x8, #1
	b.eq	LBB3_4
	cmp	w11, w10, uxtb
	ldurb	w10, [x9, #-2]
	cinc	w11, w10, hi
	sturb	w11, [x9, #-2]
	cmp	x8, #2
	b.eq	LBB3_4
	cmp	w10, w11, uxtb
	ldurb	w10, [x9, #-3]
	cinc	w11, w10, hi
	sturb	w11, [x9, #-3]
	cmp	x8, #3
	b.eq	LBB3_4
	cmp	w10, w11, uxtb
	ldurb	w10, [x9, #-4]
	cinc	w11, w10, hi
	sturb	w11, [x9, #-4]
	cmp	x8, #4
	b.eq	LBB3_4
	cmp	w10, w11, uxtb
	ldurb	w10, [x9, #-5]
	cinc	w11, w10, hi
	sturb	w11, [x9, #-5]
	cmp	x8, #5
	b.eq	LBB3_4
	cmp	w10, w11, uxtb
	ldurb	w10, [x9, #-6]
	cinc	w11, w10, hi
	sturb	w11, [x9, #-6]
	cmp	x8, #6
	b.eq	LBB3_4
	cmp	w10, w11, uxtb
	ldurb	w8, [x9, #-7]
	cinc	w8, w8, hi
	sturb	w8, [x9, #-7]
	ret
	.cfi_endproc

.subsections_via_symbols
