	.file	"pyo_omvll_aot_fixture.c"
	.text
	.hidden	pyo_aot_tx_fixture              // -- Begin function pyo_aot_tx_fixture
	.globl	pyo_aot_tx_fixture
	.p2align	2
	.type	pyo_aot_tx_fixture,@function
pyo_aot_tx_fixture:                     // @pyo_aot_tx_fixture
	.cfi_startproc
// %bb.0:
	sub	sp, sp, #160
	.cfi_def_cfa_offset 160
	stp	x29, x30, [sp, #64]             // 16-byte Folded Spill
	stp	x28, x27, [sp, #80]             // 16-byte Folded Spill
	stp	x26, x25, [sp, #96]             // 16-byte Folded Spill
	stp	x24, x23, [sp, #112]            // 16-byte Folded Spill
	stp	x22, x21, [sp, #128]            // 16-byte Folded Spill
	stp	x20, x19, [sp, #144]            // 16-byte Folded Spill
	add	x29, sp, #64
	.cfi_def_cfa w29, 96
	.cfi_offset w19, -8
	.cfi_offset w20, -16
	.cfi_offset w21, -24
	.cfi_offset w22, -32
	.cfi_offset w23, -40
	.cfi_offset w24, -48
	.cfi_offset w25, -56
	.cfi_offset w26, -64
	.cfi_offset w27, -72
	.cfi_offset w28, -80
	.cfi_offset w30, -88
	.cfi_offset w29, -96
	sub	x8, x29, #16
	sub	x9, x29, #8
	mov	w20, w0
	stp	x9, x8, [x29, #-16]
	adrp	x8, .icall.shares1
	adrp	x9, .icall.shares2
	ldr	x8, [x8, :lo12:.icall.shares1]
	ldr	x9, [x9, :lo12:.icall.shares2]
	neg	w19, w0
	mov	x0, xzr
	sub	x8, x9, x8
	blr	x8
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	orr	w10, w0, w19
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w9, #35293                      // =0x89dd
	mov	w8, #38696                      // =0x9728
	sub	w12, w0, w20
	neg	w10, w10
	movk	w8, #2346, lsl #16
	movk	w9, #2915, lsl #16
	sub	w11, w20, #1
	stur	w8, [x29, #-16]
	eor	w8, w12, w10
	and	w10, w12, w10
	stur	w9, [x29, #-8]
	add	w9, w0, #1
	add	w8, w8, w10, lsl #1
	mvn	w10, w0
	orn	w11, w11, w0
	sub	w12, w9, w20
	add	w11, w12, w11
	neg	w12, w8
	add	w8, w9, w10, lsl #1
	orn	w9, w12, w11
	eor	w12, w12, w11
	ldur	w10, [x29, #-16]
	add	w9, w11, w9
	orr	w11, w8, w19
	ldur	w13, [x29, #-8]
	add	w12, w12, w9, lsl #1
	add	w11, w11, w0
	lsl	w9, w20, #1
	lsl	w11, w11, #1
	mov	w15, #-3                        // =0xfffffffd
	add	w13, w13, w10
	mvn	w10, w9
	add	w12, w12, #2
	stur	w13, [x29, #-20]
	sub	w15, w15, w11
	add	w10, w20, w10
	add	w14, w11, #2
	orr	w15, w12, w15
	eor	w16, w10, #0x1
	ubfiz	w17, w10, #1, #1
	mvn	w10, w20
	add	w11, w11, w15
	add	w15, w16, w9
	lsl	w16, w10, #1
	add	w4, w11, #3
	add	w15, w15, w17
	add	w11, w20, #1
	orr	w12, w12, w14
	orn	w14, w15, w0
	bic	w15, w15, w0
	add	w1, w11, w16
	lsl	w17, w0, #1
	add	w14, w15, w14
	add	w15, w1, #1
	add	w12, w12, #1
	bic	w3, w15, w1
	add	w14, w14, w17
	eon	w1, w1, w15
	lsl	w5, w3, #2
	add	w14, w14, #1
	eor	w2, w12, w4
	and	w12, w12, w4
	mvn	w3, w14
	orr	w4, w14, #0x1
	add	w1, w5, w1, lsl #1
	orr	w3, w3, #0x1
	add	w14, w14, w4
	add	w13, w14, w3
	mvn	w17, w17
	add	w12, w2, w12, lsl #1
	and	w14, w1, w15
	orr	w15, w15, w1
	add	w17, w0, w17
	add	w1, w15, w14
	add	w3, w13, #1
	mvn	w5, w8
	orr	w2, w17, w1
	add	w17, w17, w1
	eor	w14, w3, #0x1
	neg	w4, w2
	ubfiz	w15, w3, #1, #1
	and	w6, w9, #0x2
	eor	w3, w17, w4
	and	w17, w17, w4
	eor	w4, w20, #0x1
	add	w16, w16, w4
	add	w4, w8, w5, lsl #1
	neg	w2, w1
	add	w16, w16, w6
	mov	w6, #-2                         // =0xfffffffe
	bic	w7, w2, w0
	add	w4, w4, #1
	sub	w6, w6, w16
	orr	w2, w0, w2
	sub	w5, w0, w1
	add	w16, w16, w8
	orr	w4, w4, w6
	sub	w2, w5, w2
	add	w16, w16, w4
	add	w1, w0, w1
	lsl	w17, w17, #2
	add	w4, w7, w2
	add	w16, w16, #2
	neg	w2, w8
	add	w4, w1, w4, lsl #1
	mvn	w13, w12
	orn	w1, w2, w16
	add	w17, w17, w3, lsl #1
	eor	w3, w0, w11
	add	w1, w16, w1
	and	w11, w0, w11
	eor	w16, w16, w2
	lsl	w1, w1, #2
	add	w11, w3, w11, lsl #1
	orr	w17, w17, #0x1
	eor	w3, w17, w4
	and	w17, w17, w4
	add	w12, w13, w12, lsl #1
	add	w16, w1, w16, lsl #1
	mvn	w1, w11
	add	w17, w3, w17, lsl #1
	add	w11, w1, w11, lsl #1
	str	w12, [sp, #16]                  // 4-byte Folded Spill
	add	w12, w14, w15
	add	w13, w16, #4
	sub	w14, w17, #1
	add	w9, w20, w9
	lsl	w15, w11, #1
	orn	w14, w14, w13
	sub	w16, w16, w17
	add	w9, w9, w10, lsl #2
	add	w10, w16, w14
	eor	w11, w11, #0x2
	and	w14, w15, #0x4
	orr	w15, w0, w20
	stp	w0, w20, [sp, #20]              // 8-byte Folded Spill
	add	w11, w14, w11
	add	w9, w9, #3
	sub	w14, w15, w15, lsl #1
	orr	w8, w8, w9
	neg	w9, w11
	add	w15, w0, w20
	orr	w9, w8, w9
	and	w0, w14, w15
	sub	w1, w11, #1
	add	w9, w9, w8
	lsl	w0, w0, #1
	and	w8, w1, w8
	add	w9, w9, w11, lsl #1
	eor	w11, w14, w15
	eon	w14, w14, w15
	add	w11, w11, w0
	sub	w12, w12, #2
	add	w10, w10, #5
	sub	w8, w9, w8
	sub	w9, w14, w0
	str	w12, [sp, #12]                  // 4-byte Folded Spill
	add	w14, w8, w11
	neg	w15, w8
	neg	w12, w17
	eor	w16, w10, w17
	and	w10, w10, w17
	orr	w9, w9, w15
	neg	w15, w14
	add	w10, w16, w10, lsl #1
	add	w16, w17, w13
	sub	w14, w14, #1
	sub	w9, w15, w9
	orn	w12, w12, w13
	eor	w13, w14, w9
	and	w9, w14, w9
	add	w12, w16, w12
	sub	w8, w8, #1
	add	w9, w13, w9, lsl #1
	and	w13, w10, w12
	orr	w10, w10, w12
	orr	w8, w8, w11
	mov	w6, #8453                       // =0x2105
	add	w10, w10, w13
	mov	w7, #61304                      // =0xef78
	mov	w3, #13592                      // =0x3518
	str	w10, [sp, #28]                  // 4-byte Folded Spill
	and	w10, w9, w8
	orr	w8, w9, w8
	mov	w5, #46794                      // =0xb6ca
	mov	w1, #19876                      // =0x4da4
	mov	w17, #52666                     // =0xcdba
	mov	w23, #55376                     // =0xd850
	mov	w21, #46381                     // =0xb52d
	add	w8, w8, w10
	movk	w6, #5262, lsl #16
	mov	w24, #48                        // =0x30
	movk	w7, #30726, lsl #16
	mov	w30, #144                       // =0x90
	movk	w3, #4147, lsl #16
	mov	w4, #72                         // =0x48
	movk	w5, #64628, lsl #16
	mov	w0, #128                        // =0x80
	movk	w1, #26714, lsl #16
	mov	w2, #112                        // =0x70
	movk	w17, #15015, lsl #16
	mov	w20, #80                        // =0x50
	mov	w22, #56                        // =0x38
	mov	w28, #40                        // =0x28
	mov	w26, #32                        // =0x20
	movk	w23, #31487, lsl #16
	movk	w21, #975, lsl #16
	mov	w25, #120                       // =0x78
	adrp	x27, .Lindbr.block_addresses
	add	x27, x27, :lo12:.Lindbr.block_addresses
	mov	w19, #-1                        // =0xffffffff
	str	w8, [sp, #8]                    // 4-byte Folded Spill
                                        // implicit-def: $w8
                                        // kill: killed $w8
	b	.LBB0_2
.Ltmp0:                                 // Block address taken
.LBB0_1:                                //   in Loop: Header=BB0_2 Depth=1
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w12, #34                        // =0x22
	mov	w8, #8929                       // =0x22e1
	movk	w8, #25057, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #55999                      // =0xdabf
	movk	w8, #9336, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w8, [x29, #-20]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	stur	w22, [x29, #-16]
	eor	w9, w19, w8, lsl #1
	add	w10, w8, #1
	stur	w12, [x29, #-8]
	lsl	w11, w10, #1
	ldur	w12, [x29, #-16]
	ldur	w13, [x29, #-8]
	add	w9, w8, w9
	add	w10, w10, w9, lsl #1
	and	w14, w11, #0x2
	add	w12, w13, w12
	add	w11, w11, w14
	bic	w13, w8, w12
	mvn	w15, w10
	eor	w16, w10, #0x1
	add	w9, w9, w15
	add	w11, w11, w16
	add	w9, w11, w9, lsl #2
	eor	w11, w10, #0x7ffffffe
	sub	w11, w11, w14
	sub	w14, w8, w12
	orn	w8, w12, w8
	add	w10, w11, w10, lsl #1
	mov	w11, #2                         // =0x2
	add	w8, w14, w8
	movk	w11, #32768, lsl #16
	add	w8, w8, w13
	add	w9, w9, w11
	mvn	w11, w8
	orr	w9, w9, w12
	orr	w11, w11, #0x1
	add	w9, w10, w9
	orr	w10, w8, #0x1
	add	w8, w8, w9, lsl #1
	add	w9, w11, w10
	add	w8, w8, w9
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #25                         // =0x19
	add	w8, w8, #7
	stur	w9, [x29, #-16]
	mov	w9, #94                         // =0x5e
	stur	w9, [x29, #-8]
	mvn	w9, w8
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	add	w9, w8, w9, lsl #1
	add	w10, w11, w10
	add	w11, w9, #1
	and	w12, w11, w10
	orr	w11, w11, w10
	sub	w13, w8, w10
	eon	w14, w9, w11
	bic	w9, w11, w9
	add	w11, w13, w12, lsl #1
	add	w9, w14, w9, lsl #1
	and	w8, w8, w10
	add	w12, w11, w9
	orn	w13, w9, w11
	bic	w9, w11, w9
	add	w11, w12, w13
	add	w9, w11, w9
	add	w9, w9, #1
	and	w10, w9, w8
	orr	w8, w8, w9
	add	w8, w8, w10
	stur	w8, [x29, #-20]
.Ltmp1:                                 // Block address taken
.LBB0_2:                                // =>This Inner Loop Header: Depth=1
	ldur	w8, [x29, #-20]
	mov	w10, #136                       // =0x88
	cmp	w8, w6
	csel	x9, xzr, x24, eq
	cmp	w8, w7
	csel	x9, x30, x9, eq
	cmp	w8, w3
	csel	x9, x4, x9, eq
	cmp	w8, w5
	csel	x9, x0, x9, eq
	cmp	w8, w1
	csel	x9, x2, x9, eq
	cmp	w8, w17
	csel	x9, x10, x9, eq
	mov	w10, #65137                     // =0xfe71
	movk	w10, #34393, lsl #16
	cmp	w8, w10
	mov	w10, #24                        // =0x18
	csel	x9, x10, x9, eq
	mov	w10, #170                       // =0xaa
	movk	w10, #31991, lsl #16
	cmp	w8, w10
	mov	w10, #30744                     // =0x7818
	movk	w10, #58687, lsl #16
	csel	x9, x20, x9, eq
	cmp	w8, w10
	mov	w10, #34076                     // =0x851c
	movk	w10, #26551, lsl #16
	csel	x9, x22, x9, eq
	cmp	w8, w10
	mov	w10, #47751                     // =0xba87
	movk	w10, #25749, lsl #16
	csel	x9, x28, x9, eq
	cmp	w8, w10
	mov	w10, #53987                     // =0xd2e3
	movk	w10, #15483, lsl #16
	csel	x9, x26, x9, eq
	cmp	w8, w10
	mov	w10, #88                        // =0x58
	csel	x9, x10, x9, eq
	mov	w10, #25039                     // =0x61cf
	movk	w10, #16361, lsl #16
	cmp	w8, w10
	mov	w10, #104                       // =0x68
	csel	x9, x10, x9, eq
	mov	w10, #65054                     // =0xfe1e
	movk	w10, #2425, lsl #16
	cmp	w8, w10
	mov	w10, #64                        // =0x40
	csel	x9, x10, x9, eq
	cmp	w8, w23
	mov	w10, #8                         // =0x8
	csel	x9, x10, x9, eq
	cmp	w8, w21
	csel	x8, x25, x9, eq
	ldr	x8, [x27, x8]
	br	x8
.Ltmp2:                                 // Block address taken
.LBB0_3:                                //   in Loop: Header=BB0_2 Depth=1
	//APP

	ldr	x1, #-8

	blr	x1

	mov	x0, x1

	.byte	241
	.byte	255

	.byte	242
	.byte	162


	//NO_APP
	b	.LBB0_2
.Ltmp3:                                 // Block address taken
.LBB0_4:                                //   in Loop: Header=BB0_2 Depth=1
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #11025                      // =0x2b11
	movk	w8, #5657, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #42789                      // =0xa725
	movk	w8, #9826, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w8, [x29, #-20]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #7                          // =0x7
	stur	w9, [x29, #-16]
	ubfiz	w9, w8, #1, #1
	eor	w10, w8, #0x1
	add	w9, w9, w10
	mvn	w10, w8
	lsl	w9, w9, #1
	add	w9, w9, w10, lsl #2
	add	w10, w8, #1
	orr	w9, w9, #0x1
	eor	w11, w9, w10
	and	w9, w9, w10
	mov	w10, #83                        // =0x53
	stur	w10, [x29, #-8]
	add	w9, w11, w9, lsl #1
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	mvn	w12, w9
	add	w10, w11, w10
	neg	w11, w9
	add	w12, w12, w9, lsl #1
	add	w13, w10, #1
	and	w14, w10, w11
	orr	w11, w10, w11
	add	w9, w14, w9
	eor	w14, w12, w13
	and	w12, w12, w13
	add	w9, w11, w9, lsl #1
	add	w11, w14, w12, lsl #1
	sub	w8, w8, w10
	mvn	w10, w8
	sub	w9, w13, w9
	neg	w12, w11
	add	w8, w10, w8, lsl #1
	orr	w10, w9, w12
	ldur	w13, [x29, #-8]
	add	w10, w10, w11
	lsl	w12, w8, #1
	sub	w11, w11, #1
	lsl	w10, w10, #2
	eor	w9, w11, w9
	eor	w8, w8, #0x2
	and	w11, w12, #0x4
	add	w9, w10, w9, lsl #1
	ldur	w10, [x29, #-16]
	add	w8, w11, w8
	mov	w10, #87                        // =0x57
	stur	w10, [x29, #-16]
	mvn	w10, w8
	orr	w11, w9, #0x1
	mvn	w12, w9
	add	w8, w10, w8, lsl #1
	stur	w26, [x29, #-8]
	add	w10, w11, w12, lsl #1
	ldur	w12, [x29, #-16]
	ldur	w13, [x29, #-8]
	orr	w14, w8, w9
	add	w11, w11, w8
	and	w8, w10, w8
	mvn	w10, w14
	sub	w15, w14, w11
	add	w8, w9, w8
	add	w9, w11, w10
	sub	w10, w11, w14
	orr	w11, w8, w15
	orr	w8, w8, w9
	add	w9, w10, w11
	add	w10, w13, w12
	add	w8, w9, w8
	and	w9, w8, w10
	orn	w11, w8, w10
	mvn	w14, w8
	sub	w12, w8, w9, lsl #1
	add	w11, w11, w10
	add	w11, w11, w12
	add	w12, w8, #1
	add	w13, w11, #1
	and	w15, w13, w12
	orr	w13, w13, w12
	add	w12, w12, w14, lsl #1
	mvn	w14, w11
	lsl	w15, w15, #1
	add	w11, w8, w11
	add	w13, w13, w14
	orn	w14, w10, w12
	sub	w8, w8, w10
	sub	w10, w15, w11
	add	w11, w12, w14
	add	w8, w8, w9
	add	w9, w10, w13, lsl #1
	add	w8, w8, w11, lsl #1
	add	w8, w8, #2
	sub	w10, w9, #3
	add	w9, w9, w8
	orr	w11, w10, w8
	and	w8, w10, w8
	sub	w12, w9, #3
	neg	w11, w11
	sub	w9, w9, #2
	eor	w13, w12, w11
	and	w11, w12, w11
	sub	w8, w9, w8
	add	w11, w13, w11, lsl #1
	eor	w9, w11, w8
	and	w8, w11, w8
	add	w8, w9, w8, lsl #1
	mvn	w9, w8
	add	w8, w9, w8, lsl #1
	stur	w8, [x29, #-20]
	ldr	w8, [sp, #28]                   // 4-byte Folded Reload
	str	w8, [sp, #32]                   // 4-byte Folded Spill
	b	.LBB0_2
.Ltmp4:                                 // Block address taken
.LBB0_5:                                //   in Loop: Header=BB0_2 Depth=1
	//APP
	//NO_APP
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #57077                      // =0xdef5
	movk	w8, #3270, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #28290                      // =0x6e82
	movk	w8, #23443, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w8, [x29, #-20]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #54                         // =0x36
	stur	w9, [x29, #-16]
	mov	w9, #36                         // =0x24
	add	w12, w8, #1
	stur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	ldur	w10, [x29, #-8]
	ldur	w11, [x29, #-8]
	ldur	w11, [x29, #-16]
	mvn	w11, w8
	add	w9, w10, w9
	add	w10, w12, w11, lsl #1
	orr	w13, w9, w8
	eor	w11, w9, w8
	and	w15, w9, w8
	sub	w8, w8, w13
	add	w14, w9, #1
	orn	w9, w9, w10
	add	w10, w12, w10
	add	w8, w8, w11
	add	w9, w10, w9
	eor	w10, w8, w14
	and	w8, w8, w14
	add	w11, w13, w15
	neg	w12, w9
	add	w8, w10, w8, lsl #1
	mov	w10, #114                       // =0x72
	orr	w13, w11, w12
	bic	w12, w12, w11
	stur	w10, [x29, #-16]
	sub	w10, w11, w9
	add	w9, w11, w9
	sub	w10, w10, w13
	mov	w11, #5                         // =0x5
	mvn	w13, w8
	add	w10, w10, w12
	stur	w11, [x29, #-8]
	add	w12, w13, w8, lsl #1
	add	w9, w9, w10, lsl #1
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	neg	w13, w8
	neg	w14, w9
	add	w10, w11, w10
	sub	w11, w12, w9
	orr	w12, w12, w14
	ubfiz	w14, w10, #1, #1
	eor	w15, w10, #0xfffffffe
	neg	w12, w12
	sub	w9, w9, #1
	eor	w16, w11, w12
	sub	w14, w15, w14
	sub	w15, w11, w8
	add	w15, w15, w16, lsl #1
	mov	w16, #-6                        // =0xfffffffa
	sub	w8, w8, #1
	madd	w14, w10, w16, w14
	orr	w13, w9, w13
	and	w8, w9, w8
	add	w8, w8, w13
	add	w9, w15, w10, lsl #3
	add	w8, w14, w8
	add	w8, w9, w8
	and	w9, w11, w12
	add	w8, w8, #4
	add	w9, w8, w9, lsl #2
	lsl	w8, w8, #1
	eor	w9, w9, #0x2
	and	w8, w8, #0x4
	add	w8, w8, w9
	lsl	w9, w8, #1
	neg	w8, w8
	sub	w9, w9, #1
	eor	w10, w9, w8
	and	w8, w9, w8
	add	w8, w10, w8, lsl #1
	b	.LBB0_14
.Ltmp5:                                 // Block address taken
.LBB0_6:                                //   in Loop: Header=BB0_2 Depth=1
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w15, #-2                        // =0xfffffffe
	mov	w8, #27097                      // =0x69d9
	movk	w8, #5383, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #26717                      // =0x685d
	movk	w8, #10100, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w8, [x29, #-20]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #67                         // =0x43
	stur	w9, [x29, #-16]
	mov	w9, #23                         // =0x17
	add	w11, w8, #1
	stur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	ldur	w10, [x29, #-8]
	add	w9, w10, w9
	mvn	w10, w8
	orn	w12, w9, w8
	add	w10, w11, w10, lsl #1
	add	w11, w12, w11
	orr	w12, w9, w8
	neg	w13, w11
	orr	w10, w9, w10
	eor	w14, w12, w13
	and	w13, w12, w13
	add	w10, w10, w8
	add	w13, w14, w13, lsl #1
	add	w14, w10, #1
	sub	w15, w15, w10
	eor	w8, w9, w8
	orn	w14, w14, w13
	add	w10, w10, w13
	and	w9, w13, w15
	add	w10, w10, w14
	add	w8, w11, w8
	add	w11, w12, w11
	add	w9, w10, w9
	mvn	w10, w8
	add	w8, w11, w8
	add	w11, w9, #2
	add	w8, w8, w10, lsl #1
	add	w9, w9, #3
	mvn	w10, w11
	ldur	w12, [x29, #-8]
	ldur	w12, [x29, #-16]
	add	w10, w9, w10, lsl #1
	add	w8, w8, #1
	mov	w14, #83                        // =0x53
	mvn	w12, w8
	stur	w14, [x29, #-16]
	orn	w10, w10, w8
	add	w8, w8, w12, lsl #1
	and	w13, w10, w9
	eor	w9, w10, w9
	lsl	w12, w13, #2
	mov	w13, #36                        // =0x24
	add	w8, w8, #1
	stur	w13, [x29, #-8]
	orr	w13, w11, w8
	and	w8, w11, w8
	ldur	w10, [x29, #-16]
	add	w9, w12, w9, lsl #1
	ldur	w12, [x29, #-8]
	sub	w8, w13, w8
	orr	w9, w9, #0x1
	add	w10, w12, w10
	eor	w11, w9, w8
	and	w8, w9, w8
	mvn	w9, w10
	lsl	w12, w10, #1
	eor	w13, w10, #0x1
	add	w8, w11, w8, lsl #1
	add	w9, w13, w9, lsl #1
	and	w11, w12, #0x2
	neg	w13, w8
	add	w9, w9, w11
	orr	w9, w9, w13
	eor	w11, w9, w8
	and	w9, w9, w8
	add	w9, w11, w9, lsl #1
	add	w11, w10, #1
	eor	w14, w9, w11
	and	w9, w9, w11
	mvn	w11, w8
	add	w9, w14, w9, lsl #1
	add	w11, w11, w8, lsl #1
	orr	w14, w10, w13
	add	w8, w8, w14
	and	w13, w10, w13
	mvn	w14, w9
	lsl	w9, w9, #1
	add	w8, w8, w11
	ubfiz	w15, w14, #1, #1
	add	w8, w8, w13, lsl #1
	and	w16, w11, w10
	add	w13, w9, w14
	bic	w10, w11, w10
	eor	w11, w13, #0xfffffffe
	sub	w9, w9, w15
	sub	w8, w12, w8
	add	w10, w10, w16
	add	w9, w11, w9
	add	w8, w8, w10
	add	w9, w9, #1
	sub	w8, w8, w9
	add	w8, w8, w9, lsl #1
	mvn	w9, w8
	add	w8, w9, w8, lsl #1
	stur	w8, [x29, #-20]
	ldr	w8, [sp, #8]                    // 4-byte Folded Reload
	str	w8, [sp, #32]                   // 4-byte Folded Spill
	b	.LBB0_2
.Ltmp6:                                 // Block address taken
.LBB0_7:                                //   in Loop: Header=BB0_2 Depth=1
	adrp	x8, .icall.shares1+8
	adrp	x9, .icall.shares2+8
	ldr	x8, [x8, :lo12:.icall.shares1+8]
	ldr	x9, [x9, :lo12:.icall.shares2+8]
	sub	x8, x9, x8
	blr	x8
	ldur	x8, [x29, #-16]
	ldur	x8, [x29, #-8]
	mvn	x10, x0
	ldur	x8, [x29, #-16]
	ldur	w8, [x29, #-8]
	orr	x11, x0, #0x1
	ldur	w8, [x29, #-16]
	orr	x12, x10, #0x1
	mov	w19, #39                        // =0x27
	mov	w8, #12533                      // =0x30f5
	mov	w23, #-1                        // =0xffffffff
	mov	w5, #46794                      // =0xb6ca
	movk	w8, #8632, lsl #16
	mov	w7, #61304                      // =0xef78
	mov	w6, #8453                       // =0x2105
	stur	w8, [x29, #-16]
	mov	w8, #12301                      // =0x300d
	movk	w5, #64628, lsl #16
	movk	w8, #7729, lsl #16
	mov	w30, #144                       // =0x90
	movk	w7, #30726, lsl #16
	stur	w8, [x29, #-8]
	movk	w6, #5262, lsl #16
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	sub	x9, x0, x11
	add	x11, x12, x0
	stur	w8, [x29, #-24]
	mov	x12, #-1                        // =0xffffffffffffffff
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	eor	x11, x12, x11, lsl #1
	mov	w8, #8573                       // =0x217d
	mov	w12, #4990                      // =0x137e
	movk	w8, #2579, lsl #16
	movk	w12, #1568, lsl #16
	add	x11, x11, x0, lsl #1
	stur	w8, [x29, #-16]
	add	x8, x0, x10, lsl #1
	orr	x10, x10, #0xfffffffffffffffe
	stur	w12, [x29, #-8]
	add	x12, x0, #2
	ldur	w13, [x29, #-16]
	ldur	w14, [x29, #-8]
	and	x10, x12, x10
	add	x10, x9, x10
	add	x8, x8, #1
	add	w12, w14, w13
	mov	w14, #12                        // =0xc
	orr	x8, x8, #0x1
	stur	w12, [x29, #-28]
	add	x8, x11, x8
	ldur	w13, [x29, #-24]
	ldur	w9, [x29, #-28]
	ldur	w12, [x29, #-8]
	ldur	w12, [x29, #-16]
	mvn	x11, x8
	sub	x16, x10, x8
	mov	w12, #78                        // =0x4e
	add	x11, x10, x11
	mvn	w1, w9
	stur	w12, [x29, #-16]
	orn	x12, x10, x8
	orn	x8, x8, x10
	stur	w14, [x29, #-8]
	neg	x12, x12
	add	x10, x16, x8, lsl #1
	ldur	w14, [x29, #-16]
	ldur	w15, [x29, #-8]
	and	x17, x11, x12
	eor	x8, x11, x12
	lsl	x17, x17, #2
	add	w2, w9, #1
	add	w14, w15, w14
	add	x3, x10, #1
	and	w11, w14, w13
	orr	w13, w14, w13
	add	x12, x17, x8, lsl #1
	sub	w14, w11, #1
	sub	w17, w13, w11
	mov	x8, #-2                         // =0xfffffffffffffffe
	orn	w15, w14, w13
	sub	w16, w14, w13
	and	w14, w13, w14
	sub	w15, w16, w15
	sub	w11, w14, w11
	sub	w13, w14, w13
	and	w14, w15, w17
	eor	w16, w11, w13
	and	w11, w11, w13
	lsl	w13, w14, #2
	ldur	w14, [x29, #-8]
	ldur	w14, [x29, #-16]
	stur	w20, [x29, #-16]
	eor	w14, w15, w17
	add	w11, w16, w11, lsl #1
	stur	w19, [x29, #-8]
	add	w13, w13, w14, lsl #1
	mov	w17, #13                        // =0xd
	ldur	w14, [x29, #-16]
	ldur	w15, [x29, #-8]
	ldur	w16, [x29, #-8]
	ldur	w16, [x29, #-16]
	sub	x8, x8, x10
	mov	w16, #77                        // =0x4d
	add	w14, w15, w14
	orr	x8, x8, x12
	stur	w16, [x29, #-16]
	orn	w16, w13, w11
	stur	w17, [x29, #-8]
	bic	w17, w11, w13
	add	w11, w11, w13
	ldur	w13, [x29, #-16]
	ldur	w0, [x29, #-8]
	add	w11, w11, w17
	add	w17, w2, w1, lsl #1
	add	w16, w11, w16
	add	w13, w0, w13
	add	w16, w16, #1
	neg	w15, w13
	orr	w0, w13, w17
	orn	w11, w13, w17
	and	w1, w9, w15
	and	w4, w0, w2
	add	w17, w17, w11
	add	w1, w4, w1
	eor	w15, w9, w15
	eor	w0, w0, w2
	add	w17, w17, w1
	add	w1, w13, #1
	orr	w13, w13, w9
	eor	w2, w1, w9
	mvn	w13, w13
	add	w15, w15, w0
	and	w9, w1, w9
	add	w13, w2, w13
	add	w15, w15, w17, lsl #1
	add	w13, w13, w9, lsl #1
	mvn	w0, w16
	and	x11, x3, x12
	mvn	w3, w14
	add	x9, x12, x10, lsl #1
	add	w10, w16, w0, lsl #1
	add	w0, w15, #2
	sub	w1, w13, #1
	add	w14, w14, w3, lsl #1
	and	w1, w0, w1
	add	w4, w10, #1
	add	x8, x9, x8
	mvn	w1, w1
	eon	w17, w14, w16
	bic	w2, w16, w14
	add	w15, w15, w1
	neg	w1, w13
	add	w12, w14, #1
	add	w10, w17, w2, lsl #1
	sub	w2, w3, w16
	bic	w1, w1, w0
	and	w3, w0, w13
	orr	w17, w4, w12
	lsl	w15, w15, #1
	and	w12, w16, w12
	eor	w13, w0, w13
	orr	w16, w1, w3
	add	w16, w13, w16, lsl #1
	add	w15, w15, #6
	ldur	w1, [x29, #-8]
	ldur	w1, [x29, #-16]
	stur	w20, [x29, #-16]
	eon	w0, w14, w12
	stur	w19, [x29, #-8]
	bic	w12, w12, w14
	and	w14, w16, w15
	orr	w15, w16, w15
	ldur	w16, [x29, #-16]
	ldur	w1, [x29, #-8]
	add	w14, w15, w14
	add	w12, w0, w12, lsl #1
	ubfiz	w13, w13, #1, #1
	add	w15, w1, w16
	mvn	w16, w14
	eor	w0, w23, w14, lsl #1
	sub	w17, w2, w17
	lsl	w1, w16, #1
	eor	w2, w14, #0x1
	bic	w16, w16, w15
	and	w3, w14, w15
	add	w13, w2, w13
	bic	w2, w14, w15
	add	w16, w16, w0
	eor	w0, w23, w15, lsl #1
	add	w2, w2, w3
	add	w13, w13, w1
	add	w1, w14, w1
	add	w0, w15, w0
	add	w16, w16, w2
	add	w1, w1, #1
	eor	w2, w13, w0
	orn	w0, w0, w13
	add	w13, w16, w13
	add	w0, w0, w2
	add	w13, w13, w1
	sub	w10, w10, #1
	mvn	w2, w12
	lsl	w12, w12, #1
	mvn	w1, w1
	add	w14, w14, w15
	add	w13, w13, w0
	mov	w15, #-3                        // =0xfffffffd
	eor	w16, w17, w10
	orn	w15, w15, w2, lsl #1
	add	w14, w14, w1
	add	w13, w13, #2
	add	w9, w16, w12
	and	w10, w17, w10
	add	w14, w13, w14, lsl #1
	add	w9, w15, w9
	add	w12, w12, w2
	add	w9, w9, w10, lsl #1
	and	w10, w13, #0x1
	sub	x8, x8, x11
	orr	w13, w14, #0x1
	eor	w11, w12, #0xfffffffe
	cmn	x8, #3
	add	w10, w13, w10
	add	w9, w11, w9
	mov	w23, #55376                     // =0xd850
	add	w10, w10, #2
	mov	w3, #13592                      // =0x3518
	mov	w1, #19876                      // =0x4da4
	mov	w17, #52666                     // =0xcdba
	csinc	w8, w10, w9, eq
	mov	w4, #72                         // =0x48
	mov	w19, #-1                        // =0xffffffff
	movk	w23, #31487, lsl #16
	movk	w3, #4147, lsl #16
	mov	w0, #128                        // =0x80
	movk	w1, #26714, lsl #16
	movk	w17, #15015, lsl #16
	mov	w2, #112                        // =0x70
	stur	w8, [x29, #-20]
	b	.LBB0_2
.Ltmp7:                                 // Block address taken
.LBB0_8:                                //   in Loop: Header=BB0_2 Depth=1
	//APP
	//NO_APP
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #26079                      // =0x65df
	movk	w8, #11408, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #59288                      // =0xe798
	movk	w8, #15305, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w8, [x29, #-20]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #38                         // =0x26
	stur	w9, [x29, #-16]
	mov	w9, #52                         // =0x34
	lsl	w11, w8, #1
	stur	w9, [x29, #-8]
	mvn	w12, w8
	ldur	w9, [x29, #-16]
	ldur	w10, [x29, #-8]
	add	w14, w8, w11
	mvn	w11, w11
	add	w9, w10, w9
	add	w10, w8, w12, lsl #1
	add	w12, w14, w12, lsl #2
	add	w13, w9, #1
	bic	w15, w8, w9
	eor	w14, w13, w8
	and	w13, w13, w8
	add	w8, w8, w15
	add	w13, w14, w13, lsl #1
	add	w8, w8, w11
	add	w11, w12, #3
	add	w8, w8, #1
	orr	w9, w9, w11
	eor	w11, w13, w8
	sub	w9, w10, w9
	and	w8, w13, w8
	add	w9, w9, w11
	ldur	w10, [x29, #-8]
	ldur	w10, [x29, #-16]
	add	w8, w9, w8, lsl #1
	mov	w10, #69                        // =0x45
	mov	w11, #50                        // =0x32
	stur	w10, [x29, #-16]
	add	w9, w8, #1
	neg	w8, w8
	stur	w11, [x29, #-8]
	orr	w10, w9, #0x1
	orr	w8, w8, #0x1
	add	w9, w10, w9
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	add	w8, w8, w9
	sub	w8, w8, #3
	add	w9, w11, w10
	orr	w10, w8, w9
	add	w11, w8, w9
	bic	w14, w8, w9
	sub	w10, w10, w10, lsl #1
	add	w13, w11, #1
	and	w9, w8, w9
	sub	w8, w14, w8
	add	w9, w11, w9
	orn	w12, w10, w11
	bic	w15, w10, w11
	sub	w10, w13, w10
	add	w12, w13, w12
	add	w8, w9, w8, lsl #1
	add	w12, w15, w12
	add	w10, w10, w12, lsl #1
	neg	w9, w10
	sub	w11, w10, #1
	orr	w9, w8, w9
	orr	w8, w11, w8
	add	w9, w9, w10
	orn	w10, w8, w9
	orr	w8, w9, w8
	add	w10, w9, w10
	add	w8, w10, w8
	add	w8, w8, #1
	stur	w8, [x29, #-20]
	b	.LBB0_2
.Ltmp8:                                 // Block address taken
.LBB0_9:                                //   in Loop: Header=BB0_2 Depth=1
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w16, #54                        // =0x36
	mov	w8, #1                          // =0x1
	mov	w5, #-3                         // =0xfffffffd
	stur	w8, [x29, #-16]
	mov	w8, #6                          // =0x6
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	ldur	w10, [x29, #-8]
	ldur	w10, [x29, #-16]
	mov	w10, #15279                     // =0x3baf
	add	w8, w9, w8
	movk	w10, #25077, lsl #16
	stur	w10, [x29, #-16]
	mov	w10, #50362                     // =0xc4ba
	movk	w10, #6913, lsl #16
	stur	w10, [x29, #-8]
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	add	w10, w11, w10
	stur	w10, [x29, #-24]
	ldur	w10, [x29, #-8]
	ldur	w10, [x29, #-16]
	mov	w10, #24622                     // =0x602e
	movk	w10, #25856, lsl #16
	stur	w10, [x29, #-16]
	mov	w10, #9425                      // =0x24d1
	movk	w10, #695, lsl #16
	stur	w10, [x29, #-8]
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	add	w10, w11, w10
	stur	w10, [x29, #-28]
	ldur	w11, [x29, #-24]
	ldur	w10, [x29, #-28]
	ldur	w12, [x29, #-8]
	ldur	w12, [x29, #-16]
	stur	w20, [x29, #-16]
	mov	w12, #10                        // =0xa
	stur	w12, [x29, #-8]
	ldur	w12, [x29, #-16]
	ldur	w13, [x29, #-8]
	ldur	w14, [x29, #-8]
	ldur	w14, [x29, #-16]
	mvn	w14, w11
	add	w12, w13, w12
	mov	w13, #65                        // =0x41
	stur	w13, [x29, #-16]
	add	w15, w11, w14, lsl #1
	sub	w1, w12, #1
	stur	w16, [x29, #-8]
	neg	w16, w12
	add	w13, w11, #1
	ldur	w17, [x29, #-16]
	ldur	w0, [x29, #-8]
	orr	w2, w11, w16
	orn	w16, w16, w11
	add	w15, w15, w11, lsl #1
	ldur	w3, [x29, #-8]
	sub	w14, w14, w16
	mov	w16, #74                        // =0x4a
	ldur	w3, [x29, #-16]
	stur	w16, [x29, #-16]
	add	w16, w17, w0
	mov	w0, #16                         // =0x10
	bic	w11, w1, w11
	stur	w0, [x29, #-8]
	sub	w0, w5, w15
	sub	w11, w11, w12
	mov	w3, #-4                         // =0xfffffffc
	ubfiz	w4, w0, #1, #1
	sub	w15, w3, w15, lsl #1
	eor	w3, w14, w2
	and	w14, w14, w2
	and	w2, w11, w13
	eor	w0, w0, #0x1
	eor	w11, w11, w13
	add	w0, w4, w0
	lsl	w2, w2, #2
	add	w13, w3, w14, lsl #1
	sub	w14, w0, w15
	sub	w15, w15, w0
	ldur	w1, [x29, #-16]
	add	w11, w2, w11, lsl #1
	orr	w12, w14, w12
	ldur	w4, [x29, #-8]
	add	w12, w15, w12
	sub	w14, w16, #1
	add	w17, w10, #1
	and	w15, w11, w13
	orr	w11, w13, w11
	lsl	w12, w12, #1
	add	w11, w11, w15
	add	w16, w4, w1
	eor	w13, w14, #0xfffffffe
	ubfiz	w14, w14, #1, #1
	mvn	w0, w11
	orn	w11, w11, w12
	orn	w15, w16, w10
	bic	w0, w0, w12
	add	w12, w11, w12
	orr	w1, w10, w16
	sub	w11, w13, w14
	neg	w13, w0
	add	w12, w12, #1
	add	w14, w15, w17
	neg	w15, w11
	eor	w0, w12, w13
	and	w12, w12, w13
	mvn	w13, w10
	add	w14, w14, w1
	add	w12, w0, w12, lsl #1
	add	w17, w17, w13, lsl #1
	and	w0, w14, #0x1
	mvn	w2, w14
	sub	w13, w11, #1
	orr	w2, w2, #0xfffffffe
	add	w14, w14, w0
	orn	w3, w16, w17
	add	w14, w14, w2
	eor	w2, w19, w16, lsl #1
	add	w16, w16, #1
	add	w17, w16, w17
	eor	w4, w16, w10
	and	w10, w16, w10
	add	w17, w17, w2
	add	w10, w4, w10, lsl #1
	add	w14, w14, #2
	add	w17, w17, w3
	neg	w16, w12
	sub	w0, w12, #1
	orn	w3, w17, w14
	sub	w4, w1, w10
	orr	w15, w15, w16
	add	w3, w14, w3
	orr	w14, w14, w17
	lsl	w17, w4, #1
	neg	w2, w12
	and	w0, w13, w0
	add	w14, w3, w14
	sub	w15, w2, w15
	sub	w10, w10, w1
	add	w1, w17, #2
	mvn	w2, w4
	add	w10, w10, w17
	sub	w17, w0, w11
	add	w0, w1, w2
	sub	w1, w4, w1
	add	w14, w14, #1
	add	w3, w10, #1
	bic	w10, w1, w14
	add	w0, w0, w14
	eor	w2, w17, w15
	and	w15, w17, w15
	add	w17, w0, w10
	orn	w0, w3, w14
	add	w10, w2, w15, lsl #1
	lsl	w17, w17, #1
	add	w15, w0, w14
	mvn	w11, w11
	orr	w14, w14, w3
	mvn	w15, w15
	add	w11, w11, w12
	orr	w13, w13, w16
	add	w12, w14, w15
	sub	w14, w5, w17
	add	w17, w17, #2
	and	w14, w14, w12
	mvn	w15, w11
	and	w16, w17, w12
	add	w14, w14, w17
	sub	w13, w15, w13
	ldur	w15, [x29, #-8]
	add	w14, w14, w16
	ldur	w15, [x29, #-16]
	eor	w16, w13, w11
	lsl	w15, w14, #1
	and	w11, w13, w11
	mov	w13, #63                        // =0x3f
	stur	w22, [x29, #-16]
	ubfiz	w12, w12, #1, #1
	lsl	w11, w11, #2
	stur	w13, [x29, #-8]
	mvn	w13, w14
	add	w17, w14, w15
	ldur	w0, [x29, #-16]
	ldur	w1, [x29, #-8]
	add	w17, w17, w13, lsl #2
	sub	w12, w15, w12
	eor	w15, w14, #0xfffffffe
	add	w11, w11, w16, lsl #1
	add	w0, w1, w0
	add	w17, w17, #3
	add	w12, w12, w15
	orr	w15, w17, w0
	add	w12, w12, #3
	orr	w11, w11, #0x1
	bic	w16, w12, w15
	sub	w17, w15, w12
	and	w12, w15, w12
	orr	w12, w16, w12
	orr	w15, w14, w0
	orn	w16, w0, w14
	sub	w13, w13, w16
	add	w14, w14, w0
	neg	w16, w15
	add	w12, w17, w12, lsl #1
	and	w17, w13, w15
	and	w0, w14, w16
	eor	w13, w13, w15
	eor	w14, w14, w16
	add	w15, w0, w17
	add	w13, w14, w13
	mvn	w14, w12
	add	w16, w12, #1
	add	w13, w13, w15, lsl #1
	add	w14, w16, w14, lsl #1
	eor	w15, w11, w10
	and	w10, w11, w10
	mov	w3, #13592                      // =0x3518
	mov	w5, #46794                      // =0xb6ca
	add	w10, w15, w10, lsl #1
	orr	w11, w14, w13
	orr	w12, w12, w13
	add	w11, w16, w11
	add	w12, w12, #1
	mov	w1, #19876                      // =0x4da4
	mvn	w13, w10
	eor	w14, w11, w12
	and	w11, w11, w12
	lsl	w12, w13, #1
	add	w11, w14, w11, lsl #1
	mov	w17, #52666                     // =0xcdba
	mov	w4, #72                         // =0x48
	mov	w2, #112                        // =0x70
	movk	w3, #4147, lsl #16
	sub	w12, w12, w10
	mvn	w13, w11
	movk	w5, #64628, lsl #16
	add	w9, w12, w10, lsl #2
	add	w10, w13, w11, lsl #1
	ldr	w11, [sp, #24]                  // 4-byte Folded Reload
	movk	w1, #26714, lsl #16
	movk	w17, #15015, lsl #16
	mov	w0, #128                        // =0x80
	cmp	w11, w8
	csel	w8, w9, w10, gt
	stur	w8, [x29, #-20]
	b	.LBB0_2
.Ltmp9:                                 // Block address taken
.LBB0_10:                               //   in Loop: Header=BB0_2 Depth=1
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w23, #-1                        // =0xffffffff
	mov	w8, #32376                      // =0x7e78
	mov	w16, #20                        // =0x14
	mov	w0, #70                         // =0x46
	movk	w8, #5145, lsl #16
	mov	w19, #-1                        // =0xffffffff
	stur	w8, [x29, #-16]
	mov	w8, #28899                      // =0x70e3
	movk	w8, #25581, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-24]
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #8420                       // =0x20e4
	movk	w8, #52273, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #38181                      // =0x9525
	movk	w8, #12355, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-28]
	ldur	w11, [x29, #-24]
	ldur	w8, [x29, #-28]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #83                         // =0x53
	mvn	w14, w11
	add	w15, w11, #1
	stur	w9, [x29, #-16]
	mov	w9, #7                          // =0x7
	stur	w9, [x29, #-8]
	ldur	w12, [x29, #-16]
	ldur	w13, [x29, #-8]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #54                         // =0x36
	add	w12, w13, w12
	add	w13, w15, w14, lsl #1
	stur	w9, [x29, #-16]
	mov	w9, #65                         // =0x41
	add	w15, w15, w12
	stur	w9, [x29, #-8]
	orn	w17, w12, w11
	and	w13, w12, w13
	ldur	w9, [x29, #-16]
	ldur	w10, [x29, #-8]
	ldur	w14, [x29, #-8]
	ldur	w14, [x29, #-16]
	stur	w16, [x29, #-16]
	add	w16, w12, #1
	eor	w14, w23, w12, lsl #1
	stur	w0, [x29, #-8]
	orr	w0, w12, w11
	eor	w1, w16, w11
	and	w11, w16, w11
	sub	w16, w12, w17
	add	w14, w15, w14
	sub	w11, w11, w0
	add	w15, w16, w1
	add	w13, w14, w13
	add	w11, w15, w11, lsl #1
	ldur	w17, [x29, #-16]
	and	w15, w13, w12
	orr	w12, w13, w12
	ldur	w16, [x29, #-8]
	add	w12, w12, w15
	mov	w15, #2                         // =0x2
	mvn	w14, w8
	sub	w15, w15, w11
	add	w13, w16, w17
	sub	w16, w11, #3
	sub	w11, w12, w11
	orr	w17, w12, w15
	orn	w16, w16, w12
	add	w0, w11, #2
	neg	w17, w17
	and	w12, w12, w15
	add	w11, w11, w16
	and	w15, w0, w17
	neg	w12, w12
	add	w11, w11, #3
	lsl	w15, w15, #2
	eor	w16, w0, w17
	eor	w17, w11, w12
	and	w11, w11, w12
	mvn	w12, w13
	add	w11, w17, w11, lsl #1
	add	w15, w15, w16, lsl #1
	lsl	w16, w8, #1
	eor	w17, w8, #0xfffffffe
	lsl	w14, w14, #1
	add	w0, w13, w12, lsl #1
	and	w1, w11, w15
	orr	w11, w11, w15
	add	w17, w16, w17
	add	w11, w11, w1
	eor	w1, w8, #0x1
	and	w16, w16, #0x2
	add	w1, w16, w1
	sub	w16, w17, w16
	add	w9, w10, w9
	add	w10, w1, w14
	add	w13, w16, w13
	eon	w15, w0, w8
	bic	w2, w8, w0
	orn	w12, w12, w10
	add	w10, w10, w13
	add	w15, w15, w2, lsl #1
	add	w10, w10, w12
	add	w8, w8, w14
	add	w10, w10, #3
	add	w12, w0, #1
	add	w8, w8, #1
	mvn	w16, w15
	sub	w10, w10, w10, lsl #1
	orr	w8, w12, w8
	add	w13, w16, w15, lsl #1
	ldur	w12, [x29, #-8]
	ldur	w12, [x29, #-16]
	mov	w12, #66                        // =0x42
	add	w8, w10, w8
	mov	w10, #53                        // =0x35
	eor	w14, w13, #0x2
	stur	w12, [x29, #-16]
	lsl	w12, w13, #1
	stur	w10, [x29, #-8]
	add	w8, w8, w14
	lsl	w15, w9, #1
	ldur	w10, [x29, #-16]
	ldur	w13, [x29, #-8]
	sub	w8, w8, #3
	and	w12, w12, #0x4
	lsl	w16, w8, #1
	mvn	w14, w9
	add	w10, w13, w10
	add	w8, w8, w12
	eor	w13, w9, #0x1
	eor	w12, w23, w10, lsl #1
	eor	w8, w8, #0x2
	and	w16, w16, #0x4
	add	w8, w16, w8
	add	w13, w13, w15
	and	w15, w15, #0x2
	add	w12, w10, w12
	neg	w17, w8
	add	w13, w13, w14, lsl #2
	neg	w16, w12
	mvn	w14, w8
	add	w0, w8, w12
	orr	w16, w17, w16
	add	w14, w14, w8, lsl #1
	add	w8, w10, w8
	add	w16, w0, w16
	mov	w0, #2147483646                 // =0x7ffffffe
	add	w13, w13, w15
	sub	w10, w0, w10
	add	w13, w13, #2
	orn	w0, w9, w11
	and	w10, w10, w17
	eor	w17, w14, w12
	and	w12, w14, w12
	sub	w16, w17, w16, lsl #1
	add	w8, w8, w10
	sub	w14, w11, w9
	lsl	w8, w8, #1
	and	w13, w11, w13
	orr	w17, w11, w9
	add	w12, w16, w12, lsl #1
	and	w16, w11, w9
	bic	w10, w9, w11
	add	w8, w8, #2
	add	w14, w14, w16
	add	w9, w13, w9
	bic	w15, w12, w8
	add	w16, w12, w8
	orn	w8, w8, w12
	add	w12, w16, w15
	add	w10, w14, w10, lsl #1
	add	w11, w11, w0
	add	w8, w12, w8
	lsl	w12, w9, #1
	add	w11, w11, w17
	add	w8, w8, #1
	eor	w9, w9, #0xfffffffe
	mvn	w14, w10
	eor	w13, w23, w8, lsl #1
	add	w10, w11, w10
	and	w11, w12, #0x2
	add	w9, w12, w9
	add	w10, w10, w14, lsl #1
	mov	w1, #19876                      // =0x4da4
	add	w12, w13, w8, lsl #2
	sub	w9, w9, w11
	add	w8, w8, w13
	add	w9, w9, #3
	mov	w17, #52666                     // =0xcdba
	mov	w23, #55376                     // =0xd850
	add	w11, w12, #2
	mov	w12, #2147483644                // =0x7ffffffc
	mov	w2, #112                        // =0x70
	sub	w12, w12, w10
	eor	w13, w11, w8
	and	w8, w11, w8
	orr	w11, w12, w9
	add	w12, w10, #3
	add	w8, w13, w8, lsl #1
	add	w10, w10, w11
	eor	w9, w12, w9
	movk	w1, #26714, lsl #16
	add	w9, w9, w10, lsl #1
	mvn	w10, w8
	mov	w0, #128                        // =0x80
	add	w8, w10, w8, lsl #1
	ldr	w10, [sp, #20]                  // 4-byte Folded Reload
	movk	w17, #15015, lsl #16
	add	w9, w9, #7
	movk	w23, #31487, lsl #16
	cmp	w10, #0
	csel	w8, w8, w9, eq
	stur	w8, [x29, #-20]
	b	.LBB0_2
.Ltmp10:                                // Block address taken
.LBB0_11:                               //   in Loop: Header=BB0_2 Depth=1
	//APP
	//NO_APP
	mov	w13, #81                        // =0x51
	mov	w19, #2147483646                // =0x7ffffffe
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #30964                      // =0x78f4
	movk	w8, #18086, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #54403                      // =0xd483
	movk	w8, #8627, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w8, [x29, #-20]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #16                         // =0x10
	stur	w9, [x29, #-16]
	mov	w9, #74                         // =0x4a
	sub	w11, w8, #1
	stur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	ldur	w10, [x29, #-8]
	ldur	w12, [x29, #-8]
	ldur	w12, [x29, #-16]
	stur	w13, [x29, #-16]
	ubfiz	w12, w11, #1, #1
	add	w9, w10, w9
	eor	w10, w11, #0xfffffffe
	mov	w11, #38                        // =0x26
	stur	w11, [x29, #-8]
	sub	w11, w9, #1
	sub	w10, w10, w12
	and	w11, w11, w8
	orr	w13, w9, w10
	add	w14, w9, w10
	sub	w12, w8, w9
	sub	w11, w9, w11
	neg	w15, w13
	add	w13, w13, w14
	eor	w16, w11, w12
	and	w11, w11, w12
	bic	w12, w15, w14
	neg	w13, w13
	orr	w14, w14, w15
	ldur	w15, [x29, #-16]
	bic	w10, w9, w10
	madd	w12, w12, w19, w13
	ldur	w13, [x29, #-8]
	sub	w10, w9, w10
	lsl	w11, w11, #2
	sub	w10, w10, w14
	neg	w9, w9
	mov	w19, #-1                        // =0xffffffff
	add	w13, w13, w15
	mov	w15, #-1                        // =0xffffffff
	eor	w8, w8, w9
	eor	w9, w15, w10, lsl #1
	add	w11, w11, w16, lsl #1
	mvn	w10, w13
	ubfiz	w14, w13, #1, #1
	add	w10, w13, w10, lsl #1
	add	w9, w12, w9
	orr	w11, w11, #0x1
	eor	w9, w15, w9, lsl #1
	add	w13, w14, w13
	eor	w14, w14, #0x2
	eor	w12, w11, w8
	and	w8, w11, w8
	add	w10, w10, #1
	add	w11, w13, w14
	add	w9, w12, w9
	eor	w12, w15, w10, lsl #1
	add	w10, w11, w10, lsl #2
	add	w8, w9, w8, lsl #1
	mov	w11, #1                         // =0x1
	add	w9, w10, w12
	sub	w11, w11, w8
	neg	w10, w9
	add	w12, w9, w8
	sub	w8, w9, w8
	and	w10, w11, w10
	add	w10, w12, w10, lsl #1
	sub	w12, w9, #1
	and	w11, w11, w12
	sub	w9, w10, #2
	sub	w8, w8, w11
	eon	w10, w9, w8, lsl #1
	bic	w8, w9, w8, lsl #1
	add	w8, w10, w8, lsl #1
	mvn	w9, w8
	add	w9, w9, w8, lsl #1
	sub	w10, w9, #1
	sub	w9, w8, w9
	neg	w8, w8
	and	w11, w10, w9
	eor	w9, w10, w9
	lsl	w11, w11, #2
	add	w9, w11, w9, lsl #1
	orr	w9, w9, #0x1
	eor	w10, w9, w8
	and	w8, w9, w8
	add	w8, w10, w8, lsl #1
	b	.LBB0_17
.Ltmp11:                                // Block address taken
.LBB0_12:                               //   in Loop: Header=BB0_2 Depth=1
	adrp	x8, .icall.shares1+16
	adrp	x9, .icall.shares2+16
	ldr	x8, [x8, :lo12:.icall.shares1+16]
	ldr	x9, [x9, :lo12:.icall.shares2+16]
	sub	x8, x9, x8
	blr	x8
	ldur	x8, [x29, #-16]
	ldur	x8, [x29, #-8]
	mov	w14, #14048                     // =0x36e0
	ldur	x8, [x29, #-16]
	ldur	w8, [x29, #-8]
	movk	w14, #2752, lsl #16
	ldur	w8, [x29, #-16]
	mvn	x11, x0
	add	x10, x0, #1
	mov	w8, #2971                       // =0xb9b
	orr	x13, x11, #0xfffffffffffffffe
	orr	x12, x0, #0x1
	movk	w8, #433, lsl #16
	add	x13, x0, x13
	sbfx	x17, x0, #0, #1
	stur	w8, [x29, #-16]
	mov	w8, #62050                      // =0xf262
	add	x13, x13, #2
	movk	w8, #1992, lsl #16
	mov	w7, #61304                      // =0xef78
	mov	w6, #8453                       // =0x2105
	stur	w8, [x29, #-8]
	mov	w30, #144                       // =0x90
	movk	w7, #30726, lsl #16
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	movk	w6, #5262, lsl #16
	add	w8, w9, w8
	neg	x9, x12
	stur	w8, [x29, #-24]
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #38457                      // =0x9639
	movk	w8, #12263, lsl #16
	stur	w8, [x29, #-16]
	eor	x8, x10, x9
	and	x9, x10, x9
	stur	w14, [x29, #-8]
	add	x14, x0, x11, lsl #1
	orr	x11, x11, #0x1
	ldur	w15, [x29, #-16]
	ldur	w16, [x29, #-8]
	and	x0, x0, #0x1
	and	x1, x11, x10
	eon	x11, x11, x14
	add	x8, x8, x12
	add	w14, w16, w15
	neg	x15, x0
	add	x16, x11, x1, lsl #1
	stur	w14, [x29, #-28]
	eor	x14, x13, x15
	and	x13, x17, x13, lsl #1
	ldur	w11, [x29, #-24]
	add	x10, x16, x14
	add	x9, x8, x9, lsl #1
	add	x8, x10, x13
	mvn	w10, w11
	sub	x13, x8, #1
	sub	x14, x9, x8
	lsl	w12, w10, #1
	orn	x10, x13, x9
	and	x13, x13, x9
	add	x10, x14, x10
	sub	x13, x13, x9
	mvn	x17, x8
	add	w14, w11, w12
	add	x10, x10, #1
	add	x0, x8, #1
	add	w14, w14, #1
	eor	x15, x10, x13
	and	x13, x10, x13
	lsl	w16, w14, #2
	ldur	w10, [x29, #-28]
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	add	x17, x0, x17, lsl #1
	sub	w14, w16, w14, lsl #1
	mov	w8, #7                          // =0x7
	add	w16, w11, #1
	stur	w8, [x29, #-16]
	mov	w8, #83                         // =0x53
	add	w12, w16, w12
	stur	w8, [x29, #-8]
	add	w1, w14, w16
	add	w14, w14, w11
	ldur	w2, [x29, #-16]
	ldur	w3, [x29, #-8]
	lsl	w4, w1, #1
	add	x8, x15, x13, lsl #1
	orr	x15, x17, #0x1
	mvn	w1, w1
	add	w17, w3, w2
	sub	w14, w14, w4
	and	x13, x0, #0x1
	orr	w2, w14, w17
	add	w3, w17, w14
	eor	w14, w14, w17
	sub	w2, w3, w2
	sub	w3, w17, #1
	add	w5, w11, w17
	orr	w3, w3, w11
	add	w14, w2, w14
	neg	w0, w17
	sub	w2, w3, w5
	add	w1, w4, w1
	and	w3, w17, w11
	and	w4, w2, w16
	orn	w0, w0, w12
	add	w12, w12, w3
	lsl	w3, w4, #2
	eor	w16, w2, w16
	add	w12, w12, w0
	eor	w11, w17, w11
	add	w17, w1, #2
	lsl	w1, w10, #1
	add	w16, w3, w16, lsl #1
	add	w12, w11, w12, lsl #1
	add	x11, x15, x13
	eor	w13, w14, w17
	and	w14, w14, w17
	mvn	w3, w10
	orr	w15, w16, #0x1
	ldur	w16, [x29, #-8]
	ldur	w16, [x29, #-16]
	add	w12, w12, #2
	mov	w16, #49                        // =0x31
	lsl	w14, w14, #2
	stur	w16, [x29, #-16]
	eor	w16, w15, w12
	and	w15, w15, w12
	mov	w12, #70                        // =0x46
	add	w17, w14, w13, lsl #1
	stur	w12, [x29, #-8]
	ldur	w12, [x29, #-16]
	ldur	w13, [x29, #-8]
	ldur	w14, [x29, #-8]
	ldur	w14, [x29, #-16]
	mov	w14, #55                        // =0x37
	add	w12, w12, w13
	stur	w14, [x29, #-16]
	add	w14, w16, w15, lsl #1
	mov	w16, #35                        // =0x23
	stur	w16, [x29, #-8]
	mvn	w15, w17
	sub	w12, w12, #1
	ldur	w16, [x29, #-16]
	ldur	w0, [x29, #-8]
	lsl	w15, w15, #1
	mvn	w2, w14
	add	w16, w0, w16
	add	w14, w2, w14, lsl #1
	add	w0, w1, w3, lsl #2
	and	w2, w15, w17
	orr	w15, w17, w15
	lsl	w17, w16, #1
	mov	w3, #-2                         // =0xfffffffe
	mvn	w4, w16
	add	w0, w0, #2
	sub	w3, w3, w10
	eor	w5, w16, #0x1
	add	w4, w17, w4, lsl #2
	and	w17, w17, #0x2
	add	w1, w1, w0
	mvn	w15, w15
	add	w17, w5, w17
	orr	w5, w0, w3
	orn	w0, w3, w0
	add	w1, w1, w5
	add	w17, w4, w17
	mov	w4, #-3                         // =0xfffffffd
	add	w0, w1, w0
	add	w1, w17, #2
	sub	w3, w4, w17
	add	w17, w17, w10
	and	w1, w1, w10
	orn	w10, w3, w10
	add	w10, w17, w10
	add	w0, w0, #4
	sub	w15, w15, w2
	add	w10, w10, w1
	orn	w17, w16, w0
	bic	w1, w0, w16
	add	w3, w10, #3
	eor	w2, w16, w0
	add	w17, w17, w0
	add	w16, w16, w1
	lsl	w0, w3, #1
	add	w1, w17, w2
	add	w16, w17, w16
	eor	w17, w14, w15
	eor	w2, w3, #0x2
	and	w0, w0, #0x4
	and	w14, w14, w15
	sub	w15, w16, w1
	add	w16, w2, w0
	lsl	w15, w15, #1
	mov	w0, #71                         // =0x47
	sub	w13, w16, #1
	ldur	w16, [x29, #-8]
	ldur	w16, [x29, #-16]
	stur	w24, [x29, #-16]
	and	w16, w13, w15
	eor	w13, w13, w15
	stur	w0, [x29, #-8]
	add	w13, w13, w16, lsl #1
	add	x10, x9, #1
	ldur	w15, [x29, #-16]
	ldur	w0, [x29, #-8]
	add	w14, w17, w14, lsl #1
	ubfiz	w17, w12, #1, #1
	orn	x9, x11, x9
	eor	w11, w12, #0xfffffffe
	add	w12, w0, w15
	sub	w15, w14, #1
	neg	w14, w14
	orn	w16, w12, w13
	orr	w0, w13, w12
	sub	w11, w11, w17
	add	w16, w13, w16
	sub	w17, w11, #1
	eor	x1, x9, x10
	add	w16, w16, w0
	neg	w0, w11
	sub	w2, w15, w17
	add	w16, w16, #1
	orr	w14, w14, w17
	orr	w17, w15, w0
	lsl	w0, w16, #1
	sub	w11, w15, w11
	neg	w15, w17
	eor	w16, w16, #0x2
	add	w14, w2, w14, lsl #1
	and	w17, w11, w15
	and	w0, w0, #0x4
	bic	w2, w13, w12
	lsl	w17, w17, #2
	add	w16, w16, w0
	eor	w0, w19, w13, lsl #1
	add	w2, w13, w2
	eor	w11, w11, w15
	sub	w15, w16, #1
	and	x9, x9, x10
	add	w16, w2, w0
	add	w11, w17, w11, lsl #1
	add	w10, w14, #1
	and	w17, w15, w16
	orr	w15, w15, w16
	and	w12, w13, w12
	add	w15, w15, w17
	add	w16, w10, w11
	ubfiz	w10, w10, #1, #1
	mvn	w17, w15
	mvn	w0, w16
	eor	w16, w16, #0x1
	add	w15, w15, w17, lsl #1
	add	w11, w11, w14
	add	w10, w16, w10
	lsl	w11, w11, #1
	add	w10, w10, w0, lsl #1
	lsl	x1, x1, #1
	orr	w13, w15, w12
	add	w14, w15, w12
	bic	w12, w12, w15
	mvn	w13, w13
	add	w14, w14, #1
	sub	w15, w4, w11
	add	w12, w12, w13
	add	w13, w11, #2
	and	w15, w10, w15
	add	w12, w14, w12, lsl #1
	orn	w13, w13, w10
	add	w10, w11, w10
	add	x9, x1, x9, lsl #2
	add	w10, w10, w13
	and	w11, w14, #0x1
	orr	w12, w12, #0x1
	add	w10, w10, w15
	mov	w5, #46794                      // =0xb6ca
	add	w11, w12, w11
	add	w10, w10, #3
	cmn	x8, x9
	sub	w11, w11, #2
	mov	w3, #13592                      // =0x3518
	mov	w1, #19876                      // =0x4da4
	mov	w17, #52666                     // =0xcdba
	csel	w8, w11, w10, eq
	movk	w5, #64628, lsl #16
	movk	w3, #4147, lsl #16
	mov	w2, #112                        // =0x70
	movk	w1, #26714, lsl #16
	movk	w17, #15015, lsl #16
	mov	w0, #128                        // =0x80
	mov	w4, #72                         // =0x48
	stur	w8, [x29, #-20]
	b	.LBB0_2
.Ltmp12:                                // Block address taken
.LBB0_13:                               //   in Loop: Header=BB0_2 Depth=1
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #18029                      // =0x466d
	movk	w8, #26802, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #46899                      // =0xb733
	movk	w8, #7591, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w9, [x29, #-20]
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #65                         // =0x41
	stur	w8, [x29, #-16]
	mov	w8, #25                         // =0x19
	add	w12, w9, w9, lsl #1
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w10, [x29, #-8]
	ldur	w11, [x29, #-8]
	ldur	w11, [x29, #-16]
	add	w8, w10, w8
	mov	w11, #113                       // =0x71
	mvn	w10, w8
	stur	w11, [x29, #-16]
	mov	w11, #6                         // =0x6
	add	w10, w8, w10, lsl #1
	stur	w11, [x29, #-8]
	mvn	w11, w9
	add	w15, w8, w9
	orn	w16, w8, w9
	bic	w17, w9, w8
	add	w10, w10, #1
	ldur	w13, [x29, #-16]
	ldur	w14, [x29, #-8]
	orn	w9, w10, w9
	add	w10, w15, #1
	add	w11, w12, w11, lsl #2
	add	w12, w17, w16
	add	w9, w10, w9
	add	w13, w14, w13
	add	w10, w10, w12
	sub	w12, w9, #1
	add	w11, w11, #3
	add	w14, w9, w10
	neg	w9, w9
	orr	w12, w12, w10
	and	w9, w10, w9
	and	w10, w15, #0xfffffffe
	mvn	w12, w12
	add	w10, w15, w10
	mvn	w15, w15
	add	w9, w9, w12
	orr	w15, w15, #0x1
	lsl	w12, w13, #1
	orn	w8, w11, w8
	add	w10, w10, w15
	add	w9, w14, w9, lsl #1
	eor	w11, w13, #0x7ffffffe
	add	w8, w8, w10
	add	w10, w12, w11
	and	w14, w12, #0x2
	add	w8, w8, #2
	neg	w11, w9
	sub	w10, w10, w14
	orn	w15, w11, w8
	eor	w12, w9, w8
	and	w9, w9, w8
	bic	w11, w11, w8
	add	w8, w15, w8
	add	w13, w13, w14
	orr	w9, w9, w11
	eor	w11, w14, #0x2
	lsl	w8, w8, #1
	lsl	w10, w10, #1
	add	w9, w12, w9, lsl #1
	add	w11, w13, w11
	add	w8, w8, #3
	sub	w11, w11, #1
	mov	w17, #52666                     // =0xcdba
	add	w10, w10, #4
	eor	w12, w9, w8
	and	w8, w9, w8
	eon	w9, w10, w11
	bic	w10, w11, w10
	add	w8, w12, w8, lsl #1
	add	w9, w9, w10, lsl #1
	movk	w17, #15015, lsl #16
	mvn	w10, w8
	neg	w11, w8
	sub	w12, w9, #2
	add	w10, w10, w8, lsl #1
	sub	w8, w8, #1
	orr	w11, w12, w11
	mov	w12, #1                         // =0x1
	sub	w12, w12, w9
	sub	w9, w11, w9
	add	w9, w9, w10
	and	w10, w10, w12
	and	w8, w8, w12
	add	w9, w9, #2
	neg	w10, w10
	and	w11, w9, w10
	eor	w9, w9, w10
	add	w8, w11, w8
	add	w8, w9, w8, lsl #1
.LBB0_14:                               //   in Loop: Header=BB0_2 Depth=1
	mvn	w9, w8
	add	w8, w9, w8, lsl #1
	stur	w8, [x29, #-20]
	b	.LBB0_2
.Ltmp13:                                // Block address taken
.LBB0_15:                               //   in Loop: Header=BB0_2 Depth=1
	adrp	x8, .icall.shares1+32
	adrp	x9, .icall.shares2+32
	ldr	x8, [x8, :lo12:.icall.shares1+32]
	ldr	x9, [x9, :lo12:.icall.shares2+32]
	sub	x8, x9, x8
	blr	x8
	ldur	x8, [x29, #-16]
	ldur	x8, [x29, #-8]
	mov	w11, #50                        // =0x32
	ldur	x8, [x29, #-16]
	ldur	w8, [x29, #-8]
	mov	w3, #2147483647                 // =0x7fffffff
	ldur	w8, [x29, #-16]
	mov	x21, #-2                        // =0xfffffffffffffffe
	mov	w7, #61304                      // =0xef78
	mov	w8, #27271                      // =0x6a87
	mov	w30, #144                       // =0x90
	movk	w7, #30726, lsl #16
	movk	w8, #596, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #19045                      // =0x4a65
	movk	w8, #379, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-24]
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #42431                      // =0xa5bf
	movk	w8, #5995, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #5259                       // =0x148b
	movk	w8, #19754, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-28]
	ldur	w9, [x29, #-24]
	ldur	w8, [x29, #-28]
	ldur	w10, [x29, #-8]
	ldur	w10, [x29, #-16]
	stur	w11, [x29, #-16]
	stur	w28, [x29, #-8]
	lsl	w14, w9, #1
	eor	w15, w9, #0x1
	ldur	w12, [x29, #-16]
	ldur	w13, [x29, #-8]
	ldur	w10, [x29, #-8]
	ldur	w10, [x29, #-16]
	stur	w11, [x29, #-16]
	mvn	w11, w9
	mov	w10, #69                        // =0x45
	add	w17, w14, w11, lsl #2
	add	w12, w13, w12
	stur	w10, [x29, #-8]
	mov	w10, #-2                        // =0xfffffffe
	and	w14, w14, #0x2
	sub	w16, w10, w8
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	ldur	w1, [x29, #-8]
	ldur	w13, [x29, #-16]
	add	w15, w17, w15
	mov	w13, #62                        // =0x3e
	add	w15, w15, #3
	mov	w17, #28                        // =0x1c
	stur	w13, [x29, #-16]
	eor	w13, w16, #0x1
	ubfiz	w16, w16, #1, #1
	stur	w17, [x29, #-8]
	add	w3, w12, w3
	and	w6, w14, w9
	add	w13, w16, w13
	add	w16, w15, w14
	ubfiz	w15, w15, #1, #1
	eor	w16, w16, #0x1
	eor	w4, w19, w13, lsl #1
	orr	w14, w14, w9
	add	w15, w16, w15
	ldur	w1, [x29, #-16]
	ldur	w2, [x29, #-8]
	lsl	w15, w15, #1
	add	w5, w9, w12
	and	w16, w3, w9
	orr	w3, w3, w9
	eor	w9, w14, #0x1
	add	w13, w4, w13, lsl #2
	add	w14, w9, w6
	sub	w15, w15, #4
	add	w9, w2, w1
	orn	w2, w15, w14
	add	w17, w8, #1
	add	w13, w13, #2
	orr	w15, w15, w14
	add	w14, w14, w2
	eor	w1, w13, w17
	and	w13, w13, w17
	add	w14, w14, w15
	sub	w15, w3, w12
	add	w13, w1, w13, lsl #1
	add	w14, w14, #1
	lsl	w16, w16, #1
	lsl	w2, w14, #1
	add	w17, w9, #1
	lsl	w15, w15, #1
	sub	w1, w13, #1
	mvn	w4, w14
	eor	w6, w14, #0x1
	eor	w3, w17, w1
	and	w17, w17, w1
	add	w4, w2, w4, lsl #2
	and	w2, w2, #0x2
	sub	w16, w16, w5
	add	w17, w3, w17, lsl #1
	add	w2, w6, w2
	orn	w12, w12, w14
	add	w14, w15, #3
	and	w1, w9, w1
	add	w13, w9, w13
	add	w15, w2, w4
	eor	w2, w16, w14
	and	w14, w16, w14
	sub	w13, w1, w13
	sub	w12, w15, w12
	add	w14, w2, w14, lsl #1
	sub	w15, w17, #1
	add	w16, w13, #1
	add	w13, w17, w13
	lsl	w12, w12, #1
	orr	w17, w15, w16
	eor	w15, w15, w16
	mvn	w16, w14
	sub	w13, w13, w17
	add	w16, w16, w14, lsl #1
	add	w12, w12, #2
	lsl	w13, w13, #2
	neg	w14, w14
	eor	x1, x0, #0x1
	bic	w14, w14, w12
	bic	x17, x21, x0
	add	x1, x1, x0
	add	w13, w13, w15, lsl #1
	mvn	w15, w12
	bic	w12, w16, w12
	sub	w15, w16, w15
	add	w12, w12, w14
	neg	w14, w9
	add	w12, w15, w12, lsl #1
	orn	w15, w14, w8
	mvn	w16, w13
	and	w14, w8, w14
	add	w15, w15, w8
	lsl	w16, w16, #2
	add	w9, w9, w14, lsl #1
	lsl	w14, w15, #1
	add	x17, x1, x17
	add	w16, w16, w13, lsl #1
	orr	x1, x1, #0xfffffffffffffffe
	add	w10, w11, w10
	sub	w8, w8, w9
	add	w9, w14, #2
	add	x1, x1, x17, lsl #1
	orn	w14, w9, w8
	orr	w16, w16, #0x2
	orr	w9, w9, w8
	add	w8, w8, w14
	orr	w14, w13, w16
	sub	x17, x21, x17
	add	w8, w8, w9
	and	w9, w16, w13
	mvn	w13, w14
	sub	w9, w13, w9
	ldur	w13, [x29, #-8]
	ldur	w13, [x29, #-16]
	add	w8, w8, #1
	mov	w13, #59                        // =0x3b
	orr	x17, x17, #0x1
	stur	w13, [x29, #-16]
	eor	w13, w9, w8
	and	w8, w9, w8
	mov	w9, #60                         // =0x3c
	add	x15, x1, x17
	neg	w17, w12
	stur	w9, [x29, #-8]
	add	w8, w13, w8, lsl #1
	mvn	w14, w12
	ldur	w9, [x29, #-16]
	ldur	w13, [x29, #-8]
	orr	w16, w10, w17
	sub	w1, w10, w12
	eor	w11, w10, w17
	add	w14, w14, w12, lsl #1
	sub	w16, w1, w16
	add	w9, w13, w9
	sub	w13, w8, #1
	add	w11, w16, w11
	add	w16, w13, w9
	add	w8, w8, w9
	add	w11, w11, w14
	orn	w14, w17, w10
	lsl	w17, w16, #1
	eor	w16, w16, #0x2
	add	w10, w12, w10
	mvn	w8, w8
	and	w17, w17, #0x4
	add	w10, w10, w14
	add	x1, x0, #1
	add	w16, w17, w16
	mov	x17, #9223372036854775806       // =0x7ffffffffffffffe
	mov	x12, #-5                        // =0xfffffffffffffffb
	mvn	w14, w16
	sub	x17, x17, x0
	sub	x12, x12, x15
	add	w14, w14, w16, lsl #1
	orr	w16, w13, w9
	and	w9, w13, w9
	add	w8, w8, w16
	mvn	w16, w10
	add	x15, x15, #4
	add	w10, w10, w16, lsl #1
	add	w8, w8, #2
	and	x15, x15, x1
	eor	w16, w14, w8
	and	w8, w14, w8
	add	w14, w11, #1
	orn	w0, w14, w10
	add	w8, w16, w8, lsl #1
	orr	x17, x12, x17
	add	w16, w10, w0
	mov	w0, #2147483646                 // =0x7ffffffe
	add	x15, x15, x12
	sub	w11, w0, w11
	orn	w13, w8, w9
	add	w0, w9, #1
	bic	w11, w11, w10
	bic	w9, w8, w9
	add	w13, w0, w13
	mvn	w16, w16
	add	w11, w11, w14
	sub	w8, w0, w8
	add	w9, w9, w13
	and	x12, x12, x1
	add	x17, x17, x1
	add	w10, w10, w14
	add	w11, w11, w16
	add	w8, w8, w9, lsl #1
	sub	x9, x15, x12
	mvn	x12, x17
	add	w10, w10, w11, lsl #1
	sub	w8, w8, #2
	cmp	x9, x12, lsl #1
	mov	w5, #46794                      // =0xb6ca
	mov	w3, #13592                      // =0x3518
	mov	w6, #8453                       // =0x2105
	mov	w21, #46381                     // =0xb52d
	mov	w1, #19876                      // =0x4da4
	mov	w17, #52666                     // =0xcdba
	csel	w8, w8, w10, eq
	movk	w5, #64628, lsl #16
	movk	w3, #4147, lsl #16
	movk	w6, #5262, lsl #16
	mov	w4, #72                         // =0x48
	mov	w2, #112                        // =0x70
	movk	w21, #975, lsl #16
	movk	w1, #26714, lsl #16
	mov	w0, #128                        // =0x80
	movk	w17, #15015, lsl #16
	stur	w8, [x29, #-20]
	b	.LBB0_2
.Ltmp14:                                // Block address taken
.LBB0_16:                               //   in Loop: Header=BB0_2 Depth=1
	adrp	x8, .icall.shares1+24
	adrp	x9, .icall.shares2+24
	ldr	x8, [x8, :lo12:.icall.shares1+24]
	ldr	x9, [x9, :lo12:.icall.shares2+24]
	sub	x8, x9, x8
	blr	x8
	ldur	x8, [x29, #-16]
	ldur	x8, [x29, #-8]
	lsl	x10, x0, #1
	ldur	x8, [x29, #-16]
	ldur	w8, [x29, #-8]
	orr	x11, x0, #0xfffffffffffffffe
	ldur	w8, [x29, #-16]
	sub	x12, x0, #2
	neg	x11, x11
	mov	w8, #56842                      // =0xde0a
	mov	w5, #46794                      // =0xb6ca
	mov	w7, #61304                      // =0xef78
	movk	w8, #27682, lsl #16
	mov	w6, #8453                       // =0x2105
	movk	w5, #64628, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #63865                      // =0xf979
	mov	w30, #144                       // =0x90
	movk	w8, #3804, lsl #16
	movk	w7, #30726, lsl #16
	movk	w6, #5262, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-24]
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w8, #34027                      // =0x84eb
	movk	w8, #53478, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #62224                      // =0xf310
	movk	w8, #5208, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-28]
	and	x8, x10, #0x4
	ldur	w10, [x29, #-24]
	ldur	w9, [x29, #-28]
	ldur	w13, [x29, #-8]
	ldur	w13, [x29, #-16]
	mov	w13, #39                        // =0x27
	mvn	w15, w10
	eor	w16, w10, #0x1
	stur	w13, [x29, #-16]
	eor	x13, x12, x11
	and	x11, x12, x11
	mov	w12, #51                        // =0x33
	add	x11, x13, x11, lsl #1
	ubfiz	w17, w10, #1, #1
	stur	w12, [x29, #-8]
	add	w15, w16, w15, lsl #1
	eor	x12, x8, #0x4
	ldur	w13, [x29, #-16]
	ldur	w14, [x29, #-8]
	add	x8, x0, x8
	add	x8, x8, x12
	add	w15, w15, w17
	mvn	x11, x11
	add	w12, w14, w13
	add	x8, x11, x8
	add	w2, w9, #1
	orn	w13, w12, w10
	eor	w17, w12, w15
	bic	w0, w15, w12
	orr	w14, w12, w10
	mvn	w16, w12
	add	w13, w10, w13
	sub	w1, w0, w17
	sub	w17, w17, w0
	add	w12, w12, #1
	add	w13, w13, w14
	add	w14, w17, w1, lsl #1
	add	w11, w12, w16, lsl #1
	add	w13, w13, #2
	add	w10, w12, w10
	lsl	x16, x8, #1
	eor	w12, w13, w14
	and	w13, w13, w14
	orn	w14, w11, w15
	add	w10, w10, w15
	add	w11, w12, w13, lsl #1
	eor	x8, x8, #0x2
	add	w12, w10, w14
	and	x13, x16, #0x4
	add	w10, w12, #1
	mvn	w14, w12
	add	x8, x8, x13
	neg	w13, w11
	add	w16, w10, w14, lsl #1
	ldur	w14, [x29, #-8]
	ldur	w14, [x29, #-16]
	and	w12, w12, w13
	mov	w13, #92                        // =0x5c
	mov	w14, #27                        // =0x1b
	sub	w17, w11, #1
	add	w11, w11, w12
	stur	w14, [x29, #-16]
	stur	w13, [x29, #-8]
	orn	w13, w17, w16
	ldur	w14, [x29, #-16]
	ldur	w15, [x29, #-8]
	ldur	w0, [x29, #-8]
	ldur	w0, [x29, #-16]
	add	w12, w13, w16
	mov	w13, #70                        // =0x46
	mov	w0, #20                         // =0x14
	and	w16, w17, w10
	eor	w10, w17, w10
	stur	w0, [x29, #-16]
	sub	w11, w16, w11
	add	w14, w15, w14
	stur	w13, [x29, #-8]
	lsl	w13, w12, #1
	mvn	w12, w9
	ldur	w0, [x29, #-16]
	ldur	w1, [x29, #-8]
	add	w16, w2, w12, lsl #1
	add	w12, w10, w11, lsl #1
	add	w11, w13, #2
	add	w17, w1, w0
	add	w0, w16, w9
	neg	w1, w9
	mvn	w3, w17
	orr	w4, w0, w1
	bic	w15, w1, w0
	add	w3, w17, w3, lsl #1
	sub	w1, w16, w4
	mov	w4, #-3                         // =0xfffffffd
	add	w0, w2, w0
	add	w15, w15, w1
	sub	w2, w17, #1
	sub	w1, w4, w3
	add	w15, w0, w15, lsl #1
	add	w0, w3, #2
	and	w1, w1, w9
	and	w16, w2, w16
	sub	w13, w4, w13
	add	w1, w1, w0
	and	w0, w0, w9
	sub	w9, w9, w17
	neg	w0, w0
	sub	w2, w15, #1
	add	w9, w9, w16
	and	w3, w1, w0
	orr	w16, w2, w17
	eor	w0, w1, w0
	add	w9, w9, w3
	add	w1, w17, w15
	mvn	w16, w16
	add	w9, w0, w9, lsl #1
	add	w16, w1, w16
	lsl	w3, w14, #1
	bic	w17, w2, w17
	lsl	w16, w16, #2
	mvn	w0, w14
	add	w9, w9, #2
	mov	w1, #2                          // =0x2
	sub	w15, w17, w15
	mvn	w17, w9
	bic	w1, w1, w3
	orr	w2, w0, #0x1
	add	w15, w16, w15, lsl #1
	add	w16, w9, w17, lsl #1
	add	w17, w14, w1
	add	w14, w14, w2
	and	w10, w12, w11
	add	w0, w3, w0, lsl #2
	add	w14, w17, w14, lsl #1
	add	w17, w16, #1
	sub	w1, w4, w15
	add	w15, w15, #2
	and	w17, w17, w1
	and	w9, w9, w1
	ldur	w1, [x29, #-8]
	ldur	w1, [x29, #-16]
	and	w12, w12, w13
	add	w13, w14, #1
	add	w14, w17, w15
	mov	w1, #84                         // =0x54
	add	w9, w9, w15
	mov	w15, #35                        // =0x23
	stur	w1, [x29, #-16]
	stur	w15, [x29, #-8]
	add	w17, w0, #3
	eon	w0, w16, w14
	bic	w14, w14, w16
	ldur	w15, [x29, #-16]
	ldur	w16, [x29, #-8]
	add	w9, w9, w0
	eor	w0, w13, w17
	and	w13, w13, w17
	add	w14, w9, w14, lsl #1
	add	w9, w12, w11
	add	w12, w16, w15
	add	w16, w12, #1
	add	w11, w0, w13, lsl #1
	eor	w3, w12, #0x1
	eor	w0, w14, w16
	and	w16, w14, w16
	and	w1, w14, w12
	add	w16, w0, w16, lsl #1
	mvn	w13, w14
	orn	w15, w12, w14
	add	w17, w14, #1
	orr	w0, w14, w12
	bic	w2, w12, w14
	add	w14, w14, w1
	sub	w16, w16, #1
	mvn	w1, w12
	lsl	w4, w16, #1
	add	w1, w3, w1, lsl #1
	ubfiz	w3, w12, #1, #1
	add	w15, w17, w15
	add	w13, w17, w13, lsl #1
	add	w14, w14, w2, lsl #1
	add	w15, w15, w0
	add	w17, w1, w3
	eor	w16, w16, #0x2
	and	w0, w4, #0x4
	orr	w13, w13, w17
	sub	w12, w12, w14
	add	w16, w0, w16
	mvn	w17, w13
	mvn	w0, w11
	mvn	w14, w16
	lsl	w11, w11, #1
	add	w9, w9, w10
	add	w14, w14, w16, lsl #1
	add	w16, w13, w17, lsl #1
	add	w13, w13, #1
	eor	w17, w12, w15
	and	w12, w12, w15
	ubfiz	w15, w0, #1, #1
	and	w13, w14, w13
	eor	w14, w14, w16
	add	w0, w11, w0
	sub	w13, w14, w13, lsl #1
	eor	w14, w0, #0x1
	sub	w11, w15, w11
	add	w12, w17, w12, lsl #1
	add	w10, w11, w14
	lsl	x16, x8, #1
	mvn	w11, w13
	and	w14, w10, w9
	orr	w9, w9, w10
	orn	w10, w11, w12
	add	w9, w9, w14
	eon	w11, w12, w13
	add	w10, w12, w10
	sub	w12, w9, #1
	bfi	w9, w9, #1, #31
	add	w10, w11, w10, lsl #1
	sub	x8, x8, #3
	sub	x11, x16, #8
	orr	w12, w12, #0x1
	mov	w1, #19876                      // =0x4da4
	mov	w3, #13592                      // =0x3518
	mov	w17, #52666                     // =0xcdba
	sub	w9, w9, w12
	add	w10, w10, #2
	cmp	x8, x11
	mov	w2, #112                        // =0x70
	movk	w1, #26714, lsl #16
	movk	w3, #4147, lsl #16
	mov	w4, #72                         // =0x48
	mov	w0, #128                        // =0x80
	movk	w17, #15015, lsl #16
	csel	w8, w10, w9, eq
.LBB0_17:                               //   in Loop: Header=BB0_2 Depth=1
	sub	w8, w8, #1
	stur	w8, [x29, #-20]
	b	.LBB0_2
.Ltmp15:                                // Block address taken
.LBB0_18:                               //   in Loop: Header=BB0_2 Depth=1
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w16, #-1                        // =0xffffffff
	mov	w8, #49684                      // =0xc214
	mov	w19, #-1                        // =0xffffffff
	movk	w8, #9244, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #4130                       // =0x1022
	movk	w8, #6239, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w8, [x29, #-20]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #22                         // =0x16
	stur	w9, [x29, #-16]
	mov	w9, #68                         // =0x44
	eor	w13, w16, w8, lsl #1
	stur	w9, [x29, #-8]
	mvn	w11, w8
	add	w12, w8, #1
	ldur	w9, [x29, #-16]
	ldur	w10, [x29, #-8]
	add	w13, w8, w13
	add	w9, w10, w9
	add	w10, w12, w11, lsl #1
	sub	w15, w13, w9
	and	w13, w9, w13
	sub	w11, w8, w9
	and	w14, w9, w10
	orr	w10, w9, w10
	and	w9, w9, w8
	add	w13, w15, w13
	add	w11, w11, w14, lsl #1
	add	w8, w8, w10
	add	w9, w13, w9, lsl #1
	add	w8, w8, #2
	mov	w14, #-2                        // =0xfffffffe
	eor	w10, w11, w8
	and	w8, w11, w8
	mov	w15, #83                        // =0x53
	orn	w13, w12, w9
	eor	w11, w9, w12
	add	w8, w10, w8, lsl #1
	add	w9, w9, w13
	add	w9, w11, w9, lsl #1
	sub	w10, w8, #1
	add	w11, w9, #2
	add	w12, w9, #1
	sub	w9, w14, w9
	orr	w12, w12, w10
	add	w13, w8, w11
	ldur	w14, [x29, #-8]
	sub	w12, w12, w13
	neg	w13, w8
	ldur	w14, [x29, #-16]
	add	w12, w12, #1
	and	w9, w9, w13
	mov	w14, #36                        // =0x24
	and	w13, w12, w8
	stur	w14, [x29, #-16]
	and	w14, w11, w10
	lsl	w13, w13, #2
	stur	w15, [x29, #-8]
	eor	w8, w12, w8
	ldur	w12, [x29, #-16]
	ldur	w15, [x29, #-8]
	eor	w10, w11, w10
	add	w9, w14, w9
	add	w8, w13, w8, lsl #1
	add	w9, w10, w9, lsl #1
	add	w10, w12, w15
	orr	w8, w8, #0x1
	sub	w10, w10, #1
	eor	w11, w8, w9
	and	w8, w8, w9
	ubfiz	w9, w10, #1, #1
	add	w8, w11, w8, lsl #1
	eor	w10, w10, #0xfffffffe
	sub	w9, w10, w9
	sub	w10, w8, #1
	sub	w11, w9, #1
	add	w13, w9, #1
	and	w11, w10, w11
	neg	w12, w8
	neg	w14, w9
	sub	w15, w8, w13
	sub	w11, w11, w13
	orr	w12, w14, w12
	sub	w8, w14, w8
	bic	w13, w15, w11
	and	w14, w10, w9
	sub	w8, w8, w12
	lsl	w12, w13, #2
	eor	w9, w10, w9
	add	w8, w8, w14
	eon	w10, w11, w15
	add	w8, w9, w8, lsl #1
	add	w9, w12, w10, lsl #1
	bic	w10, w8, w9
	add	w11, w8, w9
	orn	w8, w9, w8
	add	w9, w11, w10
	add	w8, w9, w8
	add	w8, w8, #1
	eor	w9, w16, w8, lsl #1
	add	w9, w9, w8, lsl #2
	add	w9, w9, #2
	eon	w10, w8, w9
	bic	w8, w9, w8
	add	w8, w10, w8, lsl #1
	sub	w8, w8, #1
	stur	w8, [x29, #-20]
	ldr	w8, [sp, #16]                   // 4-byte Folded Reload
	str	w8, [sp, #32]                   // 4-byte Folded Spill
	b	.LBB0_2
.Ltmp16:                                // Block address taken
.LBB0_19:                               //   in Loop: Header=BB0_2 Depth=1
	ldur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	mov	w14, #-4                        // =0xfffffffc
	mov	w8, #64393                      // =0xfb89
	movk	w8, #6920, lsl #16
	stur	w8, [x29, #-16]
	mov	w8, #54957                      // =0xd6ad
	movk	w8, #8562, lsl #16
	stur	w8, [x29, #-8]
	ldur	w8, [x29, #-16]
	ldur	w9, [x29, #-8]
	add	w8, w9, w8
	stur	w8, [x29, #-20]
	ldur	w8, [x29, #-20]
	ldur	w9, [x29, #-8]
	ldur	w9, [x29, #-16]
	mov	w9, #79                         // =0x4f
	stur	w9, [x29, #-16]
	ubfiz	w9, w8, #1, #1
	mvn	w11, w8
	and	w10, w9, w8
	orr	w9, w9, w8
	add	w10, w10, w11, lsl #1
	eor	w9, w9, #0x1
	mov	w11, #11                        // =0xb
	stur	w11, [x29, #-8]
	add	w9, w10, w9
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	mvn	w12, w9
	add	w12, w9, w12, lsl #1
	add	w10, w11, w10
	sub	w8, w8, w10
	add	w9, w10, w9
	add	w11, w12, #1
	orr	w12, w8, #0xfffffffe
	orn	w10, w11, w10
	neg	w11, w8
	add	w10, w9, w10
	orr	w11, w11, #0x1
	add	w10, w10, #1
	add	w11, w11, w12
	add	w9, w9, w10
	eor	w10, w19, w10, lsl #1
	add	w8, w11, w8, lsl #1
	ldur	w11, [x29, #-8]
	ldur	w11, [x29, #-16]
	mov	w11, #50                        // =0x32
	add	w9, w9, w10
	mov	w10, #69                        // =0x45
	stur	w11, [x29, #-16]
	sub	w8, w8, w9, lsl #1
	stur	w10, [x29, #-8]
	ldur	w10, [x29, #-16]
	ldur	w11, [x29, #-8]
	add	w8, w8, w9, lsl #2
	add	w9, w11, w10
	add	w11, w8, #3
	sub	w8, w14, w8
	mvn	w10, w9
	add	w12, w10, w9, lsl #1
	add	w9, w9, #1
	add	w10, w11, w10
	add	w13, w9, w11
	and	w9, w11, w9
	sub	w9, w9, w13
	add	w12, w12, #2
	and	w11, w9, w13
	and	w8, w8, w12
	eor	w9, w9, w13
	add	w11, w10, w11, lsl #2
	add	w8, w9, w8
	orr	w9, w10, #0xfffffffe
	add	w8, w11, w8, lsl #1
	orr	w10, w8, #0x1
	sub	w10, w8, w10
	sub	w8, w8, w9
	mov	w9, #2                          // =0x2
	add	w8, w8, w10
	sub	w9, w9, w8
	sub	w10, w8, #3
	orr	w9, w9, #0x1
	add	w8, w8, w9
	orr	w9, w10, #0x1
	add	w8, w8, w9
	sub	w8, w8, #2
	stur	w8, [x29, #-20]
	ldr	w8, [sp, #12]                   // 4-byte Folded Reload
	str	w8, [sp, #32]                   // 4-byte Folded Spill
	b	.LBB0_2
.Ltmp17:                                // Block address taken
.LBB0_20:
	ldr	w0, [sp, #32]                   // 4-byte Folded Reload
	.cfi_def_cfa wsp, 160
	ldp	x20, x19, [sp, #144]            // 16-byte Folded Reload
	ldp	x22, x21, [sp, #128]            // 16-byte Folded Reload
	ldp	x24, x23, [sp, #112]            // 16-byte Folded Reload
	ldp	x26, x25, [sp, #96]             // 16-byte Folded Reload
	ldp	x28, x27, [sp, #80]             // 16-byte Folded Reload
	ldp	x29, x30, [sp, #64]             // 16-byte Folded Reload
	add	sp, sp, #160
	.cfi_def_cfa_offset 0
	.cfi_restore w19
	.cfi_restore w20
	.cfi_restore w21
	.cfi_restore w22
	.cfi_restore w23
	.cfi_restore w24
	.cfi_restore w25
	.cfi_restore w26
	.cfi_restore w27
	.cfi_restore w28
	.cfi_restore w30
	.cfi_restore w29
	ret
.Lfunc_end0:
	.size	pyo_aot_tx_fixture, .Lfunc_end0-pyo_aot_tx_fixture
	.cfi_endproc
                                        // -- End function
	.type	.icall.shares1,@object          // @.icall.shares1
	.section	.rodata,"a",@progbits
	.p2align	4, 0x0
.icall.shares1:
	.xword	1119971328                      // 0x42c16800
	.xword	3359595776                      // 0xc83f5d00
	.xword	2624518144                      // 0x9c6ef800
	.xword	831391744                       // 0x318e0800
	.xword	3805076736                      // 0xe2ccdd00
	.size	.icall.shares1, 40

	.type	.icall.shares2,@object          // @.icall.shares2
	.section	.data.rel.ro,"aw",@progbits
	.p2align	4, 0x0
.icall.shares2:
	.xword	pyo_aot_static_step+1119971328
	.xword	lrand48+3359595776
	.xword	lrand48+2624518144
	.xword	lrand48+831391744
	.xword	lrand48+3805076736
	.size	.icall.shares2, 40

	.type	.Lindbr.block_addresses,@object // @indbr.block_addresses
	.p2align	3, 0x0
.Lindbr.block_addresses:
	.xword	.Ltmp9
	.xword	.Ltmp16
	.xword	.Ltmp1
	.xword	.Ltmp8
	.xword	.Ltmp3
	.xword	.Ltmp13
	.xword	.Ltmp2
	.xword	.Ltmp5
	.xword	.Ltmp0
	.xword	.Ltmp7
	.xword	.Ltmp14
	.xword	.Ltmp17
	.xword	.Ltmp1
	.xword	.Ltmp10
	.xword	.Ltmp11
	.xword	.Ltmp15
	.xword	.Ltmp4
	.xword	.Ltmp12
	.xword	.Ltmp6
	.size	.Lindbr.block_addresses, 152

	.ident	"Android (dev, -pgo, -bolt, -lto, -mlgo, based on r563880c) clang version 21.0.0 (https://android.googlesource.com/toolchain/llvm-project 5e96669f06077099aa41290cdb4c5e6fa0f59349)"
	.section	".note.GNU-stack","",@progbits
