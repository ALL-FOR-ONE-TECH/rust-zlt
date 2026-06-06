; =============================================================================
; Direct Syscall Stubs for ZTL (MASM syntax for MSVC)
; =============================================================================
; See syscalls.S for the full explanation of the argument-shifting bug and fix.
;
; CALLING CONVENTION — OUR WRAPPER DESIGN:
;   do_syscall_4args(ssn, a1, a2, a3, a4) → RCX=ssn, RDX=a1, R8=a2, R9=a3, [RSP+0x28]=a4
;   Kernel expects: R10=a1, RDX=a2, R8=a3, R9=a4, EAX=ssn
;
;   THE BUG (FIXED): Old stubs only did "mov r10,rdx; mov eax,ecx" leaving
;   RDX=a1 (not a2), R8=a2 (not a3), R9=a3 (not a4). Every arg 2-N was wrong.
; =============================================================================

.code

; =============================================================================
; Generic syscall — 1-arg syscalls only. Shifts first 4 register slots.
; Entry: rcx=ssn, rdx=a1, r8=a2, r9=a3, [rsp+0x28]=a4
; =============================================================================
do_syscall PROC
    mov r10, rdx            ; r10 = a1
    mov rdx, r8             ; rdx = a2 (FIXED — was left as a1)
    mov r8, r9              ; r8  = a3 (FIXED — was left as a2)
    mov r9, [rsp+28h]       ; r9  = a4 (FIXED — was never read)
    mov eax, ecx            ; eax = ssn
    syscall
    ret
do_syscall ENDP

; =============================================================================
; 4-argument syscall
; Entry: rcx=ssn, rdx=a1, r8=a2, r9=a3, [rsp+0x28]=a4
; After:  r10=a1, rdx=a2, r8=a3, r9=a4, eax=ssn
; =============================================================================
do_syscall_4args PROC
    mov r10, rdx            ; r10 = a1
    mov rdx, r8             ; rdx = a2
    mov r8, r9              ; r8  = a3
    mov r9, [rsp+28h]       ; r9  = a4
    mov eax, ecx            ; eax = ssn
    syscall
    ret
do_syscall_4args ENDP

; =============================================================================
; 8-argument syscall
; Entry: rcx=ssn, rdx=a1, r8=a2, r9=a3
;        [rsp+0x28]=a4, [rsp+0x30]=a5, [rsp+0x38]=a6, [rsp+0x40]=a7, [rsp+0x48]=a8
; Kernel: r10=a1, rdx=a2, r8=a3, r9=a4
;        [rsp+0x28]=a5, [rsp+0x30]=a6, [rsp+0x38]=a7, [rsp+0x40]=a8
; =============================================================================
do_syscall_8args PROC
    ; Step 1: Save a4 before [rsp+0x28] is overwritten
    mov r10, [rsp+28h]      ; r10 = a4 (temp)

    ; Step 2: Shift stack args up one slot
    mov r11, [rsp+30h]      ; r11 = a5
    mov [rsp+28h], r11      ; [rsp+0x28] = a5
    mov r11, [rsp+38h]      ; r11 = a6
    mov [rsp+30h], r11      ; [rsp+0x30] = a6
    mov r11, [rsp+40h]      ; r11 = a7
    mov [rsp+38h], r11      ; [rsp+0x38] = a7
    mov r11, [rsp+48h]      ; r11 = a8
    mov [rsp+40h], r11      ; [rsp+0x40] = a8

    ; Step 3: Shift register args
    mov r11, rdx            ; r11 = a1 (scratch)
    mov rdx, r8             ; rdx = a2
    mov r8, r9              ; r8  = a3
    mov r9, r10             ; r9  = a4
    mov r10, r11            ; r10 = a1
    mov eax, ecx            ; eax = ssn
    syscall
    ret
do_syscall_8args ENDP

; =============================================================================
; 11-argument syscall (NtCreateThreadEx)
; Entry: rcx=ssn, rdx=a1, r8=a2, r9=a3
;        [rsp+0x28]=a4 ... [rsp+0x60]=a11
; Kernel: r10=a1, rdx=a2, r8=a3, r9=a4
;        [rsp+0x28]=a5 ... [rsp+0x58]=a11
; =============================================================================
do_syscall_11args PROC
    ; Step 1: Save a4
    mov r10, [rsp+28h]      ; r10 = a4 (temp)

    ; Step 2: Shift 7 stack slots up one
    mov r11, [rsp+30h]
    mov [rsp+28h], r11      ; a5 → kernel arg5
    mov r11, [rsp+38h]
    mov [rsp+30h], r11      ; a6 → kernel arg6
    mov r11, [rsp+40h]
    mov [rsp+38h], r11      ; a7 → kernel arg7
    mov r11, [rsp+48h]
    mov [rsp+40h], r11      ; a8 → kernel arg8
    mov r11, [rsp+50h]
    mov [rsp+48h], r11      ; a9 → kernel arg9
    mov r11, [rsp+58h]
    mov [rsp+50h], r11      ; a10 → kernel arg10
    mov r11, [rsp+60h]
    mov [rsp+58h], r11      ; a11 → kernel arg11

    ; Step 3: Shift register args
    mov r11, rdx            ; r11 = a1 (scratch)
    mov rdx, r8             ; rdx = a2
    mov r8, r9              ; r8  = a3
    mov r9, r10             ; r9  = a4
    mov r10, r11            ; r10 = a1
    mov eax, ecx            ; eax = ssn
    syscall
    ret
do_syscall_11args ENDP

END
