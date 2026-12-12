.code

memory_read_virtual_memory PROC
	mov r10, rcx
	mov eax, 63
	syscall
	ret
memory_read_virtual_memory ENDP

memory_write_virtual_memory PROC
	mov r10, rcx
	mov eax, 58
	syscall
	ret
memory_write_virtual_memory ENDP

END
