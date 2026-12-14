CONFIRMED (do not re-derive):
- lua_State.global = 0x18, global_State.mainthread = 0xa8 (verified, dumps + code)
- global_State.allgcopages = 0x330, allpages = 0x78, sweepgcopage = 0x70 (verified, IDA disasm)
- global_State.ptrencactive = 0x54c8, ptrenckey = 0x6b8; debugname = ~ptr (canary, NOT a string)
- TString.len = 0x14, data = 0x18; TValue.tag = 0xC, size = 0x10 (verified, k pool decodes)
- Proto.k = 0x60, sizek = 0xa8, code = 0x68, codeentry = 0x80, sizecode = 0xb4, nups = 0x6
- nups=13 is NOT getSPRD; filter by "Velocity" in k across ALL isc=0 protos
- heap scan finds 2-3 global_States; gs[2] has cb=live but page heads not shape-checked