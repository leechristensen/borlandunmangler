break * 0x472228
break * 0x4722a1
cont
set *(short*)$eax = 0x1a
set $edx = 0
cont
x /s 0x4e190c
quit
