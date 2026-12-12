break * 0x472228
break * 0x4722a1
cont
set *(short*)0x4e3800 = 0x13
set *(char*)0x4e3808 = 0
set *(int*)0x4e380c = 0x4e3850
set *(short*)0x4e3850 = 7
set $eax = 0x4e3800
set $edx = 0
cont
x /s 0x4e190c
quit
