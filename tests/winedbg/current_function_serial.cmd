break * 0x472228
cont
set *(int*)0x4e3614 = 0x4e3680
set *(int*)0x4e368e = 0x69726573
set *(int*)0x4e3692 = 0x00006c61
set *(char*)0x4dd0b8 = 0
set *(int*)0x4e3918 = 0
set *(int*)0x4bbbb8 = 0x4e3600
set *(int*)0x4b79d8 = 42
set $eip = 0x45c6e0
break * 0x45c74b
cont
x /s $eax
quit
