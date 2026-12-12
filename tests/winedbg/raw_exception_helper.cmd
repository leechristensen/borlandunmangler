break * 0x443b7c
cont
set *(int*)0x4e3900 = $eax
set *(char*)0x4dd0b8 = 0
set *(int*)0x4e3910 = 0x00004c46
set *(int*)0x4bbcf0 = 0
set $eax = *(int*)0x4e3900
set $edx = 0x4e3910
set $eip = 0x443b7c
break * 0x443c0a
cont
x /s $eax+0xe
set *(int*)0x4e3910 = 0x00004843
set *(int*)0x4bbcf0 = 25
set $eax = *(int*)0x4e3900
set $edx = 0x4e3910
set $eip = 0x443b7c
cont
x /s $eax+0xe
set *(int*)0x4e3910 = 0x63746143
set *(int*)0x4e3914 = 0x00000068
set *(int*)0x4bbcf0 = 26
set $eax = *(int*)0x4e3900
set $edx = 0x4e3910
set $eip = 0x443b7c
cont
x /s $eax+0xe
set *(int*)0x4e3910 = 0x00004344
set *(int*)0x4bbcf0 = 308915775
set $eax = *(int*)0x4e3900
set $edx = 0x4e3910
set $eip = 0x443b7c
cont
x /s $eax+0xe
set *(int*)0x4e3910 = 0x00004c54
set *(int*)0x4bbcf0 = 308915776
set $eax = *(int*)0x4e3900
set $edx = 0x4e3910
set $eip = 0x443b7c
cont
x /s $eax+0xe
set *(int*)0x4e3910 = 0x00544345
set *(int*)0x4bbcf0 = 4294967295
set $eax = *(int*)0x4e3900
set $edx = 0x4e3910
set $eip = 0x443b7c
cont
x /s $eax+0xe
quit
