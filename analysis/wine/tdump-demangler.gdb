set pagination off
set confirm off

# TDUMP's top-level Borland demangler.
break *0x00417d04
commands
  silent
  printf "DEMANGLE "
  x/s $eax
  continue
end

# Non-local demangler error throw. The return address identifies the failed
# invariant; 0x00417095 is the length > remaining-input check.
break *0x0042c1c2
commands
  silent
  printf "DEMANGLE_ERROR return="
  x/i *(void **)$esp
  bt 5
  continue
end

continue
quit
