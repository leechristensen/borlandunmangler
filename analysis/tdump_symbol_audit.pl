use strict;
use warnings;
use Cwd qw(abs_path);
use Fcntl qw(:flock);
use File::Spec;
use FindBin qw($Bin);

# Historical inclusion auditor only: TDUMP is not an encoder/demangler oracle.
# Run once per hash-unique inventory path; merge rows, sort column 3 uniquely,
# and compare it with the decompressed reference/tribesrebirth/corpus.jsonl.zst.
die "usage: tdump_symbol_audit.pl OUTPUT TRIBESREBIRTH_DIR RELATIVE_OBJ_OR_LIB\n"
    unless @ARGV == 3;
my ($output, $root, $relative) = @ARGV;
my $path = abs_path(File::Spec->catfile($root, $relative));
die "missing input $relative in $root\n" unless defined $path && -f $path;
my $tdump_exe = $ENV{BORLAND_TDUMP} // "$Bin/../reference/tdump/tdump.exe";
my $wine_path = 'Z:' . $path;
$wine_path =~ s{/}{\\}g;
local $ENV{WINEDEBUG} = '-all';
open my $tdump, '-|', 'wine', $tdump_exe, '-m', $wine_path
    or die "tdump $relative: $!";

my $active = '';
my @rows;
while (my $line = <$tdump>) {
    if ($line =~ /^\s*[0-9A-F]+\s+([A-Z][A-Z0-9]*)\b/) {
        my $record = $1;
        $active = $record =~ /^(?:EXTDEF|LEXTDEF|PUBDEF|LPUBDEF|COMDEF|LCOMDEF|CEXTDEF|COMDAT|ALIAS)$/
            ? $record : ($record eq 'COMENT' ? 'COMENT' : '');
    }
    if ($active ne '' && $active ne 'COMENT') {
        while ($line =~ /'([^']+)'/g) {
            my $name = $1;
            push @rows, join("\t", $relative, $active, $name) if $name =~ /^\@/;
        }
    } elsif ($active eq 'COMENT' && $line =~ /^\s*Internal Name:\s*(\S+)/) {
        my $name = $1;
        push @rows, join("\t", $relative, 'IMPDEF_EXPDEF', $name) if $name =~ /^\@/;
    }
}
close $tdump or die "TDUMP failed for $relative\n";
open my $out, '>>', $output or die "$output: $!";
flock($out, LOCK_EX) or die "flock: $!";
print {$out} "$_\n" for @rows;
close $out;
