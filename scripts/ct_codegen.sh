#!/usr/bin/env bash
# Emit the machine code behind the crate's constant-time claims, classify the
# conditional branches in it and list the loads that index constant data.
#
#   scripts/ct_codegen.sh [target-triple] [--accept]
#
# The probe crate wraps each claim in an `#[inline(never)]` function, so each
# keeps a symbol of its own: the tag comparison behind every MAC and AEAD
# check; the key schedule and one block in each direction of every
# constant-time block cipher at every key size; initialisation and keystream
# of the two constant-time word stream ciphers; the ChaCha20 keystream; the
# Poly1305 MAC; the X25519 and X448 ladders and key agreements; Ed25519 key
# generation and signing; a complete AEAD open; three KEM decapsulations
# (ML-KEM, NTRU-HPS-509 and HQC); and UOV signing. HQC includes the
# key-dependent sampling exception described below. The release assembly of
# each symbol is extracted, along with that of the functions it calls and of
# the functions whose address it takes, and every conditional branch in it is
# listed under one of three kinds:
#
#   loop back-edge  branches to a label above it; inspect the source to establish
#                   whether this is a loop with a public trip count;
#   failure guard   branches to a panic, a slice-index failure, the
#                   allocation-error handler or a trap, so it checks an index,
#                   a length or an allocation;
#   unclassified    everything else, which a person must read.
#
# What to look for: outside the documented exceptions, every branch must be
# over a public value, which here means lengths, fixed loop counts and indices
# derived from them. A branch that tests a key, a secret scalar, a tag or a
# plaintext byte is a secret-dependent branch, and the claim for that function
# does not hold on that target and compiler. These categories are navigation
# aids, not proofs: a secret-dependent branch can also jump backwards or reach
# a failure. Read every branch when a claim's implementation changes. The
# claims table below records the reading, and `src/ct.rs`,
# `src/ciphers/aes.rs`, the two ladder modules and
# `src/modes/chacha20_poly1305.rs` say the same where the claim is made.
#
# Every load that reads constant data at a register index is listed as well,
# with the symbol it reads. The index must be public: a round number, a loop
# counter, the position of a table scan, a parameter set. A load of a table
# at a key byte, a state byte or a secret scalar's window is a secret-indexed
# load, and the claim does not hold. A jump table is constant data, so a load
# from one is a branch on its index. `indexed_loads` below says which loads
# the listing finds and which it cannot.
#
# `scripts/ct_budgets/<triple>.txt` records how many unclassified branches and
# how many indexed loads a reading accounted for, and the script fails when a
# run produces more of either, so a new branch or load is read before the
# claim is repeated. `--accept` rewrites that file once a person has read the
# listing.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)

# Arguments: a target triple, and `--accept` to record what this run found as
# the counts a reading accounts for.
accept=no
target_arg=""
for arg in "$@"; do
    case $arg in
        --accept) accept=yes ;;
        *) target_arg=$arg ;;
    esac
done
target=${target_arg:-$(rustc -vV | sed -n 's/^host: //p')}
probe=$root/scripts/ct_probe
out=${CT_CODEGEN_OUT:-$root/target/ct-codegen}
mkdir -p "$out"

# Cargo can leave assembly from older source/compiler fingerprints beside
# the current output. Searching that directory can silently audit stale code.
# Isolate each build; the extracted claim bodies remain in $out for review.
build=$(mktemp -d "$out/build.XXXXXX")
trap 'rm -rf -- "$build"' EXIT

# The probe carries the generic paths, which are instantiated in it; the
# library carries the rest, so both are emitted and both are searched.
#
# One codegen unit: with the default sixteen, how much of a claim's callees end
# up inlined into it varies between builds of the same source with the same
# compiler, and so does the branch count. One unit makes the reading
# reproducible, and inlines at least as much as a release build would.
RUSTFLAGS="--emit asm -C codegen-units=1" cargo build --release \
    --manifest-path "$probe/Cargo.toml" --target "$target" -q \
    --target-dir "$build"

# The probe's assembly first, then the library's, each in a fixed order. A
# claim's pattern may match a symbol in both: the probe's wrapper, which is
# followed to the code it hands the work to, and a function of the library.
# The two can differ in their branch counts (ml-kem-decaps through the probe
# against the library's ml_kem_decaps_internal), and `find` lists files in no
# fixed order, so the order is fixed here and a claim is always read from the
# same symbol.
release=$build/$target/release
asm=$( { find "$release" -name 'ct_probe-*.s' | sort; find "$release" -name '*.s' -not -name 'ct_probe-*.s' | sort; } )
[ -n "$asm" ] || { echo "no assembly emitted for $target" >&2; exit 1; }

# LLVM emits a function whose code is identical to another's as an alias of
# it, with no label and no body of its own: `_a = _b` on Mach-O and
# `.set a, b` on ELF. A call to the alias runs the other function's code, so
# a callee is looked up under the name `resolve` gives.
aliases=$out/$target.aliases
# shellcheck disable=SC2086
awk '
    /^[._A-Za-z0-9$]+[ \t]*=[ \t]*[._A-Za-z0-9$]+$/ {
        split($0, side, /[ \t]*=[ \t]*/); print side[1], side[2]
    }
    /^[ \t]*\.set[ \t]+[._A-Za-z0-9$]+,[ \t]*[._A-Za-z0-9$]+$/ {
        sub(/^[ \t]*\.set[ \t]+/, ""); split($0, side, /,[ \t]*/); print side[1], side[2]
    }
' $asm | sort -u > "$aliases"
resolve() {
    awk -v name="$1" '$1 == name { name = $2; exit } END { print name }' "$aliases"
}

# A wrapper's whole body is the register shuffling around one call, which is
# tens of instructions at most; anything longer computes something itself.
WRAPPER_INSTRUCTIONS=40

# taken_functions <assembly>: this crate's and rump's functions whose address
# the code takes, by `adrp` on aarch64 and by `lea` or a load from the GOT on
# x86-64. A call through a register reaches one of them, so each is a callee.
# A symbol is a function when its label opens a `.cfi_startproc`.
taken_functions() {
    local symbol
    for symbol in $(grep -oE '^[[:space:]]+(adrp[[:space:]]+x[0-9]+,[[:space:]]*(:got:)?|(leaq|movq)[[:space:]]+)[._a-zA-Z0-9$]+' "$1" \
                    | awk '{print $NF}' | sed 's/^:got://' \
                    | grep -E 'cryptography|rump' | sort -u || true); do
        # shellcheck disable=SC2086
        if grep -hA2 -E "^$(resolve "$symbol"):" $asm | grep -q '\.cfi_startproc'; then
            echo "$symbol"
        fi
    done
}

case $target in
    aarch64*) branches='\b(b\.[a-z]+|cbn?z|tbn?z)\b' ;;
    x86_64*)  branches='\bj(n?[abegloszcp]|n?[ab]e|n?ge|n?le)\b' ;;
    *)        branches='\b(b\.[a-z]+|cbn?z|tbn?z|j[a-z]+)\b' ;;
esac

# classify <branch-line-numbers> <assembly>: name each branch by where it goes.
# A branch to a label above it closes a loop. A branch whose target reaches a
# diverging failure (a panic, a slice-index failure, the allocation-error
# handler, a trap) guards an index, a length or an allocation. The rest is
# for a person to read.
classify() {
    awk -v countfile="$3" '
        # The call, jump or return that decides what the block at `at` does,
        # following unconditional jumps to where they land.
        function fate(at,   hops, j, fields, field, target) {
            for (hops = 0; hops < 4; hops++) {
                for (j = at + 1; j <= lines; j++)
                    if (line[j] ~ /^[ \t]+(bl|call|ret|b|jmp|brk|ud2)q?([ \t]|$)/) break
                if (j > lines) return ""
                if (line[j] !~ /^[ \t]+(b|jmp)q?([ \t]|$)/) return line[j]
                fields = split(line[j], field, /[ \t,]+/)
                target = field[fields]
                if (!(target in label)) return line[j]
                at = label[target]
            }
            return ""
        }

        NR == FNR { branch[$1]; next }
        { line[FNR] = $0; lines = FNR }
        /^[._A-Za-z0-9$]+:/ { label[substr($0, 1, index($0, ":") - 1)] = FNR }
        # A function label, as against a local one: the symbol a body
        # was extracted for, or a callee appended after it.
        /^[_A-Za-z][._A-Za-z0-9$]*:/ && !/^L/ { owner_name = substr($0, 1, index($0, ":") - 1); sub(/17h[0-9a-f]+E$/, "", owner_name); within[FNR] = owner_name }
        END {
            for (i = 1; i <= lines; i++) {
                if (!(i in branch)) continue
                fields = split(line[i], field, /[ \t,]+/)
                target = field[fields]
                kind = "unclassified"
                if (target in label) {
                    if (label[target] < i)
                        kind = "loop back-edge"
                    else if (fate(label[target]) ~ /panic|_fail|handle_error|abort|brk|ud2/)
                        kind = "failure guard"
                }
                seen[kind]++
                total++
                text = line[i]
                sub(/^[ \t]+/, "", text)
                gsub(/[ \t]+/, " ", text)
                listing = listing sprintf("    %6d  %-28s %s\n", i, text, kind)
                # An unclassified branch is read by a person, from the log
                # when the build that emitted it is not at hand: name the
                # function it sits in and show what it tests.
                if (kind == "unclassified") {
                    owner = ""
                    for (j = i; j >= 1; j--) if (j in within) { owner = within[j]; break }
                    listing = listing sprintf("            in %s\n", owner)
                    for (j = (i > 3 ? i - 3 : 1); j < i; j++) {
                        ctx = line[j]
                        sub(/^[ \t]+/, "", ctx)
                        gsub(/[ \t]+/, " ", ctx)
                        listing = listing sprintf("            %s\n", ctx)
                    }
                }
            }
            summary = ""
            split("loop back-edge,failure guard,unclassified", kinds, ",")
            for (k = 1; k <= 3; k++)
                if (kinds[k] in seen)
                    summary = summary sprintf("%s%d %s", summary == "" ? "" : ", ", \
                                              seen[kinds[k]], kinds[k])
            printf "  branches: %d (%s)\n%s", total, summary, listing
            print seen["unclassified"] + 0 > countfile
        }
    ' "$1" "$2"
}

# indexed_loads <assembly> <count-file>: list each load that reads constant
# data at a register index.
#
# A register holds a table address once it is formed from a symbol: by `adrp`
# and `add`, by `adr` or by a load from the GOT on aarch64; by a RIP-relative
# `lea`, a load from the GOT or an absolute symbol on x86-64. The address
# follows a register copy, the addition of a constant, a conditional select
# and a spill to a stack slot and back. It ends at any other write to the
# register and at a call, which clobbers the caller-saved registers. Adding a
# register to it gives a formed address. A load is listed when it goes through
# a table address and an index register, through a formed address, or through
# a symbol's absolute address and a register. What a register holds at a label
# is the union over the branches that reach the label, found by repeating the
# walk until a pass adds nothing.
#
# An address is not followed into or out of a call, nor through memory other
# than a stack slot. A table handed to a function as an argument, a table of
# pointers, and a table on the stack or the heap are outside this listing.
indexed_loads() {
    awk -v arch="${target%%-*}" -v countfile="$2" '
        # The canonical name of a general-purpose register, "" for anything else.
        function gpr(name) {
            if (arch == "aarch64")
                return (name ~ /^[xw]([0-9]|[12][0-9]|30)$/) ? "x" substr(name, 2) : ""
            sub(/^%/, "", name)
            if (name ~ /^r([89]|1[0-5])[dwb]?$/) { sub(/[dwb]$/, "", name); return name }
            if (name ~ /^[re]?[abcd]x$/) return "r" substr(name, length(name) - 1)
            if (name ~ /^[abcd][lh]$/) return "r" substr(name, 1, 1) "x"
            if (name ~ /^[re]?([sd]i|bp)l?$/) { sub(/^[re]/, "", name); sub(/l$/, "", name); return "r" name }
            return ""
        }
        # Whether a register operand is the full 64-bit register.
        function wide(name) {
            return (arch == "aarch64") ? name ~ /^x/ : name ~ /^%r([a-ds][xip]|bp|[89]|1[0-5])$/
        }
        # The symbol a relocated operand or a displacement names, "" for a number.
        function symbol(text) {
            sub(/^(:got:|\$)/, "", text)
            sub(/[@+-].*$/, "", text)
            return (text ~ /^[._A-Za-z]/) ? text : ""
        }
        # The stack slot a memory operand names, "" for anything but sp plus a constant.
        function slot(base, offset) {
            if (base != "sp" && base != "%rsp") return ""
            gsub(/[#$ ]/, "", offset)
            return (offset ~ /^-?[0-9]*$/) ? "sp+" (offset + 0) : ""
        }
        function set(i, what, d, a, b) { act[i] = what; dst[i] = d; src1[i] = a; src2[i] = b }

        # Reduce one aarch64 instruction to what it does to the tracked registers.
        function parse_aarch64(i, m, ops,   n, o, inner, parts, p, base, at) {
            if (match(ops, /\[[^]]*\]/)) {
                inner = substr(ops, RSTART + 1, RLENGTH - 2)
                ops = substr(ops, 1, RSTART - 1) "MEM" substr(ops, RSTART + RLENGTH)
                parts = split(inner, p, /,[ \t]*/)
                base = p[1]
                if (m ~ /^(ld|prfm)/) { membase[i] = gpr(base); memindex[i] = (parts > 1) ? gpr(p[2]) : "" }
                at = (parts > 1) ? slot(base, p[2]) : slot(base, "0")
            }
            n = split(ops, o, /,[ \t]*/)
            if (m == "blr" || m == "br") through[i] = gpr(o[1])
            if (m == "adrp" || m == "adr") { set(i, "table", gpr(o[1])); value[i] = "T " symbol(o[2]) }
            else if (m ~ /^ld/ && inner ~ /(@GOTPAGEOFF|:got_lo12:)/) { set(i, "table", gpr(o[1])); value[i] = "T " symbol(p[2]) }
            else if (m == "ldr" && at != "" && wide(o[1])) set(i, "copy", gpr(o[1]), at)
            else if (m == "ldp" && at != "" && wide(o[1])) set(i, "copy2", gpr(o[1]), at, gpr(o[2]))
            else if (m == "ldp") set(i, "kill", gpr(o[1]), gpr(o[2]))
            else if (m == "str" && at != "") set(i, "copy", at, wide(o[1]) ? gpr(o[1]) : "")
            else if (m == "stp" && at != "" && wide(o[1])) set(i, "copy2", at, gpr(o[1]), gpr(o[2]))
            else if (m ~ /^(st|cmp$|cmn$|tst$|ccm[pn]$|fcmp|fccmp|nop$|ret|b$|b\.|br$|cbn?z$|tbn?z$|prfm|bti|hint|brk)/) return
            else if (m == "bl" || m == "blr") set(i, "call")
            else if (m == "mov") set(i, "copy", gpr(o[1]), (wide(o[1]) && wide(o[2])) ? gpr(o[2]) : "")
            else if (m ~ /^(add|sub)s?$/ && wide(o[1]) && n >= 3) {
                if (gpr(o[3]) == "") set(i, "copy", gpr(o[1]), gpr(o[2]))
                else set(i, "form", gpr(o[1]), gpr(o[2]), (m ~ /^add/ && n == 3) ? gpr(o[3]) : "")
            }
            else if (m ~ /^cs(el|inc|inv|neg)$/ && wide(o[1])) set(i, "pick", gpr(o[1]), gpr(o[2]), gpr(o[3]))
            else if (m ~ /^[us]?m(add|sub)l?$/) set(i, "form", gpr(o[1]), gpr(o[4]))
            else set(i, "kill", gpr(o[1]))
        }

        # Reduce one x86-64 instruction (AT&T operand order) the same way.
        function parse_x86_64(i, m, ops,   n, o, disp, inner, parts, p, base, at, last) {
            if (m ~ /^(call|jmp)/ && ops ~ /^\*/ && ops !~ /\(%rip\)$/) through[i] = gpr(substr(ops, 2))
            if (match(ops, /[^ \t,(]*\([^)]*\)/)) {
                disp = substr(ops, RSTART, RLENGTH); inner = disp
                sub(/\(.*$/, "", disp); sub(/^[^(]*\(/, "", inner); sub(/\)$/, "", inner)
                ops = substr(ops, 1, RSTART - 1) "MEM" substr(ops, RSTART + RLENGTH)
                parts = split(inner, p, /,/)
                base = p[1]
                if (base != "%rip" && m !~ /^(lea|nop)/) {
                    membase[i] = gpr(base); memindex[i] = (parts > 1) ? p[2] : ""
                    if (symbol(disp) != "" && (base != "" || parts > 1)) memsymbol[i] = symbol(disp)
                }
                at = (parts == 1) ? slot(base, disp) : ""
            }
            n = split(ops, o, /,[ \t]*/)
            last = o[n]
            if (m ~ /^(lea|mov)/ && n == 2 && base == "%rip" && o[1] == "MEM" && (m ~ /^lea/ || disp ~ /@GOTPCREL/)) {
                set(i, "table", gpr(last)); value[i] = "T " symbol(disp)
            }
            else if (m ~ /^mov/ && n == 2 && o[1] ~ /^\$[._A-Za-z]/) { set(i, "table", gpr(last)); value[i] = "T " symbol(o[1]) }
            else if (m ~ /^lea/ && n == 2 && wide(last)) {
                if (symbol(disp) != "" && base != "%rip") { set(i, "table", gpr(last)); value[i] = "F " symbol(disp) }
                else if (parts > 1) set(i, "form", gpr(last), gpr(base), gpr(p[2]))
                else set(i, "copy", gpr(last), gpr(base))
            }
            else if (m == "movq" && n == 2 && o[1] == "MEM" && at != "" && wide(last)) set(i, "copy", gpr(last), at)
            else if (m == "movq" && n == 2 && last == "MEM" && at != "" && wide(o[1])) set(i, "copy", at, gpr(o[1]))
            else if (m == "movq" && n == 2 && wide(o[1]) && wide(last)) set(i, "copy", gpr(last), gpr(o[1]))
            else if (m ~ /^(add|sub)q$/ && n == 2 && wide(last)) {
                if (o[1] !~ /^\$/) set(i, "form", gpr(last), gpr(last), (m == "addq" && wide(o[1])) ? gpr(o[1]) : "")
            }
            else if (m ~ /^(inc|dec)q$/) return
            else if (m ~ /^cmov/ && wide(last)) set(i, "pick", gpr(last), gpr(last), wide(o[1]) ? gpr(o[1]) : "")
            else if (m ~ /^call/) set(i, "call")
            else if (m ~ /^(mul|div|idiv)[bwlq]?$/ || (m ~ /^imul/ && n == 1)) set(i, "kill", "rax", "rdx")
            else if (m ~ /^(cmp|test|bt[lqw]?$|push|ucomis|comis|v?ptest|j|nop|ret|ud2)/) return
            else set(i, "kill", gpr(last))
        }

        # Apply instruction i to what the registers hold.
        function apply(i,   d, a, b, v, r, k) {
            d = dst[i]; a = src1[i]; b = src2[i]
            if (act[i] == "table") v = value[i]
            else if (act[i] == "copy") v = (a in cur) ? cur[a] : ""
            else if (act[i] == "copy2") {
                # A pair: to registers d and b from the slot a and the next, or to the
                # slot d and the next from registers a and b.
                if (d ~ /^sp/) { hold(d, (a in cur) ? cur[a] : ""); hold(next_slot(d), (b in cur) ? cur[b] : "") }
                else { hold(d, (a in cur) ? cur[a] : ""); hold(b, (next_slot(a) in cur) ? cur[next_slot(a)] : "") }
                return
            }
            else if (act[i] == "form") v = (a in cur) ? "F " substr(cur[a], 3) : ((b in cur) ? "F " substr(cur[b], 3) : "")
            else if (act[i] == "pick") {
                v = (a in cur) ? cur[a] : ((b in cur) ? cur[b] : "")
                if ((a in cur) && (b in cur) && cur[b] ~ /^F/) v = cur[b]
            }
            else if (act[i] == "call") {
                k = split(arch == "aarch64" ? "x0 x1 x2 x3 x4 x5 x6 x7 x8 x9 x10 x11 x12 x13 x14 x15 x16 x17 x18 x30" : "rax rcx rdx rsi rdi r8 r9 r10 r11", r, " ")
                for (; k > 0; k--) delete cur[r[k]]
                return
            }
            else { delete cur[d]; delete cur[a]; return }
            hold(d, v)
        }
        function hold(place, v) { if (place == "") return; if (v == "") delete cur[place]; else cur[place] = v }
        function next_slot(s) { return "sp+" (substr(s, 4) + 8) }

        # Add what the registers hold to the state recorded for `where`; say whether
        # that state grew.
        function record(where,   k, grew) {
            for (k in cur) {
                if (!((where, k) in saved)) { saved[where, k] = cur[k]; keys[where] = keys[where] " " k; grew = 1 }
                else if (cur[k] ~ /^F/ && saved[where, k] ~ /^T/) { saved[where, k] = cur[k]; grew = 1 }
            }
            return grew
        }
        # Add the state recorded for `where` to what the registers hold.
        function recall(where,   n, k, list) {
            n = split(keys[where], list, " ")
            for (; n > 0; n--) {
                k = list[n]
                if (!(k in cur) || saved[where, k] ~ /^F/) cur[k] = saved[where, k]
            }
        }

        BEGIN { comment = (arch == "aarch64") ? "[ \t]*(;|//).*$" : "[ \t]*#.*$" }
        { line[FNR] = $0; lines = FNR }
        /^[_A-Za-z][._A-Za-z0-9$]*:/ && !/^L/ { name = substr($0, 1, index($0, ":") - 1); sub(/17h[0-9a-f]+E$/, "", name); func_at[FNR] = name; scope = FNR; next }
        /^[._A-Za-z0-9$]+:/ { local_at[FNR] = substr($0, 1, index($0, ":") - 1); is_local[scope, local_at[FNR]] = 1; next }
        /^[ \t]+[a-z]/ {
            text = $0; sub(/^[ \t]+/, "", text); sub(comment, "", text)
            m = text; sub(/[ \t].*$/, "", m)
            ops = (index(text, " ") || index(text, "\t")) ? text : ""; sub(/^[^ \t]+[ \t]+/, "", ops)
            insn[FNR] = 1
            if (arch == "aarch64") {
                parse_aarch64(FNR, m, ops)
                if (m ~ /^(b\.[a-z]+|cbn?z|tbn?z)$/) { jump[FNR] = "c"; target[FNR] = ops; sub(/^.*,[ \t]*/, "", target[FNR]) }
                else if (m == "b") { jump[FNR] = "u"; target[FNR] = ops }
                else if (m == "br") jump[FNR] = "i"
                else if (m == "ret" || m == "brk") jump[FNR] = "r"
            } else {
                parse_x86_64(FNR, m, ops)
                if (m ~ /^jmp/) { jump[FNR] = (ops ~ /^\*/) ? "i" : "u"; target[FNR] = ops }
                else if (m ~ /^j/) { jump[FNR] = "c"; target[FNR] = ops }
                else if (m ~ /^(ret|ud2)/) jump[FNR] = "r"
            }
        }
        END {
            do {
                changed = 0; live = 0
                for (i = 1; i <= lines; i++) {
                    if (i in func_at) { split("", cur); live = 1; scope = i; continue }
                    if (i in local_at) {
                        if (!live) split("", cur)
                        recall(scope SUBSEP local_at[i]); recall(scope)
                        live = 1; continue
                    }
                    if (!(i in insn) || !live) continue
                    if (i in membase) {
                        b = membase[i]; x = memindex[i]; t = (b in cur) ? b : ((gpr(x) in cur) ? gpr(x) : "")
                        if (t != "" && ((b != "" && x != "") || cur[t] ~ /^F/)) hit[i] = substr(cur[t], 3)
                        else if (i in memsymbol) hit[i] = memsymbol[i]
                    }
                    if ((i in through) && !(through[i] in cur)) blind[i] = 1
                    if (i in act) apply(i)
                    if (!(i in jump)) continue
                    if (jump[i] == "i") changed += record(scope)
                    else if (jump[i] != "r" && (scope SUBSEP target[i]) in is_local) changed += record(scope SUBSEP target[i])
                    if (jump[i] != "c") live = 0
                }
            } while (changed)
            for (i = 1; i <= lines; i++) {
                if (i in func_at) owner = func_at[i]
                if (!(i in hit)) continue
                total++
                text = line[i]; sub(/^[ \t]+/, "", text); gsub(/[ \t]+/, " ", text)
                listing = listing sprintf("    %6d  %-28s %s\n            in %s\n", i, text, hit[i], owner)
                for (j = (i > 3 ? i - 3 : 1); j < i; j++) {
                    ctx = line[j]; sub(/^[ \t]+/, "", ctx); gsub(/[ \t]+/, " ", ctx)
                    listing = listing sprintf("            %s\n", ctx)
                }
            }
            printf "  indexed loads: %d\n%s", total, listing
            for (i = 1; i <= lines; i++) {
                if (!(i in blind)) continue
                unformed++
                text = line[i]; sub(/^[ \t]+/, "", text); gsub(/[ \t]+/, " ", text)
                printf "  %6d  %s: through a pointer this code does not form\n", i, text
            }
            print total + 0, unformed + 0 > countfile
        }
    ' "$1"
}

echo "target:   $target"
echo "compiler: $(rustc -vV | sed -n 's/^release: /rustc /p')"

# Each claim: its name, a pattern matching the symbol that carries it (the
# probe's own wrapper, or the library's mangled symbol), and how far its own
# calls are followed. For each claim, what is secret, what is public, and what
# the readings found its unclassified branches and its indexed loads to be:
#
#   tag-comparison       Secret: the key and the expected tag. Public: the
#                        lengths of the key, the message and the tag.
#                        Branches: the key length against the block, the tag
#                        length against the digest, and the message length
#                        through SHA-256's block loop and padding. Loads:
#                        SHA-256's round constant at the round number.
#
#   <cipher>-new         Secret: the key. Public: its length, which CAST-128
#                        takes from 5 to 16 bytes and every other type fixes.
#   <cipher>-encrypt,    Secret: the key schedule and the block. Public:
#   <cipher>-decrypt     nothing but the round numbers.
#     AES                -new: the end of the key-expansion loop; Rcon at the
#                        word index over Nk.
#     Camellia, Magma,   No unclassified branch and no indexed load.
#     PRESENT
#     CAST-128           The round count (12 or 16, from the key length) and
#                        the round index mod 3 selecting F1/F2/F3. On x86-64
#                        the fixed scan of an S-box, at the scan position.
#     DES, TDEA          -new: the shift schedule at the round number. On
#                        x86-64 the permutation tables IP, FP, PC-1 and PC-2
#                        at the output bit's position.
#     des-ct-new         Exception: the refusal of a weak or semi-weak key
#                        (SP 800-67 Rev. 2 §3.3.2). The key is compared with
#                        all sixteen without short-circuit, and the outcome
#                        is the constructor's result.
#     tdea3-ct-new       Exception: that refusal over the three components,
#                        tested once after all three are screened; the
#                        refusal of two equal components (§3.1), three tests
#                        after all three comparisons are complete; and the
#                        constructor's result.
#     tdea2-ct-new       Exception: the weak-key refusal over both components,
#                        the refusal of K1 = K2, and the constructor's result.
#     Grasshopper        The coefficient of the linear transformation at the
#                        byte position.
#     SEED               -new: the end of the schedule loop; KC at the round
#                        number.
#     SM4                -new: CK at the round number.
#     Twofish            The key length in 64-bit words, tested twice for
#                        each byte of h. The MDS entry at its row and column;
#                        in -new the RS entry at its row and column.
#     Serpent            The S-box's coefficients at the round number mod 8.
#
#   snow3g-ct-new,       Secret: the key and the IV. No unclassified branch
#   zuc128-ct-new        and no indexed load.
#   snow3g-ct-fill,      Secret: the state, the keystream and the data.
#   zuc128-ct-fill       Public: the buffer's length and how many bytes of the
#                        last keystream word an earlier call left. Branches:
#                        those two counts, through the copy loops.
#
#   chacha20-keystream   Secret: the key and the keystream. Public: the nonce
#                        and the length. Branches: the message length and the
#                        buffered offset, at block boundaries.
#   poly1305-mac         Secret: the key. Public: the message length.
#                        Branches: whole blocks and the tail.
#   x25519-ladder,       Secret: the scalar. Public: the u-coordinate.
#   x448-ladder          Branches: the ladder's loop over the scalar's bits.
#                        On aarch64, the data-independent-timing guard: on
#                        Linux whether std's feature cache is filled and
#                        whether it reports FEAT_DIT, and on both systems
#                        whether PSTATE.DIT was clear at entry, tested where
#                        the guard is dropped, on return and on unwinding.
#   x25519-agree,        Secret: the private key and the shared secret. The
#   x448-agree           all-zero test of the shared secret (RFC 7748 §6.1,
#                        §6.2) is the value the function returns.
#   ed25519-sign         Secret: the private key and the nonce. Public: the
#                        message and its length. Branches: the message length
#                        through SHA-512's block loop and padding, the comb's
#                        fixed position and entry counts, and the fixed limb
#                        loops of the field and of the arithmetic modulo L.
#                        Loads: SHA-512's round constant at the round number.
#   ed25519-from-seed,   Secret: the seed, the scalar and the prefix. Public:
#   ed25519-generate     the public key. Branches: SHA-512's buffer positions
#                        for the 32-byte seed; the one-time state of the comb
#                        table and of the key's cached tables; capacities,
#                        lengths and allocation results of the buffers that
#                        hold the scalar and the public point; iterator ends
#                        over 32-byte inputs; reference counts of the field
#                        context; the test of the public coordinates for the
#                        neutral element; and rump's test of a decoded
#                        integer's top limb for zero. That test sees the
#                        public coordinates and the clamped scalar, whose bit
#                        254 is set (RFC 8032 §5.1.5), so its top limb is
#                        nonzero for every seed. Loads: as ed25519-sign.
#   ml-kem-decaps,       Secret: the decapsulation key and the shared secret.
#   ntru-hps509-decaps   Public: the ciphertext and the parameter set.
#                        Branches: as the budget files record. Loads, ML-KEM:
#                        three parameters looked up at the parameter set.
#   chacha20poly1305-open  Secret: the key and the plaintext. Public: the
#                        lengths. Branches: the §2.8 length bound, two
#                        zero-size tests before the MAC input is freed, and
#                        the authentication result.
#   uov-sign-gf16,       Secret: the private key and the vinegar vector.
#   uov-sign-gf256       Public: the message, the salt, the parameter set and
#                        seed_pk. Branches: public indices, lengths and
#                        allocations, the key's form and parameter set,
#                        SHAKE256 positions, AES over the public seed_pk, and
#                        whether the linear system was singular, an attempt
#                        whose vinegar vector is discarded. Scalar field
#                        multiplication uses opaque masks: without them LLVM
#                        emits secret-bit branches in back-substitution.
#                        Loads: the table-driven AES key schedule under
#                        seed_pk, which reads the S-box and the decryption
#                        tables at bytes of that public key and Rcon at the
#                        word index; Keccak's round constant at the round
#                        number. The table of oil scalars is on the heap, read
#                        at loop indices, and is not in the listing.
#   hqc-decaps           Secret: the decapsulation key and the shared key.
#                        Public: the ciphertext and the parameter set.
#                        Branches: parameter sets, lengths, allocation checks,
#                        fixed loop indices, and hash padding. SampleSupport1
#                        is an exception: its threshold rejections and
#                        duplicate acceptance branch on draws derived from the
#                        private-key seed. This work depends on the key, not
#                        the ciphertext. The ciphertext comparison and the
#                        choice of shared key use masks. Loads: the powers of
#                        alpha at the syndrome index and at the public
#                        position of a codeword symbol; Keccak's round
#                        constant at the round number. The window table of the
#                        ring product is built on the stack from a secret
#                        word and read at windows of a public word, and is not
#                        in the listing.
#
# Apart from the documented result/refusal decisions and sampling exceptions,
# branch conditions and indices are public.
claims=("tag-comparison:verify_tag")
# A constant-time block-cipher type has three claims, each named after its
# probe: the key schedule and one block in each direction.
for cipher in aes128_ct aes192_ct aes256_ct camellia128_ct camellia192_ct \
              camellia256_ct cast128_ct des_ct grasshopper_ct magma_ct \
              present80_ct present128_ct seed_ct sm4_ct twofish128_ct \
              twofish192_ct twofish256_ct serpent128 serpent192 serpent256; do
    name=${cipher//_/-}
    claims+=(
        "$name-new:${cipher}_new"
        "$name-encrypt:${cipher}_encrypt_block"
        "$name-decrypt:${cipher}_decrypt_block"
    )
done
claims+=(
    "tdea3-ct-new:tdea3_ct_new"
    "tdea2-ct-new:tdea2_ct_new"
    "tdea-ct-encrypt:tdea_ct_encrypt_block"
    "tdea-ct-decrypt:tdea_ct_decrypt_block"
    "snow3g-ct-new:snow3g_ct_new"
    "snow3g-ct-fill:snow3g_ct_fill"
    "zuc128-ct-new:zuc128_ct_new"
    "zuc128-ct-fill:zuc128_ct_fill"
    "x25519-ladder:X255196scalar|X25519.*scalar_mult"
    "x448-ladder:X4486scalar|X448.*scalar_mult"
    "x25519-agree:x25519_agree|X25519PrivateKey.*agree:d0"
    "x448-agree:x448_agree|X448PrivateKey.*agree:d0"
    "ed25519-sign:ed25519_sign|Ed25519PrivateKey.*sign_message:d4"
    "ed25519-from-seed:ed25519_from_seed:d4"
    "ed25519-generate:ed25519_generate:d4"
    "ml-kem-decaps:ml_kem_decaps|ml_kem_decaps_internal:d1"
    "ntru-hps509-decaps:ntru_hps509_decaps|NtruHps509.*decaps:d0"
    "chacha20-keystream:chacha20_keystream|ChaCha2015apply_keystream"
    "poly1305-mac:poly1305_one_shot|modes8poly130512poly1305_mac"
    "chacha20poly1305-open:chacha20poly1305_open|ChaCha20Poly1305.*decrypt_in_place:d0"
    "uov-sign-gf16:4Gf16[A-Za-z0-9_]*10Procedures4sign"
    "uov-sign-gf256:5Gf256[A-Za-z0-9_]*10Procedures4sign"
    "hqc-decaps:hqc_decaps"
)
# What a reading accounted for, per target: how a compiler lays the same source
# out differs, so the counts are recorded per triple and `--accept` rewrites
# them after a person has read the listing. A line is a claim, its
# unclassified branches and its indexed loads.
budgets=$root/scripts/ct_budgets/$target.txt
# expected <claim> <column>: the recorded count, 0 for a claim not yet read.
expected() {
    [ -f "$budgets" ] || { echo 0; return; }
    awk -v claim="$1" -v column="$2" \
        '$1 == claim { print $column + 0; found = 1 } END { if (!found) print 0 }' "$budgets"
}
unread=0
rm -f "$out/$target.budgets"
for entry in "${claims[@]}"; do
    claim=${entry%%:*}
    rest=${entry#*:}
    # name:pattern[:dN], where dN is how far to follow this claim's own calls.
    # A composite operation whose parts are claims of their own takes d0, so
    # each piece is read once, where it is made.
    depth=${rest##*:}
    case $depth in
        d[0-9]) depth=${depth#d}; pattern=${rest%:*} ;;
        *) depth=3; pattern=$rest ;;
    esac
    budget=$(expected "$claim" 2)
    load_budget=$(expected "$claim" 3)
    # `set -o pipefail` would make a no-match exit the script before the
    # message below is printed.
    file=$(grep -lE "^[._a-zA-Z0-9\$]*($pattern)[._a-zA-Z0-9\$]*:" $asm | head -1 || true)
    [ -n "$file" ] || { echo "$claim: no symbol matching $pattern" >&2; exit 1; }
    symbol=$(grep -oE "^[._a-zA-Z0-9\$]*($pattern)[._a-zA-Z0-9\$]*:" "$file" | head -1 | tr -d ':')
    body=$out/$target-$claim.s
    extract() {
        awk -v sym="$1" '
            index($0, sym ":") == 1 { printing = 1 }
            printing { print }
            printing && /\.cfi_endproc/ { exit }
        ' "$2"
    }
    extract "$symbol" "$file" > "$body"
    [ -s "$body" ] || { echo "$claim: no body extracted for $symbol" >&2; exit 1; }
    # A wrapper is a short body that branches nowhere, takes no function's
    # address and hands the work to exactly one callee, by tail jump or by
    # call; follow it to the code that does the work, wherever that was
    # emitted. A body that does work of its own, even if it calls one helper,
    # is the claim itself and is kept.
    for _ in 1 2 3 4; do
        [ "$(grep -cE '^[[:space:]]+[a-z]' "$body" || true)" -le "$WRAPPER_INSTRUCTIONS" ] || break
        grep -qE "^[[:space:]]+$branches" "$body" && break
        [ -z "$(taken_functions "$body")" ] || break
        # A call may go through the GOT, which spells the symbol with a `*`
        # and a relocation suffix; the name in between is the callee.
        callee=$(grep -oE '^[[:space:]]+(b|bl|jmp|jmpq|call|callq)[[:space:]]+\*?[._a-zA-Z0-9$]+(@GOTPCREL\(%rip\))?$' "$body" \
                 | awk '{print $2}' | sed 's/@GOTPCREL(%rip)$//; s/^\*//' | sort -u || true)
        [ "$(printf '%s' "$callee" | grep -c .)" -eq 1 ] || break
        callee=$(resolve "$callee")
        callee_file=$(grep -lE "^${callee}:" $asm | head -1 || true)
        [ -n "$callee_file" ] || break
        extract "$callee" "$callee_file" > "$body.next"
        [ -s "$body.next" ] || { rm -f "$body.next"; break; }
        mv "$body.next" "$body"
        symbol=$callee
    done
    # The claim is the code this operation runs, so a function it calls is
    # part of it: append each callee's body, and each of theirs, so a branch
    # in a helper is not missed by looking only at the caller. Only this
    # crate's own functions are followed: a call into the allocator or a
    # panicking function ends a path the classification already names.
    callees_of() {
        {
            grep -oE '^[[:space:]]+(bl|call|callq|b|jmp|jmpq)[[:space:]]+\*?[._a-zA-Z0-9$]+(@GOTPCREL\(%rip\))?$' "$1" \
                | awk '{print $2}' | sed 's/@GOTPCREL(%rip)$//; s/^\*//' \
                | grep -E 'cryptography|rump' || true
            taken_functions "$1"
        } | sort -u
    }
    seen=" $symbol "
    queue=$(callees_of "$body")
    hop=0
    missing=""
    while [ "$hop" -lt "$depth" ]; do
        hop=$((hop + 1))
        next=""
        for callee in $queue; do
            callee=$(resolve "$callee")
            case $seen in *" $callee "*) continue ;; esac
            seen="$seen$callee "
            callee_file=$(grep -lE "^${callee}:" $asm | head -1 || true)
            [ -n "$callee_file" ] || { missing="$missing $callee"; continue; }
            extract "$callee" "$callee_file" > "$body.part"
            [ -s "$body.part" ] || { missing="$missing $callee"; continue; }
            cat "$body.part" >> "$body"
            next="$next $(callees_of "$body.part")"
        done
        rm -f "$body.part"
        [ -n "$next" ] || break
        queue=$next
    done
    reached=$(( $(printf '%s' "$seen" | wc -w) - 1 ))
    echo
    echo "$claim: $(grep -cE '^[[:space:]]+[a-z]' "$body" || true) instructions in $symbol"
    [ "$reached" -eq 0 ] || echo "  with $reached function(s) it calls"
    # A callee of this crate or of rump whose code was not found has not been
    # read, and the claim cannot be made over code nobody saw.
    if [ -n "$missing" ]; then
        echo "$claim: no assembly found for the callee(s)$missing" >&2
        exit 1
    fi
    grep -nE "^[[:space:]]+$branches" "$body" | cut -d: -f1 > "$body.branches" || true
    if [ -s "$body.branches" ]; then
        classify "$body.branches" "$body" "$body.unread"
    else
        echo "  no conditional branches"
        echo 0 > "$body.unread"
    fi
    indexed_loads "$body" "$body.loads"
    echo "  assembly: $body"
    found=$(cat "$body.unread")
    read -r loads unformed < "$body.loads"
    # Where a call or a jump through a register goes is read from the address
    # the code formed. One through any other pointer reaches code nobody saw.
    if [ "$unformed" -gt 0 ]; then
        echo "$claim: $unformed indirect call(s) or jump(s) through a pointer the code does not form" >&2
        exit 1
    fi
    printf '%s %s %s\n' "$claim" "$found" "$loads" >> "$out/$target.budgets"
    if [ "$found" -gt "$budget" ]; then
        echo "  UNREAD: $found unclassified branches, $budget accounted for" >&2
        unread=1
    fi
    if [ "$loads" -gt "$load_budget" ]; then
        echo "  UNREAD: $loads indexed loads, $load_budget accounted for" >&2
        unread=1
    fi
done

if [ "$accept" = yes ]; then
    mkdir -p "$(dirname "$budgets")"
    # A claim's counts are what a reading accounts for, and how many branches
    # and loads a given compiler emits for the same source differs, so
    # accepting keeps the larger of what is recorded and what this run found.
    # The file's header, which says what the readings were, is kept as it is.
    if [ -f "$budgets" ]; then
        awk '
            FNR == NR {
                if ($1 ~ /^#/) header = header $0 "\n"
                else { branches[$1] = $2 + 0; loads[$1] = $3 + 0 }
                next
            }
            {
                print $1, (branches[$1] > $2) ? branches[$1] : $2, (loads[$1] > $3) ? loads[$1] : $3
            }
            END { printf "%s", header > "/dev/stderr" }
        ' "$budgets" "$out/$target.budgets" > "$out/$target.merged" 2> "$out/$target.header"
        cat "$out/$target.header" "$out/$target.merged" > "$out/$target.budgets"
        rm -f "$out/$target.merged" "$out/$target.header"
    fi
    mv "$out/$target.budgets" "$budgets"
    echo
    echo "recorded $(grep -c . "$budgets") claims in $budgets"
    exit 0
fi
rm -f "$out/$target.budgets"

[ "$unread" -eq 0 ] || {
    echo >&2
    echo "A claim gained a branch this script cannot name or a load that indexes" >&2
    echo "constant data. Read it, and either record it with the claim or fix the" >&2
    echo "code it came from." >&2
    exit 1
}
