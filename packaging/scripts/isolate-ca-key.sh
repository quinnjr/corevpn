#!/bin/sh
# Keep the CoreVPN CA private key where only the web UI's user (corevpn-web)
# can open it: under /var/lib/corevpn-ca, a directory the VPN server (which
# never needs the key) cannot reach. Run as root by the packages on install
# and upgrade (installed as /usr/lib/corevpn/isolate-ca-key, or by install.sh
# as <prefix>/lib/corevpn/isolate-ca-key).
#
# For each config: unless it names a CA key elsewhere (security.ca_key), a
# key in its data directory is moved out (renamed first, never following a
# link, then checked where the server can no longer change it) and the
# config is pointed at it. With no key yet, the config is pointed there so
# `corevpn-server setup` writes it there. The data directory's ta.key is
# made readable by the corevpn group, for the web UI. Idempotent.
#
# Usage: isolate-ca-key                     /etc/corevpn/config.toml into
#                                           /var/lib/corevpn-ca, and each
#                                           /etc/corevpn/NAME/config.toml
#                                           (corevpn-server@NAME) into
#                                           /var/lib/corevpn-ca/NAME
#        isolate-ca-key CONFIG [CA_DIR [REV_DIR [INHERITED_KEY [MAIN_CA_CERT]]]]
#                                           one config
#
# A COREVPN_CA_KEY or COREVPN_REVOCATION_LIST in the config's environment
# file (which the units load, and which wins over the config) is the
# admin's: that item is left alone, with a warning if it is in the data
# directory.

set -u
# (the run's own stderr, kept: a signal handled inside a command whose
# stderr is silenced still reports what it did; see on_signal)
# (and /dev/null if it was closed; never kept open in a service started
# here, see the `9>&-` there)
command exec 9>&2 || exec 9>/dev/null

CA_ROOT=/var/lib/corevpn-ca
REV_ROOT=/var/lib/corevpn-revocation
# (root's: where a moved file is checked before the web UI's user gets it)
STAGE_ROOT=/var/lib
# (the units of VPN servers that cannot read their ta.key, one per line:
# `--restart-running` leaves them running, as they would not start again
# until it is fixed)
HOLD=/run/corevpn-hold-servers
# (there when the last run refused an environment file (see
# env_files_clear) and so changed nothing: `--restart-running` restarts no
# service then; the servers are not held, so an upgrade that stopped them
# starts them again, as they were)
ENV_REFUSED=/run/corevpn-env-refused
# the web UI a run left stopped for --restart-running to start (see
# resume_web)
WEB_PAUSED_MARK=/run/corevpn-web-paused
SERVER_USER=corevpn
WEB_USER=corevpn-web
GROUP=corevpn
# The file older OpenRC conf.d templates told admins to source for the web
# UI password (see sourced_in)
ADMIN_PASSWORD_FILE=/etc/corevpn/admin-password

warn() {
    echo "corevpn: $*" >&2
}

# in_dir DIR CMD...: runs CMD in DIR, entered without following a link
# another user could have swapped in for it: refused unless the directory
# entered is the one expected. Links above DIR, and DIR itself in a
# directory only root can change (e.g. an admin's /var/lib/corevpn on
# another disk), are followed; DIR in a directory another user can change
# (the server's user owns instance data directories' parent) must be a
# real directory. A name swapped after that no longer matters: CMD acts
# relative to the directory entered.
in_dir() {
    (
        dir="$1"
        shift
        parent="$(readlink -f -- "$(dirname -- "${dir}")")" || exit 1
        # (refused unless both read: a failed read must never count as safe)
        uid="$(stat -L -c %u -- "${parent}")" && mode="$(stat -L -c %a -- "${parent}")" \
            || exit 1
        case "${uid}${mode}" in
            "" | *[!0-9]*) exit 1 ;;
        esac
        if [ "${uid}" = 0 ] && [ $((0${mode} & 022)) = 0 ]; then
            real="$(readlink -f -- "${dir}")" || exit 1
        else
            real="$(norm "${parent}/$(basename -- "${dir}")")"
        fi
        cd -P -- "${dir}" 2>/dev/null && [ "$(pwd -P)" = "${real}" ] && "$@"
    )
}

# Run sh SCRIPT (with ARGS as $0, $1, ...) as USER: everything done inside
# the web UI's directories (which that user can change under us, e.g. by
# planting a link) is done as that user, never as root
as_user() {
    u="$(user_name "$1")" c="$2"
    shift 2
    su -s /bin/sh -c "${c}" "${u}" "$@" 9>&-
}

# as_server USER CMD [ARG...]: as as_user, but in group GROUP too, as the
# services run their user (systemd's Group=corevpn, OpenRC's USER:corevpn),
# where setpriv can; else as as_user, in that user's own groups only
as_server() {
    asv_uid="$(uid_of "$1")"
    asv_gid="$(awk -F: -v g="${GROUP}" '$1 == g { print $3; exit }' /etc/group 2>/dev/null)"
    if [ -n "${asv_uid}" ] && [ -n "${asv_gid}" ] && command -v setpriv >/dev/null 2>&1 \
        && setpriv --reuid "${asv_uid}" --regid "${asv_gid}" --init-groups true \
            >/dev/null 2>&1 9>&-; then
        asv_c="$2"
        shift 2
        setpriv --reuid "${asv_uid}" --regid "${asv_gid}" --init-groups \
            sh -c "${asv_c}" "$@" 9>&-
    # (else runuser, of util-linux, which every such system has, in the
    # group too: su alone would give the user's own groups, never the
    # units' Group=)
    elif [ -n "${asv_gid}" ] && asv_name="$(user_name "$1")" \
        && command -v runuser >/dev/null 2>&1 \
        && runuser -u "${asv_name}" -g "${GROUP}" -- true >/dev/null 2>&1 9>&-; then
        asv_c="$2"
        shift 2
        runuser -u "${asv_name}" -g "${GROUP}" -- sh -c "${asv_c}" "$@" 9>&-
    else
        as_user "$@"
    fi
}

# uid_of USER: USER's uid (USER itself if a number: BusyBox id takes only
# a name)
uid_of() {
    case "$1" in
        "" | *[!0-9]*) id -u "$1" 2>/dev/null ;;
        *) printf '%s\n' "$1" ;;
    esac
}

# user_name USER: USER's name, for su (which refuses a uid, as
# COREVPN_USER may give); USER itself if no account has that uid
user_name() {
    case "$1" in
        "" | *[!0-9]*)
            printf '%s\n' "$1"
            return 0
            ;;
    esac
    un="$(awk -F: -v uid="$1" '$3 == uid { print $1; exit }' /etc/passwd 2>/dev/null)"
    if [ -z "${un}" ] && command -v getent >/dev/null 2>&1; then
        un="$(getent passwd "$1" | cut -d: -f1)"
    fi
    printf '%s\n' "${un:-$1}"
}

# Whether DATA_DIR's CA certificate is the main config's (main_ca_cert):
# the same file (e.g. a link to it), or a regular file (after links) with
# the same contents, compared not for long (the server could make it a
# FIFO meanwhile)
same_ca_cert() {
    [ "$1/ca.crt" -ef "${main_ca_cert}" ] && return 0
    # (compared byte for byte with od, which every system here has: cmp
    # comes with diffutils, which a minimal install may lack)
    [ -f "$1/ca.crt" ] && [ -f "${main_ca_cert}" ] \
        && [ "$(stat -L -c %s "$1/ca.crt")" = "$(stat -L -c %s "${main_ca_cert}")" ] \
        && [ "$(stat -L -c %s "$1/ca.crt")" -le 1048576 ] \
        && scc_a="$(timeout 10 od -An -v -tx1 "$1/ca.crt" </dev/null)" \
        && scc_b="$(timeout 10 od -An -v -tx1 "${main_ca_cert}" </dev/null)" \
        && [ "${scc_a}" = "${scc_b}" ]
}

# Make DIR (in a directory the web UI's user owns) that user's, with MODE
web_dir() {
    as_user "${WEB_USER}" 'mkdir -p -m "$1" "$0" && chmod "$1" "$0"' "$1" "$2"
}

# Write standard input to TO as the web UI's user, with MODE (replacing
# TO, never writing through it)
web_write() {
    as_user "${WEB_USER}" 'umask 077
        cat > "$0.corevpn-tmp" && chmod "$1" "$0.corevpn-tmp" && sync \
            && mv -fT "$0.corevpn-tmp" "$0"' "$1" "$2"
}

# The value of VAR in environment file FILE (the last assignment, quotes
# removed), or nothing. One kept as written (one the services read
# otherwise, or, under OpenRC, a file outside the plain form): with MARK,
# printed after \001, its line number and \001; without it, nothing, and
# status 3
env_value() {
    if [ ! -f "$1" ]; then
        return 0
    fi
    # (under OpenRC the services source the file: a blank and `#` end an
    # unquoted value there, as in setup)
    openrc=0
    if [ -d /run/openrc ]; then
        openrc=1
    fi
    # (a file that cannot be read: told by a line awk refuses, as a pipe
    # hides cat's status)
    { sourced_in "$1" "${openrc}" "$2" || printf '\001READ FAILED\001\n'; } \
        | awk -v var="$2" -v openrc="${openrc}" '
        $0 == "\001READ FAILED\001" { failed = 1; exit 2 }
        # (what line s leaves open for the next, given what the lines
        # before it left open: a quote, a trailing backslash, or nothing;
        # under OpenRC as the shell reads it, else as systemd does, as
        # setup reads it)
        function open_after(s, open,    i, n, c, t, ws, cont) {
            # (a trailing backslash only carries its line on: to systemd,
            # more of the same unquoted value, where only a backslash counts)
            # ("#": a systemd comment ending in a backslash, which systemd
            # before v254 carries on to the next line, and later ones do
            # not: that line is read fresh, but unclear)
            cont = (open == "\\")
            if (cont || open == "#") { open = "" }
            n = length(s)
            i = 1
            if (openrc != 1 && open == "" && !cont) {
                t = s
                sub(/^[ \t\r\f\v]+/, "", t)
                if (t ~ /^[#;]/) {
                    if (s ~ /(^|[^\\])(\\\\)*\\$/) { return "#" }
                    return ""
                }
                i = index(s, "=")
                if (i == 0) { return "" }
                i++
                while (i <= n && substr(s, i, 1) ~ /[ \t\r\f\v]/) { i++ }
                c = substr(s, i, 1)
                if (c == "\"" || c == "\047") { open = c; i++ }
            }
            ws = 1
            for (; i <= n; i++) {
                c = substr(s, i, 1)
                if (open == "\047") {
                    if (c == "\047") { open = "" }
                    ws = 0
                    continue
                }
                if (open == "\"") {
                    if (c == "\\") {
                        if (i == n) { return "\"" }
                        i++
                    } else if (c == "\"") {
                        open = ""
                    }
                    ws = 0
                    continue
                }
                if (c == "\\") {
                    if (i == n) { return "\\" }
                    i++
                    ws = 0
                    continue
                }
                if (openrc == 1 && (c == "\"" || c == "\047")) {
                    open = c
                    ws = 0
                    continue
                }
                if (openrc == 1 && c == "#" && ws) { return "" }
                # (the shell blanks alone: another, e.g. a form feed, is
                # part of a word, as setup reads it)
                ws = (c ~ /[ \t]/)
            }
            return open
        }
        # (under OpenRC, whether logical line s (the lines a quote or a
        # backslash carries on joined by a newline) is outside the plain
        # form, as setup reads it, by what it allows: a blank line or a
        # comment; words each a NAME=value assignment; or export or
        # readonly and words each a name or such an assignment. Anything
        # else is a command, which may set anything, as is any ; & | ( ) <
        # > or backquote outside quotes and $(...). Within that form var
        # may appear only as the name of the assignment opening the line
        # (after export), else only as a read ($VAR, ${VAR}))
        function unclear(s,    i, n, c, q, depth, w, inw, nw, words, k, st, bare, eq, name, val, off, p, s0, b0, a0, rd, lv) {
            n = length(s)
            q = ""
            depth = 0
            w = ""
            inw = 0
            nw = 0
            for (i = 1; i <= n; i++) {
                c = substr(s, i, 1)
                if (q != "") {
                    w = w c
                    if (c == q) {
                        q = ""
                    } else if (q == "\"" && c == "\\") {
                        i++
                        w = w substr(s, i, 1)
                    }
                    continue
                }
                if (c == "\\") {
                    i++
                    if (substr(s, i, 1) != "\n") {
                        inw = 1
                        w = w c substr(s, i, 1)
                    }
                    continue
                }
                if (c == "\"" || c == "\047") {
                    inw = 1
                    q = c
                    w = w c
                    continue
                }
                if (depth > 0) {
                    w = w c
                    if (c == "(") {
                        depth++
                    } else if (c == ")") {
                        depth--
                    }
                    continue
                }
                if (c == "$" && substr(s, i + 1, 1) == "(") {
                    inw = 1
                    w = w "$("
                    i++
                    depth = 1
                    continue
                }
                if (c == "#" && !inw) { break }
                # (blanks as the shell splits on them: space, tab and
                # newline only)
                if (c ~ /[ \t\n]/) {
                    if (inw) {
                        words[++nw] = w
                        w = ""
                        inw = 0
                    }
                    continue
                }
                if (c ~ /[;&|()<>`]/) { return 1 }
                inw = 1
                w = w c
            }
            if (q != "" || depth > 0) { return 1 }
            if (inw) { words[++nw] = w }
            if (nw == 0) { return 0 }
            st = 1
            bare = 0
            if (words[1] == "export" || words[1] == "readonly") {
                st = 2
                bare = 1
            }
            for (k = st; k <= nw; k++) {
                if (words[k] ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { continue }
                if (bare && words[k] ~ /^[A-Za-z_][A-Za-z0-9_]*$/) { continue }
                return 1
            }
            lv = length(var)
            for (k = 1; k <= nw; k++) {
                eq = index(words[k], "=")
                if (eq > 0) {
                    name = substr(words[k], 1, eq - 1)
                    val = substr(words[k], eq + 1)
                } else {
                    name = words[k]
                    val = ""
                }
                # (readonly naming it, bare or not: the shell then refuses
                # any later assignment, which this reading would take)
                if (name == var && words[1] == "readonly") { return 1 }
                if (name == var && eq > 0) {
                    # (only as the assignment opening the line)
                    if (k != st) { return 1 }
                    continue
                }
                off = 0
                while ((p = index(substr(val, off + 1), var)) > 0) {
                    s0 = off + p
                    off = s0 + lv - 1
                    b0 = ""
                    if (s0 > 1) { b0 = substr(val, s0 - 1, 1) }
                    a0 = substr(val, s0 + lv, 1)
                    if (b0 ~ /^[A-Za-z0-9_]$/ || a0 ~ /^[A-Za-z0-9_]$/) { continue }
                    rd = (b0 == "$" || (b0 == "{" && s0 > 2 && substr(val, s0 - 2, 1) == "$" && a0 == "}"))
                    if (!rd) { return 1 }
                }
            }
            return 0
        }
        { sub(/\r$/, "") }
        {
            was = state
            state = open_after($0, state)
        }
        # (outside OpenRC, a line another value carries on is part of it,
        # never an assignment: one that looks like this one is kept as
        # written, as setup keeps it)
        openrc != 1 && was != "" {
            if ($0 ~ ("^[ \t\r\f\v]*(export[ \t\r\f\v]+)?" var "[ \t\r\f\v]*=")) {
                last = $0
                sub(/^[ \t\r\f\v]+/, "", last)
                sub(/[ \t\r\f\v]+$/, "", last)
                kept = 1
                at = NR
            }
            next
        }
        # (under OpenRC, each logical line as the shell reads it, the lines
        # a quote or a backslash carries on joined: the first one outside
        # the plain form (unclear) makes the whole file so, whatever
        # follows it, as setup reads it; a value carried over several lines
        # is plain only if it is another variable value)
        openrc == 1 {
            if (was == "") {
                logical = $0
                lstart = NR
            } else {
                logical = logical "\n" $0
            }
            if (state != "") { next }
            if (!bad) {
                t = logical
                sub(/^[ \t\r\f\v]+/, "", t)
                sub(/^export[ \t\r\f\v]+/, "", t)
                if (unclear(logical) || (lstart != NR && index(t, var "=") == 1)) {
                    bad = 1
                    badat = lstart
                    badline = logical
                    sub(/^[ \t\r\f\v]+/, "", badline)
                    sub(/[ \t\r\f\v]+$/, "", badline)
                }
            }
            if (lstart != NR) { next }
        }
        $0 ~ ("^[ \t\r\f\v]*(export[ \t\r\f\v]+)?" var "[ \t\r\f\v]*=") {
            v = $0
            # (under OpenRC, where the shell reads it, `VAR =` is no
            # assignment, and a blank right after `=` ends an empty value)
            if (openrc == 1) {
                if ($0 !~ ("^[ \t\r\f\v]*(export[ \t\r\f\v]+)?" var "=")) { next }
                w = v
                sub(/^[^=]*=/, "", w)
                # (but `VAR= cmd`, which may set VAR for cmd only, or for
                # the shell too, e.g. `VAR= :`: kept as written, as setup
                # keeps it)
                if (w ~ /^[ \t\r\f\v]/) {
                    if (w ~ /^[ \t\r\f\v]*(#.*)?$/) {
                        last = ""
                        kept = 0; at = NR
                    } else {
                        last = w
                        sub(/^[ \t\r\f\v]+/, "", last)
                        kept = 1; at = NR
                    }
                    next
                }
            }
            # (blanks around `=` too, as systemd reads the file)
            sub(/^[^=]*=[ \t\r\f\v]*/, "", v)
            # (trailing blanks go before quotes, as setup reads it)
            sub(/[ \t\r\f\v]+$/, "", v)
            # (a quoted value is what is between its quotes, when only
            # blanks or, under OpenRC, a comment follow them)
            q = substr(v, 1, 1)
            if (q == "\"" || q == "\047") {
                end = index(substr(v, 2), q)
                if (end > 0) {
                    after = substr(v, end + 2)
                    if (openrc == 1) {
                        # (as the shell reads it: text straight after the
                        # quote joins the value, up to a blank (`"x"#y` is
                        # `x#y`); after a blank, a comment, or else a
                        # command, for which alone VAR is set: the shell
                        # value stays)
                        tail = after
                        sub(/[ \t\r\f\v].*$/, "", tail)
                        more = substr(after, length(tail) + 1)
                        sub(/^[ \t\r\f\v]+/, "", more)
                        # (a command after it, which may take VAR for
                        # itself alone or, e.g. `:`, leave it set: kept as
                        # written, as setup keeps it)
                        if (more != "" && more !~ /^#/) { last = v; kept = 1; at = NR; next }
                        # (another quote in the text joined, as setup
                        # refuses it: kept as written)
                        # (or a double-quoted one the shell expands, or any
                        # shell syntax joined, e.g. `"x";`, as setup refuses
                        # them too)
                        if ((q == "\"" && substr(v, 2, end - 1) ~ /[$`\\]/) \
                            || tail ~ /[\\;&|<>()$`"\047*?[]/ || tail ~ /:~/) { last = v; kept = 1; at = NR; next }
                        last = substr(v, 2, end - 1) tail
                        kept = 0; at = NR
                        next
                    }
                    if (after ~ /^[ \t\r\f\v]*$/) {
                        last = substr(v, 2, end - 1)
                        kept = 0; at = NR
                        next
                    }
                    # (other text after the quote: kept as written, quotes
                    # and all, as setup keeps it)
                    last = v
                    kept = 1; at = NR
                    next
                }
                # (a quote not closed on its line: the value goes on past
                # it; kept as written, as setup keeps it)
                last = v
                kept = 1; at = NR
                next
            }
            if (openrc == 1 && v !~ /^["\047]/) {
                # (a comment after a space or tab alone, as the shell and
                # setup read it: after a form feed, it is part of the value,
                # refused below as a blank in it)
                sub(/[ \t]+#.*$/, "", v)
                # (an escape or other shell syntax, which the shell reads
                # otherwise, as setup refuses it: kept as written)
                if (v ~ /[\\;&|<>()$`"\047*?[]/ || v ~ /^~/ || v ~ /:~/) { last = v; kept = 1; at = NR; next }
                # (`VAR=x cmd`, which may set VAR for cmd alone or, e.g.
                # with `:`, for the shell too: kept as written, as setup
                # keeps it)
                if (v ~ /[ \t\r\f\v]/) { last = v; kept = 1; at = NR; next }
            }
            last = v
            kept = 0; at = NR
        }
        # (with MARK, a value kept as written is told by a leading \001,
        # the number of its line and another \001)
        # (outside OpenRC systemd reads a backslash as an escape, which
        # this does not follow: kept as written, as setup refuses it)
        # (under OpenRC, a quote or a backslash left open at the end, which
        # the shell fails on: unclear)
        END {
            if (failed) { exit 2 }
            if (openrc != 1 && index(last, "\\") > 0) { kept = 1 }
            if (openrc == 1 && state != "" && !bad) {
                bad = 1
                badat = lstart
                badline = logical
            }
            if (bad) {
                last = badline
                kept = 1
                at = badat
            }
            # (MARK assigns: 1 if a line assigns it, an empty value
            # included, as the shell reads it, never one inside another
            # value; for an unclear file nothing, its callers told by
            # env_value failing, as setup skips it)
            if (mark == "assigns") {
                if (at != "" && !bad) { print 1 }
                exit 0
            }
            # (without MARK, one kept as written is never printed, the
            # text of a refused line maybe holding a secret: status 3)
            if (kept && last != "" && mark == "") { exit 3 }
            if (last != "") { print ((mark != "" && kept) ? "\001" at "\001" : "") last }
        }
    ' mark="${3:-}" -
}

# sourced_in FILE OPENRC VAR: FILE as setup reads it for VAR; under
# OpenRC (OPENRC 1) each line that only sources ADMIN_PASSWORD_FILE, as
# older conf.d templates suggested, made an empty one where that file
# plainly sets nothing for VAR (a regular file, not a link, never naming
# VAR, clear for it): its values are never taken, as they could not be
# rewritten there; else kept, a command, unclear. Fails if FILE cannot be
# read.
sourced_in() {
    if [ "$2" != 1 ] || [ "$1" = "${ADMIN_PASSWORD_FILE}" ] \
        || [ -L "${ADMIN_PASSWORD_FILE}" ] || [ ! -f "${ADMIN_PASSWORD_FILE}" ] \
        || [ "$(wc -c < "${ADMIN_PASSWORD_FILE}" 2>/dev/null || echo 1048577)" -gt 1048576 ] \
        || grep -qF -- "$3" "${ADMIN_PASSWORD_FILE}" 2>/dev/null \
        || ! env_value "${ADMIN_PASSWORD_FILE}" "$3" >/dev/null; then
        cat -- "$1"
        return
    fi
    awk -v src="${ADMIN_PASSWORD_FILE}" '{
        t = $0
        sub(/[ \t]+$/, "", t)
        if (t ~ /^[ \t]*\.[ \t]/) {
            sub(/^[ \t]*\.[ \t]+/, "", t)
            if (t == src) { print ""; next }
        }
        print
    }' "$1"
}

# Whether the services of CONFIG (with data directory DATA_DIR) get VAR
# from their environment: its environment file, else (the main config,
# under OpenRC) each service's own conf.d file. 0: they do, from a place
# the caller leaves alone (with a warning if the services would get
# different values, or the web UI cannot use it); 1: they do not; 2: they
# do, and it is in DATA_DIR (env_path), which the caller moves, renaming it
# in the files (env_files) with set_env; 3: the services would get
# different values (warned: nothing is moved, and the run fails).
env_overrides() {
    env_path=""
    file="$(dirname "$1")/environment"
    env_files="${file}"
    value="$(env_value "${file}" "$3" mark)"
    env_file="${file}"
    as_written=""
    aw_line=""
    soh="$(printf '\001')"
    # (one kept as written: \001, its line number, \001, the value)
    case "${value}" in
        "${soh}"*) as_written=1 value="${value#?}" aw_line="${value%%"${soh}"*}" \
            value="${value#*"${soh}"}" ;;
    esac
    if [ -z "${value}" ] && [ -d /run/openrc ] && [ "$3" = COREVPN_CA_KEY ] \
        && runs_config /etc/conf.d/corevpn-web "$1"; then
        # (the CA key is the web UI's alone, as its script and setup take
        # it: the server's conf.d, which the server never reads it from,
        # need not agree)
        value="$(env_value /etc/conf.d/corevpn-web "$3" mark)"
        file=/etc/conf.d/corevpn-web
        case "${value}" in
            "${soh}"*) as_written=1 value="${value#?}" aw_line="${value%%"${soh}"*}" \
                value="${value#*"${soh}"}" ;;
        esac
        if [ -n "${value}" ]; then
            env_files=/etc/conf.d/corevpn-web
        fi
    elif [ -z "${value}" ] && [ -d /run/openrc ] && [ "$3" != COREVPN_CA_KEY ] \
        && { runs_config /etc/conf.d/corevpn-server "$1" \
            || runs_config /etc/conf.d/corevpn-web "$1"; }; then
        # (never the CA key, the web UI's alone: where no web UI runs this
        # config, the environment file above alone gives it, as setup and
        # effective take it)
        # (each conf.d only where its service runs this config, as setup
        # reads them: one running another config, e.g. an instance's,
        # keeps its own values, never compared with these)
        server_value=""
        web_value=""
        rv_server=""
        rv_web=""
        if runs_config /etc/conf.d/corevpn-server "$1"; then
            rv_server=1
            server_value="$(env_value /etc/conf.d/corevpn-server "$3" mark)"
        fi
        if runs_config /etc/conf.d/corevpn-web "$1"; then
            rv_web=1
            web_value="$(env_value /etc/conf.d/corevpn-web "$3" mark)"
        fi
        if [ -z "${rv_web}" ]; then
            web_value="${server_value}"
        fi
        if [ -z "${rv_server}" ]; then
            server_value="${web_value}"
        fi
        file=/etc/conf.d/corevpn-server
        if [ -z "${rv_server}" ]; then
            file=/etc/conf.d/corevpn-web
        fi
        # (one kept as written, in either file: refused below, naming it)
        case "${server_value}" in
            "${soh}"*) web_value="${server_value}" ;;
            *)
                case "${web_value}" in
                    "${soh}"*) server_value="${web_value}"
                        file=/etc/conf.d/corevpn-web ;;
                esac
                ;;
        esac
        if [ "${server_value}" != "${web_value}" ]; then
            warn "/etc/conf.d/corevpn-server and /etc/conf.d/corevpn-web give the" \
                 "server and the web UI different $3 values: make them the same (or" \
                 "set it in ${env_file}) and run $0 again"
            return 3
        fi
        value="${server_value}"
        # (one setup refuses, as the environment file above)
        case "${value}" in
            "${soh}"*) as_written=1 value="${value#?}" aw_line="${value%%"${soh}"*}" \
                value="${value#*"${soh}"}" ;;
        esac
        if [ -n "${rv_server}" ] && [ -n "${rv_web}" ]; then
            env_files="/etc/conf.d/corevpn-server
/etc/conf.d/corevpn-web"
        elif [ -n "${rv_server}" ] || [ -n "${rv_web}" ]; then
            env_files="${file}"
        fi
    fi
    # (a quoted value followed by other text (under OpenRC, another quote):
    # the services read it otherwise than as written, so nothing is moved,
    # as setup refuses it)
    if [ -n "${as_written}" ]; then
        # (by its number, never its text, which may hold a secret)
        warn "${file}${aw_line:+ (line ${aw_line})} may set $3 in a way the services" \
             "read otherwise (text after a closing quote; shell syntax their shell" \
             "expands; or, under OpenRC, a line other than plain NAME=value" \
             "assignments, e.g. a command, or another mention of $3): write the" \
             "plain path, quoted as a whole if at all, on a line of its own, and" \
             "run $0 again"
        return 3
    fi
    # (systemd may ignore an `export` line: which value the units get is
    # unclear, so nothing is moved, as setup refuses it)
    if [ ! -d /run/openrc ] && [ -f "${file}" ] \
        && grep -Eq "^[[:space:]]*export[[:space:]]+$3[[:space:]]*=" "${file}"; then
        warn "${file} sets $3 on an \`export\` line, which systemd may ignore:" \
             "remove \`export\` there and run $0 again"
        return 3
    fi
    if [ -z "${value}" ]; then
        return 1
    fi
    # (shell syntax, e.g. `${DIR}/ca.key`, which the services' shell may
    # expand: the admin's own setting, never read literally or rewritten;
    # systemd's EnvironmentFile= expands no `$` or backquote, so under a
    # running systemd the path is the one written, checked as any other)
    shell_syntax=""
    case "${value}" in
        *\\*) shell_syntax=1 ;;
        *'$'* | *'`'*)
            # (literal only where systemd is known to read the file: with
            # no init system running (e.g. an image build), OpenRC's shell
            # may source it later)
            if [ -d /run/openrc ] || [ ! -d /run/systemd/system ]; then
                shell_syntax=1
            fi
            ;;
    esac
    if [ -n "${shell_syntax}" ]; then
        warn "${file} sets $3 with shell syntax (${value}): left as it is;" \
             "make sure it names a place out of the VPN server's reach"
        return 0
    fi
    # (resolved as the services do: relative to the data directory)
    case "${value}" in
        /*) env_path="$(abs_path "${value}")" ;;
        ../* | */../* | */.. | ..) env_path="$(beside "$2" "${value}")" ;;
        *) env_path="$(norm "$2/${value}")" ;;
    esac
    env_path="$(as_under "$2" "${env_path}")"
    case "${env_path}" in
        "$2"/*)
            return 2
            ;;
    esac
    case "$3" in
        COREVPN_CA_KEY) web_can_use "${env_path}" key ;;
        *) web_can_use "${env_path}" list ;;
    esac
    return 0
}

# set_env VAR VALUE: sets VAR to VALUE wherever env_files (from
# env_overrides) set it, keeping each file's owner and mode
set_env() {
    # (unquoted, so a blank, quote, backslash or other character the
    # OpenRC scripts' shell reads (they source the file as root) would
    # change its meaning, or run as a command: the ones env_value refuses)
    case "$2" in
        *\"* | *\'* | *\\* | *[[:space:]]* | *[\;\&\|\<\>\(\)\$\`\*\?\[]* | \~* | *:\~*)
            warn "not naming $2 for $1 in ${env_files}: a quote, backslash, blank or" \
                 "other shell syntax in the path"
            return 1
            ;;
    esac
    # (every file written first, then all renamed: a failure leaves them
    # all as they were, never the services naming different places; one
    # file per line, as a path may hold blanks)
    nl='
'
    written=""
    old_ifs="${IFS}"
    IFS="${nl}"
    set -f
    for f in ${env_files}; do
        if [ ! -f "${f}" ]; then
            continue
        fi
        if [ -L "${f}" ]; then
            f="$(readlink -f "${f}")"
        fi
        # (two names for one file, e.g. both services' conf.d linked to
        # one: written once)
        case "${nl}${written}" in
            *"${nl}${f}${nl}"*) continue ;;
        esac
        tmp="${f}.corevpn-tmp"
        # (through the environment: awk -v would interpret backslashes)
        # (under OpenRC only the lines the shell takes as assignments, as
        # env_value reads them: `VAR=x cmd` sets VAR for cmd alone, kept)
        openrc=0
        if [ -d /run/openrc ]; then
            openrc=1
        fi
        if cp -p "${f}" "${tmp}" && VAR_NAME="$1" VAR_VALUE="$2" awk -v openrc="${openrc}" '
            {
                l = $0
                sub(/\r$/, "", l)
            }
            openrc == 1 && l ~ ("^[ \t\r\f\v]*(export[ \t\r\f\v]+)?" ENVIRON["VAR_NAME"] "[ \t\r\f\v]*=") {
                keep = 0
                if (l !~ ("^[ \t\r\f\v]*(export[ \t\r\f\v]+)?" ENVIRON["VAR_NAME"] "=")) { keep = 1 }
                w = l
                sub(/^[^=]*=/, "", w)
                if (w ~ /^[ \t\r\f\v]/ && w !~ /^[ \t\r\f\v]*(#.*)?$/) { keep = 1 }
                q = substr(w, 1, 1)
                if (q == "\"" || q == "\047") {
                    end = index(substr(w, 2), q)
                    if (end > 0) {
                        after = substr(w, end + 2)
                        tail = after
                        sub(/[ \t\r\f\v].*$/, "", tail)
                        more = substr(after, length(tail) + 1)
                        sub(/^[ \t\r\f\v]+/, "", more)
                        if (more != "" && more !~ /^#/) { keep = 1 }
                    }
                } else if (w !~ /^[ \t\r\f\v]/) {
                    v = w
                    sub(/[ \t\r\f\v]+#.*$/, "", v)
                    sub(/[ \t\r\f\v]+$/, "", v)
                    if (v ~ /[ \t\r\f\v]/) { keep = 1 }
                }
                if (keep) { print; next }
            }
            l ~ ("^[ \t\r\f\v]*(export[ \t\r\f\v]+)?" ENVIRON["VAR_NAME"] "[ \t\r\f\v]*=") {
                e = ""
                if (l ~ /^[ \t\r\f\v]*export[ \t\r\f\v]/) { e = "export " }
                print e ENVIRON["VAR_NAME"] "=" ENVIRON["VAR_VALUE"]
                next
            }
            { print }
        ' "${f}" > "${tmp}"; then
            written="${written}${f}${nl}"
            continue
        fi
        unlink "${tmp}" 2>/dev/null
        for w in ${written}; do
            unlink "${w}.corevpn-tmp"
        done
        IFS="${old_ifs}"
        set +f
        warn "could not rewrite ${f} (all left as they were)"
        return 1
    done
    sync
    # (each original kept beside it until all are renamed: one failed
    # rename puts back those already done, so none names the new place)
    for w in ${written}; do
        if ! cp -p "${w}" "${w}.corevpn-orig"; then
            for k in ${written}; do
                unlink "${k}.corevpn-orig" 2>/dev/null
                unlink "${k}.corevpn-tmp" 2>/dev/null
            done
            IFS="${old_ifs}"
            set +f
            warn "could not keep a copy of ${w} (all left as they were)"
            return 1
        fi
    done
    done_renames=""
    # (no signal between the first rename and the last: the files never
    # left disagreeing; see on_signal)
    begin_critical
    for w in ${written}; do
        if ! mv -f "${w}.corevpn-tmp" "${w}"; then
            # (one per line, as a path may hold blanks; named, comma
            # separated, in the warning)
            unrestored="" unrestored_shown=""
            for d in ${done_renames}; do
                if ! mv -f "${d}.corevpn-orig" "${d}"; then
                    unrestored="${unrestored}${d}${nl}"
                    unrestored_shown="${unrestored_shown}${unrestored_shown:+, }${d}"
                fi
            done
            # (an original not put back is kept, for the admin to)
            for k in ${written}; do
                case "${nl}${unrestored}" in
                    *"${nl}${k}${nl}"*) ;;
                    *) unlink "${k}.corevpn-orig" 2>/dev/null ;;
                esac
                unlink "${k}.corevpn-tmp" 2>/dev/null
            done
            IFS="${old_ifs}"
            set +f
            # (warned before a signal deferred meanwhile ends the run)
            if [ -n "${unrestored}" ]; then
                warn "could not rename over ${w}, nor put back ${unrestored_shown}: they name" \
                     "$2 for $1; their originals are beside them, as .corevpn-orig:" \
                     "move each back yourself"
            else
                warn "could not rename over ${w} (all left as they were)"
            fi
            end_critical
            return 1
        fi
        done_renames="${done_renames}${w}${nl}"
    done
    # (the environment names the new place, if a take is under way: see
    # interrupted)
    if [ -n "${stage:-}" ]; then
        take_named=1
    fi
    # (the originals, which may hold the admin password, go before a
    # deferred signal can stop the run)
    for w in ${written}; do
        unlink "${w}.corevpn-orig"
    done
    IFS="${old_ifs}"
    set +f
    end_critical
}

# clear_old_backup FILE: a backup an interrupted `setup` left (a hard link
# to FILE) would make it look hard-linked elsewhere and keep it from
# moving: removed (by the server's user, who owns the data directory: not
# root, whom a swapped directory could steer elsewhere); another file there
# is warned about
clear_old_backup() {
    if [ -f "$1.corevpn-old" ] && [ "$1" -ef "$1.corevpn-old" ]; then
        # (as the data directory's owner, who may not be corevpn: e.g.
        # OpenRC's COREVPN_USER, or a systemd drop-in's User=)
        as_user "$(stat -c %u "$(dirname "$1")")" 'unlink "$0"' "$1.corevpn-old"
    fi
    if [ -e "$1.corevpn-old" ] || [ -L "$1.corevpn-old" ]; then
        warn "$1.corevpn-old, a replaced file an interrupted setup left (maybe" \
             "a CA key), is readable by the VPN server: remove it (or keep it" \
             "elsewhere if you still need it)"
    fi
}

# move_env_item VAR OLD NEW MODE DIR DIR_MODE CONSEQUENCE: moves OLD (in a
# data directory, named by VAR in env_files) to NEW in DIR, the web UI's
# user's, and names NEW there instead; CONSEQUENCE says what fails until
# OLD is moved
move_env_item() {
    # (refused before anything moves, as set_env would refuse it after)
    case "$3" in
        *\"* | *\'* | *\\* | *[[:space:]]* | *[\;\&\|\<\>\(\)\$\`\*\?\[]* | \~* | *:\~*)
            warn "not naming $3 in ${env_files}: a quote, backslash, blank or" \
                 "other shell syntax in the path"
            return 1
            ;;
    esac
    web_dir "$5" "$6" || return 1
    if [ -e "$2" ] || [ -L "$2" ]; then
        if [ -e "$3" ] || [ -L "$3" ]; then
            warn "both $2 (named by $1 in ${env_files}) and $3 exist: keep the" \
                 "right one in $3, remove the other and run $0 again (until then $7)"
            return 0
        fi
        clear_old_backup "$2"
        if ! take_file "$2" "$3" "$4"; then
            warn "until $2 is moved, $7"
            return 0
        fi
        if ! set_env "$1" "$3"; then
            undo_take "$3" "$2"
            return 1
        fi
        commit_take
        config_follows "$1" "$3"
        return 0
    fi
    set_env "$1" "$3" && config_follows "$1" "$3"
}

# config_follows VAR PATH: the config (${config}) names PATH too, where the
# environment now does, for the root CLI (`corevpn-server client` and
# `revoke`), which reads the config but not the services' environment;
# a config naming another place is warned about instead
# same_path A B: whether A and B name one place: the same file, or (for
# places not there yet) the same spelling once each directory's links
# are followed
same_path() {
    if [ "$1" = "$2" ] || [ "$1" -ef "$2" ]; then
        return 0
    fi
    sp_a="$(real_spelling "$1")" sp_b="$(real_spelling "$2")"
    [ -n "${sp_a}" ] && [ "${sp_a}" = "${sp_b}" ]
}

# real_spelling PATH: PATH with the links of its longest existing part
# followed (readlink -m, which BusyBox lacks)
real_spelling() {
    rs_head="$1" rs_tail=""
    while [ ! -e "${rs_head}" ] && [ ! -L "${rs_head}" ] && [ "${rs_head}" != / ] \
        && [ "${rs_head}" != . ]; do
        rs_tail="/$(basename -- "${rs_head}")${rs_tail}"
        rs_head="$(dirname -- "${rs_head}")"
    done
    rs_head="$(readlink -f -- "${rs_head}" 2>/dev/null)" || return 0
    printf '%s%s\n' "${rs_head%/}" "${rs_tail}"
}

config_follows() {
    case "$1" in
        COREVPN_CA_KEY) key=ca_key ;;
        *) key=revocation_list ;;
    esac
    current="$(toml_value "${config}" security "${key}")"
    if [ -z "${current}" ]; then
        set_security "${config}" "${key}" "$2"
    elif ! same_path "$(resolved "${config}" "$(data_dir_of "${config}")" "${key}" x)" "$2"; then
        warn "${config} names ${current} as ${key}, but the services use $2 ($1):" \
             "set it to $2 there, or the root CLI (client, revoke) uses the other"
    fi
}

# held CONFIG DATA_DIR UNIT: whether CONFIG's VPN server (UNIT) uses
# tls-auth but cannot read its ta.key, so would not start again: then UNIT
# is added to the hold list and the admin told how to fix it
held() {
    if ta_key_malformed "$1" "$2"; then
        warn "$2/ta.key is not a whole OpenVPN static key (256 bytes of hex," \
             "in its BEGIN and END lines or alone, in a UTF-8 text file of at" \
             "most 64 KiB), and the VPN server now refuses to start on" \
             "it: regenerate it with setup, or fix the key's text;" \
             "run $0 again, then restart $3. Until then $3, if running," \
             "keeps running as it is, with its revocation list where it is (the" \
             "web UI cannot record revocations there)"
        printf '%s\n' "$3" >> "${HOLD}"
        return 0
    fi
    if ! ta_key_unreadable "$1" "$2"; then
        return 1
    fi
    warn "the VPN server ($(server_user_of "$1")) cannot read $2/ta.key, and now refuses" \
         "to start without it: check it is the real key, then chown" \
         "$(server_user_of "$1"):${GROUP} $2/ta.key; chmod 0640 $2/ta.key; run $0 again," \
         "then restart $3. Until then $3, if running, keeps running as it" \
         "is, with its revocation list where it is (the web UI cannot record" \
         "revocations there)"
    printf '%s\n' "$3" >> "${HOLD}"
    return 0
}

# ta_key_unreadable CONFIG DATA_DIR: whether CONFIG's VPN server uses
# tls-auth but cannot read DATA_DIR's ta.key
# tls_auth_off CONFIG: whether CONFIG turns tls-auth off, in a [security]
# table or as `security.tls_auth` / `security = { tls_auth = ... }`
tls_auth_off() {
    if [ "$(toml_value "$1" security tls_auth)" = false ]; then
        return 0
    fi
    security_elsewhere "$1" && awk '
        { sub(/\r$/, "") }
        /^[ \t\r\f\v]*\[/ { exit }
        /^[ \t\r\f\v]*"?security"?[ \t\r\f\v]*\.[ \t\r\f\v]*"?tls_auth"?[ \t\r\f\v]*=[ \t\r\f\v]*false([ \t\r\f\v]|#|$)/ { found = 1; exit }
        /^[ \t\r\f\v]*"?security"?[ \t\r\f\v]*=[ \t\r\f\v]*\{/ && /[{,][ \t\r\f\v]*"?tls_auth"?[ \t\r\f\v]*=[ \t\r\f\v]*false([ \t\r\f\v]|,|\}|$)/ { found = 1; exit }
        END { exit !found }
    ' "$1"
}

# (read with a timeout: a FIFO the server's user swapped in for the file
# must not hang a package upgrade)
# ta_key_malformed CONFIG DATA_DIR: whether, with tls-auth on, ta.key is
# UTF-8 text that is not blank and not a whole static key, which the
# server refuses (as parse_static_key reads it: through a link, as the
# server opens it, and read as the server's user). One it cannot read is
# ta_key_unreadable's. One that is not a regular file, is over 64 KiB, or
# is not UTF-8 text it refuses too.
ta_key_malformed() {
    if [ ! -e "$2/ta.key" ] || tls_auth_off "$1"; then
        return 1
    fi
    if [ ! -f "$2/ta.key" ] || [ "$(stat -L -c %s "$2/ta.key")" -gt 65536 ]; then
        return 0
    fi
    as_server "$(server_user_of "$1")" 'timeout 10 cat -- "$0" </dev/null' "$2/ta.key" \
            2>/dev/null | od -An -v -tx1 | awk '
            # Every byte as two hex digits, so a NUL or any other byte is
            # data, never the end of a record (as in some awks)
            function val(h) { return index(HEX, substr(h, 1, 1)) * 16 + index(HEX, substr(h, 2, 1)) - 17 }
            # (trimmed of what Rust takes for whitespace: ASCII, and
            # U+0085, U+00A0, U+1680, U+2000-200A, U+2028/9, U+202F,
            # U+205F, U+3000, in UTF-8)
            function ws_at_start(l,   k, t) {
                for (k = 1; k <= NWS; k++) {
                    t = WS[k]
                    if (substr(l, 1, length(t)) == t) { return length(t) }
                }
                return 0
            }
            function ws_at_end(l,   k, t) {
                for (k = 1; k <= NWS; k++) {
                    t = WS[k]
                    if (length(l) >= length(t) && substr(l, length(l) - length(t) + 1) == t) {
                        return length(t)
                    }
                }
                return 0
            }
            function trim(l,   n) {
                while ((n = ws_at_start(l)) > 0) { l = substr(l, n + 1) }
                while ((n = ws_at_end(l)) > 0) { l = substr(l, 1, length(l) - n) }
                return l
            }
            function to_hex(text,   k, out) {
                out = ""
                for (k = 1; k <= length(text); k++) {
                    out = out sprintf("%02x", index(ASCII, substr(text, k, 1)) + 31)
                }
                return out
            }
            # (as parse_static_key: any text around one BEGIN ... END block
            # of 512 hex digits, ASCII blanks between them skipped; with no
            # BEGIN line at all, the 512 digits alone, comment and marker
            # lines skipped, as older versions read it)
            function line(l,   k, b) {
                l = trim(l)
                if (l != "") { blank = 0 }
                if (bad) { return }
                if (state != 1) {
                    if (state == 0 && l == BEGIN_HEX) { state = 1 }
                    return
                }
                if (armored && l == END_HEX) { state = 2; return }
                # (a comment line inside the block, as older versions read
                # it: skipped; with no armor, a marker line too)
                if (substr(l, 1, 2) == "23") { return }
                if (!armored && substr(l, 1, 2) == "2d") { return }
                for (k = 1; k <= length(l); k += 2) {
                    b = val(substr(l, k, 2))
                    if ((b >= 9 && b <= 13) || b == 32) { continue }
                    if (!((b >= 48 && b <= 57) || (b >= 65 && b <= 70) || (b >= 97 && b <= 102))) {
                        bad = 1
                        return
                    }
                    digits++
                }
                if (digits > 512) { bad = 1 }
            }
            function keep(l) {
                LINES[++n] = l
                if (trim(l) == BEGIN_HEX) { armored = 1 }
            }
            BEGIN {
                HEX = "0123456789abcdef"
                ASCII = " !\"#$%&\047()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
                NWS = split("09 0a 0b 0c 0d 20 c285 c2a0 e19a80 e28080 e28081 e28082 e28083 e28084 e28085 e28086 e28087 e28088 e28089 e2808a e280a8 e280a9 e280af e2819f e38080", WS, " ")
                BEGIN_HEX = to_hex("-----BEGIN OpenVPN Static key V1-----")
                END_HEX = to_hex("-----END OpenVPN Static key V1-----")
                state = 0; digits = 0; blank = 1; bad = 0; cur = ""; n = 0; armored = 0
            }
            {
                for (i = 1; i <= NF; i++) {
                    h = $i
                    b = val(h)
                    # (UTF-8, as read_to_string takes it: the second byte
                    # narrower after some leads, so no overlong forms,
                    # surrogates or code points past U+10FFFF)
                    if (need > 0) {
                        lo = 128; hi = 191
                        if (first) {
                            if (lead == 224) { lo = 160 }
                            else if (lead == 237) { hi = 159 }
                            else if (lead == 240) { lo = 144 }
                            else if (lead == 244) { hi = 143 }
                        }
                        if (b < lo || b > hi) { notutf8 = 1 }
                        first = 0
                        need--
                    } else if (b >= 194 && b <= 223) { need = 1; lead = b; first = 1 }
                    else if (b >= 224 && b <= 239) { need = 2; lead = b; first = 1 }
                    else if (b >= 240 && b <= 244) { need = 3; lead = b; first = 1 }
                    else if (b >= 128) { notutf8 = 1 }
                    # (lines as Rust splits them: at LF)
                    # (kept, read once whether the key is armored is known)
                    if (h == "0a") { keep(cur); cur = "" } else { cur = cur h }
                }
            }
            END {
                if (cur != "") { keep(cur) }
                state = armored ? 0 : 1
                for (k = 1; k <= n; k++) { line(LINES[k]) }
                # (not UTF-8 text: the server refuses it too)
                if (notutf8 || need) { exit 0 }
                exit (blank || (!bad && (!armored || state == 2) && digits == 512)) ? 1 : 0
            }
        '
}

# (a user su cannot switch to says nothing about the file: not held)
ta_key_unreadable() {
    [ -e "$2/ta.key" ] && ! tls_auth_off "$1" \
        && as_user "$(server_user_of "$1")" true 2>/dev/null \
        && ! as_server "$(server_user_of "$1")" 'test -r "$0"' "$2/ta.key"
}

# server_user_of CONFIG: the user CONFIG's VPN server runs as (under
# OpenRC, as the conf.d files of the service running it say)
server_user_of() {
    user=""
    if [ -d /run/openrc ]; then
        # (the service running CONFIG, as OpenRC runs it: the main one, by
        # its conf.d's COREVPN_CONFIG, else the main config; else the
        # corevpn-server.NAME whose own conf.d, sourced after the server's,
        # names it (an empty one: the main config) or inherits it; its own
        # COREVPN_USER, an empty one included (the default), over the
        # server's)
        su_main="$(conf_config "$(env_value /etc/conf.d/corevpn-server COREVPN_CONFIG)")"
        if [ "${su_main}" -ef "$1" ] || [ "${su_main}" = "$1" ]; then
            user="$(env_value /etc/conf.d/corevpn-server COREVPN_USER)"
        else
            for su_script in /etc/init.d/corevpn-server.*; do
                if [ ! -e "${su_script}" ]; then
                    continue
                fi
                su_conf="/etc/conf.d/${su_script##*/}"
                # (one whose conf.d is unclear names nothing and assigns
                # nothing: the server's, which the main one runs, as setup
                # skips it)
                su_config="$(env_value "${su_conf}" COREVPN_CONFIG)"
                if [ -z "${su_config}" ] && ! env_assigns "${su_conf}" COREVPN_CONFIG; then
                    su_config="$(env_value /etc/conf.d/corevpn-server COREVPN_CONFIG)"
                fi
                su_config="$(conf_config "${su_config}")"
                if [ "${su_config}" -ef "$1" ] || [ "${su_config}" = "$1" ]; then
                    user="$(env_value "${su_conf}" COREVPN_USER)"
                    if [ -z "${user}" ] && ! env_assigns "${su_conf}" COREVPN_USER; then
                        user="$(env_value /etc/conf.d/corevpn-server COREVPN_USER)"
                    fi
                    break
                fi
            done
        fi
    elif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        # (as its unit runs it, a drop-in's User= included: a loaded unit
        # with no User=, e.g. one a drop-in cleared, runs as root)
        su_unit="$(unit_of "$1")"
        user="$(systemctl show -p User --value "${su_unit}" 2>/dev/null)"
        if [ -z "${user}" ] \
            && [ "$(systemctl show -p LoadState --value "${su_unit}" 2>/dev/null)" = loaded ]; then
            user=root
        fi
    fi
    printf '%s\n' "${user:-${SERVER_USER}}"
}

# conf_config VALUE: the config a COREVPN_CONFIG of VALUE runs, as the
# init script takes it: empty, the main config; relative, from `/`, where
# openrc-run runs it
conf_config() {
    case "$1" in
        "") printf '%s\n' /etc/corevpn/config.toml ;;
        /*) printf '%s\n' "$1" ;;
        *) printf '/%s\n' "$1" ;;
    esac
}

# runs_config CONFD CONFIG: whether the main service whose conf.d file is
# CONFD runs CONFIG, as its script takes COREVPN_CONFIG, by the place each
# names (links, `.` and `//` resolved, as setup and the init scripts
# compare them); one that cannot be read plainly: taken to run the main
# config, so its values are still compared there, never skipped
runs_config() {
    rc_b="$(norm "$2")"
    rc_r="$(readlink -f -- "${rc_b}" 2>/dev/null)"
    if [ -n "${rc_r}" ]; then
        rc_b="${rc_r}"
    fi
    if ! rc_v="$(env_value "$1" COREVPN_CONFIG)"; then
        rc_v=/etc/corevpn/config.toml
    fi
    rc_a="$(norm "$(conf_config "${rc_v}")")"
    rc_r="$(readlink -f -- "${rc_a}" 2>/dev/null)"
    if [ -n "${rc_r}" ]; then
        rc_a="${rc_r}"
    fi
    [ "${rc_a}" = "${rc_b}" ]
}

# unit_of CONFIG: the systemd unit running CONFIG's VPN server
unit_of() {
    if [ "$1" = /etc/corevpn/config.toml ]; then
        echo corevpn-server.service
    else
        # (the instance as written, never systemd-escaped: the template's
        # paths use %i, so corevpn-server@site-a runs /etc/corevpn/site-a)
        echo "corevpn-server@$(basename "$(dirname "$1")").service"
    fi
}

# mask_held: masks (until reboot or unmask_held) each held unit that is
# running, so a later restart by an older package's scriptlet (an RPM's
# %postun) is refused and it keeps running
mask_held() {
    if [ ! -d /run/systemd/system ]; then
        return 0
    fi
    # (after a refused environment file, the web UI too: nothing was moved
    # for its new user, so restarted on its new unit it could neither issue
    # nor revoke; it keeps running on its old one)
    mh_units=""
    if [ -f "${HOLD}" ]; then
        mh_units="$(cat "${HOLD}")"
    fi
    if [ -f "${ENV_REFUSED}" ]; then
        mh_units="${mh_units}
corevpn-web.service"
    fi
    printf '%s\n' "${mh_units}" | while read -r unit; do
        if [ -z "${unit}" ] || { [ -f "${HOLD}.masked" ] && grep -qxF "${unit}" "${HOLD}.masked"; }; then
            continue
        fi
        if systemctl is-active --quiet "${unit}" \
            && systemctl mask --runtime "${unit}" >/dev/null 2>&1; then
            printf '%s\n' "${unit}" >> "${HOLD}.masked"
            # (a unit file in /etc/systemd/system outranks the mask in /run)
            if [ "$(systemctl show -p LoadState --value "${unit}" 2>/dev/null)" != masked ] \
                && [ "${unit}" = corevpn-web.service ] && [ -f "${ENV_REFUSED}" ]; then
                warn "${unit} could not be kept from restarting (a copy of its unit" \
                     "file in /etc/systemd/system outranks the mask in /run): the upgrade" \
                     "may restart it as its new user, which can neither issue nor revoke" \
                     "until the environment file refused above is fixed and $0 run again"
            elif [ "$(systemctl show -p LoadState --value "${unit}" 2>/dev/null)" != masked ]; then
                warn "${unit} could not be kept from restarting (a copy of its unit" \
                     "file in /etc/systemd/system outranks the mask): the upgrade" \
                     "may restart it, and it will not start until what was named above" \
                     "(e.g. its ta.key) is fixed"
            else
                warn "${unit} is masked until this upgrade ends; should the upgrade" \
                     "fail before then, the next one (or a reboot) unmasks it, or unmask" \
                     "it with $0 --unmask-held (or systemctl unmask --runtime ${unit})"
            fi
        fi
    done
}

# unmask_held: undoes mask_held
unmask_held() {
    if [ ! -f "${HOLD}.masked" ]; then
        return 0
    fi
    while read -r unit; do
        systemctl unmask --runtime "${unit}" >/dev/null 2>&1 || true
        # (nor restarted later for the older package: newer RPM macros mark
        # units for a restart after the transaction instead)
        systemctl set-property --runtime "${unit}" Markers=-needs-restart \
            >/dev/null 2>&1 || true
    done < "${HOLD}.masked"
    rm -f "${HOLD}.masked"
}


# start_enabled: starts the enabled VPN server and web UI (except a held
# server, and the web UI bound to it), for an upgrade from a package that
# stopped them first (which were running is not known)
start_enabled() {
    se_main_failed=""
    if [ ! -d /run/systemd/system ]; then
        return 0
    fi
    for unit in corevpn-server.service corevpn-web.service; do
        # (the ones the old package stopped, where its preinst noted them
        # (COREVPN_STOPPED_UNITS, one per line), enabled or not: one the
        # admin had stopped before stays stopped; with no note, the
        # enabled ones)
        if [ -n "${COREVPN_STOPPED_UNITS+set}" ]; then
            if ! printf '%s\n' "${COREVPN_STOPPED_UNITS}" | grep -qxF "${unit}"; then
                continue
            fi
        elif ! systemctl is-enabled --quiet "${unit}" 2>/dev/null; then
            continue
        fi
        # (after a refused environment file, nothing was moved for the web
        # UI's new user: started, it could neither issue nor revoke)
        if [ "${unit}" = corevpn-web.service ] && [ -f "${ENV_REFUSED}" ]; then
            warn "corevpn-web.service was stopped for the upgrade and stays stopped," \
                 "as an environment file was refused (named above): fix it, run $0," \
                 "then start it"
            continue
        fi
        if [ -f "${HOLD}" ] && grep -qxF "${unit}" "${HOLD}"; then
            warn "${unit} was stopped for the upgrade and is held until what was" \
                 "named above (e.g. its ta.key) is fixed and $0" \
                 "run again: the VPN it serves is down until then"
            continue
        fi
        # (the web UI's unit binds to the main server's: starting it would
        # start a held server too, and fail with it)
        if [ "${unit}" = corevpn-web.service ] && [ -f "${HOLD}" ] \
            && grep -qxF corevpn-server.service "${HOLD}" \
            && ! systemctl is-active --quiet corevpn-server.service; then
            warn "corevpn-web.service cannot start before corevpn-server.service" \
                 "(held, see above): start it once that one runs"
            continue
        fi
        # (the main server's start refused, or failed and stopped: the web
        # UI, bound to it, stays stopped, as starting it would start that
        # server, against the local policy or to fail again; warned of
        # once)
        if [ "${unit}" = corevpn-web.service ] && [ -n "${se_main_failed:-}" ]; then
            warn "corevpn-web.service stays stopped with corevpn-server.service" \
                 "(above): start it once that one runs"
            continue
        fi
        if unit_do start "${unit}" >/dev/null 2>&1; then
            if [ -n "${COREVPN_STOPPED_UNITS+set}" ]; then
                echo "corevpn: ${unit} was stopped for the upgrade and is started again" >&2
            else
                echo "corevpn: ${unit} is enabled, so started after the upgrade (it" \
                     "may not have been running before)" >&2
            fi
        else
            if [ "${unit}" = corevpn-server.service ]; then
                if [ -n "${unit_refused}" ]; then
                    se_main_failed=1
                else
                    case "$(systemctl is-active "${unit}" 2>/dev/null)" in
                        inactive | failed) se_main_failed=1 ;;
                    esac
                fi
            fi
            start_failed "${unit}"
        fi
    done
}

# clear_stale_rev_files: run once the web UI is paused (see pause_web), so
# no web UI of the old install revokes while a list is copied over itself
clear_stale_rev_files() {
    # (a lock or list an older install left there, its web UI then running as
    # the server's user, which could still hold the lock or rewrite the list:
    # a lock goes, made afresh by the web UI; a list is copied to one of the
    # web UI's user's own and renamed over it, as that user, which owns
    # these directories; also in an instance's directory)
    # (the lists: those named revoked-clients.json, the default, and any a
    # config names there, e.g. by COREVPN_REVOCATION_LIST; never another
    # file, e.g. an admin's backup, which is left, and said. A list's lock is its name with its extension replaced
    # by json.lock, as the server names it, and always empty: a file so
    # named, empty and no list a config names, is a lock)
    # (named lists compared as paths, by any spelling or link)
    rev_is_named() {
        # (in a subshell of its own, whatever shell runs this: its exit
        # never ends the helper)
        printf '%s\n' "${rev_named}" | (
            while IFS= read -r rin_named; do
                if [ -n "${rin_named}" ] && same_path "$1" "${rin_named}"; then
                    exit 0
                fi
            done
            exit 1
        )
    }
    rev_named=""
    for rev_config in /etc/corevpn/config.toml /etc/corevpn/*/config.toml; do
        if [ -f "${rev_config}" ]; then
            rev_named="${rev_named}$(effective "${rev_config}" "$(data_dir_of "${rev_config}")" \
                revocation_list revoked-clients.json COREVPN_REVOCATION_LIST)
"
        fi
    done
    # (the locks first: one the old install made, private to the server's
    # user, is one the web UI's user can neither take nor copy. The server
    # removes it (clear-stale-lock): opened as root without following a
    # link or blocking, only an empty regular file with one name, taken
    # without waiting, and removed while its name still leads to it, so a
    # revocation holding it is never overtaken (one held is left, and
    # said), and one waiting for it finds its name gone and takes the new
    # one. A list whose lock is left is left too, told once)
    # (none while an old web UI that could not be paused still runs: one
    # of an older release, waiting for a lock, would take it removed, while
    # a new one is made beside it; its list is left too, told)
    # (the server installed beside this helper, e.g. by install.sh under its
    # prefix, else the one on PATH)
    rev_left=""
    rev_bin="${0%/lib/corevpn/*}/bin/corevpn-server"
    if [ ! -x "${rev_bin}" ]; then
        rev_bin="$(command -v corevpn-server 2>/dev/null)" || rev_bin=/usr/bin/corevpn-server
    fi
    for rev_file in "${REV_ROOT}"/*.json.lock "${REV_ROOT}"/.*.json.lock \
        "${REV_ROOT}"/*/*.json.lock "${REV_ROOT}"/*/.*.json.lock; do
        if ! rev_stale "${rev_file}" || [ -s "${rev_file}" ] || rev_is_named "${rev_file}"; then
            continue
        fi
        if [ -n "${WEB_STILL_RUNNING:-}" ]; then
            warn "${rev_file}, a revocation list's lock, is not ${WEB_USER}'s, and is" \
                 "left while the old web UI still runs: remove it yourself once it is" \
                 "stopped and no revocation runs (its list stays as it is until then)"
            rev_left="${rev_left}${rev_file}
"
            continue
        fi
        rev_rc=0
        rev_why="$("${rev_bin}" clear-stale-lock "${rev_file}" 2>&1 >/dev/null)" || rev_rc=$?
        case "${rev_rc}" in
            0) continue ;;
            3) warn "${rev_file}, a revocation list's lock, is not ${WEB_USER}'s, and" \
                    "another process holds it now: remove it yourself once no revocation" \
                    "runs (its list stays as it is until then)" ;;
            4) warn "${rev_file}, a revocation list's lock, was replaced while it was" \
                    "being removed (a process may be using the list now): remove it" \
                    "yourself once no revocation runs (its list stays as it is until then)" ;;
            *) warn "${rev_file}, a revocation list's lock, is not ${WEB_USER}'s, and" \
                    "could not be removed${rev_why:+ (${rev_why})}: remove it yourself" \
                    "once no revocation runs (its list stays as it is until then)" ;;
        esac
        rev_left="${rev_left}${rev_file}
"
    done
    # (then each list, under its lock, taken without waiting: one held, e.g.
    # by a `corevpn-server revoke` running now or a web UI started
    # otherwise, is left as it is, and said. A list with no lock yet gets
    # one, private, as the web UI makes it: a revoke starting meanwhile then
    # waits for it, never has its change copied over)
    for rev_file in "${REV_ROOT}"/* "${REV_ROOT}"/.[!.]* "${REV_ROOT}"/..?* \
        "${REV_ROOT}"/*/* "${REV_ROOT}"/*/.[!.]* "${REV_ROOT}"/*/..?*; do
        if ! rev_stale "${rev_file}"; then
            continue
        fi
        # (a lock, empty, is the lock pass's; another file no config names,
        # left, and said: it may be a list named elsewhere, e.g. in a
        # systemd drop-in)
        case "${rev_file}" in
            */revoked-clients.json) ;;
            *)
                if ! rev_is_named "${rev_file}"; then
                    case "${rev_file}" in
                        *.json.lock)
                            if [ ! -s "${rev_file}" ]; then
                                continue
                            fi
                            # (holding data, so no lock: the server refuses
                            # it, whoever owns it)
                            warn "${rev_file} holds data, so it is no revocation list's" \
                                 "lock, and the server refuses it as one: if it is a list," \
                                 "rename it (and the config naming it) so it is not another" \
                                 "list's lock (that list's name with its extension replaced" \
                                 "by json.lock); else move it away"
                            continue
                            ;;
                    esac
                    warn "${rev_file} is not ${WEB_USER}'s, and no config names it as a" \
                         "revocation list: left as it is (if it is one, e.g. named in a" \
                         "systemd drop-in, give it to ${WEB_USER} yourself)"
                    continue
                fi
                ;;
        esac
        # (its lock: its name, its extension, after the last dot, but a
        # leading dot alone starts none, as for the server, replaced by
        # json.lock)
        rev_base="${rev_file##*/}"
        case "${rev_base}" in
            ?*.*) rev_lock="${rev_file%.*}.json.lock" ;;
            *) rev_lock="${rev_file}.json.lock" ;;
        esac
        if printf '%s' "${rev_left}" | grep -qxF -- "${rev_lock}"; then
            continue
        fi
        if ! command -v flock >/dev/null 2>&1; then
            warn "${rev_file} is not ${WEB_USER}'s, and flock is missing to take its" \
                 "lock: give it to ${WEB_USER} yourself"
            continue
        fi
        as_user "${WEB_USER}" '
            # (a lock only as a regular file, never through a link or at a
            # FIFO, which would hang the open: a new one made with
            # noclobber, so a name put there meanwhile is never followed)
            if [ -L "$1" ] || { [ -e "$1" ] && [ ! -f "$1" ]; }; then
                exit 1
            fi
            if [ ! -e "$1" ]; then
                (umask 077 && set -C && : >"$1") 2>/dev/null || [ -f "$1" ] || exit 1
            fi
            if [ -L "$1" ] || [ ! -f "$1" ]; then
                exit 1
            fi
            # (opened read and write: never blocking, even on a FIFO put
            # there since, and lockable over NFS, as the server opens it;
            # then what was opened checked, never what the name is now)
            exec 8<>"$1" || exit 1
            if [ -L "$1" ] || [ ! -f /dev/fd/8 ] || [ ! /dev/fd/8 -ef "$1" ]; then
                exit 1
            fi
            flock -n 8 || exit 3
            umask 022; t="$0.corevpn-tmp"; rm -f -- "$t" \
                && cp -- "$0" "$t" && mv -f -- "$t" "$0"' "${rev_file}" "${rev_lock}" \
            || case "$?" in
                3) warn "${rev_file} is not ${WEB_USER}'s, and its lock is held now (or" \
                        "cannot be locked there): give it to ${WEB_USER} yourself once no" \
                        "revocation runs" ;;
                *) warn "${rev_file} is not ${WEB_USER}'s, and could not be made so now" \
                        "(it or its lock could not be opened, or copied): give it to" \
                        "${WEB_USER} yourself" ;;
            esac
    done
}

rev_stale() {
    case "$1" in
        *.tmp | *.corevpn-tmp) return 1 ;;
    esac
    [ -f "$1" ] && [ ! -L "$1" ] \
        && [ "$(stat -c %U "$1" 2>/dev/null)" != "${WEB_USER}" ]
}

# pause_failed SERVICE: warns that the running web UI SERVICE could not
# be stopped (refused by the local policy, see unit_do, or failed)
pause_failed() {
    if [ -n "${unit_refused:-}" ]; then
        pf_why="the local policy (policy-rc.d) refused to stop it"
    else
        pf_why="it could not be stopped"
    fi
    warn "$1 keeps running while the CA key and revocation list move, as" \
         "${pf_why}: a revocation made in it meanwhile may be lost; revoke" \
         "again once the upgrade is done"
    WEB_STILL_RUNNING=1
}

# pause_web: stops a running web UI while keys and lists move (an old one,
# still able to write the data directory, would otherwise record a
# revocation in a list nothing reads any more); resumed when this exits,
# for the package scripts to restart it with its new unit
pause_web() {
    web_paused=""
    WEB_STILL_RUNNING=""
    if [ -d /run/systemd/system ]; then
        # (stopped unless stopped already: also one activating, e.g. after a
        # crash, waiting to restart, which no process shows yet)
        pw_state="$(systemctl is-active corevpn-web.service 2>/dev/null)" || true
        if [ -n "${pw_state}" ] && [ "${pw_state}" != inactive ] \
            && [ "${pw_state}" != failed ] && [ "${pw_state}" != unknown ]; then
            if unit_do stop corevpn-web.service >/dev/null 2>&1; then
                web_paused=systemd
            else
                pause_failed corevpn-web.service
            fi
        fi
    elif [ -d /run/openrc ] && command -v rc-service >/dev/null 2>&1; then
        # (and each copy, corevpn-web.NAME, for an instance's config: as
        # "openrc SERVICE...")
        # (an older script, still in place until corevpn-server-openrc's
        # upgrade, keeps one pidfile for every copy, and stops whichever
        # process it names: with more than one running, none is stopped
        # through it, and the admin is told)
        # (the processes older scripts started, noted first: stopped here
        # through the new scripts, which tell them by the note)
        note_upgrade
        if ! grep -q '^own_pidfile()' /etc/init.d/corevpn-web 2>/dev/null; then
            pw_running=0
            for pw_script in /etc/init.d/corevpn-web /etc/init.d/corevpn-web.*; do
                if [ -e "${pw_script}" ] \
                    && rc_running "${pw_script##*/}"; then
                    pw_running=$((pw_running + 1))
                fi
            done
            if [ "${pw_running}" -gt 1 ]; then
                warn "several web UIs (corevpn-web and its copies) run under an older" \
                     "init script that cannot stop one alone: they keep running while" \
                     "the CA key and revocation list move, and a revocation made" \
                     "meanwhile may be lost; stop them, then restart them, afterwards"
                WEB_STILL_RUNNING=1
                trap 'resume_web done' EXIT
                trap on_signal INT TERM HUP
                return 0
            fi
        fi
        for pw_script in /etc/init.d/corevpn-web /etc/init.d/corevpn-web.*; do
            if [ ! -e "${pw_script}" ]; then
                continue
            fi
            pw_svc="${pw_script##*/}"
            if rc_running "${pw_svc}"; then
                unit_refused=""
                if rc-service "${pw_svc}" stop >/dev/null 2>&1; then
                    web_paused="${web_paused:-openrc} ${pw_svc}"
                else
                    pause_failed "${pw_svc}"
                fi
            fi
        done
    fi
    # (and one its service did not start, e.g. by hand, or under neither
    # init system: still running, as one not paused; only on this host,
    # never one in a container, in a PID namespace of its own)
    pw_here=""
    if [ -z "${WEB_STILL_RUNNING}" ] && subcommand_running web; then
        pw_here=1
    fi
    if [ -n "${pw_here}" ]; then
        warn "a web UI (corevpn-server web) runs outside its service, so it keeps" \
             "running while the CA key and revocation list move: a revocation made" \
             "in it meanwhile may be lost; stop it, then start it again afterwards"
        WEB_STILL_RUNNING=1
    fi
    trap 'resume_web done' EXIT
    # (dash and BusyBox sh skip the EXIT trap on a signal: an interrupted
    # upgrade must not leave the web UI stopped)
    trap on_signal INT TERM HUP
}

# on_signal: an interrupted run cleans up and stops, unless in a critical
# section (renames that name a new place, and committing it), which then
# finishes first: see begin_critical
on_signal() {
    if [ -n "${critical:-}" ]; then
        signal_pending=1
        return 0
    fi
    exec 2>&9
    interrupted
    resume_web
    trap - EXIT
    exit 1
}

begin_critical() {
    critical=1
}

end_critical() {
    critical=""
    if [ -n "${signal_pending:-}" ]; then
        signal_pending=""
        on_signal
    fi
}

# interrupted: a file staged by take_file and not yet committed goes back
# to where it was (moved out by a link: the stage holds its only name), so
# an interrupted run never strands a CA key or list
interrupted() {
    # (a stage made, nothing in it yet)
    if [ -n "${stage:-}" ] && [ ! -e "${stage}/file" ] && [ ! -L "${stage}/file" ]; then
        rmdir "${stage}" 2>/dev/null
        stage="" take_from="" take_to="" take_named="" take_copied=""
        return 0
    fi
    if [ -n "${stage:-}" ] && [ -e "${stage}/file" ] && [ -n "${take_from:-}" ]; then
        # (once the config or environment names the new place, finished
        # instead: put back, the key would be in the server's reach again)
        if [ -n "${take_named:-}" ]; then
            commit_take
        else
            # (with the copy already written at the new place, which a
            # later run would otherwise find beside it, and refuse)
            if [ -n "${take_to:-}" ]; then
                as_user "${WEB_USER}" 'unlink "$0"; unlink "$0.corevpn-tmp"' "${take_to}" \
                    2>/dev/null
            fi
            # (the original still in place, e.g. interrupted between link
            # and unlink, or while copying: the staged file is a link to
            # it, or a copy, maybe partial, and simply goes)
            if [ -n "${take_copied:-}" ] \
                || in_dir "$(dirname "${take_from}")" sh -c '[ "$0" -ef "$1" ]' \
                    "$(basename "${take_from}")" "${stage}/file"; then
                unlink "${stage}/file"
                rmdir "${stage}"
                warn "${take_from}: interrupted while being moved; left in place"
                stage="" take_from="" take_to="" take_named="" take_copied=""
            elif in_dir "$(dirname "${take_from}")" sh -c '[ -e "$0" ] || [ -L "$0" ]' \
                "$(basename "${take_from}")"; then
                # (another file there since, e.g. a list a revocation just
                # made: neither is lost)
                warn "${take_from} was being moved when interrupted, and another" \
                     "file is there now: the original is ${stage}/file; keep what" \
                     "you need of both (for a revocation list, every entry), then" \
                     "run $0 again"
                stage="" take_from="" take_to="" take_named="" take_copied=""
            else
                put_back "${take_from}" "interrupted while being moved"
            fi
        fi
    fi
}

resume_web() {
    # (a run done, whose caller restarts the servers next, with
    # COREVPN_WEB_RESTART_NEXT=1: the web UI is left for --restart-running
    # to start once the servers have restarted, never started and then
    # restarted again with the server it is bound to)
    if [ "${1:-}" = done ] && [ "${COREVPN_WEB_RESTART_NEXT:-}" = 1 ] \
        && [ -n "${web_paused:-}" ] \
        && printf '%s\n' "${web_paused}" > "${WEB_PAUSED_MARK}" 2>/dev/null; then
        web_paused=""
        return 0
    fi
    case "${web_paused:-}" in
        # (with the unit a package upgrade just installed, which runs it as
        # the user that can read the moved CA key: the package scripts
        # reload units only after this)
        systemd)
            systemctl daemon-reload >/dev/null 2>&1 || true
            if ! unit_do start corevpn-web.service >/dev/null 2>&1; then
                start_failed corevpn-web.service
            fi
            ;;
        # (OpenRC reads the init script as it starts it: only one that runs
        # it as its own user, never an older one still in place, e.g. on
        # Alpine before the openrc subpackage's upgrade, which then starts
        # it with --restart-running; see start_paused_web)
        # (each service paused; a copy, corevpn-web.NAME, is a link to the
        # same script; an older mark, "openrc" alone, the main one)
        openrc*)
            rw_svcs="${web_paused#openrc}"
            if [ -z "${rw_svcs}" ]; then
                rw_svcs=corevpn-web
            fi
            # (left to corevpn-server-openrc's upgrade only where one
            # follows, as on Alpine, which says so with
            # COREVPN_WEB_OPENRC_NEXT=1; elsewhere, e.g. Devuan with a script
            # an older install.sh put there, nothing would start it: the
            # admin is told how)
            if grep -q "^command_user=\"${WEB_USER}:" /etc/init.d/corevpn-web 2>/dev/null \
                || ! printf '%s\n' "${web_paused}" > "${WEB_PAUSED_MARK}" 2>/dev/null; then
                for rw_svc in ${rw_svcs}; do
                    if ! rc-service "${rw_svc}" start >/dev/null 2>&1 9>&-; then
                        warn "could not start ${rw_svc} again after the upgrade: run" \
                             "\`rc-service ${rw_svc} start\` to see why"
                    fi
                done
            elif [ "${COREVPN_WEB_OPENRC_NEXT:-}" = 1 ]; then
                warn "the web UI stays stopped until its new init script is" \
                     "installed (corevpn-server-openrc), which starts it"
            else
                warn "the web UI (${rw_svcs}) is stopped: /etc/init.d/corevpn-web" \
                     "is an older script, which runs it as a user that cannot read" \
                     "the moved CA key. Install the new one (packaging/openrc/" \
                     "corevpn-web, e.g. with install.sh), then run" \
                     "'$0 --start-paused-web'"
            fi
            ;;
    esac
    web_paused=""
}

# main_list_held MAIN_DATA_DIR MAIN_LIST: the unit of an instance reading
# the main list (through the main data directory, by any name, or by
# naming it) that cannot read its ta.key, if any: it keeps running on
# that list, which then stays where it is
main_list_held() {
    for held_config in /etc/corevpn/*/config.toml; do
        if [ ! -f "${held_config}" ]; then
            continue
        fi
        # (one whose data directory cannot be read here may read the main
        # list: it stays where it is, as for a held server)
        if table_elsewhere "${held_config}" server; then
            unit_of "${held_config}"
            return 0
        fi
        held_dir="$(data_dir_of "${held_config}")"
        held_list="$(effective "${held_config}" "${held_dir}" revocation_list revoked-clients.json \
            COREVPN_REVOCATION_LIST)"
        if { [ "${held_dir}" -ef "$1" ] || [ "${held_dir}" = "$1" ] \
            || [ "$(as_under "$1" "${held_list}")" = "$(as_under "$1" "$2")" ]; } \
            && { ta_key_malformed "${held_config}" "${held_dir}" \
                || ta_key_unreadable "${held_config}" "${held_dir}"; }; then
            unit_of "${held_config}"
            return 0
        fi
    done
}

# unhold UNIT: takes UNIT off the hold list (checked afresh)
unhold() {
    if [ -f "${HOLD}" ] && grep -qxF "$1" "${HOLD}"; then
        grep -vxF "$1" "${HOLD}" > "${HOLD}.tmp" || true
        mv -f "${HOLD}.tmp" "${HOLD}"
    fi
}

# subcommand_running SUB: whether corevpn-server SUB (e.g. `web`, `run`)
# runs on this host, in this PID namespace (never one in a container's
# own): read from /proc, never pgrep, which a minimal system may lack; a
# process whose program is corevpn-server and whose first argument, the
# subcommand, is SUB, never one merely naming them
subcommand_running() {
    sr_ns="$(readlink /proc/self/ns/pid 2>/dev/null)"
    for sr_dir in /proc/[0-9]*; do
        if [ -r "${sr_dir}/cmdline" ] \
            && tr '\000' '\n' < "${sr_dir}/cmdline" 2>/dev/null \
                | (IFS= read -r a0 && IFS= read -r a1 \
                    && [ "${a0##*/}" = corevpn-server ] && [ "${a1}" = "$1" ]) \
            && [ "$(readlink "${sr_dir}/ns/pid" 2>/dev/null)" = "${sr_ns}" ]; then
            return 0
        fi
    done
    return 1
}

# note_upgrade: under OpenRC, notes in root's /run, for each program run
# by older scripts, that their processes may run: the new scripts then
# tell those (see old_processes there). Only when older scripts ran it: no
# service of it has a pidfile of its own, which this release's scripts,
# or a supervisor, always write, while its processes run; their shared
# pidfile itself may be gone, e.g. removed by one instance stopping while
# others ran. The new scripts drop the note once no process it may name
# runs.
note_upgrade() {
    for nu_prog in corevpn-server corevpn-web; do
        # (its subcommand: the server's `run`, the web UI's `web`)
        nu_sub=run
        if [ "${nu_prog}" = corevpn-web ]; then
            nu_sub=web
        fi
        nu_own=""
        for nu_file in "/run/${nu_prog}.pid" "/run/${nu_prog}".*.pid; do
            if [ -e "${nu_file}" ]; then
                nu_own=1
            fi
        done
        # (the program wherever installed, e.g. install.sh's /usr/local)
        if [ -z "${nu_own}" ] && [ ! -e "/run/corevpn-old-${nu_prog}" ] \
            && subcommand_running "${nu_sub}"; then
            # (when, in seconds since boot to the hundredth, as the new
            # scripts compare a process's start)
            cut -d' ' -f1 /proc/uptime > "/run/corevpn-old-${nu_prog}"
        fi
    done
}

# unit_do ACTION UNIT: systemctl ACTION UNIT, only if the local policy
# (Debian's policy-rc.d) allows that action now, asked with the unit's
# full name, as deb-systemd-invoke asks it, and with its init script's
# name, as invoke-rc.d does: done only if both allow it (0, 104 or 105),
# so a policy written for either name is kept; refused on anything else,
# e.g. 101 while an image is built, 106 or an error (unit_refused set)
unit_do() {
    unit_refused=""
    if [ -x /usr/sbin/policy-rc.d ]; then
        for ud_name in "$2" "${2%.service}"; do
            /usr/sbin/policy-rc.d "${ud_name}" "$1" >/dev/null 2>&1
            case $? in
                0 | 104 | 105) ;;
                *)
                    unit_refused=1
                    return 1
                    ;;
            esac
        done
    fi
    systemctl "$1" "$2"
}

# rc_running SERVICE: whether OpenRC's SERVICE runs: started, or "crashed",
# as one an older script started shows once the pidfile it shared is gone
# (its process is found by the new script's stop)
rc_running() {
    rc-service "$1" status >/dev/null 2>&1 9>&-
    case $? in
        0 | 32) return 0 ;;
    esac
    return 1
}

# restart_running: restarts the running VPN servers (except held ones) and
# web UI, with the units or init scripts an upgrade just installed
# mark_restart: notes when an upgrade began (wall-clock microseconds, UTC,
# as systemd gives a unit's start below: one clock, whatever time was spent
# suspended), for `--restart-running --since-mark` to skip a unit an older
# package's scriptlet already restarted since
mark_restart() {
    mr_now="$(date -u +%s%6N 2>/dev/null)"
    case "${mr_now}" in
        # (a date without %N: to the second, compared as such below)
        "" | *[!0-9]*) mr_now="$(date -u +%s)" ;;
    esac
    printf '%s\n' "${mr_now}" > /run/corevpn-restart-mark 2>/dev/null || true
}

# start_paused_web: starts the web UI a run done with
# COREVPN_WEB_RESTART_NEXT=1 left stopped (see resume_web)
start_paused_web() {
    [ -f "${WEB_PAUSED_MARK}" ] || return 0
    spw_kind="$(cat "${WEB_PAUSED_MARK}" 2>/dev/null)"
    rm -f "${WEB_PAUSED_MARK}"
    web_paused="${spw_kind}"
    resume_web
}

# restarted_since UNIT: whether UNIT (re)started after the mark, or is
# marked to be restarted at the end of the transaction (newer systemd RPM
# macros only mark it): either way, once
restarted_since() {
    case "$(systemctl show -p Markers --value "$1" 2>/dev/null)" in
        *needs-restart*) return 0 ;;
    esac
    [ -f /run/corevpn-restart-mark ] || return 1
    rs_mark="$(cat /run/corevpn-restart-mark 2>/dev/null)"
    # (in UTC, never a local zone's abbreviation, which date may misread;
    # to the microsecond where systemd can, else to the second)
    # (the C locale, so the weekday systemd writes is one date reads)
    rs_at=""
    if rs_when="$(LC_ALL=C TZ=UTC systemctl show --timestamp=us+utc -p ActiveEnterTimestamp \
        --value "$1" 2>/dev/null)"; then
        rs_at="$(LC_ALL=C TZ=UTC date -d "${rs_when}" +%s%6N 2>/dev/null)"
    fi
    case "${rs_at}" in
        "" | *[!0-9]*)
            # (else seconds since the epoch, as systemd gives them, with no
            # text to read; else, an older systemd, its text to the second:
            # compared in seconds, a start in the mark's own second counting
            # as before it, so restarted again)
            rs_when="$(LC_ALL=C systemctl show --timestamp=unix -p ActiveEnterTimestamp \
                --value "$1" 2>/dev/null)" || rs_when=""
            case "${rs_when}" in
                @*) rs_at="${rs_when#@}" ;;
                *)
                    rs_when="$(LC_ALL=C TZ=UTC systemctl show -p ActiveEnterTimestamp \
                        --value "$1" 2>/dev/null)"
                    rs_at="$(LC_ALL=C TZ=UTC date -d "${rs_when}" +%s 2>/dev/null)"
                    ;;
            esac
            ;;
    esac
    [ -n "${rs_when}" ] || return 1
    for rs_n in "${rs_mark}" "${rs_at}"; do
        case "${rs_n}" in
            "" | *[!0-9]*) return 1 ;;
        esac
    done
    # (either only to the second: both compared in seconds; a start in the
    # mark's own second may be before it, so it is restarted: a second
    # restart costs less than a unit left running its old self)
    if [ "${#rs_at}" -lt 12 ] || [ "${#rs_mark}" -lt 12 ]; then
        if [ "${#rs_at}" -ge 12 ]; then
            rs_at="${rs_at%??????}"
        fi
        if [ "${#rs_mark}" -ge 12 ]; then
            rs_mark="${rs_mark%??????}"
        fi
        [ "${rs_at}" -gt "${rs_mark}" ]
    else
        [ "${rs_at}" -gt "${rs_mark}" ]
    fi
}

# web_needs SERVICE: the OpenRC server the web UI SERVICE (corevpn-web or
# a copy, corevpn-web.NAME) needs: its instance's, else the main one
web_needs() {
    if [ "$1" != corevpn-web ] && [ -e "/etc/init.d/corevpn-server${1#corevpn-web}" ]; then
        echo "corevpn-server${1#corevpn-web}"
    else
        echo corevpn-server
    fi
}

# restart_failed UNIT BEFORE [WEB_BEFORE]: warns of UNIT, whose restart
# (see unit_do) failed, BEFORE its `systemctl is-active` state ahead of it
# (WEB_BEFORE the web UI's, for the main server, whose stop stops it): only one
# that ran then (a stopped or masked one is never restarted, nothing to
# warn of): refused by the local policy, still running its old self;
# stopped; or failed and being restarted by systemd
restart_failed() {
    case "$2" in
        active | reloading) ;;
        *) return 0 ;;
    esac
    if [ -n "${unit_refused}" ]; then
        warn "the local policy (policy-rc.d) refused to restart $1: it runs its" \
             "old self, watching the revocation list's old place, until it is" \
             "restarted: restart it once allowed"
        return 0
    fi
    case "$(systemctl is-active "$1" 2>/dev/null)" in
        active | reloading)
            return 0
            ;;
        activating)
            warn "$1 failed as it restarted and systemd is restarting it: run" \
                 "\`journalctl -u $1\` to see why"
            return 0
            ;;
    esac
    if [ "$1" = corevpn-server.service ] \
        && { [ "${3:-}" = active ] || [ "${3:-}" = reloading ]; }; then
        warn "could not restart $1: it is stopped, and the web UI, bound to it," \
             "with it: run \`journalctl -u $1\` to see why, then start both"
    else
        warn "could not restart $1: it is stopped: run \`journalctl -u $1\` to" \
             "see why, then start it"
    fi
}

# start_failed UNIT: warns of UNIT, whose start (see unit_do) failed:
# refused by the local policy, or failed
start_failed() {
    if [ -n "${unit_refused}" ]; then
        warn "the local policy (policy-rc.d) refused to start $1: start it once" \
             "allowed"
    else
        warn "could not start $1: run \`journalctl -u $1\` to see why, then" \
             "start it"
    fi
}

restart_running() {
    main_restarted="" main_failed="" rr_instances="" rr_stopped=""
    # (after a run that refused an environment file: nothing was checked
    # or changed, so no service is restarted, the web UI included; the
    # rest, each server's pidfile claimed as for a held one, a paused web
    # UI started again, as usual)
    rr_refused=""
    if [ -f "${ENV_REFUSED}" ]; then
        rr_refused=1
        warn "this upgrade restarted no CoreVPN service and kept the web UI on its" \
             "old unit, as an environment file was refused (named above): fix it," \
             "run $0, then restart the services"
    fi
    if [ -d /run/systemd/system ]; then
        # (with --since-mark, not a unit restarted since the mark: one
        # restart per upgrade, never two)
        since=""
        if [ "${1:-}" = --since-mark ]; then
            since=1
        fi
        for unit in $(systemctl list-units --state=active --plain --no-legend \
            corevpn-server.service 'corevpn-server@*.service' | awk '{ print $1 }'); do
            if [ -n "${rr_refused}" ]; then
                break
            fi
            if [ -f "${HOLD}" ] && grep -qxF "${unit}" "${HOLD}"; then
                continue
            fi
            if [ -n "${since}" ] && restarted_since "${unit}"; then
                continue
            fi
            rr_before="$(systemctl is-active "${unit}" 2>/dev/null)"
            rr_web_before="$(systemctl is-active corevpn-web.service 2>/dev/null)"
            if unit_do try-restart "${unit}" >/dev/null 2>&1; then
                if [ "${unit}" = corevpn-server.service ]; then
                    main_restarted=1
                fi
            else
                # (failed, not refused by the local policy, and stopped,
                # not being restarted by systemd: the web UI bound to it is
                # never started again; a refused one still runs its old
                # self, and one being restarted comes back)
                if [ "${unit}" = corevpn-server.service ] && [ -z "${unit_refused}" ]; then
                    case "$(systemctl is-active "${unit}" 2>/dev/null)" in
                        inactive | failed) main_failed=1 ;;
                    esac
                fi
                restart_failed "${unit}" "${rr_before}" "${rr_web_before}"
            fi
        done
        # (restarting the main server restarts the web UI with it, bound to
        # it: never a second time)
        # (nor after the main server's restart failed, leaving it stopped
        # (never one only refused): the web UI, bound to it, shares its
        # fate, warned of once)
        if [ -z "${main_restarted:-}" ] && [ -z "${main_failed}" ] && [ -z "${rr_refused}" ] \
            && { [ -z "${since}" ] || ! restarted_since corevpn-web.service; }; then
            rr_before="$(systemctl is-active corevpn-web.service 2>/dev/null)"
            if ! unit_do try-restart corevpn-web.service >/dev/null 2>&1; then
                restart_failed corevpn-web.service "${rr_before}"
            fi
        fi
        if [ -n "${since}" ]; then
            rm -f /run/corevpn-restart-mark
        fi
    elif command -v rc-service >/dev/null 2>&1; then
        # (restarting the main server restarts the web UI, which needs it,
        # with it: never a second time)
        rr_main=""
        note_upgrade
        # (the web UIs running now: a server restart that fails stops
        # those that need it first, and starts them again only on
        # success; started again below if so)
        rr_webs=""
        for rr_script in /etc/init.d/corevpn-web /etc/init.d/corevpn-web.*; do
            if [ -e "${rr_script}" ] && rc_running "${rr_script##*/}"; then
                rr_webs="${rr_webs} ${rr_script##*/}"
            fi
        done
        # (a held one left running, as an older script started it, names
        # its process in its new pidfile: never taken for another service's)
        if [ -n "${rr_refused}" ] \
            || { [ -f "${HOLD}" ] && grep -qxF corevpn-server.service "${HOLD}"; }; then
            rc-service corevpn-server claim >/dev/null 2>&1 9>&- || true
        fi
        if ! { [ -f "${HOLD}" ] && grep -qxF corevpn-server.service "${HOLD}"; } \
            && [ -z "${rr_refused}" ] && rc_running corevpn-server; then
            if rc-service corevpn-server restart >/dev/null 2>&1 9>&-; then
                rr_main=1
            elif rc_running corevpn-server; then
                warn "could not restart corevpn-server, which keeps watching its" \
                     "revocation list's old place until it is: run \`rc-service" \
                     "corevpn-server restart\` to see why (e.g. an instance running" \
                     "the main config too: stop that one first)"
            else
                # (stopped: the web UI, which needs it, is never started or
                # restarted again here, as that would start it to fail again;
                # warned of once)
                main_failed=1
                rr_stopped="${rr_stopped} corevpn-server"
                warn "could not restart corevpn-server: it is stopped, and the web UI" \
                     "with it: run \`rc-service corevpn-server start\` to see why," \
                     "then start both (e.g. an instance running the main config" \
                     "too: stop that one first)"
            fi
        fi
        if [ -z "${rr_main}" ] && [ -z "${rr_refused}" ] && [ -z "${main_failed}" ]; then
            rc-service --ifstarted corevpn-web restart >/dev/null 2>&1 9>&- || true
        fi
        # Instances (corevpn-server.NAME, linked to the server's script, its
        # config named by COREVPN_CONFIG in its conf.d file), whose key and
        # list this run moved like the main config's: restarted to follow
        # them, unless held (as the unit systemd would run it as)
        for script in /etc/init.d/corevpn-server.*; do
            if [ ! -e "${script}" ]; then
                continue
            fi
            svc="${script##*/}"
            # (else the server's conf.d's, which OpenRC loads for it too)
            # (one setup would refuse: which config it runs is unclear, so
            # it is left alone)
            # (its own, even empty, sourced after the server's: an empty
            # one runs the main config, never the server's)
            if ! conf="$(env_value "/etc/conf.d/${svc}" COREVPN_CONFIG)" \
                || { [ -z "${conf}" ] && ! env_assigns "/etc/conf.d/${svc}" COREVPN_CONFIG \
                    && ! conf="$(env_value /etc/conf.d/corevpn-server COREVPN_CONFIG)"; }; then
                warn "/etc/conf.d/${svc} or /etc/conf.d/corevpn-server is not plain" \
                     "NAME=value lines, so which config ${svc} runs is unclear: it was" \
                     "not restarted; fix the file (run $0 to see the line), then restart it"
                continue
            fi
            if [ -z "${conf}" ]; then
                conf=/etc/corevpn/config.toml
            fi
            # (an instance running the main config itself, as the main
            # server does: never restarted as if it were the main one, nor
            # claimed, its command line the main server's too)
            if [ "$(norm "${conf}")" = /etc/corevpn/config.toml ]; then
                if rc_running "${svc}"; then
                    warn "${svc} runs the main config, /etc/corevpn/config.toml, as" \
                         "corevpn-server does: it was not restarted; give it a config of" \
                         "its own (COREVPN_CONFIG in /etc/conf.d/${svc}), then restart it"
                fi
                continue
            fi
            # (only a config this helper checks, and moved the key and list
            # of: the main one or /etc/corevpn/NAME/config.toml; another
            # may not start again, e.g. with a ta.key it cannot read)
            # (one level down only, as the full run checks them: `*` in a
            # case pattern matches a slash too)
            conf="$(norm "${conf}")"
            rr_handled=""
            case "${conf}" in
                /etc/corevpn/config.toml) rr_handled=1 ;;
                /etc/corevpn/*/config.toml)
                    case "${conf#/etc/corevpn/}" in
                        */*/*) ;;
                        *) rr_handled=1 ;;
                    esac
                    ;;
            esac
            case "${rr_handled}" in
                1) ;;
                *)
                    if rc_running "${svc}"; then
                        # (left running, as an older script may have
                        # started it: its process named in its new pidfile,
                        # its command line its own config's)
                        rc-service "${svc}" claim >/dev/null 2>&1 9>&- || true
                        warn "${svc} runs ${conf}, which this helper does not handle" \
                             "(only /etc/corevpn/config.toml and /etc/corevpn/NAME/config.toml):" \
                             "its CA key was not moved out of its reach, and it was not" \
                             "restarted; move it to /etc/corevpn/NAME/config.toml (and" \
                             "COREVPN_CONFIG with it), run $0, then restart it"
                    fi
                    continue
                    ;;
            esac
            if [ -n "${rr_refused}" ] \
                || { [ -f "${HOLD}" ] && grep -qxF "$(unit_of "${conf}")" "${HOLD}"; }; then
                rc-service "${svc}" claim >/dev/null 2>&1 9>&- || true
                continue
            fi
            if [ -z "${rr_refused}" ] && rc_running "${svc}"; then
                if rc-service "${svc}" restart >/dev/null 2>&1 9>&-; then
                    rr_instances="${rr_instances:-} ${svc}"
                elif rc_running "${svc}"; then
                    warn "could not restart ${svc}: restart it, or it keeps watching" \
                         "its revocation list's old place"
                else
                    # (stopped: its web UI copy, which needs it, is never
                    # started or restarted again here, to start it to fail)
                    rr_stopped="${rr_stopped} ${svc}"
                    warn "could not restart ${svc}: it is stopped, and its web UI" \
                         "(corevpn-web${svc#corevpn-server}) with it: run \`rc-service" \
                         "${svc} start\` to see why, then start both"
                fi
            fi
        done
        # Each web UI copy, corevpn-web.NAME (for an instance's config), with
        # the new script, as its own user: once, never again after its
        # instance, corevpn-server.NAME, which it needs, restarted it
        for script in /etc/init.d/corevpn-web.*; do
            if [ ! -e "${script}" ] || [ -n "${rr_refused}" ]; then
                continue
            fi
            case " ${rr_instances:-} " in
                *" corevpn-server${script##*/corevpn-web} "*) continue ;;
            esac
            # (one with no instance of its name needs the main server:
            # restarted with it already)
            if [ ! -e "/etc/init.d/corevpn-server${script##*/corevpn-web}" ] \
                && [ -n "${rr_main}" ]; then
                continue
            fi
            # (nor one whose server a failed restart left stopped)
            case " ${rr_stopped} " in
                *" $(web_needs "${script##*/}") "*) continue ;;
            esac
            rc-service --ifstarted "${script##*/}" restart >/dev/null 2>&1 9>&- || true
        done
        for rr_web in ${rr_webs}; do
            if rc_running "${rr_web}"; then
                continue
            fi
            # (the server it needs: its instance's, else the main one)
            rr_needs="corevpn-server${rr_web#corevpn-web}"
            if [ ! -e "/etc/init.d/${rr_needs}" ]; then
                rr_needs=corevpn-server
            fi
            if ! rc_running "${rr_needs}"; then
                # (a server's failed restart named its own web UI already)
                if [ "corevpn-web${rr_needs#corevpn-server}" != "${rr_web}" ] \
                    || ! case " ${rr_stopped} " in *" ${rr_needs} "*) true ;; *) false ;; esac; then
                    warn "${rr_web} was running and is stopped now: ${rr_needs}, which" \
                         "it needs, could not be restarted; start it once that server runs"
                fi
            elif ! rc-service "${rr_web}" start >/dev/null 2>&1 9>&-; then
                warn "${rr_web} was running and is stopped now, and does not start:" \
                     "run \`rc-service ${rr_web} start\` to see why"
            fi
        done
    fi
    # (a web UI the run before left stopped for this: started now, once;
    # but with the main server's restart failed, leaving it stopped (never
    # one only refused), a web UI that needs it stays stopped: starting it
    # would start that server again; a copy with its own instance is
    # started as usual)
    if { [ -n "${main_failed:-}" ] || [ -n "${rr_stopped}" ]; } \
        && [ -f "${WEB_PAUSED_MARK}" ]; then
        rp_kind="$(cat "${WEB_PAUSED_MARK}" 2>/dev/null)"
        rm -f "${WEB_PAUSED_MARK}"
        case "${rp_kind}" in
            openrc*)
                rp_keep="" rp_list="${rp_kind#openrc}"
                if [ -z "${rp_list}" ]; then
                    rp_list=corevpn-web
                fi
                for rp_svc in ${rp_list}; do
                    rp_needs="$(web_needs "${rp_svc}")"
                    case " ${rr_stopped} " in
                        *" ${rp_needs} "*)
                            # (a server's own web UI: named with its failed
                            # restart, above; any other copy needing it here)
                            if [ "corevpn-web${rp_needs#corevpn-server}" != "${rp_svc}" ]; then
                                warn "${rp_svc}, stopped for the upgrade, stays stopped with" \
                                     "${rp_needs} (above), which it needs: start it once" \
                                     "that one runs"
                            fi
                            ;;
                        *) rp_keep="${rp_keep} ${rp_svc}" ;;
                    esac
                done
                if [ -n "${rp_keep}" ] \
                    && printf 'openrc%s\n' "${rp_keep}" > "${WEB_PAUSED_MARK}" 2>/dev/null; then
                    start_paused_web
                fi
                ;;
            *)
                warn "the web UI, stopped for the upgrade, stays stopped with the main" \
                     "server (corevpn-server, above): start it once that one runs"
                ;;
        esac
    else
        start_paused_web
    fi
}

# web_can_use PATH key|list: warns unless the web UI's user, which issues
# and revokes (now its own user, not the server's), can read the CA key at
# PATH, or write the revocation list's directory (an admin's own location,
# left alone, may still be the server's user's only)
web_can_use() {
    if [ "$2" = key ]; then
        if [ -e "$1" ] && ! as_user "${WEB_USER}" 'test -r "$0"' "$1"; then
            warn "the web UI (${WEB_USER}) cannot read the CA key $1: give it" \
                 "that user (e.g. chown ${WEB_USER}:${GROUP} $1, mode 0600, and" \
                 "let it into the directory); until then it cannot issue client configs"
        fi
    elif ! as_user "${WEB_USER}" 'test -w "$0" && test -x "$0"' "$(dirname "$1")"; then
        warn "the web UI (${WEB_USER}) cannot write $(dirname "$1"), where the" \
             "revocation list $1 is: give it that user (or the ${GROUP} group," \
             "writable); until then it cannot record revocations"
    elif [ -d /run/systemd/system ]; then
        # (its unit lets it write only there)
        case "$(dirname "$1")" in
            "${REV_ROOT}" | "${REV_ROOT}"/*) ;;
            *)
                warn "the web UI's systemd unit lets it write only under ${REV_ROOT}," \
                     "not $(dirname "$1"), where the revocation list $1 is: add" \
                     "ReadWritePaths=$(dirname "$1") (systemctl edit corevpn-web);" \
                     "until then it cannot record revocations"
                ;;
        esac
    fi
}

# DIR/REL where REL has `..`, as the kernel opens it: from DIR's real
# place (an admin's link may move it elsewhere), given back under DIR when
# it is inside
beside() {
    real="$(readlink -f -- "$1" 2>/dev/null)" || real=""
    if [ -z "${real}" ]; then
        norm "$1/$2"
        return
    fi
    p="$(norm "${real}/$2")"
    # (a link before a `..` is followed first, as the kernel and setup do:
    # the existing directory the path leads to, resolved)
    beside_dir="$(dirname -- "${real}/$2")" beside_base="$(basename -- "${real}/$2")"
    case "${beside_base}" in
        . | ..) beside_dir="${real}/$2" beside_base="" ;;
    esac
    if beside_dir="$(cd -P -- "${beside_dir}" 2>/dev/null && pwd -P)"; then
        p="$(norm "${beside_dir}${beside_base:+/${beside_base}}")"
    fi
    case "${p}" in
        "${real}") printf '%s\n' "$1" ;;
        "${real}"/*) printf '%s\n' "$1/${p#"${real}"/}" ;;
        *) printf '%s\n' "${p}" ;;
    esac
}

# as_under DIR PATH: PATH spelled under DIR when its real place is in
# DIR's (e.g. /srv/corevpn/ca.key for DIR /var/lib/corevpn, a link to
# /srv/corevpn), so one file is never taken for two; else PATH
as_under() {
    case "$2" in
        "$1" | "$1"/*)
            printf '%s\n' "$2"
            return
            ;;
    esac
    au_real="$(readlink -f -- "$1" 2>/dev/null)" || au_real=""
    au_dir="$(readlink -f -- "$(dirname -- "$2")" 2>/dev/null)" || au_dir=""
    if [ -n "${au_real}" ] && [ -n "${au_dir}" ]; then
        case "${au_dir}" in
            "${au_real}")
                printf '%s\n' "$1/$(basename -- "$2")"
                return
                ;;
            "${au_real}"/*)
                printf '%s\n' "$1/${au_dir#"${au_real}"/}/$(basename -- "$2")"
                return
                ;;
        esac
    fi
    printf '%s\n' "$2"
}

# effective CONFIG DATA_DIR KEY DEFAULT VAR: where CONFIG's services find
# KEY: VAR from their environment if set there (as env_overrides reads it,
# quietly), else the config's (see resolved)
effective() {
    v="$(env_value "$(dirname "$1")/environment" "$5")"
    # (under systemd, a value on an `export` line, which it may ignore:
    # taken as unset; a run never gets here with one, env_files_clear
    # refusing it first, as setup does)
    if [ -n "${v}" ] && [ ! -d /run/openrc ] \
        && grep -Eq "^[[:space:]]*export[[:space:]]+$5[[:space:]]*=" \
            "$(dirname "$1")/environment" 2>/dev/null; then
        v=""
    fi
    if [ -z "${v}" ] && [ -d /run/openrc ]; then
        # (the CA key as the web UI takes it, the list as the server does,
        # else the web UI; each conf.d only where its service runs this
        # config, as env_overrides reads them)
        if [ "$5" = COREVPN_CA_KEY ]; then
            if runs_config /etc/conf.d/corevpn-web "$1"; then
                v="$(env_value /etc/conf.d/corevpn-web "$5")"
            fi
        elif runs_config /etc/conf.d/corevpn-server "$1"; then
            v="$(env_value /etc/conf.d/corevpn-server "$5")"
        elif runs_config /etc/conf.d/corevpn-web "$1"; then
            v="$(env_value /etc/conf.d/corevpn-web "$5")"
        fi
    fi
    case "${v}" in
        "") resolved "$1" "$2" "$3" "$4" ;;
        /*) abs_path "${v}" ;;
        ../* | */../* | */.. | ..) beside "$2" "${v}" ;;
        *) norm "$2/${v}" ;;
    esac
}

# The path named by [security] KEY of CONFIG (relative to DATA_DIR), or
# DATA_DIR/DEFAULT if unset
resolved() {
    v="$(toml_value "$1" security "$3")"
    case "${v}" in
        "") norm "$2/$4" ;;
        /*) abs_path "${v}" ;;
        ../* | */../* | */.. | ..) beside "$2" "${v}" ;;
        *) norm "$2/${v}" ;;
    esac
}

# abs_path PATH: absolute PATH as the kernel opens it: one with `..` from
# its real place (a link before the `..` followed first, as the services
# and setup take it), see beside; else normalized by name
abs_path() {
    case "$1" in
        /*/../* | /*/.. | /../* | /..) beside / "${1#/}" ;;
        *) norm "$1" ;;
    esac
}

# PATH with repeated and trailing slashes removed, so paths compare as
# strings (`/var/lib/corevpn/` is `/var/lib/corevpn`)
norm() {
    # (without following links, as the server joins paths: `.` and `..`
    # resolved by name, so a key named `../corevpn-ca/ca.key` is outside)
    printf '%s\n' "$1" | awk '{
        n = split($0, part, "/")
        k = 0
        for (i = 1; i <= n; i++) {
            if (part[i] == "" || part[i] == ".") { continue }
            if (part[i] == "..") {
                # (above the root is the root; a relative path keeps the
                # `..` it cannot resolve)
                if (k > 0 && out[k] != "..") { k-- } else if (substr($0, 1, 1) != "/") { out[++k] = ".." }
                continue
            }
            out[++k] = part[i]
        }
        p = ""
        for (i = 1; i <= k; i++) { p = p (i > 1 ? "/" : "") out[i] }
        if (substr($0, 1, 1) == "/") { p = "/" p } else if (p == "") { p = "." }
        print p
    }'
}

# The data directory CONFIG names (normalized), or the default
data_dir_of() {
    d="$(toml_value "$1" server data_dir)"
    # (a relative one as the services resolve it, and setup: against /,
    # never this script's working directory)
    case "${d}" in
        /*) ;;
        ?*) d="/${d}" ;;
    esac
    abs_path "${d:-/var/lib/corevpn}"
}

# The value of KEY in TOML table SECTION of file CONFIG (a basic or literal
# string), or nothing. Tolerates spacing, comments, CRLF line ends and
# quoted keys and table names (set_security reads them alike).
toml_value() {
    awk -v sec="$2" -v key="$3" '
        { sub(/\r$/, "") }
        /^[ \t\r\f\v]*\[/ {
            h = $0
            sub(/#.*$/, "", h)
            gsub(/[ \t\r\f\v"\047]/, "", h)
            in_sec = (h == "[" sec "]")
            next
        }
        in_sec && $0 ~ ("^[ \t\r\f\v]*[\"\047]?" key "[\"\047]?[ \t\r\f\v]*=") {
            v = $0
            sub(/^[^=]*=[ \t\r\f\v]*/, "", v)
            if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
            else if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v) }
            else { sub(/[ \t\r\f\v]*(#.*)?$/, "", v) }
            print v
            exit
        }
    ' "$1"
}

# Whether CONFIG writes its security settings other than as a [security]
# table (`security.x = ...` or `security = { ... }`), which this script
# neither reads nor can add to without breaking the config
security_elsewhere() {
    table_elsewhere "$1" security
}

# table_elsewhere CONFIG TABLE: whether CONFIG writes TABLE other than as a
# [TABLE] table (`TABLE.x = ...` or `TABLE = { ... }`)
table_elsewhere() {
    awk -v t="$2" '
        { sub(/\r$/, "") }
        /^[ \t\r\f\v]*\[/ { in_root = 0; next }
        in_root && $0 ~ ("^[ \t\r\f\v]*\"?" t "\"?[ \t\r\f\v]*[.=]") { found = 1; exit }
        END { exit !found }
    ' in_root=1 "$1"
}

# server_unclear CONFIG: whether CONFIG sets its server settings (its data
# directory) in a form this script cannot read: then warned about
server_unclear() {
    if [ -f "$1" ] && table_elsewhere "$1" server; then
        warn "skipping $1: it writes server settings as dotted keys or an inline" \
             "table, so its data directory cannot be read here; use a [server]" \
             "table, then run $0 again"
        return 0
    fi
    return 1
}

# Set NAME in [security] of CONFIG to the path VALUE: replace an existing
# (empty) NAME there, else add it after the [security] header, else add the
# table.
set_security() {
    # (a linked config, e.g. from configuration management, is rewritten
    # where it is, not replaced by a copy)
    if [ -L "$1" ]; then
        set -- "$(readlink -f "$1")" "$2" "$3"
    fi
    if security_elsewhere "$1"; then
        warn "not setting $2 in $1, which writes security settings as dotted" \
             "keys or an inline table: set security.$2 = \"$3\" yourself"
        return 1
    fi
    case "$3" in
        *\"* | *\\*)
            warn "not naming $3 in $1: a quote or backslash in the path"
            return 1
            ;;
    esac
    tmp="$1.corevpn-tmp"
    # (a copy first, for the config's owner and mode; renamed over the
    # config only once whole, so a failed write leaves the config as it was)
    if ! cp -p "$1" "${tmp}"; then
        unlink "${tmp}" 2>/dev/null
        warn "could not rewrite $1"
        return 1
    fi
    # (through the environment: awk -v would interpret backslashes)
    KEY_NAME="$2" KEY_LINE="$2 = \"$3\"" awk '
        {
            raw[NR] = $0
            l = $0
            sub(/\r$/, "", l)
            if (l ~ /^[ \t\r\f\v]*\[/) {
                h = l
                sub(/#.*$/, "", h)
                gsub(/[ \t\r\f\v"\047]/, "", h)
                in_sec = (h == "[security]")
                if (in_sec && !header) { header = NR }
            } else if (in_sec && !keyline && l ~ ("^[ \t\r\f\v]*[\"\047]?" ENVIRON["KEY_NAME"] "[\"\047]?[ \t\r\f\v]*=")) {
                keyline = NR
            }
        }
        END {
            line = ENVIRON["KEY_LINE"]
            for (i = 1; i <= NR; i++) {
                if (i == keyline) { print line; continue }
                print raw[i]
                if (!keyline && i == header) { print line }
            }
            if (!keyline && !header) { print ""; print "[security]"; print line }
        }
    ' "$1" > "${tmp}" && sync && begin_critical && if mv -f "${tmp}" "$1"; then
        # (the config names the new place, if a take is under way: see
        # interrupted)
        if [ -n "${stage:-}" ]; then
            take_named=1
        fi
        end_critical
        return 0
    else
        end_critical
        false
    fi && return 0
    unlink "${tmp}" 2>/dev/null
    warn "could not rewrite $1 (left as it was)"
    return 1
}

# Move plain file FROM to TO, the web UI's user's with MODE: renamed (never
# following a link) into a directory only root can open, checked there,
# then written to TO by that user. Anything else is left in place.
take_file() {
    # A link or other non-plain file (e.g. an admin's link to shared
    # storage) is left where it is: moving it would leave the config naming
    # nothing. Hard links are refused before the move, and rechecked once
    # staged, which a rename keeps (a copy would not: a file on another
    # filesystem than the stage is refused below).
    if [ -L "$1" ] || [ ! -f "$1" ] || [ "$(stat -c %h "$1")" != 1 ]; then
        warn "$1 is not a plain file with one link: left in place, where the VPN" \
             "server can reach it; move its contents to $2 yourself and run $0 again"
        return 1
    fi
    # (moved from inside its real directory: a data directory the server's
    # user swapped for a link, e.g. to another instance's or the CA's,
    # cannot steer root to another file)
    from="$(dirname "$1")" name="$(basename "$1")" take_from="$1" take_to="$2" take_named=""
    if ! in_dir "${from}" true; then
        warn "${from} is not a plain directory (a link?): $1 left in place;" \
             "move its contents to $2 yourself and run $0 again"
        return 1
    fi
    # (moved by a hard link, then unlinking the original: never a copy,
    # whose single link would hide another link swapped in meanwhile. A
    # link fails across filesystems, and across mounts of one, e.g. a bind
    # mount, where mv would have copied)
    stage="$(mktemp -d "${STAGE_ROOT}/.corevpn-isolate.XXXXXX")" || return 1
    take_copied=""
    if ! in_dir "${from}" sh -c 'ln -- "./$0" "$1" && unlink "./$0"' "${name}" "${stage}/file" \
        2>/dev/null; then
        # (linked, but not unlinked: the link goes only where the name
        # still leads to the very file staged; its name gone meanwhile, or
        # another file there now (e.g. the server's user unlinked it and
        # planted one), the staged link is the move, the last link to the
        # original: kept, never unlinked, and checked below as moved)
        take_gone=""
        if [ -e "${stage}/file" ]; then
            in_dir "${from}" sh -c '
                [ -e "./$0" ] || [ -L "./$0" ] || exit 3
                [ ! -L "./$0" ] && [ "./$0" -ef "$1" ] && exit 0
                exit 4
            ' "${name}" "${stage}/file"
            case $? in
                0)
                    # (linked, so on one filesystem, yet the original could
                    # not be unlinked, e.g. immutable: a copy would leave it
                    # there all the same, so nothing is moved)
                    unlink "${stage}/file"
                    rmdir "${stage}"
                    stage="" take_from="" take_to="" take_named="" take_copied=""
                    warn "$1 could not be removed from ${from} (immutable?): left in" \
                         "place, where the VPN server can reach it; let it be removed," \
                         "or move its contents to $2 yourself, and run $0 again"
                    return 1
                    ;;
                3 | 4) take_gone=1 ;;
                *)
                    # (the directory itself could not be checked, e.g.
                    # swapped for a link: whether the original is still
                    # there cannot be told, so the staged link stays)
                    warn "could not check ${from} again while moving $1: a link to" \
                         "it is kept in ${stage}/file; once $1 is in place, remove" \
                         "that link, then run $0 again"
                    stage="" take_from="" take_to="" take_named="" take_copied=""
                    return 1
                    ;;
            esac
        fi
        if [ -z "${take_gone}" ]; then
            # Another filesystem or mount (no link across it): copied instead,
            # from the very file checked, through one descriptor (opened once,
            # never through a link; one link, so no other file's name), and the
            # original unlinked only once the config names the copy, and only
            # if its name still leads to that file (see commit_take); within a
            # timeout, as a FIFO swapped in would block the open)
            # (marked a copy before it starts: interrupted, whatever is staged,
            # whole or partial, is never taken for the original)
            take_copied=1
            if [ ! -e "${stage}/file" ] \
                && take_id="$(in_dir "${from}" timeout 10 sh -c '
                    [ -L "./$0" ] && exit 1
                    exec 3< "./$0" || exit 1
                    s="$(stat -L -c "%F:%h:%d:%i" /dev/fd/3)" || exit 1
                    # (the very file the name, not a link swapped in before the
                    # open, leads to)
                    [ -L "./$0" ] && exit 1
                    [ "$(stat -c "%d:%i" "./$0")" = "${s#*:*:}" ] || exit 1
                    case "${s}" in
                        "regular file:1:"* | "regular empty file:1:"*) ;;
                        *) exit 1 ;;
                    esac
                    (umask 077 && cat <&3 > "$1") || exit 1
                    printf "%s\n" "${s#*:*:}"
                ' "${name}" "${stage}/file" 2>/dev/null </dev/null)"; then
                :
            else
                take_copied=""
                unlink "${stage}/file" 2>/dev/null
                if ! rmdir "${stage}"; then
                    warn "could not move $1; a link to it is in ${stage}: remove it"
                fi
                warn "$1 could not be moved (not a plain file with one link?): left in" \
                     "place, where the VPN server can reach it; move its contents to $2" \
                     "yourself and run $0 again"
                return 1
            fi
        fi
    fi
    # (checked again where the server can no longer change it: if it was
    # swapped meanwhile, or cannot be written, it goes back, and nothing
    # names the new place)
    if [ -L "${stage}/file" ] || [ ! -f "${stage}/file" ] \
        || [ "$(stat -c %h "${stage}/file")" != 1 ]; then
        put_back "$1" "changed while being moved; run $0 again"
        return 1
    fi
    if ! web_write "$2" "$3" < "${stage}/file"; then
        put_back "$1" "could not write $2"
        return 1
    fi
    # (the original stays staged until the config names TO: see
    # commit_take and undo_take)
}

# Put the file take_file staged back at ORIG, saying WHY; if that fails,
# say where it really is
put_back() {
    # (a copy: the original never left)
    if [ -n "${take_copied:-}" ]; then
        unlink "${stage}/file"
        rmdir "${stage}"
        warn "$1: $2; left in place"
        stage="" take_from="" take_to="" take_named="" take_copied=""
        return 0
    fi
    # (never over a file made at the old name since, e.g. a list a
    # revocation just wrote: both kept, named)
    if in_dir "$(dirname "$1")" sh -c '[ -e "$0" ] || [ -L "$0" ]' "$(basename "$1")"; then
        warn "$1: $2; and another file is at $1 now: the original is ${stage}/file;" \
             "keep what you need of both (for a revocation list, every entry), then" \
             "run $0 again"
    elif in_dir "$(dirname "$1")" mv -fT -- "${stage}/file" "$(basename "$1")"; then
        rmdir "${stage}"
        warn "$1: $2; left in place"
    else
        warn "$1: $2, and it could not be put back: it is in ${stage}/file;" \
             "move it back to $1 yourself"
    fi
    # (the take is over: nothing later may commit, i.e. remove, the file
    # left in the stage)
    stage="" take_from="" take_to="" take_named="" take_copied=""
}

# The config names the file take_file wrote: the staged original goes
commit_take() {
    begin_critical
    # (the new place is named: see interrupted)
    take_named=1
    # (the new copy on disk before the original goes)
    sync
    # (copied: the original goes now, by its name, only while that still
    # leads to the file copied)
    if [ -n "${take_copied:-}" ] && ! in_dir "$(dirname "${take_from}")" sh -c '
            [ ! -L "./$0" ] && [ "$(stat -c %d:%i "./$0")" = "$1" ] && unlink "./$0"
        ' "$(basename "${take_from}")" "${take_id}"; then
        warn "${take_from} (copied to its new place) could not be removed, or changed" \
             "meanwhile: the VPN server can still read it; remove it yourself"
    fi
    unlink "${stage}/file"
    rmdir "${stage}"
    stage="" take_named="" take_to=""
    end_critical
}

# The config could not be made to name NEW, which take_file wrote from
# ORIG: NEW goes (removed by the web UI's user, in whose directory it is)
# and the original back to ORIG, which the config still names
undo_take() {
    as_user "${WEB_USER}" 'unlink "$0"; unlink "$0.corevpn-tmp" 2>/dev/null; true' "$1"
    put_back "$2" "the config could not be updated"
}

# isolate_revocations CONFIG DATA_DIR REV_DIR: unless CONFIG names its own
# revocation list, keep it in REV_DIR, which the web UI's user writes and
# the server (group corevpn) reads, instead of the server's data directory
# (which then need not be writable by the group)
isolate_revocations() {
    rc=0
    env_overrides "$1" "$2" COREVPN_REVOCATION_LIST || rc=$?
    if [ "${rc}" = 0 ]; then
        # (for the root CLI, which reads the config, not the environment)
        if [ -n "${env_path}" ]; then
            config_follows COREVPN_REVOCATION_LIST "${env_path}"
        fi
        return 0
    fi
    if [ "${rc}" = 3 ]; then
        return 1
    fi
    if [ "${rc}" = 2 ]; then
        move_env_item COREVPN_REVOCATION_LIST "${env_path}" "$3/revoked-clients.json" \
            0644 "$3" 0750 "the web UI cannot record revocations"
        return
    fi
    # The main config's list (where it is, or was before this run moved
    # it), named by an instance
    # (spelled as the main data directory spells it, so a linked spelling
    # matches too)
    at="$(as_under "${main_data_dir}" "$(resolved "$1" "$2" revocation_list revoked-clients.json)")"
    if [ -n "${MAIN_NEW_LIST:-}" ] && { [ "${at}" = "${MAIN_NEW_LIST}" ] \
        || [ "${at}" = "$(as_under "${main_data_dir}" "${MAIN_OLD_LIST}")" ] || { [ "${at}" = "${main_data_dir}/revoked-clients.json" ] \
            && [ ! -e "${at}" ] && [ ! -L "${at}" ]; }; }; then
        if same_ca_cert "$2"; then
            # Sharing the main CA: it shares the list too, where it now is
            if [ "${at}" != "${MAIN_NEW_LIST}" ]; then
                set_security "$1" revocation_list "${MAIN_NEW_LIST}"
            fi
            return
        fi
        # With its own CA (e.g. a config copied from the example), its
        # revocations are its own: a list of its own, starting as a copy of
        # the main one (its revocations so far are there; so are the main
        # server's, which revoke the same names here, never fewer). Read
        # and written as the web UI's user, who can change the main list.
        web_dir "$3" 0750 || return 1
        if [ ! -e "$3/revoked-clients.json" ] && [ ! -L "$3/revoked-clients.json" ] \
            && [ -e "${MAIN_NEW_LIST}" ]; then
            # (one step, so a list that cannot be read never leaves an empty
            # copy: a pipe would report only the write)
            if ! as_user "${WEB_USER}" 'umask 077
                cp "$0" "$1.corevpn-tmp" && chmod 0644 "$1.corevpn-tmp" && sync \
                    && mv -fT "$1.corevpn-tmp" "$1"' \
                "${MAIN_NEW_LIST}" "$3/revoked-clients.json"; then
                warn "could not copy ${MAIN_NEW_LIST} for $1: its list left as it was"
                return 1
            fi
            warn "$1 now has its own revocation list, $3/revoked-clients.json," \
                 "copied from the main one: unrevoke there any name revoked only" \
                 "on the main server"
        fi
        set_security "$1" revocation_list "$3/revoked-clients.json"
        return
    fi
    old_list="$2/revoked-clients.json"
    named="$(toml_value "$1" security revocation_list)"
    case "${named}" in
        "" | /*) ;;
        # relative to the data directory (as the server opens it)
        *) named="$(beside "$2" "${named}")" ;;
    esac
    if [ -n "${named}" ]; then
        named="$(as_under "$2" "$(norm "${named}")")"
    fi
    case "${named}" in
        "") ;;
        "$2"/*)
            # In the server's data directory, which the web UI cannot
            # write: moved like the default one
            old_list="${named}"
            ;;
        *)
            # The admin's own location
            web_can_use "${named}" list
            return 0
            ;;
    esac
    new_list="$3/revoked-clients.json"
    case "${new_list}" in
        *\"* | *\\*)
            warn "skipping $1: a quote or backslash in ${new_list}"
            return 1
            ;;
    esac
    web_dir "$3" 0750 || return 1
    if [ -e "${old_list}" ] || [ -L "${old_list}" ]; then
        if [ -e "${new_list}" ] || [ -L "${new_list}" ]; then
            warn "both ${old_list} and ${new_list} exist: merge them into" \
                 "${new_list}, remove the other and run $0 again (until then" \
                 "the web UI cannot record revocations)"
            return 0
        fi
        if ! take_file "${old_list}" "${new_list}" 0644; then
            warn "until ${old_list} is moved, the web UI cannot record revocations"
            return 0
        fi
        if ! set_security "$1" revocation_list "${new_list}"; then
            undo_take "${new_list}" "${old_list}"
            return 1
        fi
        commit_take
        return 0
    fi
    set_security "$1" revocation_list "${new_list}"
    web_can_use "${new_list}" list
}

# isolate CONFIG CA_DIR REV_DIR [INHERITED_KEY [MAIN_CA_CERT]]: the CA key
# into CA_DIR and the revocation list into REV_DIR. INHERITED_KEY, the main
# config's key, named by an instance config (e.g. one copied from the
# example) is not that instance's own if its CA certificate differs from
# MAIN_CA_CERT (the main one's): then it has its own CA.
isolate() {
    config="$1"
    ca_dir="$2"
    rev_dir="$3"
    inherited="${4:-}"
    main_ca_cert="${5:-}"
    new_key="${ca_dir}/ca.key"

    # (under OpenRC the server may run another config, which this run on
    # the main one does not check: it is not restarted after this, also
    # when the main one does not exist)
    if [ "${config}" = /etc/corevpn/config.toml ] && [ -d /run/openrc ]; then
        runs="$(env_value /etc/conf.d/corevpn-server COREVPN_CONFIG)"
        # (a relative one from `/`, as openrc-run runs it, never from here)
        if [ -n "${runs}" ]; then
            runs="$(conf_config "${runs}")"
        fi
        if [ -n "${runs}" ] && [ "${runs}" != "${config}" ] && ! [ "${runs}" -ef "${config}" ]; then
            warn "corevpn-server runs ${runs} (COREVPN_CONFIG in /etc/conf.d/" \
                 "corevpn-server), not ${config}: run $0 ${runs} for it, then" \
                 "restart corevpn-server (not restarted now)"
            printf '%s\n' corevpn-server.service >> "${HOLD}"
        fi
    fi
    if [ ! -f "${config}" ]; then
        return 0
    fi
    data_dir="$(data_dir_of "${config}")"
    # (first: every config's server is checked, also one skipped below)
    # The web UI reads ta.key through the group (only the corevpn group, as
    # the server does). chmod runs as the server's user, who owns the file:
    # a link planted in its directory can only lead to that user's own files.
    # (one with another group, e.g. root's, is given the corevpn group
    # first: the server's user is in it, so may. One only root owns is
    # never chowned here: the server's user could have put a hard link to
    # any root file at that name)
    # (compared by uid: COREVPN_USER may be a name or a number)
    # (never as root, for a server a drop-in runs as root: chgrp would
    # follow whatever the name leads to by then; such a server shares its
    # ta.key itself as it starts, through one descriptor)
    run_as="$(server_user_of "${config}")"
    if [ "$(uid_of "${run_as}")" != 0 ] \
        && [ -f "${data_dir}/ta.key" ] && [ ! -L "${data_dir}/ta.key" ] \
        && [ "$(stat -c %u "${data_dir}/ta.key")" = "$(uid_of "${run_as}")" ]; then
        as_server "${run_as}" 'chgrp "$1" "$0" && chmod g+r "$0"' \
            "${data_dir}/ta.key" "${GROUP}" \
            || warn "could not make ${data_dir}/ta.key readable by the ${GROUP} group"
    fi
    hold=""
    if held "${config}" "${data_dir}" "$(unit_of "${config}")"; then
        hold=1
    elif [ -e "${data_dir}/ta.key" ] \
        && ! as_user "${WEB_USER}" 'test -r "$0"' "${data_dir}/ta.key"; then
        warn "the web UI (${WEB_USER}) cannot read ${data_dir}/ta.key: make it" \
             "${SERVER_USER}'s, group ${GROUP}, mode 0640 (until then it cannot" \
             "issue client configs)"
    fi

    case "${new_key}" in
        *\"* | *\\*)
            warn "skipping ${config}: a quote or backslash in ${new_key}"
            return 1
            ;;
    esac

    if security_elsewhere "${config}"; then
        warn "skipping ${config}: it writes security settings as dotted keys or" \
             "an inline table, which this script cannot read; move its CA key" \
             "and revocation list out of the data directory yourself (until" \
             "then the web UI, as ${WEB_USER}, cannot issue client configs)"
        return 1
    fi

    # (a staged CA key, or its temporary file, a killed `setup` left, beside
    # the default key or the one the config names in the data directory)
    named_at="$(resolved "${config}" "${data_dir}" ca_key ca.key)"
    # (a temporary file's name holds at most the first 100 bytes of the
    # staged one's: matched by its first 50)
    set -- "${data_dir}/ca.key.new" "${data_dir}"/.ca.key.new.*.tmp
    if [ "${named_at}" != "${data_dir}/ca.key" ]; then
        staged_start="$(printf '%.50s' "$(basename "${named_at}").new")"
        set -- "$@" "${named_at}.new" "$(dirname "${named_at}")/.${staged_start}"*.tmp
    fi
    for staged in "$@"; do
        case "${staged}" in
            "${data_dir}"/*) ;;
            *) continue ;;
        esac
        if [ -e "${staged}" ] || [ -L "${staged}" ]; then
            warn "${staged}, a CA key a killed setup left staged, is readable by" \
                 "the VPN server: remove it (run setup again if it did not finish)"
        fi
    done

    # (a held server keeps reading its list where it is: moved, it would
    # read no revocations at all; so does the main list while any server
    # reading it is held)
    if [ "${config}" = /etc/corevpn/config.toml ] && [ -n "${MAIN_LIST_HELD:-}" ]; then
        warn "the revocation list stays where it is while ${MAIN_LIST_HELD} (which" \
             "reads it) cannot read its ta.key: run $0 again once that is fixed." \
             "Until then the web UI, now its own user, cannot record revocations" \
             "there (it still issues client configs, reading the list without its" \
             "lock): revoke with \`corevpn-server revoke --user NAME\` as root"
    elif [ -z "${hold}" ]; then
        isolate_revocations "${config}" "${data_dir}" "${rev_dir}" || status=1
    fi

    rc=0
    env_overrides "${config}" "${data_dir}" COREVPN_CA_KEY || rc=$?
    if [ "${rc}" = 3 ]; then
        return 1
    fi
    if [ "${rc}" = 2 ]; then
        # (named in the data directory: moved, as the config's would be)
        move_env_item COREVPN_CA_KEY "${env_path}" "${new_key}" 0600 "${ca_dir}" 0700 \
            "nothing can issue client configs"
        return
    fi
    # (only the key the config itself uses: one it names elsewhere makes
    # the data directory's a leftover, never moved into use)
    if [ "${rc}" = 0 ] && [ -n "${env_path}" ] && [ ! -e "${env_path}" ] \
        && [ ! -L "${env_path}" ] && [ -e "${data_dir}/ca.key" ] \
        && [ "$(resolved "${config}" "${data_dir}" ca_key ca.key)" = "${data_dir}/ca.key" ]; then
        # (the environment names a key not there yet: the data directory's
        # is moved there, never called a leftover to remove; its directory
        # made if it is one of the web UI's)
        case "$(dirname "${env_path}")" in
            "${CA_ROOT}" | "${CA_ROOT}"/*) web_dir "$(dirname "${env_path}")" 0700 ;;
        esac
        clear_old_backup "${data_dir}/ca.key"
        if take_file "${data_dir}/ca.key" "${env_path}" 0600; then
            commit_take
            config_follows COREVPN_CA_KEY "${env_path}"
        else
            warn "${env_path}, which the environment names, does not exist, and" \
                 "${data_dir}/ca.key may be the CA's key: move it there yourself"
        fi
        return 0
    fi
    if [ "${rc}" = 0 ] && [ -n "${env_path}" ]; then
        # (for the root CLI, which reads the config, not the environment)
        config_follows COREVPN_CA_KEY "${env_path}"
    fi
    if [ "${rc}" = 0 ]; then
        # (the environment names the key, but one left in the data
        # directory is still within the server's reach)
        for leftover in "${data_dir}/ca.key" "${data_dir}/ca.key.corevpn-old"; do
            if [ -n "${value}" ] && [ "${leftover}" -ef "${env_path}" ]; then
                continue
            fi
            # (shell syntax: it may be the very key the variable names)
            if [ -z "${env_path}" ] && { [ -e "${leftover}" ] || [ -L "${leftover}" ]; }; then
                warn "${leftover} is a CA key the VPN server can read; if it is not" \
                     "the one ${value} names, remove it (else move the key out of the" \
                     "data directory and update the environment file)"
                continue
            fi
            if [ -e "${leftover}" ] || [ -L "${leftover}" ]; then
                warn "${leftover} is a CA key the VPN server can read, besides the" \
                     "one the environment names: remove it (or keep it elsewhere if" \
                     "you still need that CA)"
            fi
        done
        return 0
    fi
    # The main config's key, moved already: followed by an instance sharing
    # the main CA (also the main data directory's default key, emptied by
    # an earlier run, for an instance added since); one with its own CA gets
    # its own place below, as one naming the main key does
    # (spelled as the main data directory spells it, so a linked spelling
    # matches too)
    at="$(as_under "${main_data_dir}" "$(resolved "${config}" "${data_dir}" ca_key ca.key)")"
    own_ca=""
    if [ -n "${MAIN_NEW_KEY:-}" ] && [ "${at}" != "${MAIN_NEW_KEY}" ] \
        && { [ "${at}" = "$(as_under "${main_data_dir}" "${MAIN_OLD_KEY}")" ] || { [ "${at}" = "${main_data_dir}/ca.key" ] \
            && [ ! -e "${at}" ] && [ ! -L "${at}" ]; }; }; then
        if same_ca_cert "${data_dir}"; then
            set_security "${config}" ca_key "${MAIN_NEW_KEY}"
            return
        fi
        own_ca=1
    fi

    old_key="${data_dir}/ca.key"
    named="$(toml_value "${config}" security ca_key)"
    case "${named}" in
        "" | /*) ;;
        # relative to the data directory (as the server opens it)
        *) named="$(beside "${data_dir}" "${named}")" ;;
    esac
    if [ -n "${named}" ]; then
        named="$(as_under "${data_dir}" "$(norm "${named}")")"
    fi
    case "${named}" in
        "${data_dir}"/*)
            # In the server's reach: moved like the default one
            old_key="${named}"
            named=""
            ;;
    esac
    # (an instance sharing the main CA keeps it: only one with its own CA
    # certificate, or none yet, is given its own place, so its `setup`
    # cannot replace the main CA's key)
    # (only with the main CA certificate to compare against)
    if [ -n "${own_ca}" ] || { [ -n "${inherited}" ] && [ -n "${main_ca_cert}" ] \
        && [ "${named}" = "${inherited}" ] && ! same_ca_cert "${data_dir}"; }; then
        named=""
    fi
    if [ -n "${named}" ] && [ "${named}" != "${new_key}" ]; then
        # The admin's own location: theirs to manage
        web_can_use "${named}" key
        if [ "${named}" != "${old_key}" ] && ! [ "${named}" -ef "${old_key}" ] \
            && { [ -e "${old_key}" ] || [ -L "${old_key}" ]; }; then
            warn "${config} names ${named}, but ${old_key} also exists, where the VPN" \
                 "server can read it: remove it"
        fi
        return 0
    fi

    web_dir "${ca_dir}" 0700 || return 1

    if [ -e "${old_key}" ] || [ -L "${old_key}" ]; then
        if [ -e "${new_key}" ] || [ -L "${new_key}" ]; then
            warn "both ${old_key} and ${new_key} exist: keep the one matching" \
                 "${data_dir}/ca.crt in ${new_key}, remove the other and run $0 again" \
                 "(until then the web UI cannot issue client configs)"
            return 0
        fi
        clear_old_backup "${old_key}"
        if ! take_file "${old_key}" "${new_key}" 0600; then
            warn "nothing can issue until a CA key is in place"
            return 0
        fi
        # (already named: the admin's own setting, or an earlier run's)
        if [ -z "${named}" ] && ! set_security "${config}" ca_key "${new_key}"; then
            undo_take "${new_key}" "${old_key}"
            return 1
        fi
        commit_take
        return 0
    fi

    # (already named: the admin's own setting, or an earlier run's)
    if [ -z "${named}" ]; then
        set_security "${config}" ca_key "${new_key}"
    fi
    # (one in place already may be another user's, e.g. a recreated
    # corevpn-web's old uid)
    web_can_use "${new_key}" key
}

# env_assigns FILE VAR: whether FILE has a line assigning VAR, an empty
# value included (env_value gives nothing for both), as the shell reads
# it: never a line inside another value
env_assigns() {
    [ -n "$(env_value "$1" "$2" assigns)" ]
}

# unit_env_clear UNIT ENV_FILE: whether loaded systemd UNIT sets the CA
# key or revocation list nowhere but ENV_FILE (never in an Environment=
# setting, or another EnvironmentFile=, e.g. a drop-in's, which setup and
# the tools follow but this helper does not); else it is named and nothing
# is done, never a key or list moved where the service does not look
unit_env_clear() {
    if [ "$(systemctl show -p LoadState --value "$1" 2>/dev/null)" != loaded ]; then
        return 0
    fi
    uec_settings="$(systemctl show -p Environment --value "$1" 2>/dev/null)"
    for uec_var in COREVPN_CA_KEY COREVPN_REVOCATION_LIST; do
        case " ${uec_settings}" in
            *" ${uec_var}="* | *" \"${uec_var}="*)
                warn "$1 sets ${uec_var} in an Environment= setting (e.g. a drop-in's)," \
                     "which $0 does not follow: nothing was changed; set it in $2" \
                     "instead and run $0 again"
                return 1
                ;;
        esac
    done
    # (one file a line, e.g. `/etc/corevpn/environment (ignore_errors=yes)`;
    # split at newlines only, never expanded)
    uec_ifs="${IFS}"
    IFS='
'
    set -f
    for uec_line in $(systemctl show -p EnvironmentFiles --value "$1" 2>/dev/null); do
        uec_file="${uec_line% (ignore_errors=*}"
        if [ "${uec_file}" = "$2" ] || [ ! -f "${uec_file}" ]; then
            continue
        fi
        for uec_var in COREVPN_CA_KEY COREVPN_REVOCATION_LIST; do
            if grep -Eq "^[[:space:]]*(export[[:space:]]+)?${uec_var}[[:space:]]*=" \
                "${uec_file}"; then
                set +f
                IFS="${uec_ifs}"
                warn "$1 sets ${uec_var} in ${uec_file}, which $0 does not follow:" \
                     "nothing was changed; set it in $2 instead and run $0 again"
                return 1
            fi
        done
    done
    set +f
    IFS="${uec_ifs}"
    return 0
}

# Whether every environment file a CoreVPN service reads is one setup
# reads as the services do: the one beside each config (its CA key and
# revocation list kept as written, e.g. text after a closing quote, or
# under systemd on an `export` line, which it may ignore), and under
# OpenRC, which sources them, each service's conf.d file too, each in the
# plain form (see env_value). Else each is named, by its line's number,
# never its text, which may hold a secret, and nothing is done, as setup
# refuses it: never a place read as unset that the services read otherwise
env_files_clear() {
    efc_status=0
    efc_soh="$(printf '\001')"
    efc_files=""
    for efc_config in /etc/corevpn/config.toml /etc/corevpn/*/config.toml; do
        if [ -f "${efc_config}" ]; then
            efc_files="${efc_files}$(dirname "${efc_config}")/environment
"
        fi
    done
    efc_vars="COREVPN_CA_KEY COREVPN_REVOCATION_LIST"
    if [ -d /run/openrc ]; then
        efc_vars="${efc_vars} COREVPN_USER COREVPN_CONFIG"
        # (only those OpenRC runs: a service's own, never a backup beside it)
        for efc_script in /etc/init.d/corevpn-server /etc/init.d/corevpn-server.* \
            /etc/init.d/corevpn-web /etc/init.d/corevpn-web.*; do
            if [ -e "${efc_script}" ]; then
                efc_files="${efc_files}/etc/conf.d/${efc_script##*/}
"
            fi
        done
    fi
    # (split at newlines only, never expanded: a directory named with `[`,
    # `*` or `?` names itself, never another)
    efc_ifs="${IFS}"
    IFS='
'
    set -f
    for efc_file in ${efc_files}; do
        IFS="${efc_ifs}"
        if [ ! -f "${efc_file}" ]; then
            continue
        fi
        for efc_var in ${efc_vars}; do
            efc_v="$(env_value "${efc_file}" "${efc_var}" mark)"
            case "${efc_v}" in
                "${efc_soh}"*)
                    efc_v="${efc_v#?}"
                    warn "${efc_file} (line ${efc_v%%"${efc_soh}"*}) sets ${efc_var} in a" \
                         "way the services read otherwise (e.g. text after a closing" \
                         "quote), or under OpenRC is not a plain NAME=value line (e.g. a" \
                         "command): nothing was changed; write plain NAME=value lines" \
                         "there and run $0 again"
                    efc_status=1
                    break
                    ;;
            esac
            if [ ! -d /run/openrc ] \
                && grep -Eq "^[[:space:]]*export[[:space:]]+${efc_var}[[:space:]]*=" \
                    "${efc_file}"; then
                warn "${efc_file} sets ${efc_var} on an \`export\` line, which systemd" \
                     "may ignore: nothing was changed; remove \`export\` there and run" \
                     "$0 again"
                efc_status=1
                break
            fi
        done
    done
    set +f
    IFS="${efc_ifs}"
    # (under systemd, nor anywhere else a unit reads, e.g. a drop-in's
    # Environment=: see unit_env_clear)
    if [ "${efc_status}" = 0 ] && [ -d /run/systemd/system ] && [ ! -d /run/openrc ]; then
        for efc_config in /etc/corevpn/config.toml /etc/corevpn/*/config.toml; do
            if [ ! -f "${efc_config}" ]; then
                continue
            fi
            efc_env="$(dirname "${efc_config}")/environment"
            if [ "${efc_config}" = /etc/corevpn/config.toml ]; then
                unit_env_clear corevpn-server.service "${efc_env}" || efc_status=1
                unit_env_clear corevpn-web.service "${efc_env}" || efc_status=1
            else
                efc_name="$(basename "$(dirname "${efc_config}")")"
                unit_env_clear "corevpn-server@${efc_name}.service" "${efc_env}" \
                    || efc_status=1
            fi
        done
    fi
    return "${efc_status}"
}

# (the service controls need neither root below: one failing to be made
# must not keep a held server masked, or the web UI on its old unit)
case "${1:-}" in
    --restart-running) restart_running "${2:-}"; exit 0 ;;
    --mark-restart) mark_restart; exit 0 ;;
    --start-paused-web) start_paused_web; exit 0 ;;
    --mask-held) mask_held; exit 0 ;;
    --start-enabled) start_enabled; exit 0 ;;
    --unmask-held) unmask_held; exit 0 ;;
esac

# (nothing is changed, and no service restarted after this, none having
# been checked: marked for --restart-running, the servers never held, so an
# upgrade that stopped them starts them again as they were)
if ! env_files_clear; then
    : > "${ENV_REFUSED}"
    exit 1
fi
rm -f "${ENV_REFUSED}"

# The roots, in /var/lib (root's): created and owned by root's hand.
# Everything inside them is done as the web UI's user.
install -d -m 0700 -o "${WEB_USER}" -g "${GROUP}" "${CA_ROOT}" || exit 1
chown "${WEB_USER}:${GROUP}" "${CA_ROOT}"
chmod 0700 "${CA_ROOT}"
install -d -m 0750 -o "${WEB_USER}" -g "${GROUP}" "${REV_ROOT}" || exit 1
chown "${WEB_USER}:${GROUP}" "${REV_ROOT}"
chmod 0750 "${REV_ROOT}"

if [ "$#" -gt 0 ]; then
    # (resolved first: a relative path, e.g. `config.toml` run from an
    # instance's directory, would name no instance)
    # (its directory only: a linked config, e.g. from configuration
    # management, keeps the name it is used by)
    config_dir="$(cd -- "$(dirname -- "$1")" && pwd)" || exit 1
    config_arg="${config_dir}/$(basename -- "$1")"
    if [ ! -f "${config_arg}" ]; then
        warn "${config_arg}: no such config"
        exit 1
    fi
    if server_unclear "${config_arg}"; then
        exit 1
    fi
    # (the main config by any name, e.g. through a linked /etc/corevpn)
    if [ "${config_arg}" -ef /etc/corevpn/config.toml ]; then
        config_arg=/etc/corevpn/config.toml
    fi
    shift
    set -- "${config_arg}" "$@"
    # (an instance's config defaults to its own places, never the main
    # CA key's)
    ca_dir="${CA_ROOT}" rev_dir="${REV_ROOT}"
    if [ "$1" != /etc/corevpn/config.toml ]; then
        name="$(basename "$(dirname "$1")")"
        ca_dir="${CA_ROOT}/${name}" rev_dir="${REV_ROOT}/${name}"
    fi
    # (an instance compared with the main config, as when all run: the main
    # key it may name and the main CA certificate)
    # (and its list and key where they are now, as a full run passes them
    # on, so a copied instance with its own CA gets its own list too)
    inherited_key="" main_cert="" main_data_dir=/var/lib/corevpn
    if [ "$1" != /etc/corevpn/config.toml ] && [ -f /etc/corevpn/config.toml ]; then
        main_data_dir="$(data_dir_of /etc/corevpn/config.toml)"
        inherited_key="$(effective /etc/corevpn/config.toml "${main_data_dir}" ca_key ca.key \
            COREVPN_CA_KEY)"
        main_cert="${main_data_dir}/ca.crt"
        MAIN_OLD_KEY="${inherited_key}" MAIN_NEW_KEY="${inherited_key}"
        MAIN_NEW_LIST="$(effective /etc/corevpn/config.toml "${main_data_dir}" revocation_list \
            revoked-clients.json COREVPN_REVOCATION_LIST)"
        MAIN_OLD_LIST="${MAIN_NEW_LIST}"
    fi
    # (an instance sharing the main data directory has nothing of its own
    # to move, and must never take the main key or list for its own: a
    # full run handles it after the main config)
    if [ "$1" != /etc/corevpn/config.toml ] && [ -f /etc/corevpn/config.toml ] \
        && same_path "$(data_dir_of "$1")" "${main_data_dir}"; then
        warn "$1 uses the main data directory (${main_data_dir}): run $0 without" \
             "arguments, which handles it with the main config"
        exit 1
    fi
    # (its own server checked afresh; the main list kept for a held
    # instance reading it, as in a full run)
    unhold "$(unit_of "$1")"
    MAIN_LIST_HELD=""
    if [ "$1" = /etc/corevpn/config.toml ]; then
        main_data_dir="$(data_dir_of "$1")"
        MAIN_LIST_HELD="$(main_list_held "${main_data_dir}" "$(effective "$1" "${main_data_dir}" \
            revocation_list revoked-clients.json COREVPN_REVOCATION_LIST)")"
    fi
    status=0
    pause_web
    clear_stale_rev_files
    isolate "$1" "${2:-${ca_dir}}" "${3:-${rev_dir}}" "${4:-${inherited_key}}" \
        "${5:-${main_cert}}" || status=1
    exit "${status}"
fi

status=0
# (a run over every config says afresh which servers are held)
rm -f "${HOLD}"
# (the main data directory, which every instance is compared with, must be
# readable: else nothing is done, and no server is restarted after this,
# none having been checked)
if server_unclear /etc/corevpn/config.toml; then
    printf '%s\n' corevpn-server.service >> "${HOLD}"
    for config in /etc/corevpn/*/config.toml; do
        if [ -f "${config}" ]; then
            unit_of "${config}" >> "${HOLD}"
        fi
    done
    exit 1
fi
pause_web
clear_stale_rev_files
main_data_dir=/var/lib/corevpn
if [ -f /etc/corevpn/config.toml ]; then
    main_data_dir="$(data_dir_of /etc/corevpn/config.toml)"
    # Where the main config's key and list were and are: an instance
    # naming the old place (or sharing the data directory) follows them
    # (also a place its environment file names, which the move renames there)
    old_main_key="$(effective /etc/corevpn/config.toml "${main_data_dir}" ca_key ca.key COREVPN_CA_KEY)"
    old_main_list="$(effective /etc/corevpn/config.toml "${main_data_dir}" revocation_list \
        revoked-clients.json COREVPN_REVOCATION_LIST)"
fi
# (an instance reading the main list, through the main data directory or
# by naming it, that cannot read its ta.key keeps running on it: the main
# list then stays where it is)
MAIN_LIST_HELD=""
if [ -f /etc/corevpn/config.toml ]; then
    MAIN_LIST_HELD="$(main_list_held "${main_data_dir}" "${old_main_list}")"
fi
isolate /etc/corevpn/config.toml "${CA_ROOT}" "${REV_ROOT}" || status=1
main_key="${CA_ROOT}/ca.key"
if [ -f /etc/corevpn/config.toml ]; then
    MAIN_OLD_KEY="${old_main_key}"
    MAIN_NEW_KEY="$(effective /etc/corevpn/config.toml "${main_data_dir}" ca_key ca.key COREVPN_CA_KEY)"
    MAIN_OLD_LIST="${old_main_list}"
    MAIN_NEW_LIST="$(effective /etc/corevpn/config.toml "${main_data_dir}" revocation_list \
        revoked-clients.json COREVPN_REVOCATION_LIST)"
    # The main config's own key, which an instance config copied from it
    # names (where it is: in the data directory still, if it could not move)
    main_key="${MAIN_NEW_KEY}"
fi
for config in /etc/corevpn/*/config.toml; do
    # (not checked, so not restarted after this either)
    if [ -f "${config}" ] && server_unclear "${config}"; then
        unit_of "${config}" >> "${HOLD}"
        status=1
        continue
    fi
    if [ -f "${config}" ]; then
        name="$(basename "$(dirname "${config}")")"
        data_dir="$(data_dir_of "${config}")"
        # An instance's environment file naming the main key's or list's
        # old place follows them there (the environment wins over its
        # config, so set_security alone would not do)
        # (also the main data directory's default place, emptied by an
        # earlier run, for an environment file added since)
        for item in "COREVPN_CA_KEY MAIN_OLD_KEY MAIN_NEW_KEY ca.key" \
            "COREVPN_REVOCATION_LIST MAIN_OLD_LIST MAIN_NEW_LIST revoked-clients.json"; do
            set -- ${item}
            eval "old=\${$2:-} new=\${$3:-}"
            env_files="$(dirname "${config}")/environment"
            v="$(env_value "${env_files}" "$1")"
            if [ -n "${v}" ] && [ -n "${new}" ]; then
                # (resolved as everywhere else: `..` from the real
                # directory, and a linked spelling as the main one)
                case "${v}" in
                    /*) v="$(abs_path "${v}")" ;;
                    ../* | */../* | */.. | ..) v="$(beside "${data_dir}" "${v}")" ;;
                    *) v="$(norm "${data_dir}/${v}")" ;;
                esac
                v_at="$(as_under "${main_data_dir}" "${v}")"
                if [ "${v_at}" = "$(as_under "${main_data_dir}" "${new}")" ]; then
                    :
                elif [ "${old}" != "${new}" ] \
                    && [ "${v_at}" = "$(as_under "${main_data_dir}" "${old}")" ]; then
                    set_env "$1" "${new}" || status=1
                elif [ "${v_at}" = "$(as_under "${main_data_dir}" "${main_data_dir}/$4")" ] \
                    && [ ! -e "${v}" ] && [ ! -L "${v}" ]; then
                    set_env "$1" "${new}" || status=1
                fi
            fi
        done
        # (only with a main config: without one, an instance using the
        # default data directory is isolated like any other)
        if [ -f /etc/corevpn/config.toml ] && same_path "${data_dir}" "${main_data_dir}"; then
            # (its server reads the main ta.key: held with the main one)
            held "${config}" "${main_data_dir}" "$(unit_of "${config}")" || true
            # The main data directory (handled above): nothing of its own
            # to move, but it follows the main key and list, where it used
            # them (an unset one is the moved default)
            for item in "ca_key ca.key MAIN_OLD_KEY MAIN_NEW_KEY COREVPN_CA_KEY" \
                "revocation_list revoked-clients.json MAIN_OLD_LIST MAIN_NEW_LIST COREVPN_REVOCATION_LIST"; do
                set -- ${item}
                eval "old=\${$3:-} new=\${$4:-}"
                # (also the default place, emptied by an earlier run, for an
                # instance added since)
                at="$(resolved "${config}" "${main_data_dir}" "$1" "$2")"
                if [ -n "${new}" ] && [ "${at}" != "${new}" ] \
                    && { [ "${at}" = "${old}" ] || { [ "${at}" = "${main_data_dir}/$2" ] \
                        && [ ! -e "${at}" ] && [ ! -L "${at}" ]; }; }; then
                    env_overrides "${config}" "${main_data_dir}" "$5"
                    case $? in
                        1) set_security "${config}" "$1" "${new}" || status=1 ;;
                        # (its environment names the place, maybe just
                        # renamed above: the config follows, for the root
                        # CLI, as isolate does)
                        0)
                            if [ -n "${env_path}" ]; then
                                config_follows "$5" "${env_path}"
                            fi
                            ;;
                        # (a place in the data directory: warned about below)
                        2) ;;
                        # (unclear: warned, and the run fails, as elsewhere)
                        *) status=1 ;;
                    esac
                fi
            done
            # (a key or list of its own in the main data directory, which
            # nothing here moves, is still in the server's reach)
            at="$(effective "${config}" "${main_data_dir}" ca_key ca.key COREVPN_CA_KEY)"
            case "${at}" in
                "${main_data_dir}"/*)
                    if [ "${at}" != "${MAIN_NEW_KEY:-}" ] && [ "${at}" != "${main_data_dir}/ca.key" ] \
                        && { [ -e "${at}" ] || [ -L "${at}" ]; }; then
                        warn "${config} names the CA key ${at}, in the VPN server's data" \
                             "directory, where the server can read it: move it (e.g. to" \
                             "${CA_ROOT}/${name}/ca.key) and update the config"
                    fi
                    ;;
            esac
            at="$(effective "${config}" "${main_data_dir}" revocation_list \
                revoked-clients.json COREVPN_REVOCATION_LIST)"
            case "${at}" in
                "${main_data_dir}"/*)
                    if [ "${at}" != "${MAIN_NEW_LIST:-}" ] \
                        && [ "${at}" != "${main_data_dir}/revoked-clients.json" ]; then
                        warn "${config} names the revocation list ${at}, in the VPN" \
                             "server's data directory, which the web UI cannot write:" \
                             "move it (e.g. to ${REV_ROOT}/${name}/revoked-clients.json)" \
                             "and update the config"
                    elif [ "${at}" != "${MAIN_NEW_LIST:-}" ] && [ ! -e "${at}" ] \
                        && [ ! -L "${at}" ]; then
                        # (the main list moved, in this run or an earlier one)
                        warn "${config} reads the revocation list ${at}, which is no" \
                             "longer there: the main one is ${MAIN_NEW_LIST:-}; name it" \
                             "there (in its config or environment file), and restart" \
                             "$(unit_of "${config}")"
                    fi
                    ;;
            esac
            continue
        fi
        isolate "${config}" "${CA_ROOT}/${name}" "${REV_ROOT}/${name}" "${main_key}" \
            "${main_data_dir}/ca.crt" || status=1
    fi
done
exit "${status}"
