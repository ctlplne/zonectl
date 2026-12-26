# Input is the ISC lease hook log. An early ACK can return just the time
# remaining on the same lease. It never counts as a full renewal.
function reject() { bad = 1; exit 1 }
{
    if (NF != 6 || $2 != address || $3 != resolvers || $4 != domain ||
        $5 !~ /^[1-9][0-9]*$/ || $6 !~ /^[1-9][0-9]*$/) reject()
    if (NR == 1) {
        if ($1 != "BOUND" || $5 != 30) reject()
    } else {
        if ($1 != "RENEW" || $6 <= last || $6 >= expires) reject()
        if ($5 == 30) renewed = 1
        # The server and hook each truncate the clock to seconds.
        else if ($5 > 30 || $6 + $5 < expires - 1 || $6 + $5 > expires + 1) reject()
    }
    if ($5 == 30) expires = $6 + $5
    last = $6
}
END { if (bad || !renewed || $5 != 30) exit 1 }
