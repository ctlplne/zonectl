# Each input must contain one response. Keep the export and readback separate
# so an extra document in the export cannot stand in for a missing readback.
def complete:
  ([.Sources[].System] | sort) ==
    ["BIND 9 2.0.192.in-addr.arpa.", "BIND 9 lab.test.", "Kea leases", "Kea subnet"] and
  all(.Sources[]; .Problem == "");
def records: .Records | sort_by(.Zone, .Name, .Type);
def settings:
  .Network | [.Prefix, .Pools, .Options, .Lifetime, .Renew, .Rebind, (.Reservations | sort_by(.Address))];

($archive | length) == 1 and ($readback | length) == 1 and (
  $archive[0].Inventory as $old | $readback[0].Snapshot as $new |
  $new.DNS == "BIND 9" and $old.DNS == $new.DNS and ($old | complete) and ($new | complete) and $old.Scope == $new.Scope and
  ($old.Records | length) > 0 and ($old | records) == ($new | records) and
  ($archive[0].Ownership | length) == 1 and
  ($old.Plan + [$archive[0].Ownership[0].Plan.Claim] | sort_by(.Address)) == ($new.Plan | sort_by(.Address)) and
  ($old | settings) == ($new | settings) and
  ($old.Network.Leases | length) > 0 and $new.Network.Leases == []
)
