# How much zonectl handles, and what happens when a part fails

The sizes and targets on this page were written down before the first measurement with `lab/load`. A missed target is a result, not a reason to change the target.

## Sizes

| What | Up to |
| --- | --- |
| Sites on one management program | 64 |
| Devices in the plan of each of these sites | 200, with 500 finished changes in its history |
| Devices in one plan that is only compared | 65,000 |
| Addresses in one NetBox prefix | 10,000 |
| People who read at the same time | 20, and 60 for a short time |
| Devices in one request | 100 |

A larger installation can work. Nobody has measured it.

## Targets

DNS and DHCP servers answer clients by themselves. zonectl is not between them, so its work, its trouble and its absence must not be noticeable.

| Situation | Target |
| --- | --- |
| Names and leases, at any time | At most 1 of 1,000 questions stays without an answer |
| Names and leases while management publishes devices, while the control interfaces of the servers hang, and while management and its database are off | 99 of 100 answers within 50 ms, or within three times what they take without any management work |
| Reading one site, 20 people | 95 of 100 answers within 500 ms, 99 within 1 second, no errors |
| Reading across all sites | 95 of 100 answers within 2 seconds, 99 within 4 seconds, no errors |
| 80 devices from the request to their published records | 8 minutes, and exactly one write for each record |
| A change whose server does not listen | An answer within 60 seconds, and nothing written twice |
| 20 changes that waited for such a server | Finished within 5 minutes after it listens again |
| Management after its database was away | Works again within 30 seconds, without a restart and with all history |
| Management and its database after a stop | 30 seconds |
| A quiet day in short, one hour | No errors, at most 512 MiB of memory, and at most a quarter and 32 MiB more at the end than after 10 minutes |
| Storage | At most 64 KiB in the database for each published device |
| The complete history of one such site, with a saved observation for every day of a year | Within 30 seconds, with at most 64 MiB of additional memory |

When a part is lost, names and leases go on without a failed answer, and this is how long management takes:

| What is lost | Target | Lab |
| --- | --- | --- |
| The worker of a site, in the middle of a write | Its replacement finishes the change within 60 seconds after it starts, without a second write | `lab/workers` |
| The line between the head office and a site | Live work goes on within 60 seconds after the line is back | `lab/workers` |
| The management program | systemd has it working again within 30 seconds | `lab/service` |
| The computer that runs management in a cluster, without a warning | Management works on another one within 4 minutes, with all history | `lab/helm-live` |
| The database, replaced by a backup | In use again within 60 seconds for the small database of the lab. Nothing is written before a person has compared it with the servers. Changes since the backup are missing in the history, and the comparison names every reservation that it does not know | `lab/backup` |

People have to sign in again after management restarts.

## Repeat the measurement

`make scale-test` loads 64 sites into PostgreSQL and reads them, without DNS or DHCP servers. It takes about three minutes.

`./lab/load` measures real PowerDNS and Kea servers, a resolver, 40 devices that keep renewing, 20 readers and 100 changes. What names and leases take without any management work is measured right before and after each situation, because other programs on the same computer change it. It takes about 85 minutes. Give it a shorter long run in minutes to try it:

```sh
make lab-bin
./lab/run managed
./lab/load 60
./lab/run clean
```

The load comes from a small client, `lab/loadgen`, that runs only inside the lab. It prints every figure and ends with an error if a target is missed.

During each short phase the generator sends 200 questions per second to each DNS server and 40 DHCP transactions per second across 40 clients. Each of the 20 readers waits 100 ms between requests. For the long phase these rates drop to 50 questions per DNS server and 10 DHCP transactions per second across the same clients. Ten readers then wait 500 ms between requests. Each file includes the selected rates or reader settings. Counts allow one second of startup and one send at the exact end of the interval.

The client checks the expected A, PTR and TXT values. It checks each offered address against the pool, each acknowledgement against the requested address, and the device and server identifiers in each reply. An incorrect answer fails the run even if it arrived on time. Only unanswered questions count toward the loss allowance. The one-hour phase requires zero errors.

Reader latency includes checking the response body. A successful HTTP status alone cannot establish that a site was readable. Readers check the saved plotter and subnet, matches for the plotter and its actual address, change revisions and states, freeze and schedule lists, site summary and readability metric. These checks use the single-site lab fixture. They allow a saved observation to age. The report requires the response checks and the measured reader duration in each phase. Older runs lack this evidence. Keep them with the version that produced them.

Keep the files under `build/load` for replay before starting another measurement. Run `python3 -B lab/load-report.py build/load 60` to check the full run again. Missing measurements and phase durations that disagree with the requested run fail the check. Shorter runs are rehearsals. The checks for all 64 sites and one long history run separately with `make scale-test`.

## What this does not show

Everything runs on one computer, so there is no real network between the parts, and other work on that computer changes the figures. The DNS and DHCP servers serve one small site. Their own limits belong to PowerDNS and Kea. Writes to cloud providers, days of continuous use and a database on several machines were not measured.
