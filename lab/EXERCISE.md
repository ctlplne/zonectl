# Drive the isolated browser yourself

Use this lab to practise a device change with synthetic data. It starts with a blank zonectl inventory and a populated PowerDNS and Kea site. The service and client run on a disposable, internal Docker bridge. Chromium shares only the service guest's network namespace. You control the page through the terminal. No host ports, host networking, host resolver changes or customer data are needed.

## Set up one disposable site

Use a local Docker installation with Linux containers of your machine's architecture, support for isolated bridge gateways and GRETAP. Install Go 1.26, Node with npm, Python 3.9 or newer and make. Read [the lab's trust boundaries](BOUNDARIES.md). Use a clean copy of this source tree. Download the dependencies and build the two images before working offline. If the images are already available locally, skip the build and pull.

```sh
npm --prefix web ci
make check lab-bin
docker build -t zonectl-lab:bookworm lab
docker pull mcr.microsoft.com/playwright@sha256:824f1a789072e648c62541c2cfa4479c4061a290d5c27766d67dc1dcbc19b321
./lab/run exercise
./lab/desk
```

The exercise reserves the network `zonectl-ddi-v1` and the containers `zonectl-ddi-service`, `zonectl-ddi-device` and `zonectl-ddi-desk`. Check `docker ps -a --filter name=zonectl-ddi` and `docker network ls --filter name=zonectl-ddi` before startup. If these names already exist, stop and check which exercise is active. The desk refuses a site created for a different lab. It writes a separate private directory under `build/desk-*` for each session. The desk guest expires after two hours. You can quit and reopen the desk on the same site. An interrupted action may have reached a provider. Check that change's state and history before you retry.

## Operate the page

At the desk prompt, enter `role operator`, then `look`. The `role` command also signs in, so you never need **Connect**. The page header shows who is signed in. **Disconnect** signs out. Each role starts on a fresh page. A change that needs your action can open automatically. Use `look` to check which sections are already open. On the same page, an open change stays open after an action. Sign-in uses temporary role files inside the guests. Never paste credentials into the prompt. The desk can switch among synthetic roles for training. Production separation of duties requires distinct people.

| Command | Effect |
| --- | --- |
| `look` or `text` | Read the accessibility tree or the visible page text. |
| `picture` | Save a full-page PNG with the credential field covered. Open the printed local path. |
| `key Tab`, `key Shift+Tab`, `key Enter` | Navigate and activate the focused control. The prompt reports focus and page status. |
| `click Reload` | Click by exact visible button or link label. For a collapsible section, use a unique part of its summary. |
| `fill Owner=Facilities` | Fill a visible input by its label. Use a four-digit year and ISO dates. For a list, write one of its entries, such as `fill Record type to explain=PTR`. |
| `plan` or `report` | Attach the supplied CSV or most recently collected client JSON to the visible file field. Submission is a separate browser action. |
| `station trace` | Count requests at the lab's PowerDNS and Kea management filters since the exercise started. |
| `status`, `help`, `quit` | Read the page status, list controls, or close the browser. |

Try keyboard navigation alongside visual inspection. Most commands take a few seconds, and connecting a client can take a minute. Use `look` to find the exact label of a button, such as **Approve this revision** or **Approve retirement**. If an action is refused, check the current role, open section, field validation and page status. Use `text` to inspect history and long tables. The operator's export buttons save the browser downloads in the session directory. Treat all session files as private. The action log records the command category, UTC finish time, seconds since the first prompt, command duration in seconds excluding typing time and whether the desk handled that command. It does not certify an application outcome or identify the participant.

If the status says the page is refreshing, wait for the updated details before acting. History may need a separate read. If a role switch fails, check `status` and `look` for the signed-in role before doing anything else. If the console or role file is unavailable, use `quit`, run `./lab/run verify` and reopen `./lab/desk` on the same site. This keeps the saved plan and changes. If verification fails, stop. Never repeat an interrupted change until you have checked its state and history. The desk exits with a nonzero status if any command failed, even if you recovered later in that session.

## Equipment and roles

After **Preview** and **Save observations**, run `station trace` before applying a change. Check the counts for both zones, the subnet configuration and the leases. A complete comparison with only reads shows that no write request reached either filter. The counts include all desk sessions on this site. They exclude client traffic, direct changes outside the filters and the lab setup itself. A write attempt counts even when the provider never accepted it. Keep this output with your trial notes.

- The operator can compare the supplied [plan](plan.csv), save observations, execute an approved change, check release conditions and export. For an active comparison use `station plotter` before preview. That starts the existing device on the private link. Select **Save observations** before anyone requests a device, because a request needs a saved plan. Read the observation timestamps before interpreting results. An observation counts as current for 30 seconds. If the subnet or its lease list expires, the lease status is unknown. A saved lease can show an earlier end time even after a client has renewed. Refresh both sources before acting. Treat unconfirmed findings as a record of the earlier comparison. Requests, approvals and applies always read the live services again.
- The requester opens **Request a device** and fills in Hostname, MAC address, Owner, Reason and Retire on, which is the future retirement date. The approver inspects the selected address, old and new values and recovery actions before approving that revision. Use `role requester` and `role approver` to switch roles.
- The operator applies the approved revision. To rehearse a reverse update outage, run `station fault` before applying. Use `station repair` to restore that path. After the repair, use **Check live state and retry** on the change. It reads the live services first and repeats only the missing step. Neither command approves or retries a change.
- One client can be connected at a time, and another one is refused until you use `station off`. That turns off the current device without releasing its lease. Use `station printer` for printer-07.lab.test with MAC 02:00:00:00:00:07 and `station reuse` for printer-08.lab.test with MAC 02:00:00:00:00:08. Request, approve and apply each printer on the page before you connect it. The printer fixture expects a published reservation at 192.0.2.50. The station checks acquisition, renewal, client options and DNS, then collects a fresh report.
- Use `role observer` to attach and verify the client report. Submit the report within two minutes. If it is refused, the page says why. For an old report, run `station collect` and attach the new one. Read the change history after verification. Compare the client renewal time plus its reported lifetime with the lease end recorded by Kea. A renewal can return the remaining seconds of a lease, so different lifetimes can describe the same expiry.
- Retirement starts with the original requester and requires its own approval. The operator then carries it out with **Withdraw approved values**, which leaves the address on hold. Check why the claim is held and when to look again. **Release checked** dates the check on this change. The address plan has a separate comparison time. Read **DNS at this release check** to compare the authority and resolver replies then. A resolver can still have the withdrawn A or PTR in its cache. The cache deadline allows for earlier replies even if both paths already returned NXDOMAIN. A deadline alone cannot show what either server answers now. **Check and release if safe** releases the address immediately if all checks pass. Confirm that the change says **retired** before asking for the replacement. If you check before the earliest release time, the page lists what is still missing. A device that keeps running can move to another address. A lease may remain valid after the reservation is removed or the device disconnects. Check live lease evidence before reuse. Use `station off` before you connect the replacement.
- To preserve observations, save screenshots and export through the operator page before quitting. **Export configuration** saves the file that can rebuild a site, `NNN-export.json`. **Export history** saves only the record of who did what, `NNN-history.json`. The desk numbers its files in the order you made them. Record the source revision, tool versions, elapsed times, problems and any help received separately.

## Finish

After `quit`, run `./lab/run verify` then `make clean-lab` to dispose of this site's guests and network. This deletes the site's live database and serving state. It leaves your local session directories in place.

To see whether your export is portable, rebuild the site from it. This starts an empty lab, recreates the zones, subnet and reservations from the file, and connects printer-08 to it. It compares everything it can represent and lists the rest. Printer-08 must be verified before you export. Use the file from **Export configuration**.

```sh
./lab/restore build/desk-YOURSESSION/NNN-export.json
make clean-lab
```

The lab copies your download to `build/exit.json` and writes `build/exit.sha256`. Archive both files before you try a different export. To repeat the same restore, clean the disposable lab first, then run `./lab/restore` without a filename. The checksum can detect changes since the copy. It cannot establish who produced the download. Use only your own synthetic exercise data. For independent signature checks, read the [offline verification guide](../cmd/zoneproof/README.md).

Check the address plan, DNS record count and both SOAs, DHCP settings, empty lease store and replacement client's renewal in the output. Read the export limitations. The rebuilt site starts with an empty zonectl database. Ownership, approvals and event history stay in your files. A provider export alone cannot resume those approvals or tell you which leases are still valid.

To recover management with its history, use a [database backup and live comparison](../README.md#restore-zonectl-from-a-backup). To recover an entire site installed with `zonectl stack`, follow the [server recovery guide](../internal/stack/files/README.txt). Keep the old authority fenced and account for outstanding leases before reconnecting clients.

If the terminal closes unexpectedly, verify the site before continuing. Do not publish ports or join this lab to an existing network.
