# Terraform and OpenTofu provider

This provider requests devices from a zonectl site. It uses a **requester** token, so it can never approve or apply a change. People still do that in zonectl.

```hcl
terraform {
  required_providers {
    zonectl = { source = "ctlplne/zonectl" }
  }
}

provider "zonectl" {
  token_file = "/run/zonectl/requester.token"
  # site     = "0123456789ab"   # from "zonectl sites", if the token serves several
}

resource "zonectl_device" "printer" {
  name      = "printer-07.lab.test"
  device    = "02:00:00:00:00:07"
  owner     = "Facilities"
  reason    = "Replace lobby printer"
  retire_on = "2030-01-01"
  wait_for  = "published" # proposed (default), published or verified
  timeout   = "30m"
}

output "address" { value = zonectl_device.printer.address }
```

- **Run it on the zonectl host.** The API listens on loopback only. The provider refuses any other address, and the token never enters the state.
- **Waiting.** A timeout keeps the claimed address. Run apply again after the next step is done. If an approver rejects the request, apply fails.
- **Drift.** Each refresh compares the device with Kea and DNS. Differences appear in `drift` and as a warning. Terraform cannot repair them. If a source does not answer, the provider says that drift is unknown.
- **Changing a value** requests a new device and removes the old one. A new request for the same name or MAC address is refused until the old one is cancelled or retired.
- **Destroy** cancels a request that was never applied. For a verified device it only requests retirement. The device stays published until people complete that in zonectl.
- **Import** an existing change with `tofu import zonectl_device.printer CHANGE_ID`. If you set `wait_for` or `timeout`, the next plan shows one in-place update for those settings. It does not touch the device.

This is a separate Go module, so the zonectl core does not depend on it. Build it with `go build -o terraform-provider-zonectl .` and use a `dev_overrides` block. It is not in a registry. Unlike the zonectl core, it is licensed under the [Mozilla Public License 2.0](LICENSE).
