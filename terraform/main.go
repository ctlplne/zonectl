// SPDX-License-Identifier: MPL-2.0

// Command terraform-provider-zonectl requests zonectl devices from Terraform or
// OpenTofu. It uses a requester token. It cannot approve or apply a change.
package main

import (
	"context"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

func main() {
	if err := providerserver.Serve(context.Background(), newProvider, providerserver.ServeOpts{Address: "registry.opentofu.org/ctlplne/zonectl"}); err != nil {
		log.Fatal(err)
	}
}
