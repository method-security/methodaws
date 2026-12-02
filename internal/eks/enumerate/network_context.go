package eks

import (
	"context"
	"fmt"
	"strings"

	"github.com/Method-Security/methodaws/generated/go/common"
	eksfern "github.com/Method-Security/methodaws/generated/go/eks"
)

type addressNetworkResolver interface {
	Resolve(context.Context, string, string, string) (*common.IpAddressNetworkContext, []error)
}

// Kubernetes provider IDs identify the EC2 node; names and IP strings do not.
func nodeInstanceID(providerID string) string {
	if !strings.HasPrefix(providerID, "aws:///") {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(providerID, "aws:///"), "/")
	if len(parts) != 2 || parts[0] == "" || !strings.HasPrefix(parts[1], "i-") {
		return ""
	}
	return parts[1]
}

func addressNetworkContexts(ctx context.Context, resolver addressNetworkResolver, addresses []string, instanceID string) ([]*common.IpAddressNetworkContext, []string) {
	var contexts []*common.IpAddressNetworkContext
	var errors []string
	for _, address := range deduplicateStrings(addresses) {
		network, errs := resolver.Resolve(ctx, address, "", instanceID)
		contexts = append(contexts, network)
		for _, err := range errs {
			errors = append(errors, fmt.Sprintf("IP %s: %s", address, err))
		}
	}
	return contexts, errors
}

func serviceNetworkContexts(ctx context.Context, resolver addressNetworkResolver, resources *eksfern.KubernetesServiceResourceInfo) []string {
	var errors []string
	resources.ExternalIpAddressNetworkContexts, errors = addressNetworkContexts(ctx, resolver, resources.ExternalIpAddresses, "")
	for _, endpoints := range [][]*eksfern.ServiceEndpoint{resources.ExternalEndpoints, resources.LoadBalancerEndpoints} {
		for _, endpoint := range endpoints {
			addresses := append([]string{}, endpoint.ResolvedIpAddresses...)
			if endpoint.IpAddress != nil {
				addresses = append(addresses, *endpoint.IpAddress)
			}
			var errs []string
			endpoint.IpAddressNetworkContexts, errs = addressNetworkContexts(ctx, resolver, addresses, "")
			errors = append(errors, errs...)
		}
	}
	return errors
}
