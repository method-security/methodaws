package eks

import (
	"context"
	"fmt"
	"regexp"

	ec2fern "github.com/Method-Security/methodaws/generated/go/ec2"
	eksfern "github.com/Method-Security/methodaws/generated/go/eks"
	"github.com/aws/aws-sdk-go-v2/aws"
)

var ec2ProviderID = regexp.MustCompile(`^aws:///([^/]+)/(i-[0-9a-f]+)$`)

type nodeInstanceResolver interface {
	Resolve(context.Context, string) (*ec2fern.Ec2Instance, []string)
}

func addNodeInstance(ctx context.Context, resolver nodeInstanceResolver, node *eksfern.KubernetesNode) []string {
	providerID := aws.ToString(node.Configuration.ProviderId)
	parts := ec2ProviderID.FindStringSubmatch(providerID)
	if parts == nil {
		// Fargate and other non-EC2 nodes have no EC2 instance to enrich.
		return nil
	}
	instance, errs := resolver.Resolve(ctx, parts[2])
	if instance == nil {
		return errs
	}
	// Verify the availability zone carried by the provider ID as well as the instance ID.
	if instance.Configuration.Placement == nil || aws.ToString(instance.Configuration.Placement.AvailabilityZone) != parts[1] {
		return append(errs, fmt.Sprintf("Node %s provider ID %s does not match the returned instance availability zone", node.Identification.Name, providerID))
	}
	node.Resources.Ec2Instance = instance
	return errs
}
