package route53

import (
	"context"
	"fmt"

	"github.com/Method-Security/methodaws/generated/go/common"
	route53fern "github.com/Method-Security/methodaws/generated/go/route53"
	"github.com/Method-Security/methodaws/internal/networkreferences"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/route53"
)

type hostedZoneAPI interface {
	GetHostedZone(context.Context, *route53.GetHostedZoneInput, ...func(*route53.Options)) (*route53.GetHostedZoneOutput, error)
}

type zoneNetworkResolver interface {
	Vpc(context.Context, string, []string) (*common.VpcReference, []error)
	Resolve(context.Context, string, string, string) (*common.IpAddressNetworkContext, []error)
}

type zoneResolvers struct {
	*networkreferences.Resolver
	*networkreferences.AddressResolver
}

func regionalZoneResolvers(cfg aws.Config) func(string) zoneNetworkResolver {
	resolvers := make(map[string]zoneNetworkResolver)
	return func(region string) zoneNetworkResolver {
		if resolver, exists := resolvers[region]; exists {
			return resolver
		}
		regionalConfig := cfg.Copy()
		regionalConfig.Region = region
		client := ec2.NewFromConfig(regionalConfig)
		resolver := &zoneResolvers{networkreferences.New(client, region), networkreferences.NewAddressResolver(client, region)}
		resolvers[region] = resolver
		return resolver
	}
}

// Hosted-zone associations describe DNS visibility, not ownership of record addresses.
// Even an address found in one associated VPC remains a candidate, never confirmed scope.
func addZoneNetworkContext(ctx context.Context, client hostedZoneAPI, zone *route53fern.EnrichedHostedZone, resolverForRegion func(string) zoneNetworkResolver) []string {
	if zone.Configuration == nil || zone.Configuration.HostedZone == nil || !zone.Configuration.HostedZone.PrivateZone {
		return nil
	}
	output, err := client.GetHostedZone(ctx, &route53.GetHostedZoneInput{Id: aws.String(zone.Identification.Id)})
	if err != nil {
		return []string{fmt.Sprintf("Hosted zone %s network associations: %s", zone.Identification.Id, err)}
	}
	if zone.Resources == nil {
		zone.Resources = resourceInfoForRecordSets([]*route53fern.ResourceRecordSet{})
	}
	var errors []string
	for _, association := range output.VPCs {
		region, vpcID := string(association.VPCRegion), aws.ToString(association.VPCId)
		if region == "" || vpcID == "" {
			errors = append(errors, fmt.Sprintf("Hosted zone %s has an incomplete VPC association", zone.Identification.Id))
			continue
		}
		resolver := resolverForRegion(region)
		vpc, errs := resolver.Vpc(ctx, vpcID, nil)
		for _, err := range errs {
			errors = append(errors, fmt.Sprintf("Hosted zone %s VPC %s: %s", zone.Identification.Id, vpcID, err))
		}
		if vpc != nil {
			zone.Resources.AssociatedVpcs = append(zone.Resources.AssociatedVpcs, vpc)
		}
		for _, records := range zone.Resources.RecordSets {
			if records.Type != route53fern.RecordTypeA && records.Type != route53fern.RecordTypeAaaa {
				continue
			}
			for _, record := range records.ResourceRecords {
				if record.NetworkContext == nil {
					record.NetworkContext = &common.IpAddressNetworkContext{IpAddress: record.Value}
				}
				match, errs := resolver.Resolve(ctx, record.Value, vpcID, "")
				for _, err := range errs {
					errors = append(errors, fmt.Sprintf("Hosted zone %s record %s: %s", zone.Identification.Id, records.Name, err))
				}
				candidates := match.CandidateVpcs
				if match.Vpc != nil {
					candidates = append(candidates, match.Vpc)
				}
				for _, candidate := range candidates {
					found := false
					for _, existing := range record.NetworkContext.CandidateVpcs {
						if existing.Arn == candidate.Arn {
							found = true
							break
						}
					}
					if !found {
						record.NetworkContext.CandidateVpcs = append(record.NetworkContext.CandidateVpcs, candidate)
					}
				}
			}
		}
	}
	return errors
}
